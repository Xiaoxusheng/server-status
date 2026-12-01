package main

// vault_archive.go 记忆历史段落归档：把正文中的日期小节机械移入 vault_memory_archives（append-only），
// 主表只保留结论与一行归档指引；正文更新经 UpdateMemoryWithActor 自动留 revisions 快照，可随时回滚。
// 归档是确定性文本搬移，不做任何 AI 改写；锁定条目禁止归档。

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// VaultMemoryArchive 单条记忆的历史段落归档记录
type VaultMemoryArchive struct {
	ID           string `json:"id"`
	MemoryID     string `json:"memory_id"`
	Slug         string `json:"slug"`
	Title        string `json:"title"`
	Content      string `json:"content,omitempty"`
	SectionCount int    `json:"section_count"`
	CharCount    int    `json:"char_count"`
	ActorType    string `json:"actor_type"`
	ActorName    string `json:"actor_name,omitempty"`
	CreatedAt    string `json:"created_at"`
}

// VaultArchiveSectionPreview 归档预览中的候选段落（不含正文，只给勾选所需元信息）
type VaultArchiveSectionPreview struct {
	Index     int    `json:"index"`
	Heading   string `json:"heading"`
	Date      string `json:"date,omitempty"`
	CharCount int    `json:"char_count"`
	OldEnough bool   `json:"old_enough"`
}

// VaultArchivePreview 归档预览结果（content_hash 用于提交时防内容漂移）
type VaultArchivePreview struct {
	MemoryID    string                       `json:"memory_id"`
	Slug        string                       `json:"slug"`
	Days        int                          `json:"days"`
	ContentHash string                       `json:"content_hash"`
	Sections    []VaultArchiveSectionPreview `json:"sections"`
}

// vaultArchiveSection 正文切分出的日期段落（字节区间）
type vaultArchiveSection struct {
	Index     int
	Heading   string
	Date      string
	Start     int
	End       int
	CharCount int
	OldEnough bool
}

var (
	// 任意 1~3 级 Markdown 标题（作为段落边界）
	vaultAnyHeadingRe = regexp.MustCompile(`(?m)^#{1,3}\s+\S`)
	// 从标题行提取日期（YYYY-MM-DD）
	vaultArchiveDateExtractRe = regexp.MustCompile(`20\d{2}-\d{2}-\d{2}`)
)

// vaultArchiveClampDays 归档阈值钳制：1~3650 天，默认 90
func vaultArchiveClampDays(days int) int {
	if days <= 0 {
		return 90
	}
	if days < 1 {
		days = 1
	}
	if days > 3650 {
		days = 3650
	}
	return days
}

// splitVaultDatedSections 把正文切成「日期段落 + 非日期内容」：
// 段落起点 = 含日期的 1~3 级标题行，终点 = 下一个任意标题行之前或正文末尾。
func splitVaultDatedSections(content string, days int, now time.Time) []vaultArchiveSection {
	days = vaultArchiveClampDays(days)
	// 代码围栏（``` / ~~~）内的 # 行不是 Markdown 标题：先标记围栏字节区间，标题匹配跳过围栏内起点，
	// 且围栏内的标题不再作为段落边界（避免示例代码切断真实段落，同时忽略同行内联 ```code```）
	fenceRanges := make([][2]int, 0, 4)
	inFence := false
	var fenceChar byte
	fenceLen := 0
	fenceStart := 0
	lineStart := 0
	for i := 0; i <= len(content); i++ {
		if i == len(content) || content[i] == '\n' {
			line := strings.TrimSpace(content[lineStart:i])
			if !inFence {
				if len(line) >= 3 && (line[0] == '`' || line[0] == '~') {
					ch := line[0]
					n := 0
					for n < len(line) && line[n] == ch {
						n++
					}
					if n >= 3 && (ch != '`' || !strings.Contains(line[n:], "`")) {
						inFence = true
						fenceChar = ch
						fenceLen = n
						fenceStart = lineStart
					}
				}
			} else if len(line) >= fenceLen && line[0] == fenceChar {
				n := 0
				for n < len(line) && line[n] == fenceChar {
					n++
				}
				if n >= fenceLen && strings.TrimSpace(line[n:]) == "" {
					inFence = false
					fenceRanges = append(fenceRanges, [2]int{fenceStart, i})
				}
			}
			lineStart = i + 1
		}
	}
	if inFence {
		fenceRanges = append(fenceRanges, [2]int{fenceStart, len(content)}) // 未闭合围栏视为到文末
	}
	inFences := func(pos int) bool {
		for _, r := range fenceRanges {
			if pos >= r[0] && pos < r[1] {
				return true
			}
		}
		return false
	}
	headings := vaultAnyHeadingRe.FindAllStringIndex(content, -1)
	// 正则匹配终点只覆盖标题前缀，这里仅取起点定位标题行，整行内容才是候选标题
	starts := make([]int, 0, len(headings))
	for _, loc := range headings {
		if inFences(loc[0]) {
			continue
		}
		starts = append(starts, loc[0])
	}
	cutoff := now.AddDate(0, 0, -days)
	out := make([]vaultArchiveSection, 0, 8)
	for i, start := range starts {
		lineEnd := strings.IndexByte(content[start:], '\n')
		if lineEnd < 0 {
			lineEnd = len(content)
		} else {
			lineEnd += start
		}
		heading := content[start:lineEnd]
		date := vaultArchiveDateExtractRe.FindString(heading)
		if date == "" {
			continue
		}
		end := len(content)
		if i+1 < len(starts) {
			end = starts[i+1]
		}
		oldEnough := false
		if d, derr := time.Parse("2006-01-02", date); derr == nil {
			oldEnough = !d.After(cutoff)
		}
		out = append(out, vaultArchiveSection{
			Index:     len(out),
			Heading:   strings.TrimRight(heading, "\n"),
			Date:      date,
			Start:     start,
			End:       end,
			CharCount: utf8.RuneCountInString(content[start:end]),
			OldEnough: oldEnough,
		})
	}
	return out
}

// vaultHashContent 正文指纹（预览与提交之间防内容漂移）
func vaultHashContent(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// PreviewMemoryArchive 预览某条记忆可归档的日期段落（只读，不改数据）
func (s *VaultStore) PreviewMemoryArchive(id string, days int) (*VaultArchivePreview, error) {
	m, err := s.GetMemoryBySlugOrID(id)
	if err != nil {
		return nil, err
	}
	secs := splitVaultDatedSections(m.Content, days, time.Now().UTC())
	preview := &VaultArchivePreview{
		MemoryID:    m.ID,
		Slug:        m.Slug,
		Days:        vaultArchiveClampDays(days),
		ContentHash: vaultHashContent(m.Content),
		Sections:    make([]VaultArchiveSectionPreview, 0, len(secs)),
	}
	for _, sec := range secs {
		preview.Sections = append(preview.Sections, VaultArchiveSectionPreview{
			Index:     sec.Index,
			Heading:   sec.Heading,
			Date:      sec.Date,
			CharCount: sec.CharCount,
			OldEnough: sec.OldEnough,
		})
	}
	return preview, nil
}

// ArchiveMemorySections 把选中的日期段落移入归档表并改写正文（正文更新自动留 revisions 快照）。
// selected 为预览返回的段落 index；contentHash 必须与预览时一致，防止并发编辑后错切。
func (s *VaultStore) ArchiveMemorySections(id string, days int, selected []int, contentHash string, actorType, actorName string) (*VaultMemoryArchive, error) {
	days = vaultArchiveClampDays(days)
	if len(selected) == 0 {
		return nil, fmt.Errorf("%w: 请至少勾选一个要归档的段落", vaultErrInvalidArg)
	}
	m, err := s.GetMemoryBySlugOrID(id)
	if err != nil {
		return nil, err
	}
	if m.Locked {
		return nil, fmt.Errorf("%w: 该记忆已锁定，请先解除锁定再归档", vaultErrLocked)
	}
	if contentHash == "" || contentHash != vaultHashContent(m.Content) {
		return nil, fmt.Errorf("%w: 记忆内容在预览后已被修改，请刷新预览后重新勾选", vaultErrContentDrift)
	}
	secs := splitVaultDatedSections(m.Content, days, time.Now().UTC())
	if len(secs) == 0 {
		return nil, fmt.Errorf("%w: 该记忆没有可归档的日期段落", vaultErrInvalidArg)
	}
	pick := make(map[int]bool, len(selected))
	chosen := make([]vaultArchiveSection, 0, len(selected))
	for _, idx := range selected {
		if idx < 0 || idx >= len(secs) {
			return nil, fmt.Errorf("%w: 段落序号 %d 不存在，请刷新预览", vaultErrInvalidArg, idx)
		}
		if !pick[idx] {
			pick[idx] = true
			chosen = append(chosen, secs[idx])
		}
	}
	sort.Slice(chosen, func(i, j int) bool { return chosen[i].Start < chosen[j].Start })

	// 归档正文 = 所选段落原文拼接
	var ab strings.Builder
	for _, sec := range chosen {
		ab.WriteString(m.Content[sec.Start:sec.End])
	}
	archiveContent := strings.TrimSpace(ab.String())
	if strings.TrimSpace(archiveContent) == "" {
		return nil, fmt.Errorf("%w: 所选段落没有实际内容", vaultErrInvalidArg)
	}
	sectionCount := len(chosen)
	charCount := utf8.RuneCountInString(archiveContent)

	// 归档编号 = 该记忆已有归档数 + 1
	var existCount int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_memory_archives WHERE memory_id = ?`, m.ID).Scan(&existCount)

	headings := make([]string, 0, sectionCount)
	dates := make([]string, 0, sectionCount)
	for _, sec := range chosen {
		headings = append(headings, strings.TrimSpace(strings.TrimLeft(sec.Heading, "# ")))
		dates = append(dates, sec.Date)
	}
	archiveTitle := fmt.Sprintf("归档 v%d：%s 等 %d 段", existCount+1, headings[0], sectionCount)

	// 改写正文：首个所选段落位置插入归档指引，其余段落原位删除，连续空行收敛
	note := fmt.Sprintf("> 📦 已归档 %d 段历史记录（v%d，共 %d 字）：见「归档记录」。", sectionCount, existCount+1, charCount)
	var nb strings.Builder
	pos := 0
	noteDone := false
	for _, sec := range chosen {
		nb.WriteString(m.Content[pos:sec.Start])
		if !noteDone {
			nb.WriteString(note)
			nb.WriteString("\n\n")
			noteDone = true
		}
		pos = sec.End
	}
	nb.WriteString(m.Content[pos:])
	newContent := vaultCollapseBlankLines(nb.String())
	if strings.TrimSpace(newContent) == "" {
		newContent = note
	}

	actorType = strings.TrimSpace(actorType)
	if actorType == "" {
		actorType = "web_user"
	}
	archive := &VaultMemoryArchive{
		ID:           vaultRandomID("arc"),
		MemoryID:     m.ID,
		Slug:         m.Slug,
		Title:        archiveTitle,
		Content:      archiveContent,
		SectionCount: sectionCount,
		CharCount:    charCount,
		ActorType:    actorType,
		ActorName:    strings.TrimSpace(actorName),
		CreatedAt:    vaultNowUTC(),
	}

	updated := *m
	updated.Content = newContent

	// 先经统一入口改写正文（自动写 revisions 快照：即使后续插归档行失败，
	// 被移出的段落仍完整保存在快照中可一键回滚），成功后再落 append-only 归档行。
	if _, err := s.UpdateMemoryWithActor(m.ID, updated, actorType, archive.ActorName, fmt.Sprintf("archive.compact sections=%d chars=%d", sectionCount, charCount)); err != nil {
		return nil, err
	}
	s.mu.Lock()
	_, err = s.db.Exec(`
		INSERT INTO vault_memory_archives (
			id, memory_id, slug, title, content, section_count, char_count,
			actor_type, actor_name, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		archive.ID, archive.MemoryID, archive.Slug, archive.Title, archive.Content,
		archive.SectionCount, archive.CharCount, archive.ActorType, archive.ActorName, archive.CreatedAt,
	)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	archive.Content = "" // 返回值只带元信息，正文按需经 GetMemoryArchive 获取
	vaultEventsHub.publishChange("memory", "archive", archive.MemoryID, archive.Slug, actorType, actorName)
	return archive, nil
}

// vaultCollapseBlankLines 把 3 个及以上连续换行收敛为 2 个（保持 Markdown 段落间距）
func vaultCollapseBlankLines(s string) string {
	for strings.Contains(s, "\n\n\n") {
		s = strings.ReplaceAll(s, "\n\n\n", "\n\n")
	}
	return strings.TrimLeft(s, "\n")
}

// resolveArchiveMemoryID 把调用方传入的 id/slug 规范成 memory_id：
// slug 可被释放后复用（UNIQUE 只约束现存行），直接 OR 查询存在跨记忆串读风险
func (s *VaultStore) resolveArchiveMemoryID(memoryIDOrSlug string) (string, error) {
	key := strings.TrimSpace(memoryIDOrSlug)
	if key == "" {
		return "", vaultErrInvalidArg
	}
	var mid string
	err := s.db.QueryRow(`SELECT id FROM vault_memories WHERE id = ? OR slug = ? LIMIT 1`, key, key).Scan(&mid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", vaultErrNotFound
	}
	if err != nil {
		return "", err
	}
	return mid, nil
}

// ListMemoryArchives 列出某条记忆的归档记录（不含正文，正文按需单取）
func (s *VaultStore) ListMemoryArchives(memoryID string) ([]VaultMemoryArchive, error) {
	mid, err := s.resolveArchiveMemoryID(memoryID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`
		SELECT id, memory_id, slug, title, section_count, char_count, actor_type, actor_name, created_at
		FROM vault_memory_archives
		WHERE memory_id = ?
		ORDER BY created_at DESC`, mid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VaultMemoryArchive, 0, 8)
	for rows.Next() {
		var a VaultMemoryArchive
		if err := rows.Scan(&a.ID, &a.MemoryID, &a.Slug, &a.Title, &a.SectionCount, &a.CharCount, &a.ActorType, &a.ActorName, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListMemoryArchivesFull 列出某条记忆的归档记录（含正文，供 MCP include_archive 读取历史过程细节）
func (s *VaultStore) ListMemoryArchivesFull(memoryID string) ([]VaultMemoryArchive, error) {
	mid, err := s.resolveArchiveMemoryID(memoryID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`
		SELECT id, memory_id, slug, title, content, section_count, char_count, actor_type, actor_name, created_at
		FROM vault_memory_archives
		WHERE memory_id = ?
		ORDER BY created_at DESC`, mid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VaultMemoryArchive, 0, 8)
	for rows.Next() {
		var a VaultMemoryArchive
		if err := rows.Scan(&a.ID, &a.MemoryID, &a.Slug, &a.Title, &a.Content, &a.SectionCount, &a.CharCount, &a.ActorType, &a.ActorName, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetMemoryArchive 读取单条归档全文
func (s *VaultStore) GetMemoryArchive(memoryID, archiveID string) (*VaultMemoryArchive, error) {
	mid, err := s.resolveArchiveMemoryID(memoryID)
	if err != nil {
		return nil, err
	}
	archiveID = strings.TrimSpace(archiveID)
	if archiveID == "" {
		return nil, vaultErrInvalidArg
	}
	var a VaultMemoryArchive
	err = s.db.QueryRow(`
		SELECT id, memory_id, slug, title, content, section_count, char_count, actor_type, actor_name, created_at
		FROM vault_memory_archives
		WHERE memory_id = ? AND id = ?
		LIMIT 1`, mid, archiveID).Scan(
		&a.ID, &a.MemoryID, &a.Slug, &a.Title, &a.Content, &a.SectionCount, &a.CharCount, &a.ActorType, &a.ActorName, &a.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, vaultErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}
