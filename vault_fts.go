package main

// vault_fts.go 记忆库 FTS5 全文检索：external-content 虚表（trigram 分词，支持中文子串）+
// 三触发器实时同步 + bm25/pinned/新鲜度加权排序 + snippet 高亮。
// 约束：trigram 分词要求查询 ≥3 rune，短查询由 searchMemoriesHybrid 自动回退包含匹配；
// FTS5/trigram 在 modernc.org/sqlite v1.56.0 中已编译（-DSQLITE_ENABLE_FTS5）。

import (
	"log"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// vaultFTSMinQueryRunes trigram 分词下限：少于该 rune 数的词无法被 trigram 命中，整句回退包含匹配
const vaultFTSMinQueryRunes = 3

// FTS schema 版本：v3 = memories 加入 aliases_json 别名列（v2 为 slug 列 + UPDATE OF）。
// 版本低于当前定义时整体 DROP 重建虚表；触发器每次启动无条件重建，保证历史库升级到位。
const (
	vaultFTSSchemaVersion     = 3
	vaultMetaFTSSchemaVersion = "vault_fts_schema_version"
)

// migrateVaultFTS 幂等创建 FTS5 虚表与同步触发器并重建索引；失败仅告警（检索自动回退旧路径）
func migrateVaultFTS(s *VaultStore) {
	if s == nil || s.db == nil {
		return
	}
	var cur int
	if v, _ := s.GetMeta(vaultMetaFTSSchemaVersion); v != "" {
		cur, _ = strconv.Atoi(v)
	}
	if cur < vaultFTSSchemaVersion {
		// 旧 schema 虚表整体废弃重建（DROP TABLE 会连带删除其触发器）
		for _, t := range []string{"vault_memories_fts", "vault_handoffs_fts", "vault_prompts_fts"} {
			if _, err := s.db.Exec(`DROP TABLE IF EXISTS ` + t); err != nil {
				log.Printf("VAULT FTS5 旧虚表清理失败（检索回退包含匹配）: %v", err)
				return
			}
		}
	}

	var count int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='vault_memories_fts'`).Scan(&count)
	if count == 0 {
		if _, err := s.db.Exec(`
			CREATE VIRTUAL TABLE IF NOT EXISTS vault_memories_fts USING fts5(
				slug, title, summary, tags_json, aliases_json, content,
				content='vault_memories', content_rowid='rowid',
				tokenize='trigram'
			)`); err != nil {
			log.Printf("VAULT FTS5 虚表创建失败（检索回退包含匹配）: %v", err)
			return
		}
	}
	// 触发器无条件重建（DROP+CREATE 幂等）：UPDATE OF 限定正文列，
	// 使 RecordMemoryRead/SetMemoryLocked 等仅改统计列的 UPDATE 不再触发整行 trigram 重建
	if _, err := s.db.Exec(`
		DROP TRIGGER IF EXISTS vault_memories_fts_ai;
		DROP TRIGGER IF EXISTS vault_memories_fts_ad;
		DROP TRIGGER IF EXISTS vault_memories_fts_au;
		CREATE TRIGGER vault_memories_fts_ai AFTER INSERT ON vault_memories BEGIN
			INSERT INTO vault_memories_fts(rowid, slug, title, summary, tags_json, aliases_json, content)
			VALUES (new.rowid, new.slug, new.title, new.summary, new.tags_json, new.aliases_json, new.content);
		END;
		CREATE TRIGGER vault_memories_fts_ad AFTER DELETE ON vault_memories BEGIN
			INSERT INTO vault_memories_fts(vault_memories_fts, rowid, slug, title, summary, tags_json, aliases_json, content)
			VALUES ('delete', old.rowid, old.slug, old.title, old.summary, old.tags_json, old.aliases_json, old.content);
		END;
		CREATE TRIGGER vault_memories_fts_au AFTER UPDATE OF slug, title, summary, tags_json, aliases_json, content ON vault_memories BEGIN
			INSERT INTO vault_memories_fts(vault_memories_fts, rowid, slug, title, summary, tags_json, aliases_json, content)
			VALUES ('delete', old.rowid, old.slug, old.title, old.summary, old.tags_json, old.aliases_json, old.content);
			INSERT INTO vault_memories_fts(rowid, slug, title, summary, tags_json, aliases_json, content)
			VALUES (new.rowid, new.slug, new.title, new.summary, new.tags_json, new.aliases_json, new.content);
		END;`); err != nil {
		log.Printf("VAULT FTS5 触发器创建失败（检索回退包含匹配）: %v", err)
		return
	}
	// 启动期全量重建：条目规模（几十~几百条）下开销可忽略，换取索引与正文强一致
	if _, err := s.db.Exec(`INSERT INTO vault_memories_fts(vault_memories_fts) VALUES('rebuild')`); err != nil {
		log.Printf("VAULT FTS5 索引重建失败（检索回退包含匹配）: %v", err)
	}

	// 接力棒全文虚表：列名与源表严格一致（external-content 硬约束）；
	// done/next_steps 等是 JSON 数组列，高亮片段会带 JSON 语法，故接力棒命中不产出 snippet
	var hCount int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='vault_handoffs_fts'`).Scan(&hCount)
	if hCount == 0 {
		if _, err := s.db.Exec(`
			CREATE VIRTUAL TABLE IF NOT EXISTS vault_handoffs_fts USING fts5(
				project, title, branch, source_agent, summary,
				done_json, next_steps_json, blockers_json, touched_files_json, notes,
				content='vault_handoffs', content_rowid='rowid',
				tokenize='trigram'
			)`); err != nil {
			log.Printf("VAULT FTS5 接力棒虚表创建失败（检索回退包含匹配）: %v", err)
			return
		}
		if _, err := s.db.Exec(`
			DROP TRIGGER IF EXISTS vault_handoffs_fts_ai;
			DROP TRIGGER IF EXISTS vault_handoffs_fts_ad;
			DROP TRIGGER IF EXISTS vault_handoffs_fts_au;
			CREATE TRIGGER vault_handoffs_fts_ai AFTER INSERT ON vault_handoffs BEGIN
				INSERT INTO vault_handoffs_fts(rowid, project, title, branch, source_agent, summary,
					done_json, next_steps_json, blockers_json, touched_files_json, notes)
				VALUES (new.rowid, new.project, new.title, new.branch, new.source_agent, new.summary,
					new.done_json, new.next_steps_json, new.blockers_json, new.touched_files_json, new.notes);
			END;
			CREATE TRIGGER vault_handoffs_fts_ad AFTER DELETE ON vault_handoffs BEGIN
				INSERT INTO vault_handoffs_fts(vault_handoffs_fts, rowid, project, title, branch, source_agent, summary,
					done_json, next_steps_json, blockers_json, touched_files_json, notes)
				VALUES ('delete', old.rowid, old.project, old.title, old.branch, old.source_agent, old.summary,
					old.done_json, old.next_steps_json, old.blockers_json, old.touched_files_json, old.notes);
			END;
			CREATE TRIGGER vault_handoffs_fts_au AFTER UPDATE OF project, title, branch, source_agent, summary,
				done_json, next_steps_json, blockers_json, touched_files_json, notes ON vault_handoffs BEGIN
				INSERT INTO vault_handoffs_fts(vault_handoffs_fts, rowid, project, title, branch, source_agent, summary,
					done_json, next_steps_json, blockers_json, touched_files_json, notes)
				VALUES ('delete', old.rowid, old.project, old.title, old.branch, old.source_agent, old.summary,
					old.done_json, old.next_steps_json, old.blockers_json, old.touched_files_json, old.notes);
				INSERT INTO vault_handoffs_fts(rowid, project, title, branch, source_agent, summary,
					done_json, next_steps_json, blockers_json, touched_files_json, notes)
				VALUES (new.rowid, new.project, new.title, new.branch, new.source_agent, new.summary,
					new.done_json, new.next_steps_json, new.blockers_json, new.touched_files_json, new.notes);
			END;`); err != nil {
			log.Printf("VAULT FTS5 接力棒触发器创建失败（检索回退包含匹配）: %v", err)
			return
		}
	}
	if _, err := s.db.Exec(`INSERT INTO vault_handoffs_fts(vault_handoffs_fts) VALUES('rebuild')`); err != nil {
		log.Printf("VAULT FTS5 接力棒索引重建失败（检索回退包含匹配）: %v", err)
	}

	// Prompt 全文虚表：snippet 取 template 列（模板正文高亮真正有用）；
	// 命中只落在 name/title 时 snippet 无高亮标记，由 Go 侧清空后回退 description 展示
	var pCount int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='vault_prompts_fts'`).Scan(&pCount)
	if pCount == 0 {
		if _, err := s.db.Exec(`
			CREATE VIRTUAL TABLE IF NOT EXISTS vault_prompts_fts USING fts5(
				name, title, description, tags_json, template,
				content='vault_prompts', content_rowid='rowid',
				tokenize='trigram'
			)`); err != nil {
			log.Printf("VAULT FTS5 Prompt 虚表创建失败（检索回退包含匹配）: %v", err)
			return
		}
		if _, err := s.db.Exec(`
			DROP TRIGGER IF EXISTS vault_prompts_fts_ai;
			DROP TRIGGER IF EXISTS vault_prompts_fts_ad;
			DROP TRIGGER IF EXISTS vault_prompts_fts_au;
			CREATE TRIGGER vault_prompts_fts_ai AFTER INSERT ON vault_prompts BEGIN
				INSERT INTO vault_prompts_fts(rowid, name, title, description, tags_json, template)
				VALUES (new.rowid, new.name, new.title, new.description, new.tags_json, new.template);
			END;
			CREATE TRIGGER vault_prompts_fts_ad AFTER DELETE ON vault_prompts BEGIN
				INSERT INTO vault_prompts_fts(vault_prompts_fts, rowid, name, title, description, tags_json, template)
				VALUES ('delete', old.rowid, old.name, old.title, old.description, old.tags_json, old.template);
			END;
			CREATE TRIGGER vault_prompts_fts_au AFTER UPDATE OF name, title, description, tags_json, template ON vault_prompts BEGIN
				INSERT INTO vault_prompts_fts(vault_prompts_fts, rowid, name, title, description, tags_json, template)
				VALUES ('delete', old.rowid, old.name, old.title, old.description, old.tags_json, old.template);
				INSERT INTO vault_prompts_fts(rowid, name, title, description, tags_json, template)
				VALUES (new.rowid, new.name, new.title, new.description, new.tags_json, new.template);
			END;`); err != nil {
			log.Printf("VAULT FTS5 Prompt 触发器创建失败（检索回退包含匹配）: %v", err)
			return
		}
	}
	if _, err := s.db.Exec(`INSERT INTO vault_prompts_fts(vault_prompts_fts) VALUES('rebuild')`); err != nil {
		log.Printf("VAULT FTS5 Prompt 索引重建失败（检索回退包含匹配）: %v", err)
	}
	if cur < vaultFTSSchemaVersion {
		_ = s.SetMeta(vaultMetaFTSSchemaVersion, strconv.Itoa(vaultFTSSchemaVersion))
	}
}

// vaultFTSSearchable 判断 FTS 虚表是否可用
func (s *VaultStore) vaultFTSSearchable() bool {
	if s == nil || s.db == nil {
		return false
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='vault_memories_fts'`).Scan(&count); err != nil {
		return false
	}
	return count > 0
}

// VaultMarkdownSection 共享记忆 Markdown 标题大纲项（供 get_memory outline_only / section 按节读取与检索定位）
type VaultMarkdownSection struct {
	Level   int    `json:"level"`
	Heading string `json:"heading"` // 不含前导 # 的纯标题文本
	Chars   int    `json:"chars"`   // 该小节（含其下级子节）的字符数
	Start   int    `json:"-"`       // 字节起点（标题行首）
	End     int    `json:"-"`       // 字节终点（下一个同级或更高级标题之前，或文末）
}

// parseVaultMarkdownSections 解析 Markdown 各级标题并计算小节范围，严格跳过 ``` / ~~~ 代码围栏内的 # 注释行。
func parseVaultMarkdownSections(content string) []VaultMarkdownSection {
	if content == "" {
		return nil
	}
	var raw []VaultMarkdownSection
	inFence := false
	var fenceChar byte
	fenceLen := 0
	lineStart := 0
	for i := 0; i <= len(content); i++ {
		if i < len(content) && content[i] != '\n' {
			continue
		}
		line := strings.TrimRight(content[lineStart:i], "\r")
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if len(trimmed) >= 3 && (trimmed[0] == '`' || trimmed[0] == '~') {
				ch := trimmed[0]
				n := 0
				for n < len(trimmed) && trimmed[n] == ch {
					n++
				}
				if n >= 3 && (ch != '`' || !strings.Contains(trimmed[n:], "`")) {
					inFence = true
					fenceChar = ch
					fenceLen = n
				}
			} else if strings.HasPrefix(trimmed, "#") {
				lvl := 0
				for lvl < len(trimmed) && lvl < 6 && trimmed[lvl] == '#' {
					lvl++
				}
				if lvl >= 1 && lvl < len(trimmed) && (trimmed[lvl] == ' ' || trimmed[lvl] == '\t') {
					heading := strings.TrimSpace(trimmed[lvl+1:])
					heading = strings.TrimRight(heading, " \t#")
					if heading != "" {
						raw = append(raw, VaultMarkdownSection{
							Level:   lvl,
							Heading: heading,
							Start:   lineStart,
						})
					}
				}
			}
		} else if len(trimmed) >= fenceLen && trimmed[0] == fenceChar {
			n := 0
			for n < len(trimmed) && trimmed[n] == fenceChar {
				n++
			}
			if n >= fenceLen && strings.TrimSpace(trimmed[n:]) == "" {
				inFence = false
			}
		}
		lineStart = i + 1
	}
	for i := range raw {
		end := len(content)
		for j := i + 1; j < len(raw); j++ {
			if raw[j].Level <= raw[i].Level {
				end = raw[j].Start
				break
			}
		}
		raw[i].End = end
		raw[i].Chars = utf8.RuneCountInString(strings.TrimSpace(content[raw[i].Start:end]))
	}
	return raw
}

// vaultMatchMarkdownSection 按关键字匹配 Markdown 小节（不区分大小写，优先精确匹配，其次子串匹配）。
func vaultMatchMarkdownSection(sections []VaultMarkdownSection, query string) (*VaultMarkdownSection, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" || len(sections) == 0 {
		return nil, false
	}
	for i := range sections {
		if strings.ToLower(sections[i].Heading) == q {
			return &sections[i], true
		}
	}
	for i := range sections {
		if strings.Contains(strings.ToLower(sections[i].Heading), q) {
			return &sections[i], true
		}
	}
	return nil, false
}

// vaultFindSectionHeadingForQuery 定位查询词在正文首次命中时所处的最近 Markdown 标题（无标题或未命中返回空）。
func vaultFindSectionHeadingForQuery(content, query string) string {
	if content == "" || strings.TrimSpace(query) == "" {
		return ""
	}
	sections := parseVaultMarkdownSections(content)
	if len(sections) == 0 {
		return ""
	}
	lowerContent := strings.ToLower(content)
	matchPos := -1
	for _, w := range strings.Fields(strings.ToLower(query)) {
		if w == "" {
			continue
		}
		if idx := strings.Index(lowerContent, w); idx >= 0 {
			if matchPos < 0 || idx < matchPos {
				matchPos = idx
			}
		}
	}
	if matchPos < 0 {
		return ""
	}
	heading := ""
	for _, sec := range sections {
		if sec.Start <= matchPos {
			heading = sec.Heading
		} else {
			break
		}
	}
	return heading
}

// vaultExtractSnippetToken 从 FTS5 返回的【关键词】片段中提取首个高亮词，供定位所属小节标题。
func vaultExtractSnippetToken(snippet string) string {
	start := strings.Index(snippet, "【")
	if start < 0 {
		return ""
	}
	rest := snippet[start+len("【"):]
	end := strings.Index(rest, "】")
	if end <= 0 {
		return ""
	}
	return strings.TrimSpace(rest[:end])
}

// vaultFTSSnippetFor 包含匹配回退路径下的朴素片段：逐 rune 大小写无关查找
// （不能用 strings.ToLower 的字节下标切原串——大小写折叠会改变字节长度，导致窗口错位劈断 rune）
func vaultFTSSnippetFor(content, query string, radius int) string {
	if content == "" || query == "" {
		return ""
	}
	cr := []rune(content)
	qr := []rune(strings.ToLower(query))
	if len(qr) == 0 || len(qr) > len(cr) {
		return ""
	}
	idx := -1
	for i := 0; i+len(qr) <= len(cr); i++ {
		match := true
		for j, r := range qr {
			if unicode.ToLower(cr[i+j]) != unicode.ToLower(r) {
				match = false
				break
			}
		}
		if match {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ""
	}
	start := idx - radius
	if start < 0 {
		start = 0
	}
	end := idx + len(qr) + radius
	if end > len(cr) {
		end = len(cr)
	}
	return "…" + string(cr[start:end]) + "…"
}

// vaultSearchCompositeBoost 统一复合重排加分：权威度（pinned/locked）+ 热度（log2 read_count）+ 近期活跃衰减
func vaultSearchCompositeBoost(pinned, locked bool, readCount int, updatedAt string) int {
	boost := 0
	if pinned {
		boost += 15
	}
	if locked {
		boost += 10
	}
	if readCount > 0 {
		pop := int(math.Round(math.Log2(float64(readCount+1)) * 3.0))
		if pop > 12 {
			pop = 12
		}
		boost += pop
	}
	if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(updatedAt)); err == nil {
		days := time.Since(ts).Hours() / 24
		switch {
		case days <= 7:
			boost += 8
		case days <= 30:
			boost += 4
		}
	}
	return boost
}

// vaultFTSBuildOrMatch 从多词或含短词查询中抽取所有 ≥3 rune 的去重词，构造 FTS5 OR 降级表达式。
func vaultFTSBuildOrMatch(query string) (string, bool) {
	words := strings.Fields(query)
	if len(words) == 0 {
		return "", false
	}
	seen := make(map[string]bool, len(words))
	parts := make([]string, 0, len(words))
	for _, w := range words {
		lw := strings.ToLower(w)
		if utf8.RuneCountInString(w) < vaultFTSMinQueryRunes || seen[lw] {
			continue
		}
		seen[lw] = true
		parts = append(parts, `"`+strings.ReplaceAll(w, `"`, `""`)+`"`)
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, " OR "), true
}

// searchMemoriesHybrid 记忆渐进降级检索统一入口：
// 1) FTS5 严格 AND（高精度） -> 2) 命中不足且多词/含短词时 FTS5 OR 降级（扣分补齐） ->
// 3) 仍不足或纯短词查询时，按词元覆盖率 + 复合权重做内存子串保底，大幅降低 0 命中盲区。
func (s *VaultStore) searchMemoriesHybrid(q, tag string, limit int) []VaultSearchHit {
	if limit <= 0 {
		limit = 10
	}
	qTrim := strings.TrimSpace(q)
	if qTrim == "" {
		return s.searchMemoriesLegacy(q, tag)
	}

	merged := make([]VaultSearchHit, 0, limit)
	seen := make(map[string]bool, limit)
	appendUnique := func(list []VaultSearchHit) {
		for _, h := range list {
			if seen[h.ID] {
				continue
			}
			seen[h.ID] = true
			merged = append(merged, h)
		}
	}

	words := strings.Fields(qTrim)
	if s.vaultFTSSearchable() {
		if matchExpr, ok := vaultFTSBuildMatch(qTrim); ok {
			hits, err := s.searchMemoriesFTSWithMode(matchExpr, qTrim, tag, limit, "fts_and", 0)
			if err == nil {
				appendUnique(hits)
			} else {
				log.Printf("VAULT FTS AND 检索失败，尝试降级: %v", err)
			}
		}
		// 阶段 2：多词查询命中不足，或存在 <3 rune 短词跳过 AND 时，用 ≥3 rune 词做 FTS5 OR 降级补齐
		if len(merged) < limit && len(words) > 1 {
			if orExpr, ok := vaultFTSBuildOrMatch(qTrim); ok {
				orHits, err := s.searchMemoriesFTSWithMode(orExpr, qTrim, tag, limit, "fts_or", 22)
				if err == nil {
					appendUnique(orHits)
				}
			}
		}
	}

	// 阶段 3：仍不足（含纯短词如 "go db" / "密钥 备份" 或 FTS 未命中）时走词元覆盖保底检索
	if len(merged) == 0 || (len(merged) < limit && len(words) > 1) {
		fb := s.searchMemoriesTokenFallback(qTrim, tag, limit)
		appendUnique(fb)
	}

	sort.SliceStable(merged, func(i, j int) bool {
		if merged[i].Score != merged[j].Score {
			return merged[i].Score > merged[j].Score
		}
		return merged[i].UpdatedAt > merged[j].UpdatedAt
	})
	if len(merged) > limit {
		merged = merged[:limit]
	}
	return merged
}

// vaultFTSBuildMatch 把用户查询转为 FTS5 MATCH 表达式：按空白拆词、每词独立短语并用 AND 连接
// （整句包引号会退化为短语匹配，多词查询语义错误）。ok=false 表示空查询或存在 <3 rune 的词
// （trigram 无法命中），调用方回退包含匹配。
func vaultFTSBuildMatch(query string) (string, bool) {
	words := strings.Fields(query)
	if len(words) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(words))
	for _, w := range words {
		if utf8.RuneCountInString(w) < vaultFTSMinQueryRunes {
			return "", false
		}
		parts = append(parts, `"`+strings.ReplaceAll(w, `"`, `""`)+`"`)
	}
	return strings.Join(parts, " AND "), true
}

// SearchMemoriesFTS FTS5 全文检索记忆（保持对外签名兼容，默认走 fts_and 模式）。
func (s *VaultStore) SearchMemoriesFTS(matchExpr, tag string, limit int) ([]VaultSearchHit, error) {
	return s.searchMemoriesFTSWithMode(matchExpr, "", tag, limit, "fts_and", 0)
}

// searchMemoriesFTSWithMode FTS5 检索 + 权威度/热度/新鲜度复合重排。
func (s *VaultStore) searchMemoriesFTSWithMode(matchExpr, rawQuery, tag string, limit int, mode string, scorePenalty int) ([]VaultSearchHit, error) {
	if limit <= 0 {
		limit = 10
	}
	sqlStr := `
		SELECT m.id, m.slug, m.title, m.category, m.tags_json, m.aliases_json, m.summary, m.content,
		       m.pinned, m.locked, m.read_count, m.updated_at,
		       snippet(vault_memories_fts, 5, '【', '】', '…', 24) AS frag,
		       bm25(vault_memories_fts) AS penalty
		FROM vault_memories_fts
		JOIN vault_memories m ON m.rowid = vault_memories_fts.rowid
		WHERE vault_memories_fts MATCH ?`
	args := []interface{}{matchExpr}
	if t := strings.ToLower(strings.TrimSpace(tag)); t != "" {
		sqlStr += ` AND EXISTS (SELECT 1 FROM json_each(m.tags_json) je WHERE lower(je.value) = ?)`
		args = append(args, t)
	}
	sqlStr += `
		ORDER BY penalty
		         + (CASE WHEN m.pinned THEN -0.8 ELSE 0 END)
		         + (CASE WHEN m.locked THEN -0.4 ELSE 0 END)
		         + max(0, (julianday('now') - julianday(m.updated_at) - 30)) * 0.01
		LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	rawLower := strings.ToLower(strings.TrimSpace(rawQuery))
	hits := make([]VaultSearchHit, 0, limit)
	for rows.Next() {
		var h VaultSearchHit
		var tagsJSON, aliasesJSON, content string
		var pinned, locked, readCount int
		var penalty float64
		if err := rows.Scan(&h.ID, &h.Key, &h.Title, &h.Category, &tagsJSON, &aliasesJSON, &h.Summary, &content, &pinned, &locked, &readCount, &h.UpdatedAt, &h.Snippet, &penalty); err != nil {
			return nil, err
		}
		h.Tags = vaultUnmarshalStringSlice(tagsJSON)
		aliases := vaultUnmarshalStringSlice(aliasesJSON)
		h.Type = "memory"
		h.MatchMode = mode
		if tok := vaultExtractSnippetToken(h.Snippet); tok != "" {
			h.Section = vaultFindSectionHeadingForQuery(content, tok)
		} else if rawLower != "" {
			h.Section = vaultFindSectionHeadingForQuery(content, rawLower)
		}
		if h.Summary == "" && h.Snippet != "" {
			h.Summary = h.Snippet
		}
		h.Score = 60 - int(penalty*10) - scorePenalty + vaultSearchCompositeBoost(pinned != 0, locked != 0, readCount, h.UpdatedAt)
		if rawLower != "" {
			if strings.ToLower(h.Key) == rawLower {
				h.Score += 45
			} else if vaultHasTag(aliases, rawLower) {
				h.Score += 35
			} else if strings.Contains(strings.ToLower(h.Title), rawLower) {
				h.Score += 18
			}
		}
		hits = append(hits, h)
	}
	return hits, rows.Err()
}

// searchMemoriesTokenFallback 按词元拆分做多字段覆盖匹配，专治短词（如 go/db/密钥）与跨词组合 0 命中问题。
func (s *VaultStore) searchMemoriesTokenFallback(q, tag string, limit int) []VaultSearchHit {
	memories, err := s.ListMemories("", tag, "", 0)
	if err != nil {
		log.Printf("VAULT 记忆保底检索失败: %v", err)
		return nil
	}
	qLower := strings.ToLower(strings.TrimSpace(q))
	words := strings.Fields(qLower)
	if len(words) == 0 {
		return nil
	}
	hits := make([]VaultSearchHit, 0, limit)
	for _, m := range memories {
		slugL := strings.ToLower(m.Slug)
		titleL := strings.ToLower(m.Title)
		summaryL := strings.ToLower(m.Summary)
		contentL := strings.ToLower(m.Content)
		aliasesL := strings.ToLower(strings.Join(m.Aliases, " "))
		tagsL := strings.ToLower(strings.Join(m.Tags, " "))

		matched := 0
		fieldScore := 0
		firstMatchedTok := ""
		for _, w := range words {
			if w == "" {
				continue
			}
			hitThis := false
			if slugL == w || strings.Contains(slugL, w) {
				fieldScore += 30
				hitThis = true
			}
			if strings.Contains(aliasesL, w) {
				fieldScore += 28
				hitThis = true
			}
			if strings.Contains(titleL, w) {
				fieldScore += 24
				hitThis = true
			}
			if strings.Contains(tagsL, w) {
				fieldScore += 18
				hitThis = true
			}
			if strings.Contains(summaryL, w) {
				fieldScore += 14
				hitThis = true
			}
			if strings.Contains(contentL, w) {
				fieldScore += 10
				hitThis = true
			}
			if hitThis {
				matched++
				if firstMatchedTok == "" {
					firstMatchedTok = w
				}
			}
		}
		if matched == 0 {
			continue
		}
		// 全部词元都命中给予高分；部分命中按覆盖率折算，确保排在 FTS AND 之后但能稳定召回
		coverage := (matched * 100) / len(words)
		score := (coverage * 35 / 100) + fieldScore/len(words) + vaultSearchCompositeBoost(m.Pinned, m.Locked, m.ReadCount, m.UpdatedAt)
		if matched == len(words) {
			score += 20
		}
		if slugL == qLower {
			score += 70
		} else if vaultHasTag(m.Aliases, qLower) {
			score += 55
		}

		summary := m.Summary
		if summary == "" {
			summary = vaultFTSSnippetFor(m.Content, firstMatchedTok, 60)
		}
		if summary == "" {
			runes := []rune(strings.TrimSpace(m.Content))
			if len(runes) > 120 {
				summary = string(runes[:120]) + "..."
			} else {
				summary = string(runes)
			}
		}
		hits = append(hits, VaultSearchHit{
			Type:      "memory",
			ID:        m.ID,
			Key:       m.Slug,
			Title:     m.Title,
			Category:  m.Category,
			Summary:   summary,
			Section:   vaultFindSectionHeadingForQuery(m.Content, firstMatchedTok),
			MatchMode: "token_fallback",
			Tags:      m.Tags,
			UpdatedAt: m.UpdatedAt,
			Score:     score,
		})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].UpdatedAt > hits[j].UpdatedAt
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits
}

// searchMemoriesLegacy 旧检索路径：全量拉取 + Go 包含匹配打分（短查询与 FTS 回退共用）
func (s *VaultStore) searchMemoriesLegacy(q, tag string) []VaultSearchHit {
	memories, err := s.ListMemories("", tag, q, 0)
	if err != nil {
		log.Printf("VAULT 记忆检索失败: %v", err)
		return nil
	}
	hits := make([]VaultSearchHit, 0, len(memories))
	for _, m := range memories {
		score := 10
		if m.Pinned {
			score += 15
		}
		if q != "" && strings.ToLower(m.Slug) == q {
			score += 100
		} else if q != "" && vaultHasTag(m.Aliases, q) {
			score += 80
		} else if q != "" && strings.Contains(strings.ToLower(m.Title), q) {
			score += 45
		} else if q != "" && strings.Contains(strings.ToLower(m.Summary), q) {
			score += 25
		} else if q != "" {
			for _, a := range m.Aliases {
				if strings.Contains(strings.ToLower(a), q) {
					score += 40
					break
				}
			}
		}
		summary := m.Summary
		if summary == "" {
			summary = vaultFTSSnippetFor(m.Content, q, 60)
		}
		if summary == "" {
			runes := []rune(strings.TrimSpace(m.Content))
			if len(runes) > 120 {
				summary = string(runes[:120]) + "..."
			} else {
				summary = string(runes)
			}
		}
		hits = append(hits, VaultSearchHit{
			Type:      "memory",
			ID:        m.ID,
			Key:       m.Slug,
			Title:     m.Title,
			Category:  m.Category,
			Summary:   summary,
			Section:   vaultFindSectionHeadingForQuery(m.Content, q),
			Tags:      m.Tags,
			UpdatedAt: m.UpdatedAt,
			Score:     score,
		})
	}
	return hits
}

// ==================== 接力棒（handoffs）混合检索 ====================

// searchHandoffsHybrid 接力棒检索统一入口：rune≥3 且 FTS 可用走 FTS5，否则回退包含匹配。
// 接力棒命中不产出 snippet（done/next_steps 等是 JSON 数组列，高亮会带 JSON 语法）。
func (s *VaultStore) searchHandoffsHybrid(q, tag string, limit int) []VaultSearchHit {
	if tag != "" {
		return nil // 与 legacy 口径一致：带标签筛选时接力棒不参与命中（入口短路，避免无谓查询）
	}
	if limit <= 0 {
		limit = 10
	}
	if q != "" && s.vaultFTSSearchable() {
		if matchExpr, ok := vaultFTSBuildMatch(q); ok {
			hits, err := s.SearchHandoffsFTS(matchExpr, limit)
			if err == nil && len(hits) > 0 {
				for i := range hits {
					hits[i].MatchMode = "fts_and"
				}
				return hits
			}
			if err != nil {
				log.Printf("VAULT FTS 接力棒检索失败，回退包含匹配: %v", err)
			}
		}
		if len(strings.Fields(q)) > 1 {
			if orExpr, ok := vaultFTSBuildOrMatch(q); ok {
				if hits, err := s.SearchHandoffsFTS(orExpr, limit); err == nil && len(hits) > 0 {
					for i := range hits {
						hits[i].Score -= 18
						hits[i].MatchMode = "fts_or"
					}
					return hits
				}
			}
		}
	}
	return s.searchHandoffsLegacy(q, tag)
}

// SearchHandoffsFTS FTS5 检索接力棒（matchExpr 由 vaultFTSBuildMatch 生成）
func (s *VaultStore) SearchHandoffsFTS(matchExpr string, limit int) ([]VaultSearchHit, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := s.db.Query(`
		SELECT h.id, h.project, h.title, h.status, h.summary, h.updated_at,
		       bm25(vault_handoffs_fts) AS penalty
		FROM vault_handoffs_fts
		JOIN vault_handoffs h ON h.rowid = vault_handoffs_fts.rowid
		WHERE vault_handoffs_fts MATCH ?
		ORDER BY penalty
		         + (CASE WHEN h.status IN ('blocked', 'in_progress', 'ready_for_review') THEN -0.3 ELSE 0 END)
		LIMIT ?`, matchExpr, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	hits := make([]VaultSearchHit, 0, limit)
	for rows.Next() {
		var h VaultSearchHit
		var status string
		var penalty float64
		if err := rows.Scan(&h.ID, &h.Key, &h.Title, &status, &h.Summary, &h.UpdatedAt, &penalty); err != nil {
			return nil, err
		}
		h.Type = "handoff"
		h.Category = status
		h.Score = 55 - int(penalty*10)
		if status == "blocked" || status == "in_progress" || status == "ready_for_review" {
			h.Score += 5
		}
		hits = append(hits, h)
	}
	return hits, rows.Err()
}

// searchHandoffsLegacy 旧检索路径：全量拉取 + Go 包含匹配打分（短查询与 FTS 回退共用）
func (s *VaultStore) searchHandoffsLegacy(q, tag string) []VaultSearchHit {
	handoffs, err := s.ListHandoffs("", q, 0)
	if err != nil {
		log.Printf("VAULT 接力棒检索失败: %v", err)
		return nil
	}
	hits := make([]VaultSearchHit, 0, len(handoffs))
	for _, h := range handoffs {
		if tag != "" {
			continue
		}
		score := 10
		if h.Status == "blocked" || h.Status == "in_progress" || h.Status == "ready_for_review" {
			score += 18
		}
		if q != "" && strings.ToLower(h.Project) == q {
			score += 100
		} else if q != "" && strings.Contains(strings.ToLower(h.Project), q) {
			score += 50
		} else if q != "" && strings.Contains(strings.ToLower(h.Title), q) {
			score += 35
		}
		summary := h.Summary
		if summary == "" && len(h.NextSteps) > 0 {
			summary = "下一步：" + h.NextSteps[0]
		}
		hits = append(hits, VaultSearchHit{
			Type:      "handoff",
			ID:        h.ID,
			Key:       h.Project,
			Title:     h.Title,
			Category:  h.Status,
			Summary:   summary,
			UpdatedAt: h.UpdatedAt,
			Score:     score,
		})
	}
	return hits
}

// ==================== Prompt（prompts）混合检索 ====================

// searchPromptsHybrid Prompt 检索统一入口：rune≥3 且 FTS 可用走 FTS5（template 高亮片段），
// 否则回退包含匹配。enabledOnly 与调用方口径一致（MCP/Search 走 true，Web Ctrl+K 走 false）。
func (s *VaultStore) searchPromptsHybrid(q, tag string, enabledOnly bool, limit int) []VaultSearchHit {
	if limit <= 0 {
		limit = 10
	}
	if q != "" && s.vaultFTSSearchable() {
		if matchExpr, ok := vaultFTSBuildMatch(q); ok {
			hits, err := s.SearchPromptsFTS(matchExpr, tag, enabledOnly, limit)
			if err == nil && len(hits) > 0 {
				for i := range hits {
					hits[i].MatchMode = "fts_and"
				}
				return hits
			}
			if err != nil {
				log.Printf("VAULT FTS Prompt 检索失败，回退包含匹配: %v", err)
			}
		}
		if len(strings.Fields(q)) > 1 {
			if orExpr, ok := vaultFTSBuildOrMatch(q); ok {
				if hits, err := s.SearchPromptsFTS(orExpr, tag, enabledOnly, limit); err == nil && len(hits) > 0 {
					for i := range hits {
						hits[i].Score -= 18
						hits[i].MatchMode = "fts_or"
					}
					return hits
				}
			}
		}
	}
	return s.searchPromptsLegacy(q, tag, enabledOnly)
}

// SearchPromptsFTS FTS5 检索 Prompt（matchExpr 由 vaultFTSBuildMatch 生成）
func (s *VaultStore) SearchPromptsFTS(matchExpr, tag string, enabledOnly bool, limit int) ([]VaultSearchHit, error) {
	if limit <= 0 {
		limit = 10
	}
	enabledFilter := ""
	if enabledOnly {
		enabledFilter = " AND p.enabled = 1"
	}
	sqlStr := `
		SELECT p.id, p.name, p.title, p.category, p.description, p.tags_json, p.updated_at,
		       snippet(vault_prompts_fts, 4, '【', '】', '…', 24) AS frag,
		       bm25(vault_prompts_fts) AS penalty
		FROM vault_prompts_fts
		JOIN vault_prompts p ON p.rowid = vault_prompts_fts.rowid
		WHERE vault_prompts_fts MATCH ?` + enabledFilter
	args := []interface{}{matchExpr}
	if t := strings.ToLower(strings.TrimSpace(tag)); t != "" {
		sqlStr += ` AND EXISTS (SELECT 1 FROM json_each(p.tags_json) je WHERE lower(je.value) = ?)`
		args = append(args, t)
	}
	sqlStr += `
		ORDER BY penalty
		LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	hits := make([]VaultSearchHit, 0, limit)
	for rows.Next() {
		var h VaultSearchHit
		var tagsJSON string
		var penalty float64
		if err := rows.Scan(&h.ID, &h.Key, &h.Title, &h.Category, &h.Summary, &tagsJSON, &h.UpdatedAt, &h.Snippet, &penalty); err != nil {
			return nil, err
		}
		h.Tags = vaultUnmarshalStringSlice(tagsJSON)
		// snippet 无【】说明命中只落在 name/title 等列，清空后前端回退 description 展示
		if !strings.Contains(h.Snippet, "【") {
			h.Snippet = ""
		}
		h.Type = "prompt"
		h.Score = 55 - int(penalty*10)
		hits = append(hits, h)
	}
	return hits, rows.Err()
}

// searchPromptsLegacy 旧检索路径：全量拉取 + Go 包含匹配打分（短查询与 FTS 回退共用）
func (s *VaultStore) searchPromptsLegacy(q, tag string, enabledOnly bool) []VaultSearchHit {
	prompts, err := s.ListPrompts("", tag, q, enabledOnly)
	if err != nil {
		log.Printf("VAULT Prompt 检索失败: %v", err)
		return nil
	}
	hits := make([]VaultSearchHit, 0, len(prompts))
	for _, p := range prompts {
		score := 10
		if q != "" && strings.ToLower(p.Name) == q {
			score += 100
		} else if q != "" && strings.Contains(strings.ToLower(p.Name), q) {
			score += 50
		} else if q != "" && strings.Contains(strings.ToLower(p.Title), q) {
			score += 35
		}
		hits = append(hits, VaultSearchHit{
			Type:      "prompt",
			ID:        p.ID,
			Key:       p.Name,
			Title:     p.Title,
			Category:  p.Category,
			Summary:   p.Description,
			Tags:      p.Tags,
			UpdatedAt: p.UpdatedAt,
			Score:     score,
		})
	}
	return hits
}
