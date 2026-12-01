package main

// vault_fts.go 记忆库 FTS5 全文检索：external-content 虚表（trigram 分词，支持中文子串）+
// 三触发器实时同步 + bm25/pinned/新鲜度加权排序 + snippet 高亮。
// 约束：trigram 分词要求查询 ≥3 rune，短查询由 searchMemoriesHybrid 自动回退包含匹配；
// FTS5/trigram 在 modernc.org/sqlite v1.56.0 中已编译（-DSQLITE_ENABLE_FTS5）。

import (
	"context"
	"fmt"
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

// ==================== 混合分词器（中英文边界 + 标点拆词 + 中文 2-gram）====================

type vaultQueryTokens struct {
	Raw     string   // 规范化小写原串
	Primary []string // 按空白、标点与中英边界拆分后的主词元（去重）
	Bigrams []string // 对 >=4 字纯中文连续片段生成的双字滑动窗口（去重）
}

func vaultIsCJK(r rune) bool {
	return unicode.Is(unicode.Han, r)
}

func vaultIsTokenSep(r rune) bool {
	if unicode.IsSpace(r) {
		return true
	}
	switch r {
	case '-', '_', '/', '\\', '+', ':', '.', ',', '、', '，', '。', ';', '；', '(', ')', '（', '）', '[', ']', '【', '】', '|', '"', '\'', '?', '？', '!', '！':
		return true
	}
	return false
}

// vaultTokenizeQuery 将中英文混合查询拆分为主词元与中文 2-gram：
//   - "东京服务器代理" -> Primary: ["东京服务器代理"], Bigrams: ["东京","京服","服务","务器","器代","代理"]
//   - "server-status部署" -> Primary: ["server-status","server","status","部署"]
//   - "VLESS+REALITY" -> Primary: ["vless","reality"]
func vaultTokenizeQuery(raw string) vaultQueryTokens {
	q := strings.ToLower(strings.TrimSpace(raw))
	res := vaultQueryTokens{Raw: q}
	if q == "" {
		return res
	}
	seenPrimary := make(map[string]bool, 8)
	seenBigram := make(map[string]bool, 16)
	addPrimary := func(tok string) {
		tok = strings.TrimSpace(tok)
		if tok == "" || seenPrimary[tok] {
			return
		}
		seenPrimary[tok] = true
		res.Primary = append(res.Primary, tok)
	}
	addBigram := func(bg string) {
		if bg == "" || seenBigram[bg] || seenPrimary[bg] {
			return
		}
		seenBigram[bg] = true
		res.Bigrams = append(res.Bigrams, bg)
	}

	// 1. 先按空白分段，若含连字符/下划线则保留复合词（如 3x-ui / jp-tokyo）后再拆子词
	for _, field := range strings.Fields(q) {
		if strings.ContainsAny(field, "-_") && utf8.RuneCountInString(field) >= 3 {
			cleaned := strings.Trim(field, `"'.,:;()[]（）【】`)
			if cleaned != "" {
				addPrimary(cleaned)
			}
		}
		// 2. 按标点与中英文脚本边界拆分子段
		var buf []rune
		prevKind := 0 // 0=none, 1=CJK, 2=non-CJK
		flush := func() {
			if len(buf) == 0 {
				return
			}
			seg := string(buf)
			addPrimary(seg)
			if prevKind == 1 && len(buf) >= 4 {
				for i := 0; i+2 <= len(buf); i++ {
					addBigram(string(buf[i : i+2]))
				}
			}
			buf = buf[:0]
			prevKind = 0
		}
		for _, r := range field {
			if vaultIsTokenSep(r) {
				flush()
				continue
			}
			kind := 2
			if vaultIsCJK(r) {
				kind = 1
			}
			if prevKind != 0 && kind != prevKind {
				flush()
			}
			buf = append(buf, r)
			prevKind = kind
		}
		flush()
	}
	return res
}

// vaultFTSBuildOrMatch 从多词或含短词查询中抽取所有 ≥3 rune 的去重词，构造 FTS5 OR 降级表达式。
func vaultFTSBuildOrMatch(query string) (string, bool) {
	return vaultFTSBuildOrMatchFromTokens(vaultTokenizeQuery(query).Primary, nil)
}

func vaultFTSBuildOrMatchFromTokens(primary, synonyms []string) (string, bool) {
	seen := make(map[string]bool, len(primary)+len(synonyms))
	parts := make([]string, 0, len(primary)+len(synonyms))
	add := func(list []string) {
		for _, w := range list {
			lw := strings.ToLower(strings.TrimSpace(w))
			if lw == "" || utf8.RuneCountInString(lw) < vaultFTSMinQueryRunes || seen[lw] {
				continue
			}
			seen[lw] = true
			parts = append(parts, `"`+strings.ReplaceAll(lw, `"`, `""`)+`"`)
			if len(parts) >= 20 {
				return
			}
		}
	}
	add(primary)
	add(synonyms)
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, " OR "), true
}

// searchMemoriesHybrid 记忆渐进降级检索统一入口（默认只返回活跃记忆并自动重定向 superseded）：
func (s *VaultStore) searchMemoriesHybrid(q, tag string, limit int) []VaultSearchHit {
	return s.searchMemoriesHybridWithOptions(q, tag, limit, false)
}

// searchMemoriesHybridWithOptions 记忆渐进降级 + 同义词扩展 + 中文 2-gram + 可选向量 RRF 混合检索：
// 1) FTS5 严格 AND（高精度） -> 2) FTS5 OR 降级（拆词 + 全局同义词） ->
// 3) 词元/中文 2-gram/同义词覆盖率保底 -> 4) 可选 SQLite 向量余弦语义检索 + RRF 融合 ->
// 5) superseded 自动重定向 + 附加一跳 [[slug]] 关联提示。
func (s *VaultStore) searchMemoriesHybridWithOptions(q, tag string, limit int, includeArchived bool) []VaultSearchHit {
	if limit <= 0 {
		limit = 10
	}
	qTrim := strings.TrimSpace(q)
	if qTrim == "" {
		return s.searchMemoriesLegacyFiltered(q, tag, includeArchived)
	}

	toks := vaultTokenizeQuery(qTrim)
	syns := s.ExpandQuerySynonymsForRaw(toks.Raw, append(append([]string(nil), toks.Primary...), toks.Bigrams...))

	merged := make([]VaultSearchHit, 0, limit*2)
	seen := make(map[string]bool, limit*2)
	appendUnique := func(list []VaultSearchHit) {
		for _, h := range list {
			if seen[h.ID] {
				continue
			}
			seen[h.ID] = true
			merged = append(merged, h)
		}
	}

	spaceWords := strings.Fields(qTrim)
	if s.vaultFTSSearchable() {
		if matchExpr, ok := vaultFTSBuildMatch(qTrim); ok {
			hits, err := s.searchMemoriesFTSWithMode(matchExpr, qTrim, tag, limit*2, "fts_and", 0, includeArchived)
			if err == nil {
				appendUnique(hits)
			} else {
				log.Printf("VAULT FTS AND 检索失败，尝试降级: %v", err)
			}
		}
		// 阶段 2：
		// - 当严格 AND 0 命中时，全面释放拆词（含标点/中英边界）+ 全局同义词做 FTS5 OR 救援召回；
		// - 当严格 AND 已有命中但用户显式输入多空格词且命中不足时，仅对空格原词做 FTS5 OR 补齐，避免拆连字符/同义词引入噪声。
		if len(merged) == 0 && (len(toks.Primary) > 1 || len(syns) > 0) {
			if orExpr, ok := vaultFTSBuildOrMatchFromTokens(toks.Primary, syns); ok {
				orHits, err := s.searchMemoriesFTSWithMode(orExpr, qTrim, tag, limit*2, "fts_or", 22, includeArchived)
				if err == nil {
					appendUnique(orHits)
				}
			}
		} else if len(merged) > 0 && len(merged) < limit && len(spaceWords) > 1 {
			if orExpr, ok := vaultFTSBuildOrMatchFromTokens(spaceWords, nil); ok {
				orHits, err := s.searchMemoriesFTSWithMode(orExpr, qTrim, tag, limit*2, "fts_or", 22, includeArchived)
				if err == nil {
					appendUnique(orHits)
				}
			}
		}
	}

	// 阶段 3：严格检索与 FTS OR 仍 0 命中（含纯短词、中文连续短语、跨语种同义词），
	// 或多空格词查询仍有空余配额时，走词元覆盖 + 中文 2-gram + 同义词保底检索。
	if len(merged) == 0 {
		fb := s.searchMemoriesTokenFallback(qTrim, tag, limit*2, toks, syns, includeArchived)
		appendUnique(fb)
	} else if len(merged) < limit && len(spaceWords) > 1 {
		// 已有精确命中时仅按空格原词做保底补齐（不开 2-gram/同义词发散，保证排序与精度干净）
		exactOnlyToks := vaultQueryTokens{Raw: toks.Raw, Primary: spaceWords}
		fb := s.searchMemoriesTokenFallback(qTrim, tag, limit*2, exactOnlyToks, nil, includeArchived)
		appendUnique(fb)
	}

	// 阶段 4：可选本地 SQLite 向量语义检索 + RRF 融合（未启用或 API 异常时自动跳过，绝不影响主链路）
	if s.IsEmbeddingSearchReady() {
		ctx, cancel := context.WithTimeout(context.Background(), s.embeddingQueryTimeout())
		semHits, err := s.SearchMemoriesSemantic(ctx, qTrim, tag, limit, includeArchived)
		cancel()
		if err == nil && len(semHits) > 0 {
			merged = vaultFuseLexicalAndSemanticRRF(merged, semHits, limit*2)
		}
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

	// 附带一跳 [[slug]] 关联记忆提示（批量低成本查询）
	if len(merged) > 0 {
		ids := make([]string, 0, len(merged))
		for _, h := range merged {
			ids = append(ids, h.ID)
		}
		relMap := s.GetMemoryRelatedSlugsBatch(ids)
		for i := range merged {
			if rel := relMap[merged[i].ID]; len(rel) > 0 {
				merged[i].RelatedSlugs = rel
			}
		}
	}
	return merged
}

// vaultFuseLexicalAndSemanticRRF 使用 Reciprocal Rank Fusion (k=60) 融合词法检索与向量检索结果。
func vaultFuseLexicalAndSemanticRRF(lexical, semantic []VaultSearchHit, limit int) []VaultSearchHit {
	const rrfK = 60.0
	type entry struct {
		hit     VaultSearchHit
		lexRank int // 0 表示未命中
		vecRank int // 0 表示未命中
		rrf     float64
	}
	byID := make(map[string]*entry, len(lexical)+len(semantic))
	for i, h := range lexical {
		e := &entry{hit: h, lexRank: i + 1, rrf: 1.0 / (rrfK + float64(i+1))}
		byID[h.ID] = e
	}
	for i, h := range semantic {
		vecScore := 1.0 / (rrfK + float64(i+1))
		if e, ok := byID[h.ID]; ok {
			e.vecRank = i + 1
			e.rrf += vecScore
			// 双路均命中额外加分，确保语义与字面同时吻合的排最前
			e.hit.Score += int(math.Round(vecScore * 900))
		} else {
			h.MatchMode = "semantic_rrf"
			byID[h.ID] = &entry{hit: h, vecRank: i + 1, rrf: vecScore}
		}
	}
	out := make([]VaultSearchHit, 0, len(byID))
	for _, e := range byID {
		out = append(out, e.hit)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].UpdatedAt > out[j].UpdatedAt
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// resolveSupersededMemoryTarget 沿着 superseded_by 最多追踪 3 跳找到活跃目标记忆（防环形引用）。
func (s *VaultStore) resolveSupersededMemoryTarget(startSlug string) *VaultMemory {
	curSlug := strings.TrimSpace(startSlug)
	visited := make(map[string]bool, 4)
	for hop := 0; hop < 3 && curSlug != ""; hop++ {
		lk := strings.ToLower(curSlug)
		if visited[lk] {
			return nil
		}
		visited[lk] = true
		m, err := s.GetMemoryBySlugOrID(curSlug)
		if err != nil || m == nil {
			return nil
		}
		if m.Status == "" || m.Status == "active" {
			return m
		}
		if m.Status == "superseded" && m.SupersededBy != "" {
			curSlug = m.SupersededBy
			continue
		}
		return nil
	}
	return nil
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
	return s.searchMemoriesFTSWithMode(matchExpr, "", tag, limit, "fts_and", 0, false)
}

// searchMemoriesFTSWithMode FTS5 检索 + 权威度/热度/新鲜度复合重排 + 生命周期过滤与 superseded 自动重定向。
func (s *VaultStore) searchMemoriesFTSWithMode(matchExpr, rawQuery, tag string, limit int, mode string, scorePenalty int, includeArchived bool) ([]VaultSearchHit, error) {
	if limit <= 0 {
		limit = 10
	}
	sqlStr := `
		SELECT m.id, m.slug, m.title, m.category, m.tags_json, m.aliases_json, m.summary, m.content,
		       m.pinned, m.locked, COALESCE(NULLIF(m.status, ''), 'active'), COALESCE(m.superseded_by, ''),
		       m.read_count, m.updated_at,
		       snippet(vault_memories_fts, 5, '【', '】', '…', 24) AS frag,
		       bm25(vault_memories_fts) AS penalty
		FROM vault_memories_fts
		JOIN vault_memories m ON m.rowid = vault_memories_fts.rowid
		WHERE vault_memories_fts MATCH ?`
	args := []interface{}{matchExpr}
	if !includeArchived {
		sqlStr += ` AND COALESCE(NULLIF(m.status, ''), 'active') != 'archived'`
	}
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

	type rawFTSRow struct {
		h            VaultSearchHit
		tagsJSON     string
		aliasesJSON  string
		content      string
		status       string
		supersededBy string
		pinned       int
		locked       int
		readCount    int
		penalty      float64
	}
	rawRows := make([]rawFTSRow, 0, limit)
	for rows.Next() {
		var rr rawFTSRow
		if err := rows.Scan(&rr.h.ID, &rr.h.Key, &rr.h.Title, &rr.h.Category, &rr.tagsJSON, &rr.aliasesJSON, &rr.h.Summary, &rr.content, &rr.pinned, &rr.locked, &rr.status, &rr.supersededBy, &rr.readCount, &rr.h.UpdatedAt, &rr.h.Snippet, &rr.penalty); err != nil {
			rows.Close()
			return nil, err
		}
		rawRows = append(rawRows, rr)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	// 单连接 SQLite（MaxOpenConns=1）：必须在调用 resolveSupersededMemoryTarget 前释放结果集，防止自死锁
	rows.Close()

	rawLower := strings.ToLower(strings.TrimSpace(rawQuery))
	hits := make([]VaultSearchHit, 0, len(rawRows))
	seenIDs := make(map[string]bool, len(rawRows))
	for _, rr := range rawRows {
		h := rr.h
		content := rr.content
		pinned := rr.pinned
		locked := rr.locked
		readCount := rr.readCount
		h.Tags = vaultUnmarshalStringSlice(rr.tagsJSON)
		aliases := vaultUnmarshalStringSlice(rr.aliasesJSON)
		h.Type = "memory"
		h.MatchMode = mode

		// superseded 条目自动重定向到最新活跃记忆，避免旧结论误导 Agent
		if rr.status == "superseded" && !includeArchived {
			if rr.supersededBy == "" {
				continue
			}
			target := s.resolveSupersededMemoryTarget(rr.supersededBy)
			if target == nil || seenIDs[target.ID] {
				continue
			}
			origSlug := h.Key
			h.ID = target.ID
			h.Key = target.Slug
			h.Title = target.Title
			h.Category = target.Category
			h.Tags = target.Tags
			h.Summary = target.Summary
			h.UpdatedAt = target.UpdatedAt
			h.RedirectedFrom = origSlug
			content = target.Content
			aliases = target.Aliases
			if target.Pinned {
				pinned = 1
			} else {
				pinned = 0
			}
			if target.Locked {
				locked = 1
			} else {
				locked = 0
			}
			readCount = target.ReadCount
		}
		if seenIDs[h.ID] {
			continue
		}
		seenIDs[h.ID] = true

		if tok := vaultExtractSnippetToken(h.Snippet); tok != "" {
			h.Section = vaultFindSectionHeadingForQuery(content, tok)
		} else if rawLower != "" {
			h.Section = vaultFindSectionHeadingForQuery(content, rawLower)
		}
		if h.Summary == "" && h.Snippet != "" {
			h.Summary = h.Snippet
		}
		h.Score = 60 - int(rr.penalty*10) - scorePenalty + vaultSearchCompositeBoost(pinned != 0, locked != 0, readCount, h.UpdatedAt)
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
	return hits, nil
}

// searchMemoriesTokenFallback 按混合词元 + 中文 2-gram + 同义词做多字段覆盖匹配，专治中文连续短语、短词与中英跨语种 0 命中。
func (s *VaultStore) searchMemoriesTokenFallback(q, tag string, limit int, toks vaultQueryTokens, synonyms []string, includeArchived bool) []VaultSearchHit {
	memories, err := s.ListMemoriesByOptions(VaultMemoryListOpts{Tag: tag, Status: "all"})
	if err != nil {
		log.Printf("VAULT 记忆保底检索失败: %v", err)
		return nil
	}
	if len(toks.Primary) == 0 && len(toks.Bigrams) == 0 && len(synonyms) == 0 {
		return nil
	}
	hits := make([]VaultSearchHit, 0, limit)
	seenIDs := make(map[string]bool, limit)

	for _, m := range memories {
		if m.Status == "archived" && !includeArchived {
			continue
		}
		slugL := strings.ToLower(m.Slug)
		titleL := strings.ToLower(m.Title)
		summaryL := strings.ToLower(m.Summary)
		contentL := strings.ToLower(m.Content)
		aliasesL := strings.ToLower(strings.Join(m.Aliases, " "))
		tagsL := strings.ToLower(strings.Join(m.Tags, " "))

		scoreTerm := func(w string) int {
			sc := 0
			if slugL == w || strings.Contains(slugL, w) {
				sc += 30
			}
			if strings.Contains(aliasesL, w) {
				sc += 28
			}
			if strings.Contains(titleL, w) {
				sc += 24
			}
			if strings.Contains(tagsL, w) {
				sc += 18
			}
			if strings.Contains(summaryL, w) {
				sc += 14
			}
			if strings.Contains(contentL, w) {
				sc += 10
			}
			return sc
		}

		primaryMatched := 0
		primaryScore := 0
		firstMatchedTok := ""
		for _, w := range toks.Primary {
			if sc := scoreTerm(w); sc > 0 {
				primaryMatched++
				primaryScore += sc
				if firstMatchedTok == "" {
					firstMatchedTok = w
				}
			}
		}

		bigramMatched := 0
		bigramScore := 0
		if len(toks.Bigrams) > 0 {
			for _, bg := range toks.Bigrams {
				if sc := scoreTerm(bg); sc > 0 {
					bigramMatched++
					bigramScore += sc
					if firstMatchedTok == "" {
						firstMatchedTok = bg
					}
				}
			}
		}
		// 对长中文串 2-gram 设最低命中门槛（至少命中 2 个不同 2-gram 或覆盖 >= 40%），避免单双字偶合噪声
		bigramValid := false
		if bigramMatched > 0 {
			minNeeded := 2
			if len(toks.Bigrams) <= 2 {
				minNeeded = 1
			}
			if bigramMatched >= minNeeded || (bigramMatched*100/len(toks.Bigrams)) >= 40 {
				bigramValid = true
			}
		}

		synMatched := 0
		synScore := 0
		for _, sw := range synonyms {
			if sc := scoreTerm(sw); sc > 0 {
				synMatched++
				if sc > synScore {
					synScore = sc
				}
				if firstMatchedTok == "" {
					firstMatchedTok = sw
				}
			}
		}

		if primaryMatched == 0 && !bigramValid && synMatched == 0 {
			continue
		}

		score := vaultSearchCompositeBoost(m.Pinned, m.Locked, m.ReadCount, m.UpdatedAt)
		if primaryMatched > 0 && len(toks.Primary) > 0 {
			coverage := (primaryMatched * 100) / len(toks.Primary)
			score += (coverage * 35 / 100) + primaryScore/len(toks.Primary)
			if primaryMatched == len(toks.Primary) {
				score += 20
			}
		}
		if bigramValid {
			bgCov := (bigramMatched * 100) / len(toks.Bigrams)
			score += (bgCov * 24 / 100) + (bigramScore / len(toks.Bigrams) * 65 / 100)
		}
		if synMatched > 0 {
			// 同义词扩展加分略低于直接命中，保证原词精准条目排在前面
			score += 14 + (synScore * 55 / 100)
		}
		if slugL == toks.Raw {
			score += 70
		} else if vaultHasTag(m.Aliases, toks.Raw) {
			score += 55
		}

		// superseded 自动重定向
		targetMem := m
		redirectedFrom := ""
		if m.Status == "superseded" && !includeArchived {
			if m.SupersededBy == "" {
				continue
			}
			resolved := s.resolveSupersededMemoryTarget(m.SupersededBy)
			if resolved == nil {
				continue
			}
			redirectedFrom = m.Slug
			targetMem = *resolved
		}
		if seenIDs[targetMem.ID] {
			continue
		}
		seenIDs[targetMem.ID] = true

		summary := targetMem.Summary
		if summary == "" {
			summary = vaultFTSSnippetFor(targetMem.Content, firstMatchedTok, 60)
		}
		if summary == "" {
			runes := []rune(strings.TrimSpace(targetMem.Content))
			if len(runes) > 120 {
				summary = string(runes[:120]) + "..."
			} else {
				summary = string(runes)
			}
		}
		hits = append(hits, VaultSearchHit{
			Type:           "memory",
			ID:             targetMem.ID,
			Key:            targetMem.Slug,
			Title:          targetMem.Title,
			Category:       targetMem.Category,
			Summary:        summary,
			Section:        vaultFindSectionHeadingForQuery(targetMem.Content, firstMatchedTok),
			MatchMode:      "token_fallback",
			RedirectedFrom: redirectedFrom,
			Tags:           targetMem.Tags,
			UpdatedAt:      targetMem.UpdatedAt,
			Score:          score,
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

// searchMemoriesLegacy 旧检索路径：全量拉取 + Go 包含匹配打分（空查询列表用）
func (s *VaultStore) searchMemoriesLegacy(q, tag string) []VaultSearchHit {
	return s.searchMemoriesLegacyFiltered(q, tag, false)
}

func (s *VaultStore) searchMemoriesLegacyFiltered(q, tag string, includeArchived bool) []VaultSearchHit {
	st := "active"
	if includeArchived {
		st = "all"
	}
	memories, err := s.ListMemoriesByOptions(VaultMemoryListOpts{Tag: tag, Query: q, Status: st})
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

// ==================== 通用多词 + 中文 2-gram + 同义词文本评分（供 server/secret/handoff/prompt 保底）====================

func vaultTokenCoverageScore(haystackPrimary, haystackSecondary string, toks vaultQueryTokens, synonyms []string) (int, bool) {
	hp := strings.ToLower(haystackPrimary)
	hs := strings.ToLower(haystackSecondary)
	if toks.Raw == "" {
		return 10, true
	}
	if strings.Contains(hp, toks.Raw) {
		return 70, true
	}
	if strings.Contains(hs, toks.Raw) {
		return 45, true
	}

	pHit, pScore := 0, 0
	for _, w := range toks.Primary {
		if strings.Contains(hp, w) {
			pHit++
			pScore += 32
		} else if strings.Contains(hs, w) {
			pHit++
			pScore += 18
		}
	}
	bgHit, bgScore := 0, 0
	for _, bg := range toks.Bigrams {
		if strings.Contains(hp, bg) {
			bgHit++
			bgScore += 22
		} else if strings.Contains(hs, bg) {
			bgHit++
			bgScore += 12
		}
	}
	bgValid := false
	if bgHit > 0 && len(toks.Bigrams) > 0 {
		minNeed := 2
		if len(toks.Bigrams) <= 2 {
			minNeed = 1
		}
		if bgHit >= minNeed || (bgHit*100/len(toks.Bigrams)) >= 40 {
			bgValid = true
		}
	}
	synHit, synBest := 0, 0
	for _, sw := range synonyms {
		sc := 0
		if strings.Contains(hp, sw) {
			sc = 24
		} else if strings.Contains(hs, sw) {
			sc = 14
		}
		if sc > 0 {
			synHit++
			if sc > synBest {
				synBest = sc
			}
		}
	}
	if pHit == 0 && !bgValid && synHit == 0 {
		return 0, false
	}
	total := 0
	if pHit > 0 && len(toks.Primary) > 0 {
		total += (pHit * 30 / len(toks.Primary)) + (pScore / len(toks.Primary))
		if pHit == len(toks.Primary) {
			total += 15
		}
	}
	if bgValid {
		total += (bgHit * 20 / len(toks.Bigrams)) + (bgScore / len(toks.Bigrams) * 60 / 100)
	}
	if synHit > 0 {
		total += 10 + synBest*60/100
	}
	return total, true
}

// searchServersHybrid 服务器资产混合检索（支持多词拆词 + 中文 2-gram + 全局同义词保底）
func (s *VaultStore) searchServersHybrid(q, tag string, limit int) []VaultSearchHit {
	servers, err := s.ListServers("", tag, "")
	if err != nil {
		return nil
	}
	toks := vaultTokenizeQuery(q)
	syns := s.ExpandQuerySynonymsForRaw(toks.Raw, append(append([]string(nil), toks.Primary...), toks.Bigrams...))
	hits := make([]VaultSearchHit, 0, len(servers))
	for _, sv := range servers {
		var svcParts []string
		var svcNames []string
		for _, item := range sv.Services {
			svcNames = append(svcNames, item.Name)
			svcParts = append(svcParts, item.Name, item.Port, item.Dir, item.Note)
		}
		hp := strings.Join([]string{sv.Alias, sv.Name, sv.Host, sv.Region, strings.Join(sv.RoleTags, " ")}, " ")
		hs := strings.Join([]string{sv.Notes, strings.Join(svcParts, " ")}, " ")
		sc, ok := vaultTokenCoverageScore(hp, hs, toks, syns)
		if !ok {
			continue
		}
		if toks.Raw != "" && strings.ToLower(sv.Alias) == toks.Raw {
			sc += 60
		}
		summary := fmt.Sprintf("%s@%s:%d", sv.SSHUser, sv.Host, sv.Port)
		if sv.ProxyJump != "" {
			summary += " (via " + sv.ProxyJump + ")"
		}
		if len(svcNames) > 0 {
			summary += " | services: " + strings.Join(svcNames, ", ")
		}
		mode := "token_fallback"
		if toks.Raw != "" && strings.Contains(strings.ToLower(hp+" "+hs), toks.Raw) {
			mode = "exact"
		}
		hits = append(hits, VaultSearchHit{
			Type:      "server",
			ID:        sv.ID,
			Key:       sv.Alias,
			Title:     sv.Name,
			Region:    sv.Region,
			Summary:   summary,
			MatchMode: mode,
			Tags:      sv.RoleTags,
			UpdatedAt: sv.UpdatedAt,
			Score:     sc,
		})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].UpdatedAt > hits[j].UpdatedAt
	})
	if limit > 0 && len(hits) > limit {
		hits = hits[:limit]
	}
	return hits
}

// searchSecretsHybrid 密钥元数据混合检索（绝不返回明文；支持多词拆词 + 同义词 + 权限过滤）
func (s *VaultStore) searchSecretsHybrid(tok *VaultToken, q, tag string, limit int) []VaultSearchHit {
	secrets, err := s.ListSecrets("", "", tag, "", false)
	if err != nil {
		return nil
	}
	toks := vaultTokenizeQuery(q)
	syns := s.ExpandQuerySynonymsForRaw(toks.Raw, append(append([]string(nil), toks.Primary...), toks.Bigrams...))
	hits := make([]VaultSearchHit, 0, len(secrets))
	for i := range secrets {
		sec := &secrets[i]
		if tok != nil {
			allowed, _ := tok.CheckSecretAccess(sec)
			if !allowed {
				continue
			}
		}
		metaParts := make([]string, 0, len(sec.Meta)*2)
		for k, v := range sec.Meta {
			metaParts = append(metaParts, k, v)
		}
		hp := strings.Join([]string{sec.Name, sec.Title, sec.Env, sec.SecretType, strings.Join(sec.Tags, " ")}, " ")
		hs := strings.Join([]string{sec.Description, strings.Join(metaParts, " ")}, " ")
		sc, ok := vaultTokenCoverageScore(hp, hs, toks, syns)
		if !ok {
			continue
		}
		if toks.Raw != "" && strings.ToLower(sec.Name) == toks.Raw {
			sc += 60
		}
		ar := sec.AgentReadable
		hits = append(hits, VaultSearchHit{
			Type:          "secret",
			ID:            sec.ID,
			Key:           sec.Name,
			Title:         sec.Title,
			Category:      sec.SecretType,
			Env:           sec.Env,
			Summary:       sec.Description,
			MaskedPreview: sec.MaskedPreview,
			AgentReadable: &ar,
			MatchMode:     "token_fallback",
			Tags:          sec.Tags,
			UpdatedAt:     sec.UpdatedAt,
			Score:         sc,
		})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].UpdatedAt > hits[j].UpdatedAt
	})
	if limit > 0 && len(hits) > limit {
		hits = hits[:limit]
	}
	return hits
}

// ==================== 接力棒（handoffs）混合检索 ====================

// searchHandoffsHybrid 接力棒检索统一入口：FTS5 AND -> FTS5 OR（含拆词与同义词）-> 多词/2-gram 覆盖保底。
// 接力棒命中不产出 snippet（done/next_steps 等是 JSON 数组列，高亮会带 JSON 语法）。
func (s *VaultStore) searchHandoffsHybrid(q, tag string, limit int) []VaultSearchHit {
	if tag != "" {
		return nil // 与 legacy 口径一致：带标签筛选时接力棒不参与命中（入口短路，避免无谓查询）
	}
	if limit <= 0 {
		limit = 10
	}
	qTrim := strings.TrimSpace(q)
	if qTrim == "" {
		return s.searchHandoffsLegacy(q, tag)
	}
	toks := vaultTokenizeQuery(qTrim)
	syns := s.ExpandQuerySynonymsForRaw(toks.Raw, append(append([]string(nil), toks.Primary...), toks.Bigrams...))

	if s.vaultFTSSearchable() {
		if matchExpr, ok := vaultFTSBuildMatch(qTrim); ok {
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
		if len(toks.Primary) > 1 || len(syns) > 0 {
			if orExpr, ok := vaultFTSBuildOrMatchFromTokens(toks.Primary, syns); ok {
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
	return s.searchHandoffsTokenFallback(toks, syns, limit)
}

func (s *VaultStore) searchHandoffsTokenFallback(toks vaultQueryTokens, syns []string, limit int) []VaultSearchHit {
	handoffs, err := s.ListHandoffs("", "", 100)
	if err != nil {
		log.Printf("VAULT 接力棒保底检索失败: %v", err)
		return nil
	}
	hits := make([]VaultSearchHit, 0, len(handoffs))
	for _, h := range handoffs {
		hp := strings.Join([]string{h.Project, h.Title, h.Branch, h.SourceAgent}, " ")
		hs := strings.Join([]string{
			h.Summary, h.Notes,
			strings.Join(h.Done, " "),
			strings.Join(h.NextSteps, " "),
			strings.Join(h.Blockers, " "),
			strings.Join(h.TouchedFiles, " "),
		}, " ")
		sc, ok := vaultTokenCoverageScore(hp, hs, toks, syns)
		if !ok {
			continue
		}
		if h.Status == "blocked" || h.Status == "in_progress" || h.Status == "ready_for_review" {
			sc += 12
		}
		if toks.Raw != "" && strings.ToLower(h.Project) == toks.Raw {
			sc += 60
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
			MatchMode: "token_fallback",
			UpdatedAt: h.UpdatedAt,
			Score:     sc,
		})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].UpdatedAt > hits[j].UpdatedAt
	})
	if limit > 0 && len(hits) > limit {
		hits = hits[:limit]
	}
	return hits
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

// searchPromptsHybrid Prompt 检索统一入口：FTS5 AND -> FTS5 OR（含拆词与同义词）-> 多词/2-gram 覆盖保底。
// enabledOnly 与调用方口径一致（MCP/Search 走 true，Web Ctrl+K 走 false）。
func (s *VaultStore) searchPromptsHybrid(q, tag string, enabledOnly bool, limit int) []VaultSearchHit {
	if limit <= 0 {
		limit = 10
	}
	qTrim := strings.TrimSpace(q)
	if qTrim == "" {
		return s.searchPromptsLegacy(q, tag, enabledOnly)
	}
	toks := vaultTokenizeQuery(qTrim)
	syns := s.ExpandQuerySynonymsForRaw(toks.Raw, append(append([]string(nil), toks.Primary...), toks.Bigrams...))

	if s.vaultFTSSearchable() {
		if matchExpr, ok := vaultFTSBuildMatch(qTrim); ok {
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
		if len(toks.Primary) > 1 || len(syns) > 0 {
			if orExpr, ok := vaultFTSBuildOrMatchFromTokens(toks.Primary, syns); ok {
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
	return s.searchPromptsTokenFallback(tag, enabledOnly, toks, syns, limit)
}

func (s *VaultStore) searchPromptsTokenFallback(tag string, enabledOnly bool, toks vaultQueryTokens, syns []string, limit int) []VaultSearchHit {
	prompts, err := s.ListPrompts("", tag, "", enabledOnly)
	if err != nil {
		log.Printf("VAULT Prompt 保底检索失败: %v", err)
		return nil
	}
	hits := make([]VaultSearchHit, 0, len(prompts))
	for _, p := range prompts {
		hp := strings.Join([]string{p.Name, p.Title, p.Category, strings.Join(p.Tags, " ")}, " ")
		hs := strings.Join([]string{p.Description, p.Template}, " ")
		sc, ok := vaultTokenCoverageScore(hp, hs, toks, syns)
		if !ok {
			continue
		}
		if toks.Raw != "" && strings.ToLower(p.Name) == toks.Raw {
			sc += 60
		}
		hits = append(hits, VaultSearchHit{
			Type:      "prompt",
			ID:        p.ID,
			Key:       p.Name,
			Title:     p.Title,
			Category:  p.Category,
			Summary:   p.Description,
			MatchMode: "token_fallback",
			Tags:      p.Tags,
			UpdatedAt: p.UpdatedAt,
			Score:     sc,
		})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].UpdatedAt > hits[j].UpdatedAt
	})
	if limit > 0 && len(hits) > limit {
		hits = hits[:limit]
	}
	return hits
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

// ==================== 0 命中智能纠错建议（Zero-Hit Recovery）====================

func vaultCharOverlapScore(a, b string) int {
	ra := []rune(strings.ToLower(strings.TrimSpace(a)))
	rb := []rune(strings.ToLower(strings.TrimSpace(b)))
	if len(ra) == 0 || len(rb) == 0 {
		return 0
	}
	setA := make(map[rune]bool, len(ra))
	for _, r := range ra {
		if !vaultIsTokenSep(r) {
			setA[r] = true
		}
	}
	if len(setA) == 0 {
		return 0
	}
	matched := 0
	seenB := make(map[rune]bool, len(rb))
	for _, r := range rb {
		if seenB[r] {
			continue
		}
		seenB[r] = true
		if setA[r] {
			matched++
		}
	}
	if matched == 0 {
		return 0
	}
	return matched*100/len(setA) + matched*5
}

// SuggestSearchAlternatives 在 vault_search 返回 0 命中时生成轻量纠错建议（相近标签、相近记忆 slug、活跃项目与检索提示），
// 帮助 Agent 下一跳精准命中，避免反复盲猜拉低检索命中率。
func (s *VaultStore) SuggestSearchAlternatives(tok *VaultToken, query string) *VaultSearchSuggestions {
	if s == nil || s.db == nil {
		return nil
	}
	sugg := &VaultSearchSuggestions{
		Hint: "建议去掉修饰词改搜核心实体词（如项目名、服务器别名或协议名），或调用 list_memories(category=...) / list_servers 浏览目录。",
	}
	qLower := strings.ToLower(strings.TrimSpace(query))

	type scoredStr struct {
		val   string
		score int
		freq  int
	}

	if tok == nil || tok.HasScope("memory:read") {
		if mems, err := s.ListMemoriesByOptions(VaultMemoryListOpts{Status: "active"}); err == nil && len(mems) > 0 {
			tagFreq := make(map[string]int, 64)
			slugCands := make([]scoredStr, 0, len(mems))
			for _, m := range mems {
				for _, t := range m.Tags {
					lt := strings.ToLower(strings.TrimSpace(t))
					if lt != "" {
						tagFreq[lt]++
					}
				}
				sc := vaultCharOverlapScore(qLower, m.Slug+" "+m.Title+" "+strings.Join(m.Aliases, " "))
				if m.Pinned {
					sc += 4
				}
				slugCands = append(slugCands, scoredStr{val: m.Slug, score: sc, freq: m.ReadCount})
			}
			tagCands := make([]scoredStr, 0, len(tagFreq))
			for t, cnt := range tagFreq {
				tagCands = append(tagCands, scoredStr{val: t, score: vaultCharOverlapScore(qLower, t), freq: cnt})
			}
			sort.Slice(tagCands, func(i, j int) bool {
				if tagCands[i].score != tagCands[j].score {
					return tagCands[i].score > tagCands[j].score
				}
				if tagCands[i].freq != tagCands[j].freq {
					return tagCands[i].freq > tagCands[j].freq
				}
				return tagCands[i].val < tagCands[j].val
			})
			for i := 0; i < len(tagCands) && i < 6; i++ {
				sugg.SuggestedTags = append(sugg.SuggestedTags, tagCands[i].val)
			}

			sort.Slice(slugCands, func(i, j int) bool {
				if slugCands[i].score != slugCands[j].score {
					return slugCands[i].score > slugCands[j].score
				}
				if slugCands[i].freq != slugCands[j].freq {
					return slugCands[i].freq > slugCands[j].freq
				}
				return slugCands[i].val < slugCands[j].val
			})
			for i := 0; i < len(slugCands) && i < 5; i++ {
				sugg.SuggestedSlugs = append(sugg.SuggestedSlugs, slugCands[i].val)
			}
		}

		if handoffs, err := s.ListHandoffs("", "", 30); err == nil && len(handoffs) > 0 {
			projCands := make([]scoredStr, 0, len(handoffs))
			for _, h := range handoffs {
				projCands = append(projCands, scoredStr{
					val:   h.Project,
					score: vaultCharOverlapScore(qLower, h.Project+" "+h.Title),
				})
			}
			sort.Slice(projCands, func(i, j int) bool {
				if projCands[i].score != projCands[j].score {
					return projCands[i].score > projCands[j].score
				}
				return projCands[i].val < projCands[j].val
			})
			for i := 0; i < len(projCands) && i < 3; i++ {
				sugg.SuggestedProjects = append(sugg.SuggestedProjects, projCands[i].val)
			}
		}
	}
	return sugg
}
