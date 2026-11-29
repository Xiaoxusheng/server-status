package main

// vault_fts.go 记忆库 FTS5 全文检索：external-content 虚表（trigram 分词，支持中文子串）+
// 三触发器实时同步 + bm25/pinned/新鲜度加权排序 + snippet 高亮。
// 约束：trigram 分词要求查询 ≥3 rune，短查询由 searchMemoriesHybrid 自动回退包含匹配；
// FTS5/trigram 在 modernc.org/sqlite v1.56.0 中已编译（-DSQLITE_ENABLE_FTS5）。

import (
	"log"
	"strings"
	"unicode/utf8"
)

// vaultFTSMinQueryRunes trigram 分词下限：少于该 rune 数的查询走包含匹配回退
const vaultFTSMinQueryRunes = 3

// migrateVaultFTS 幂等创建 FTS5 虚表与同步触发器并重建索引；失败仅告警（检索自动回退旧路径）
func migrateVaultFTS(s *VaultStore) {
	if s == nil || s.db == nil {
		return
	}
	var count int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='vault_memories_fts'`).Scan(&count)
	if count == 0 {
		if _, err := s.db.Exec(`
			CREATE VIRTUAL TABLE IF NOT EXISTS vault_memories_fts USING fts5(
				title, summary, tags_json, content,
				content='vault_memories', content_rowid='rowid',
				tokenize='trigram'
			)`); err != nil {
			log.Printf("VAULT FTS5 虚表创建失败（检索回退包含匹配）: %v", err)
			return
		}
		if _, err := s.db.Exec(`
			CREATE TRIGGER IF NOT EXISTS vault_memories_fts_ai AFTER INSERT ON vault_memories BEGIN
				INSERT INTO vault_memories_fts(rowid, title, summary, tags_json, content)
				VALUES (new.rowid, new.title, new.summary, new.tags_json, new.content);
			END;
			CREATE TRIGGER IF NOT EXISTS vault_memories_fts_ad AFTER DELETE ON vault_memories BEGIN
				INSERT INTO vault_memories_fts(vault_memories_fts, rowid, title, summary, tags_json, content)
				VALUES ('delete', old.rowid, old.title, old.summary, old.tags_json, old.content);
			END;
			CREATE TRIGGER IF NOT EXISTS vault_memories_fts_au AFTER UPDATE ON vault_memories BEGIN
				INSERT INTO vault_memories_fts(vault_memories_fts, rowid, title, summary, tags_json, content)
				VALUES ('delete', old.rowid, old.title, old.summary, old.tags_json, old.content);
				INSERT INTO vault_memories_fts(rowid, title, summary, tags_json, content)
				VALUES (new.rowid, new.title, new.summary, new.tags_json, new.content);
			END;`); err != nil {
			log.Printf("VAULT FTS5 触发器创建失败（检索回退包含匹配）: %v", err)
			return
		}
	}
	// 启动期全量重建：条目规模（几十~几百条）下开销可忽略，换取索引与正文强一致
	if _, err := s.db.Exec(`INSERT INTO vault_memories_fts(vault_memories_fts) VALUES('rebuild')`); err != nil {
		log.Printf("VAULT FTS5 索引重建失败（检索回退包含匹配）: %v", err)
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

// vaultFTSQueryEscape FTS5 MATCH 语法转义：查询包成短语，避免用户输入被当作 MATCH 语法符
func vaultFTSQueryEscape(q string) string {
	return `"` + strings.ReplaceAll(q, `"`, `""`) + `"`
}

// searchMemoriesHybrid 记忆检索统一入口：rune≥3 且 FTS 可用时走 FTS5 加权检索，
// 否则（短查询 / 虚表缺失 / FTS 报错）回退全量包含匹配。检索增强失败绝不影响主流程。
func (s *VaultStore) searchMemoriesHybrid(q, tag string, limit int) []VaultSearchHit {
	if limit <= 0 {
		limit = 10
	}
	if q != "" && utf8.RuneCountInString(q) >= vaultFTSMinQueryRunes && s.vaultFTSSearchable() {
		hits, err := s.SearchMemoriesFTS(q, tag, limit)
		if err == nil {
			return hits
		}
		log.Printf("VAULT FTS 检索失败，回退包含匹配: %v", err)
	}
	return s.searchMemoriesLegacy(q, tag)
}

// SearchMemoriesFTS FTS5 全文检索记忆（调用方保证 query rune ≥3）。
// 排序：bm25 越小越相关，pinned 与 30 天内不衰减的新鲜度作为权重减免；返回带【】高亮片段。
func (s *VaultStore) SearchMemoriesFTS(query, tag string, limit int) ([]VaultSearchHit, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := s.db.Query(`
		SELECT m.id, m.slug, m.title, m.category, m.tags_json, m.summary, m.pinned, m.updated_at,
		       snippet(vault_memories_fts, 3, '【', '】', '…', 24) AS frag,
		       bm25(vault_memories_fts) AS penalty
		FROM vault_memories_fts
		JOIN vault_memories m ON m.rowid = vault_memories_fts.rowid
		WHERE vault_memories_fts MATCH ?
		ORDER BY penalty
		         + (CASE WHEN m.pinned THEN -0.8 ELSE 0 END)
		         + max(0, (julianday('now') - julianday(m.updated_at) - 30)) * 0.01
		LIMIT ?`, vaultFTSQueryEscape(query), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	tag = strings.ToLower(strings.TrimSpace(tag))
	hits := make([]VaultSearchHit, 0, limit)
	for rows.Next() {
		var h VaultSearchHit
		var tagsJSON string
		var pinned int
		var penalty float64
		if err := rows.Scan(&h.ID, &h.Key, &h.Title, &h.Category, &tagsJSON, &h.Summary, &pinned, &h.UpdatedAt, &h.Snippet, &penalty); err != nil {
			return nil, err
		}
		h.Tags = vaultUnmarshalStringSlice(tagsJSON)
		if tag != "" {
			match := false
			for _, t := range h.Tags {
				if strings.EqualFold(t, tag) {
					match = true
					break
				}
			}
			if !match {
				continue
			}
		}
		h.Type = "memory"
		if h.Summary == "" && h.Snippet != "" {
			h.Summary = h.Snippet
		}
		// bm25 惩罚值转正分（越小越相关），与其他类型的内存打分口径可比
		h.Score = 60 - int(penalty)
		if pinned != 0 {
			h.Score += 15
		}
		hits = append(hits, h)
	}
	return hits, rows.Err()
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
		} else if q != "" && strings.Contains(strings.ToLower(m.Title), q) {
			score += 45
		} else if q != "" && strings.Contains(strings.ToLower(m.Summary), q) {
			score += 25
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
			Tags:      m.Tags,
			UpdatedAt: m.UpdatedAt,
			Score:     score,
		})
	}
	return hits
}

// vaultFTSSnippetFor 包含匹配回退路径下的朴素片段：取关键词首次出现的上下文（不做标记，避免误标）
func vaultFTSSnippetFor(content, query string, radius int) string {
	if content == "" || query == "" {
		return ""
	}
	idx := strings.Index(strings.ToLower(content), strings.ToLower(query))
	if idx < 0 {
		return ""
	}
	runes := []rune(content)
	pos := utf8.RuneCountInString(content[:idx])
	start := pos - radius
	if start < 0 {
		start = 0
	}
	end := pos + utf8.RuneCountInString(query) + radius
	if end > len(runes) {
		end = len(runes)
	}
	return "…" + string(runes[start:end]) + "…"
}
