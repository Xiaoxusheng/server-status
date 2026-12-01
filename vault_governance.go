package main

// vault_governance.go 共享记忆治理增强：
// 1. 全局同义词词典（CRUD + 内存缓存 + 检索双向扩展）
// 2. 0 命中噪声词忽略表与一键绑别名闭环
// 3. 批量治理（批量核验 / 锁定 / 解锁 / 归档 / 激活 / 批量加标签）
// 4. 记忆合并（合并正文/标签/别名并将源条目置为 superseded + superseded_by）
// 5. 写入前自动查重提醒（FindSimilarMemories）与批量一跳关联图谱提取

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

const vaultMetaSynonymsSeeded = "vault_synonyms_seeded"

// ==================== 1. 全局同义词词典 ====================

func normalizeSynonymTerms(terms []string) []string {
	seen := make(map[string]bool, len(terms))
	out := make([]string, 0, len(terms))
	for _, raw := range terms {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" || utf8.RuneCountInString(t) > 48 || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
		if len(out) >= 30 {
			break
		}
	}
	return out
}

func (s *VaultStore) invalidateSynonymCache() {
	s.synonymMu.Lock()
	s.synonymLoaded = false
	s.synonymCache = nil
	s.synonymMu.Unlock()
}

// seedDefaultSynonyms 首次初始化预置常见中英文通用开发/运维同义词组（不含任何私人信息，支持用户自由增删改）
func (s *VaultStore) seedDefaultSynonyms() {
	if s == nil || s.db == nil {
		return
	}
	if v, _ := s.GetMeta(vaultMetaSynonymsSeeded); v != "" {
		return
	}
	var existing int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_synonyms`).Scan(&existing)
	if existing > 0 {
		_ = s.SetMeta(vaultMetaSynonymsSeeded, "1")
		return
	}
	defaults := []struct {
		name  string
		terms []string
	}{
		{"反向代理 / Web 服务", []string{"反代", "反向代理", "nginx", "caddy", "proxy", "reverse-proxy"}},
		{"跳板机 / SSH 隧道", []string{"跳板机", "跳板", "jump", "bastion", "proxyjump", "ssh"}},
		{"密钥与凭据", []string{"密钥", "密码", "口令", "凭据", "凭证", "secret", "token", "credential", "api-key"}},
		{"部署与发版", []string{"部署", "发版", "上线", "发布", "deploy", "release", "systemd", "ci"}},
		{"容器与编排", []string{"容器", "镜像", "docker", "compose", "container"}},
		{"监控与告警", []string{"监控", "看板", "探针", "告警", "monitor", "dashboard", "alert", "metrics"}},
		{"软路由与代理网关", []string{"软路由", "旁路由", "路由", "router", "openwrt", "openclash", "mihomo", "sing-box", "clash"}},
		{"网络代理协议", []string{"代理", "节点", "翻墙", "分流", "xray", "vless", "reality", "trojan", "warp"}},
		{"备份与网盘同步", []string{"备份", "快照", "同步", "网盘", "backup", "restore", "rclone", "webdav", "openlist"}},
		{"数据库与存储", []string{"数据库", "库", "sqlite", "mysql", "postgres", "postgresql", "redis", "db"}},
		{"前端与界面", []string{"前端", "页面", "界面", "样式", "暗色", "frontend", "ui", "ux", "react", "css"}},
		{"排障与日志", []string{"排障", "排查", "故障", "报错", "日志", "debug", "troubleshoot", "error", "log"}},
	}
	now := vaultNowUTC()
	for _, d := range defaults {
		terms := normalizeSynonymTerms(d.terms)
		_, _ = s.db.Exec(`
			INSERT OR IGNORE INTO vault_synonyms (id, group_name, terms_json, enabled, created_at, updated_at)
			VALUES (?, ?, ?, 1, ?, ?)`,
			vaultRandomID("syn"), d.name, vaultMarshalJSON(terms, "[]"), now, now,
		)
	}
	_ = s.SetMeta(vaultMetaSynonymsSeeded, "1")
	s.invalidateSynonymCache()
}

func (s *VaultStore) ListSynonyms() ([]VaultSynonymGroup, error) {
	rows, err := s.db.Query(`
		SELECT id, group_name, terms_json, enabled, created_at, updated_at
		FROM vault_synonyms
		ORDER BY enabled DESC, updated_at DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VaultSynonymGroup, 0, 16)
	for rows.Next() {
		var g VaultSynonymGroup
		var termsJSON string
		var enabled int
		if err := rows.Scan(&g.ID, &g.GroupName, &termsJSON, &enabled, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		g.Terms = vaultUnmarshalStringSlice(termsJSON)
		g.Enabled = enabled != 0
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *VaultStore) getEnabledSynonymsCached() []VaultSynonymGroup {
	s.synonymMu.RLock()
	if s.synonymLoaded {
		res := s.synonymCache
		s.synonymMu.RUnlock()
		return res
	}
	s.synonymMu.RUnlock()

	all, err := s.ListSynonyms()
	if err != nil {
		return nil
	}
	enabled := make([]VaultSynonymGroup, 0, len(all))
	for _, g := range all {
		if g.Enabled && len(g.Terms) >= 2 {
			enabled = append(enabled, g)
		}
	}
	s.synonymMu.Lock()
	s.synonymCache = enabled
	s.synonymLoaded = true
	s.synonymMu.Unlock()
	return enabled
}

// ExpandQuerySynonyms 根据已启用的全局同义词组扩展查询词元，返回「不在原始词元中」的扩展同义词列表（最多 24 个）。
func (s *VaultStore) ExpandQuerySynonyms(tokens []string) []string {
	return s.ExpandQuerySynonymsForRaw("", tokens)
}

// ExpandQuerySynonymsForRaw 支持按精确词元与中文无空格长串子串同时触发全局同义词扩展（例如「家里软路由」自动命中「软路由」组）。
func (s *VaultStore) ExpandQuerySynonymsForRaw(rawLower string, tokens []string) []string {
	if s == nil || (rawLower == "" && len(tokens) == 0) {
		return nil
	}
	groups := s.getEnabledSynonymsCached()
	if len(groups) == 0 {
		return nil
	}
	rawLower = strings.ToLower(strings.TrimSpace(rawLower))
	origSet := make(map[string]bool, len(tokens))
	for _, t := range tokens {
		lt := strings.ToLower(strings.TrimSpace(t))
		if lt != "" {
			origSet[lt] = true
		}
	}
	added := make(map[string]bool, 16)
	out := make([]string, 0, 16)
	for _, g := range groups {
		matchedGroup := false
		for _, term := range g.Terms {
			if origSet[term] {
				matchedGroup = true
				break
			}
			// 对长度 >=2 的同义词（尤其中文复合词），允许在连续原始查询串中作为子串命中
			if rawLower != "" && utf8.RuneCountInString(term) >= 2 && strings.Contains(rawLower, term) {
				matchedGroup = true
				break
			}
		}
		if !matchedGroup {
			continue
		}
		for _, term := range g.Terms {
			if origSet[term] || added[term] {
				continue
			}
			added[term] = true
			out = append(out, term)
			if len(out) >= 24 {
				return out
			}
		}
	}
	return out
}

func (s *VaultStore) CreateSynonymGroup(groupName string, terms []string, enabled bool) (*VaultSynonymGroup, error) {
	terms = normalizeSynonymTerms(terms)
	if len(terms) < 2 {
		return nil, fmt.Errorf("%w: 同义词组至少需要 2 个不同词条", vaultErrInvalidArg)
	}
	groupName = strings.TrimSpace(groupName)
	if groupName == "" {
		groupName = strings.Join(terms[:2], " / ")
	}
	if utf8.RuneCountInString(groupName) > 80 {
		return nil, fmt.Errorf("%w: 分组名不能超过 80 字", vaultErrInvalidArg)
	}
	now := vaultNowUTC()
	g := VaultSynonymGroup{
		ID:        vaultRandomID("syn"),
		GroupName: groupName,
		Terms:     terms,
		Enabled:   enabled,
		CreatedAt: now,
		UpdatedAt: now,
	}
	en := 0
	if g.Enabled {
		en = 1
	}
	s.mu.Lock()
	_, err := s.db.Exec(`
		INSERT INTO vault_synonyms (id, group_name, terms_json, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		g.ID, g.GroupName, vaultMarshalJSON(g.Terms, "[]"), en, g.CreatedAt, g.UpdatedAt,
	)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	s.invalidateSynonymCache()
	vaultEventsHub.publishChange("synonym", "create", g.ID, g.GroupName, "web_user", "")
	return &g, nil
}

func (s *VaultStore) UpdateSynonymGroup(id, groupName string, terms []string, enabled bool) (*VaultSynonymGroup, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, vaultErrInvalidArg
	}
	terms = normalizeSynonymTerms(terms)
	if len(terms) < 2 {
		return nil, fmt.Errorf("%w: 同义词组至少需要 2 个不同词条", vaultErrInvalidArg)
	}
	groupName = strings.TrimSpace(groupName)
	if groupName == "" {
		groupName = strings.Join(terms[:2], " / ")
	}
	now := vaultNowUTC()
	en := 0
	if enabled {
		en = 1
	}
	s.mu.Lock()
	res, err := s.db.Exec(`
		UPDATE vault_synonyms
		SET group_name = ?, terms_json = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		groupName, vaultMarshalJSON(terms, "[]"), en, now, id,
	)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	s.invalidateSynonymCache()
	vaultEventsHub.publishChange("synonym", "update", id, groupName, "web_user", "")
	return &VaultSynonymGroup{
		ID:        id,
		GroupName: groupName,
		Terms:     terms,
		Enabled:   enabled,
		UpdatedAt: now,
	}, nil
}

func (s *VaultStore) DeleteSynonymGroup(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return vaultErrInvalidArg
	}
	s.mu.Lock()
	res, err := s.db.Exec(`DELETE FROM vault_synonyms WHERE id = ?`, id)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return vaultErrNotFound
	}
	s.invalidateSynonymCache()
	vaultEventsHub.publishChange("synonym", "delete", id, "", "web_user", "")
	return nil
}

// ==================== 2. 0 命中噪声词忽略 & 一键绑别名 ====================

func (s *VaultStore) ListIgnoredZeroHits() ([]VaultIgnoredZeroHit, error) {
	rows, err := s.db.Query(`
		SELECT query_lower, query_raw, note, created_at
		FROM vault_ignored_zero_hits
		ORDER BY created_at DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VaultIgnoredZeroHit, 0, 16)
	for rows.Next() {
		var it VaultIgnoredZeroHit
		if err := rows.Scan(&it.QueryLower, &it.QueryRaw, &it.Note, &it.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

func (s *VaultStore) IgnoreZeroHitQuery(query, note string) (*VaultIgnoredZeroHit, error) {
	raw := strings.TrimSpace(query)
	if raw == "" {
		return nil, fmt.Errorf("%w: query 不能为空", vaultErrInvalidArg)
	}
	key := strings.ToLower(raw)
	now := vaultNowUTC()
	note = vaultTruncateRunes(note, 200)
	s.mu.Lock()
	_, err := s.db.Exec(`
		INSERT INTO vault_ignored_zero_hits (query_lower, query_raw, note, created_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(query_lower) DO UPDATE SET query_raw = excluded.query_raw, note = excluded.note`,
		key, raw, note, now,
	)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	vaultEventsHub.publishChange("insights", "ignore_zero_hit", key, raw, "web_user", "")
	return &VaultIgnoredZeroHit{QueryLower: key, QueryRaw: raw, Note: note, CreatedAt: now}, nil
}

func (s *VaultStore) UnignoreZeroHitQuery(query string) error {
	key := strings.ToLower(strings.TrimSpace(query))
	if key == "" {
		return vaultErrInvalidArg
	}
	s.mu.Lock()
	_, err := s.db.Exec(`DELETE FROM vault_ignored_zero_hits WHERE query_lower = ?`, key)
	s.mu.Unlock()
	if err == nil {
		vaultEventsHub.publishChange("insights", "unignore_zero_hit", key, query, "web_user", "")
	}
	return err
}

// AppendMemoryAlias 一键将 0 命中搜索词追加到目标记忆的 aliases 列表（幂等去重，自动触发 FTS5 与快照更新）
func (s *VaultStore) AppendMemoryAlias(idOrSlug, alias, actorType, actorName string) (*VaultMemory, error) {
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return nil, fmt.Errorf("%w: alias 不能为空", vaultErrInvalidArg)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, err := s.GetMemoryBySlugOrID(idOrSlug)
	if err != nil {
		return nil, err
	}
	merged := *existing
	merged.Aliases = vaultNormalizeTags(append(append([]string(nil), existing.Aliases...), alias))
	if len(merged.Aliases) == len(existing.Aliases) && vaultHasTag(existing.Aliases, alias) {
		return existing, nil
	}
	return s.updateMemoryWithExistingLocked(existing, merged, actorType, actorName, "bind_alias: "+alias)
}

// ==================== 3. 批量治理（核验 / 锁定 / 归档 / 标签） ====================

func (s *VaultStore) BatchUpdateMemories(ids []string, action, tag, actorType, actorName string) (*VaultMemoryBatchResult, error) {
	action = strings.ToLower(strings.TrimSpace(action))
	switch action {
	case "verify", "lock", "unlock", "archive", "activate", "add_tag":
	default:
		return nil, fmt.Errorf("%w: 不支持的批量动作（支持 verify/lock/unlock/archive/activate/add_tag）", vaultErrInvalidArg)
	}
	tag = strings.TrimSpace(tag)
	if action == "add_tag" && tag == "" {
		return nil, fmt.Errorf("%w: add_tag 动作必须指定 tag", vaultErrInvalidArg)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: 请至少选择一条记忆", vaultErrInvalidArg)
	}
	if len(ids) > 200 {
		return nil, fmt.Errorf("%w: 单次批量操作最多支持 200 条", vaultErrInvalidArg)
	}

	res := &VaultMemoryBatchResult{
		Action: action,
		Slugs:  make([]string, 0, len(ids)),
	}
	seen := make(map[string]bool, len(ids))
	now := vaultNowUTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, rawID := range ids {
		key := strings.TrimSpace(rawID)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		m, err := s.GetMemoryBySlugOrID(key)
		if err != nil {
			res.Skipped++
			continue
		}
		switch action {
		case "verify":
			if _, err := s.db.Exec(`UPDATE vault_memories SET verified_at = ? WHERE id = ?`, now, m.ID); err != nil {
				res.Skipped++
				continue
			}
			res.Updated++
			res.Slugs = append(res.Slugs, m.Slug)
		case "lock":
			if _, err := s.db.Exec(`UPDATE vault_memories SET locked = 1 WHERE id = ?`, m.ID); err != nil {
				res.Skipped++
				continue
			}
			res.Updated++
			res.Slugs = append(res.Slugs, m.Slug)
		case "unlock":
			if _, err := s.db.Exec(`UPDATE vault_memories SET locked = 0 WHERE id = ?`, m.ID); err != nil {
				res.Skipped++
				continue
			}
			res.Updated++
			res.Slugs = append(res.Slugs, m.Slug)
		case "archive":
			if _, err := s.db.Exec(`UPDATE vault_memories SET status = 'archived', superseded_by = '' WHERE id = ?`, m.ID); err != nil {
				res.Skipped++
				continue
			}
			res.Updated++
			res.Slugs = append(res.Slugs, m.Slug)
		case "activate":
			if _, err := s.db.Exec(`UPDATE vault_memories SET status = 'active', superseded_by = '' WHERE id = ?`, m.ID); err != nil {
				res.Skipped++
				continue
			}
			res.Updated++
			res.Slugs = append(res.Slugs, m.Slug)
		case "add_tag":
			next := *m
			next.Tags = vaultNormalizeTags(append(append([]string(nil), m.Tags...), tag))
			if _, uerr := s.updateMemoryWithExistingLocked(m, next, actorType, actorName, "batch.add_tag:"+tag); uerr != nil {
				res.Skipped++
				continue
			}
			res.Updated++
			res.Slugs = append(res.Slugs, m.Slug)
		}
	}
	if res.Updated > 0 {
		vaultEventsHub.publishChange("memory", "batch_"+action, "", fmt.Sprintf("%d items", res.Updated), actorType, actorName)
	}
	return res, nil
}

// ==================== 4. 记忆合并（Merge -> Superseded Redirect） ====================

// MergeMemories 将源记忆正文、标签、别名合并入目标记忆，并将源记忆置为 status=superseded + superseded_by=target.Slug。
// 双方均自动留存历史版本快照，误操作可随时回滚。
func (s *VaultStore) MergeMemories(sourceIDOrSlug, targetIDOrSlug, actorType, actorName string) (*VaultMemoryMergeResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	src, err := s.GetMemoryBySlugOrID(sourceIDOrSlug)
	if err != nil {
		return nil, fmt.Errorf("源记忆查询失败: %w", err)
	}
	dst, err := s.GetMemoryBySlugOrID(targetIDOrSlug)
	if err != nil {
		return nil, fmt.Errorf("目标记忆查询失败: %w", err)
	}
	if src.ID == dst.ID {
		return nil, fmt.Errorf("%w: 不能将记忆合并到自身", vaultErrInvalidArg)
	}

	nextDst := *dst
	nextDst.Tags = vaultNormalizeTags(append(append([]string(nil), dst.Tags...), src.Tags...))
	nextAliases := append(append([]string(nil), dst.Aliases...), src.Aliases...)
	nextAliases = append(nextAliases, src.Slug)
	nextDst.Aliases = vaultNormalizeTags(nextAliases)
	if nextDst.Summary == "" && src.Summary != "" {
		nextDst.Summary = src.Summary
	}
	mergedContent := strings.TrimRight(dst.Content, "\r\n")
	srcContent := strings.TrimSpace(src.Content)
	if srcContent != "" {
		header := fmt.Sprintf("\n\n---\n\n## 合并自 [[%s]]（%s）\n\n", src.Slug, src.Title)
		if mergedContent == "" {
			mergedContent = srcContent
		} else {
			mergedContent += header + srcContent
		}
	}
	if len(mergedContent) > vaultMaxContentBytes {
		return nil, fmt.Errorf("%w: 合并后正文超过 128KB 上限，请先精简再合并", vaultErrInvalidArg)
	}
	nextDst.Content = mergedContent
	if nextDst.Status != "active" {
		nextDst.Status = "active"
		nextDst.SupersededBy = ""
	}
	updatedDst, err := s.updateMemoryWithExistingLocked(dst, nextDst, actorType, actorName, "merge_from:"+src.Slug)
	if err != nil {
		return nil, err
	}

	nextSrc := *src
	nextSrc.Status = "superseded"
	nextSrc.SupersededBy = updatedDst.Slug
	nextSrc.Pinned = false
	if !strings.Contains(nextSrc.Summary, updatedDst.Slug) {
		nextSrc.Summary = fmt.Sprintf("已并入 %s（%s）", updatedDst.Slug, updatedDst.Title)
	}
	updatedSrc, err := s.updateMemoryWithExistingLocked(src, nextSrc, actorType, actorName, "merged_into:"+updatedDst.Slug)
	if err != nil {
		return nil, err
	}
	return &VaultMemoryMergeResult{Source: updatedSrc, Target: updatedDst}, nil
}

// ==================== 5. 写入前自动查重 & 批量一跳关联 ====================

// FindSimilarMemories 扫描当前活跃记忆，找出与待写入内容在标题、摘要或标签上高度重合的候选项（供 upsert_memory 查重提醒）。
func (s *VaultStore) FindSimilarMemories(excludeSlug, title, summary string, tags []string, limit int) []VaultSimilarMemory {
	if s == nil || s.db == nil {
		return nil
	}
	if limit <= 0 {
		limit = 3
	}
	mems, err := s.ListMemoriesByOptions(VaultMemoryListOpts{Status: "active"})
	if err != nil || len(mems) == 0 {
		return nil
	}
	exLower := strings.ToLower(strings.TrimSpace(excludeSlug))
	qTokens := vaultTokenizeQuery(title + " " + summary)
	tagSet := make(map[string]bool, len(tags))
	for _, t := range tags {
		lt := strings.ToLower(strings.TrimSpace(t))
		if lt != "" {
			tagSet[lt] = true
		}
	}
	titleLower := strings.ToLower(strings.TrimSpace(title))

	var out []VaultSimilarMemory
	for _, m := range mems {
		if exLower != "" && strings.ToLower(m.Slug) == exLower {
			continue
		}
		score := 0
		var reasons []string

		mTitleLower := strings.ToLower(strings.TrimSpace(m.Title))
		if titleLower != "" && mTitleLower == titleLower {
			score += 70
			reasons = append(reasons, "标题完全相同")
		} else if len(qTokens.Primary) > 0 {
			mToks := vaultTokenizeQuery(m.Title + " " + m.Summary)
			mSet := make(map[string]bool, len(mToks.Primary)+len(mToks.Bigrams))
			for _, t := range mToks.Primary {
				mSet[t] = true
			}
			for _, t := range mToks.Bigrams {
				mSet[t] = true
			}
			hit := 0
			cand := append([]string(nil), qTokens.Primary...)
			cand = append(cand, qTokens.Bigrams...)
			for _, t := range cand {
				if mSet[t] {
					hit++
				}
			}
			if len(cand) > 0 {
				overlap := hit * 100 / len(cand)
				if overlap >= 45 {
					score += overlap / 2
					reasons = append(reasons, fmt.Sprintf("主题词重合 %d%%", overlap))
				}
			}
		}

		if len(tagSet) > 0 && len(m.Tags) > 0 {
			sharedTags := 0
			for _, mt := range m.Tags {
				if tagSet[strings.ToLower(mt)] {
					sharedTags++
				}
			}
			if sharedTags >= 2 {
				score += sharedTags * 12
				reasons = append(reasons, fmt.Sprintf("共有 %d 个标签", sharedTags))
			}
		}

		if score >= 35 {
			out = append(out, VaultSimilarMemory{
				ID:       m.ID,
				Slug:     m.Slug,
				Title:    m.Title,
				Category: m.Category,
				Score:    score,
				Reason:   strings.Join(reasons, "、"),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Slug < out[j].Slug
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// GetMemoryRelatedSlugsBatch 批量查询多条记忆的一跳关联 slug（出链 + 入链去重，仅返回真实存在且活跃的记忆，每条最多 3 个）。
func (s *VaultStore) GetMemoryRelatedSlugsBatch(memoryIDs []string) map[string][]string {
	res := make(map[string][]string, len(memoryIDs))
	if s == nil || s.db == nil || len(memoryIDs) == 0 {
		return res
	}
	for _, mid := range memoryIDs {
		mid = strings.TrimSpace(mid)
		if mid == "" {
			continue
		}
		var selfSlug string
		if err := s.db.QueryRow(`SELECT slug FROM vault_memories WHERE id = ?`, mid).Scan(&selfSlug); err != nil {
			continue
		}
		seen := make(map[string]bool, 4)
		rel := make([]string, 0, 3)
		// 出链（目标存在且 active）
		if rows, err := s.db.Query(`
			SELECT m.slug FROM vault_memory_links l
			JOIN vault_memories m ON lower(m.slug) = lower(l.to_slug)
			WHERE l.from_id = ? AND COALESCE(NULLIF(m.status, ''), 'active') = 'active'
			ORDER BY m.pinned DESC, m.read_count DESC LIMIT 3`, mid); err == nil {
			for rows.Next() {
				var sl string
				if rows.Scan(&sl) == nil && sl != "" && !seen[sl] {
					seen[sl] = true
					rel = append(rel, sl)
				}
			}
			rows.Close()
		}
		// 入链补齐到最多 3 个
		if len(rel) < 3 && selfSlug != "" {
			if rows, err := s.db.Query(`
				SELECT m.slug FROM vault_memory_links l
				JOIN vault_memories m ON m.id = l.from_id
				WHERE lower(l.to_slug) = lower(?) AND l.from_id != ?
				  AND COALESCE(NULLIF(m.status, ''), 'active') = 'active'
				ORDER BY m.pinned DESC, m.read_count DESC LIMIT 3`, selfSlug, mid); err == nil {
				for rows.Next() {
					var sl string
					if rows.Scan(&sl) == nil && sl != "" && !seen[sl] {
						seen[sl] = true
						rel = append(rel, sl)
						if len(rel) >= 3 {
							break
						}
					}
				}
				rows.Close()
			}
		}
		if len(rel) > 0 {
			res[mid] = rel
		}
	}
	return res
}

// GetMemoryAuditLinkStats 供 RunMemoryAudit 一次性检测死链（[[slug]] 指向不存在的记忆）与孤岛记忆。
func (s *VaultStore) GetMemoryAuditLinkStats() (brokenByID map[string][]string, linkedIDs map[string]bool, err error) {
	brokenByID = make(map[string][]string)
	linkedIDs = make(map[string]bool)
	if s == nil || s.db == nil {
		return brokenByID, linkedIDs, nil
	}
	rows, err := s.db.Query(`
		SELECT l.from_id, l.to_slug, COALESCE(m.id, '')
		FROM vault_memory_links l
		LEFT JOIN vault_memories m ON lower(m.slug) = lower(l.to_slug)`)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return brokenByID, linkedIDs, nil
		}
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var fromID, toSlug, targetID string
		if scanErr := rows.Scan(&fromID, &toSlug, &targetID); scanErr != nil {
			continue
		}
		if targetID == "" {
			brokenByID[fromID] = append(brokenByID[fromID], toSlug)
		} else {
			linkedIDs[fromID] = true
			linkedIDs[targetID] = true
		}
	}
	return brokenByID, linkedIDs, rows.Err()
}
