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

// ==================== 6. 知识图谱全量拓扑（Knowledge Graph） ====================

// VaultGraphNode 知识图谱节点（记忆 / 服务器 / 任务接力棒 / 断链幽灵节点）
type VaultGraphNode struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`              // memory | server | handoff | broken
	Cluster   string   `json:"cluster,omitempty"` // servers | projects | standards | ops | broken
	RawID     string   `json:"raw_id"`            // 数据库主键或缺失 slug
	Slug      string   `json:"slug"`
	Label     string   `json:"label"`
	Category  string   `json:"category,omitempty"`
	Status    string   `json:"status,omitempty"`
	Pinned    bool     `json:"pinned,omitempty"`
	Locked    bool     `json:"locked,omitempty"`
	ReadCount int      `json:"read_count,omitempty"`
	OpenFlags int      `json:"open_flags,omitempty"`
	Degree    int      `json:"degree"`
	InDegree  int      `json:"in_degree"`
	OutDegree int      `json:"out_degree"`
	IsOrphan  bool     `json:"is_orphan,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	UpdatedAt string   `json:"updated_at,omitempty"`
}

// VaultGraphEdge 知识图谱有向边
type VaultGraphEdge struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Target string `json:"target"`
	Kind   string `json:"kind"` // wikilink | broken_link | superseded | project_server | project_handoff | hierarchy
	Label  string `json:"label,omitempty"`
}

func vaultClassifyGraphCluster(kind, slug, category string) string {
	switch kind {
	case "server":
		return "servers"
	case "handoff":
		return "projects"
	case "broken":
		return "broken"
	}
	sl := strings.ToLower(strings.TrimSpace(slug))
	cat := strings.ToLower(strings.TrimSpace(category))
	if strings.HasPrefix(sl, "dev-standard-") || cat == "preference" {
		return "standards"
	}
	if cat == "server" || cat == "network" || strings.HasPrefix(sl, "server-") || strings.HasPrefix(sl, "ssh-") {
		return "servers"
	}
	if cat == "project" || strings.HasPrefix(sl, "project-") {
		return "projects"
	}
	return "ops"
}

// VaultGraphStats 图谱全局统计指标
type VaultGraphStats struct {
	TotalNodes       int `json:"total_nodes"`
	TotalEdges       int `json:"total_edges"`
	MemoryCount      int `json:"memory_count"`
	ServerCount      int `json:"server_count"`
	HandoffCount     int `json:"handoff_count"`
	BrokenCount      int `json:"broken_count"`
	OrphanCount      int `json:"orphan_count"`
	WikilinkCount    int `json:"wikilink_count"`
	BrokenLinkCount  int `json:"broken_link_count"`
	SupersededCount  int `json:"superseded_count"`
	ProjectLinkCount int `json:"project_link_count"`
}

// VaultKnowledgeGraph 知识图谱完整载荷
type VaultKnowledgeGraph struct {
	GeneratedAt string           `json:"generated_at"`
	Nodes       []VaultGraphNode `json:"nodes"`
	Edges       []VaultGraphEdge `json:"edges"`
	Stats       VaultGraphStats  `json:"stats"`
	TopHubs     []string         `json:"top_hubs"`
}

// vaultContainsToken 宽松词界匹配（避免短词如 "go" 在英文单词中误匹配）
func vaultContainsToken(haystackLower, needleLower string) bool {
	if needleLower == "" || len(needleLower) < 3 {
		return false
	}
	idx := 0
	for {
		pos := strings.Index(haystackLower[idx:], needleLower)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(needleLower)
		leftOK := start == 0 || !vaultIsASCIIAlphaNum(haystackLower[start-1])
		rightOK := end >= len(haystackLower) || !vaultIsASCIIAlphaNum(haystackLower[end])
		if leftOK && rightOK {
			return true
		}
		idx = start + 1
	}
}

func vaultIsASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// BuildKnowledgeGraph 聚合记忆 [[slug]] 互链、superseded_by 演进链与「项目 → 服务器 → 记忆 → 接力棒」跨资产关系图。
func (s *VaultStore) BuildKnowledgeGraph(includeArchived bool) (*VaultKnowledgeGraph, error) {
	if s == nil || s.db == nil {
		return &VaultKnowledgeGraph{
			GeneratedAt: vaultNowUTC(),
			Nodes:       []VaultGraphNode{},
			Edges:       []VaultGraphEdge{},
			TopHubs:     []string{},
		}, nil
	}

	// 1. 顺序读取全量记忆、服务器、接力棒与 wikilink 索引（严格遵循 MaxOpenConns=1 不嵌套查询）
	allMems, err := s.ListMemoriesByOptions(VaultMemoryListOpts{Status: "all"})
	if err != nil {
		return nil, err
	}
	servers, err := s.ListServers("", "", "")
	if err != nil {
		return nil, err
	}
	handoffs, err := s.ListHandoffs("", "", 200)
	if err != nil {
		return nil, err
	}

	type rawLink struct{ fromID, toSlug string }
	var rawLinks []rawLink
	if rows, lerr := s.db.Query(`SELECT from_id, to_slug FROM vault_memory_links`); lerr == nil {
		for rows.Next() {
			var rl rawLink
			if rows.Scan(&rl.fromID, &rl.toSlug) == nil {
				rawLinks = append(rawLinks, rl)
			}
		}
		rows.Close()
	}

	// 全库 slug -> VaultMemory 映射（用于区分真实断链 vs 指向已归档记忆）
	allMemBySlug := make(map[string]VaultMemory, len(allMems))
	for _, m := range allMems {
		allMemBySlug[strings.ToLower(strings.TrimSpace(m.Slug))] = m
	}

	nodeIndex := make(map[string]int, len(allMems)+len(servers)+len(handoffs)+8)
	nodes := make([]VaultGraphNode, 0, len(allMems)+len(servers)+len(handoffs))
	addNode := func(n VaultGraphNode) string {
		if _, ok := nodeIndex[n.ID]; ok {
			return n.ID
		}
		nodeIndex[n.ID] = len(nodes)
		nodes = append(nodes, n)
		return n.ID
	}

	includedMemIDs := make(map[string]VaultMemory, len(allMems))
	includedMemSlugToNode := make(map[string]string, len(allMems))
	for _, m := range allMems {
		st := strings.ToLower(strings.TrimSpace(m.Status))
		if st == "" {
			st = "active"
		}
		if !includeArchived && st == "archived" {
			continue
		}
		nid := "mem:" + m.ID
		includedMemIDs[m.ID] = m
		includedMemSlugToNode[strings.ToLower(strings.TrimSpace(m.Slug))] = nid
		label := strings.TrimSpace(m.Title)
		if label == "" {
			label = m.Slug
		}
		addNode(VaultGraphNode{
			ID:        nid,
			Kind:      "memory",
			Cluster:   vaultClassifyGraphCluster("memory", m.Slug, m.Category),
			RawID:     m.ID,
			Slug:      m.Slug,
			Label:     label,
			Category:  m.Category,
			Status:    st,
			Pinned:    m.Pinned,
			Locked:    m.Locked,
			ReadCount: m.ReadCount,
			OpenFlags: m.OpenFlagsCount,
			Tags:      m.Tags,
			UpdatedAt: m.UpdatedAt,
		})
	}

	for _, sv := range servers {
		label := strings.TrimSpace(sv.Name)
		if label == "" {
			label = sv.Alias
		}
		addNode(VaultGraphNode{
			ID:        "srv:" + sv.ID,
			Kind:      "server",
			Cluster:   "servers",
			RawID:     sv.ID,
			Slug:      sv.Alias,
			Label:     label,
			Category:  sv.Region,
			Status:    "active",
			Tags:      sv.RoleTags,
			UpdatedAt: sv.UpdatedAt,
		})
	}

	for _, h := range handoffs {
		if !includeArchived && h.Status == "archived" {
			continue
		}
		label := strings.TrimSpace(h.Title)
		if label == "" {
			label = h.Project
		}
		addNode(VaultGraphNode{
			ID:        "ho:" + h.ID,
			Kind:      "handoff",
			Cluster:   "projects",
			RawID:     h.ID,
			Slug:      h.Project,
			Label:     label,
			Category:  h.Branch,
			Status:    h.Status,
			UpdatedAt: h.UpdatedAt,
		})
	}

	edges := make([]VaultGraphEdge, 0, len(rawLinks)+len(servers)*4+len(handoffs)*2)
	edgeSeen := make(map[string]bool, len(rawLinks)+32)
	addEdge := func(src, dst, kind, label string) {
		if src == "" || dst == "" || src == dst {
			return
		}
		key := src + "->" + dst + "|" + kind
		if edgeSeen[key] {
			return
		}
		edgeSeen[key] = true
		edges = append(edges, VaultGraphEdge{
			ID:     fmt.Sprintf("e%d", len(edges)+1),
			Source: src,
			Target: dst,
			Kind:   kind,
			Label:  label,
		})
	}

	ensureBrokenNode := func(missingSlug string) string {
		sl := strings.ToLower(strings.TrimSpace(missingSlug))
		nid := "broken:" + sl
		addNode(VaultGraphNode{
			ID:      nid,
			Kind:    "broken",
			Cluster: "broken",
			RawID:   sl,
			Slug:    sl,
			Label:   "缺失记忆: " + sl,
			Status:  "missing",
		})
		return nid
	}

	// 2. [[slug]] 互链 & 断链幽灵节点
	for _, rl := range rawLinks {
		if _, ok := includedMemIDs[rl.fromID]; !ok {
			continue
		}
		srcNID := "mem:" + rl.fromID
		toLower := strings.ToLower(strings.TrimSpace(rl.toSlug))
		if dstNID, ok := includedMemSlugToNode[toLower]; ok {
			addEdge(srcNID, dstNID, "wikilink", "引用")
		} else if _, existsInDB := allMemBySlug[toLower]; !existsInDB {
			// 目标 slug 全库都不存在，才是真正的死链
			ghostNID := ensureBrokenNode(toLower)
			addEdge(srcNID, ghostNID, "broken_link", "死链")
		}
	}

	// 3. superseded_by 演进链
	for _, m := range includedMemIDs {
		sb := strings.ToLower(strings.TrimSpace(m.SupersededBy))
		if sb == "" {
			continue
		}
		srcNID := "mem:" + m.ID
		if dstNID, ok := includedMemSlugToNode[sb]; ok {
			addEdge(srcNID, dstNID, "superseded", "演进替代")
		} else if _, existsInDB := allMemBySlug[sb]; !existsInDB {
			ghostNID := ensureBrokenNode(sb)
			addEdge(srcNID, ghostNID, "broken_link", "替代目标缺失")
		}
	}

	// 4. 记忆 ↔ 服务器 / 接力棒 ↔ 服务器（高信噪比匹配：仅基于别名/标签/托管主项目，不做正文全文泛匹配）
	type memIndexText struct {
		mem        VaultMemory
		nid        string
		slugLower  string
		titleLower string
		metaLower  string
		tagSet     map[string]bool
	}
	memTexts := make([]memIndexText, 0, len(includedMemIDs))
	for _, m := range includedMemIDs {
		tset := make(map[string]bool, len(m.Tags)+len(m.Aliases))
		for _, t := range m.Tags {
			if lt := strings.ToLower(strings.TrimSpace(t)); lt != "" {
				tset[lt] = true
			}
		}
		for _, a := range m.Aliases {
			if la := strings.ToLower(strings.TrimSpace(a)); la != "" {
				tset[la] = true
			}
		}
		titleLower := strings.ToLower(strings.TrimSpace(m.Title))
		meta := strings.ToLower(m.Slug + " " + m.Title + " " + m.Summary + " " + strings.Join(m.Tags, " ") + " " + strings.Join(m.Aliases, " "))
		memTexts = append(memTexts, memIndexText{
			mem:        m,
			nid:        "mem:" + m.ID,
			slugLower:  strings.ToLower(m.Slug),
			titleLower: titleLower,
			metaLower:  meta,
			tagSet:     tset,
		})
	}

	for _, sv := range servers {
		srvNID := "srv:" + sv.ID
		aliasLower := strings.ToLower(strings.TrimSpace(sv.Alias))
		hostLower := strings.ToLower(strings.TrimSpace(sv.Host))
		svcNames := make([]string, 0, len(sv.Services))
		for _, svc := range sv.Services {
			if sn := strings.ToLower(strings.TrimSpace(svc.Name)); len(sn) >= 3 {
				svcNames = append(svcNames, sn)
			}
		}
		for _, mt := range memTexts {
			matched := ""
			// (a) 明确托管服务主项目记忆（project-<svc> 或 <svc>）
			for _, sn := range svcNames {
				if mt.slugLower == sn || mt.slugLower == "project-"+sn {
					matched = "托管:" + sn
					break
				}
			}
			// (b) slug / 标题 / 标签直接指代该服务器别名
			if matched == "" && aliasLower != "" && (mt.tagSet[aliasLower] || vaultContainsToken(mt.slugLower+" "+mt.titleLower, aliasLower)) {
				matched = "所属节点"
			}
			// (c) 仅服务器/网络类记忆在元信息中提到主机名时建边，避免普通日记提及域名造成星状噪声
			if matched == "" && (mt.mem.Category == "server" || mt.mem.Category == "network") && hostLower != "" && len(hostLower) >= 7 && strings.Contains(mt.metaLower, hostLower) {
				matched = "主机档案"
			}
			if matched != "" {
				addEdge(mt.nid, srvNID, "project_server", matched)
			}
		}
		// 接力棒 ↔ 服务器（仅匹配托管服务名）
		for _, h := range handoffs {
			if !includeArchived && h.Status == "archived" {
				continue
			}
			projLower := strings.ToLower(strings.TrimSpace(h.Project))
			if len(projLower) < 3 {
				continue
			}
			hoNID := "ho:" + h.ID
			hitSrv := false
			for _, sn := range svcNames {
				if sn == projLower || strings.Contains(sn, projLower) || strings.Contains(projLower, sn) {
					hitSrv = true
					break
				}
			}
			if hitSrv {
				addEdge(hoNID, srvNID, "project_server", "运行宿主机")
			}
		}
	}

	// 4b. 语义层级归属（开发规范子项 → 规范总纲；项目子文档/工作日志 → 对应主项目记忆）
	if idxNID, ok := includedMemSlugToNode["dev-standard-index"]; ok {
		for _, mt := range memTexts {
			if strings.HasPrefix(mt.slugLower, "dev-standard-") && mt.slugLower != "dev-standard-index" {
				addEdge(mt.nid, idxNID, "hierarchy", "归属总纲")
			}
		}
	}
	projectRoots := make(map[string]string) // projKey -> canonical memory node ID
	for _, mt := range memTexts {
		if strings.HasPrefix(mt.slugLower, "project-") {
			rest := strings.TrimPrefix(mt.slugLower, "project-")
			// 仅把简洁主项目条目（不含日期后缀）作为聚合根节点
			if rest != "" && !strings.Contains(rest, "202") {
				projectRoots[rest] = mt.nid
				if dash := strings.IndexByte(rest, '-'); dash >= 4 {
					prefix := rest[:dash]
					if _, exists := projectRoots[prefix]; !exists {
						projectRoots[prefix] = mt.nid
					}
				}
			}
		}
	}
	for _, mt := range memTexts {
		for projKey, rootNID := range projectRoots {
			if mt.nid == rootNID || len(projKey) < 4 {
				continue
			}
			if strings.HasPrefix(mt.slugLower, "project-"+projKey+"-") ||
				strings.HasPrefix(mt.slugLower, projKey+"-daily-") ||
				strings.HasPrefix(mt.slugLower, projKey+"-") {
				addEdge(mt.nid, rootNID, "hierarchy", "项目子文档")
				break
			}
		}
	}

	// 5. 接力棒 ↔ 项目记忆（优先连向主项目记忆，无主记忆时再回落到标签匹配）
	for _, h := range handoffs {
		if !includeArchived && h.Status == "archived" {
			continue
		}
		projLower := strings.ToLower(strings.TrimSpace(h.Project))
		if projLower == "" {
			continue
		}
		hoNID := "ho:" + h.ID
		linkedCanonical := false
		for _, mt := range memTexts {
			if mt.slugLower == projLower || mt.slugLower == "project-"+projLower {
				addEdge(hoNID, mt.nid, "project_handoff", "项目交接")
				linkedCanonical = true
			}
		}
		if !linkedCanonical {
			for _, mt := range memTexts {
				if mt.tagSet[projLower] || (len(projLower) >= 4 && strings.HasPrefix(mt.slugLower, "project-"+projLower+"-")) {
					addEdge(hoNID, mt.nid, "project_handoff", "项目交接")
				}
			}
		}
	}

	// 6. 统计度数、孤岛与枢纽节点
	var stats VaultGraphStats
	for _, e := range edges {
		if idx, ok := nodeIndex[e.Source]; ok {
			nodes[idx].OutDegree++
			nodes[idx].Degree++
		}
		if idx, ok := nodeIndex[e.Target]; ok {
			nodes[idx].InDegree++
			nodes[idx].Degree++
		}
		switch e.Kind {
		case "wikilink":
			stats.WikilinkCount++
		case "broken_link":
			stats.BrokenLinkCount++
		case "superseded":
			stats.SupersededCount++
		case "project_server", "project_handoff", "hierarchy":
			stats.ProjectLinkCount++
		}
	}

	hubCands := make([]VaultGraphNode, 0, len(nodes))
	for i := range nodes {
		switch nodes[i].Kind {
		case "memory":
			stats.MemoryCount++
			if nodes[i].Degree == 0 {
				nodes[i].IsOrphan = true
				stats.OrphanCount++
			}
		case "server":
			stats.ServerCount++
		case "handoff":
			stats.HandoffCount++
		case "broken":
			stats.BrokenCount++
		}
		if nodes[i].Degree > 0 && nodes[i].Kind != "broken" {
			hubCands = append(hubCands, nodes[i])
		}
	}
	stats.TotalNodes = len(nodes)
	stats.TotalEdges = len(edges)

	sort.Slice(hubCands, func(i, j int) bool {
		if hubCands[i].Degree != hubCands[j].Degree {
			return hubCands[i].Degree > hubCands[j].Degree
		}
		if hubCands[i].ReadCount != hubCands[j].ReadCount {
			return hubCands[i].ReadCount > hubCands[j].ReadCount
		}
		return hubCands[i].Slug < hubCands[j].Slug
	})
	topHubs := make([]string, 0, 6)
	for i := 0; i < len(hubCands) && i < 6; i++ {
		topHubs = append(topHubs, hubCands[i].ID)
	}

	return &VaultKnowledgeGraph{
		GeneratedAt: vaultNowUTC(),
		Nodes:       nodes,
		Edges:       edges,
		Stats:       stats,
		TopHubs:     topHubs,
	}, nil
}
