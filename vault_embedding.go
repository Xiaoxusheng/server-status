package main

// vault_embedding.go 轻量级 SQLite 本地语义向量混合检索模块（零外部向量库、零 CGO 依赖）：
//   - 向量直接存在 agent_vault.db 的 vault_memory_embeddings 表（归一化 float32 小端 BLOB）；
//   - 启动/首次检索加载进内存 map，千条级记忆余弦相似度暴力扫描耗时 <1ms；
//   - 兼容 OpenAI / 硅基流动 / Ollama / vLLM 等标准 POST /embeddings 接口；
//   - API Key 使用全站 AES-256-GCM 加密落盘，绝不明文存储或回显；
//   - 任何超时、网络失败或未启用场景均静默回退纯 FTS5，绝不阻塞主检索链路。

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	vaultMetaEmbedEnabled    = "embedding_enabled"
	vaultMetaEmbedAPIBase    = "embedding_api_base"
	vaultMetaEmbedModel      = "embedding_model"
	vaultMetaEmbedAPIKeyEnc  = "embedding_api_key_enc"
	vaultMetaEmbedTimeoutMS  = "embedding_timeout_ms"
	vaultMetaEmbedMinScore   = "embedding_min_score"
	vaultMetaEmbedLastSyncAt = "embedding_last_sync_at"
	vaultMetaEmbedLastErr    = "embedding_last_error"

	vaultEmbedDefaultTimeoutMS = 3500
	vaultEmbedDefaultMinScore  = 0.35
	vaultEmbedMaxInputRunes    = 3500
	vaultEmbedMaxRespBytes     = 4 << 20 // 4MB
)

// VaultEmbeddingConfig 语义向量检索配置（对外返回绝不包含明文 API Key）
type VaultEmbeddingConfig struct {
	Enabled      bool    `json:"enabled"`
	APIBase      string  `json:"api_base"`
	Model        string  `json:"model"`
	TimeoutMS    int     `json:"timeout_ms"`
	MinScore     float64 `json:"min_score"`
	HasAPIKey    bool    `json:"has_api_key"`
	IndexedCount int     `json:"indexed_count"`
	TotalActive  int     `json:"total_active"`
	LastSyncAt   string  `json:"last_sync_at,omitempty"`
	LastError    string  `json:"last_error,omitempty"`
}

// VaultEmbeddingConfigInput 更新语义向量配置入参（APIKey 留空表示保持原有密钥；ClearAPIKey=true 清除）
type VaultEmbeddingConfigInput struct {
	Enabled     bool    `json:"enabled"`
	APIBase     string  `json:"api_base"`
	Model       string  `json:"model"`
	APIKey      string  `json:"api_key,omitempty"`
	ClearAPIKey bool    `json:"clear_api_key,omitempty"`
	TimeoutMS   int     `json:"timeout_ms,omitempty"`
	MinScore    float64 `json:"min_score,omitempty"`
}

// VaultEmbeddingReindexResult 全量/增量向量重建结果
type VaultEmbeddingReindexResult struct {
	Total     int    `json:"total"`
	Indexed   int    `json:"indexed"`
	Skipped   int    `json:"skipped"`
	Failed    int    `json:"failed"`
	Model     string `json:"model"`
	Dim       int    `json:"dim"`
	LastError string `json:"last_error,omitempty"`
}

func validateEmbeddingAPIBase(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("%w: api_base 必须是有效的 http/https 地址", vaultErrInvalidArg)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", fmt.Errorf("%w: api_base 缺少主机名", vaultErrInvalidArg)
	}
	// SSRF 基础防护：拦截常见云元数据地址与链路本地地址（保留 loopback/局域网用于本机 Ollama / 内网推理服务）
	if host == "metadata.google.internal" || host == "metadata.goog" || host == "169.254.169.254" || host == "100.100.100.200" {
		return "", fmt.Errorf("%w: 禁止访问云元数据地址", vaultErrInvalidArg)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLinkLocalUnicast() {
		return "", fmt.Errorf("%w: 禁止访问链路本地地址", vaultErrInvalidArg)
	}
	return strings.TrimRight(raw, "/"), nil
}

func (s *VaultStore) GetEmbeddingConfig() VaultEmbeddingConfig {
	cfg := VaultEmbeddingConfig{
		TimeoutMS: vaultEmbedDefaultTimeoutMS,
		MinScore:  vaultEmbedDefaultMinScore,
	}
	if s == nil || s.db == nil {
		return cfg
	}
	if v, _ := s.GetMeta(vaultMetaEmbedEnabled); v == "1" || strings.EqualFold(v, "true") {
		cfg.Enabled = true
	}
	cfg.APIBase, _ = s.GetMeta(vaultMetaEmbedAPIBase)
	cfg.Model, _ = s.GetMeta(vaultMetaEmbedModel)
	if v, _ := s.GetMeta(vaultMetaEmbedTimeoutMS); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 500 && n <= 30000 {
			cfg.TimeoutMS = n
		}
	}
	if v, _ := s.GetMeta(vaultMetaEmbedMinScore); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0.05 && f <= 0.95 {
			cfg.MinScore = f
		}
	}
	if enc, _ := s.GetMeta(vaultMetaEmbedAPIKeyEnc); strings.TrimSpace(enc) != "" {
		cfg.HasAPIKey = true
	} else if strings.TrimSpace(os.Getenv("VAULT_EMBEDDING_API_KEY")) != "" {
		cfg.HasAPIKey = true
	}
	cfg.LastSyncAt, _ = s.GetMeta(vaultMetaEmbedLastSyncAt)
	cfg.LastError, _ = s.GetMeta(vaultMetaEmbedLastErr)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_memory_embeddings WHERE model = ?`, cfg.Model).Scan(&cfg.IndexedCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_memories WHERE COALESCE(NULLIF(status, ''), 'active') = 'active'`).Scan(&cfg.TotalActive)
	return cfg
}

func (s *VaultStore) getEmbeddingAPIKey() string {
	if s != nil && s.db != nil {
		if encB64, _ := s.GetMeta(vaultMetaEmbedAPIKeyEnc); strings.TrimSpace(encB64) != "" {
			if blob, err := base64.StdEncoding.DecodeString(encB64); err == nil {
				if plain, derr := vaultDecryptSecret("vault_embedding_api_key", blob); derr == nil && strings.TrimSpace(plain) != "" {
					return strings.TrimSpace(plain)
				}
			}
		}
	}
	return strings.TrimSpace(os.Getenv("VAULT_EMBEDDING_API_KEY"))
}

func (s *VaultStore) SaveEmbeddingConfig(in VaultEmbeddingConfigInput) (VaultEmbeddingConfig, error) {
	base, err := validateEmbeddingAPIBase(in.APIBase)
	if err != nil {
		return VaultEmbeddingConfig{}, err
	}
	model := strings.TrimSpace(in.Model)
	if in.Enabled && (base == "" || model == "") {
		return VaultEmbeddingConfig{}, fmt.Errorf("%w: 启用向量检索时必须填写 api_base 与 model", vaultErrInvalidArg)
	}
	timeoutMS := in.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = vaultEmbedDefaultTimeoutMS
	}
	if timeoutMS < 500 {
		timeoutMS = 500
	} else if timeoutMS > 30000 {
		timeoutMS = 30000
	}
	minScore := in.MinScore
	if minScore <= 0 {
		minScore = vaultEmbedDefaultMinScore
	}
	if minScore < 0.05 {
		minScore = 0.05
	} else if minScore > 0.95 {
		minScore = 0.95
	}

	enVal := "0"
	if in.Enabled {
		enVal = "1"
	}
	_ = s.SetMeta(vaultMetaEmbedEnabled, enVal)
	_ = s.SetMeta(vaultMetaEmbedAPIBase, base)
	_ = s.SetMeta(vaultMetaEmbedModel, model)
	_ = s.SetMeta(vaultMetaEmbedTimeoutMS, strconv.Itoa(timeoutMS))
	_ = s.SetMeta(vaultMetaEmbedMinScore, strconv.FormatFloat(minScore, 'f', 2, 64))

	if in.ClearAPIKey {
		_ = s.SetMeta(vaultMetaEmbedAPIKeyEnc, "")
	} else if k := strings.TrimSpace(in.APIKey); k != "" {
		enc, eerr := vaultEncryptSecret("vault_embedding_api_key", k)
		if eerr != nil {
			return VaultEmbeddingConfig{}, fmt.Errorf("加密 Embedding API Key 失败: %w", eerr)
		}
		_ = s.SetMeta(vaultMetaEmbedAPIKeyEnc, base64.StdEncoding.EncodeToString(enc))
	}

	// 模型变化时清空内存向量缓存以便按新模型重新加载
	s.embedMu.Lock()
	if s.embedModel != model {
		s.embedLoaded = false
		s.embedCache = nil
		s.embedModel = model
	}
	s.embedMu.Unlock()

	vaultEventsHub.publishChange("embedding", "config_update", "", model, "web_user", "")
	return s.GetEmbeddingConfig(), nil
}

func (s *VaultStore) embeddingQueryTimeout() time.Duration {
	cfg := s.GetEmbeddingConfig()
	return time.Duration(cfg.TimeoutMS) * time.Millisecond
}

func (s *VaultStore) IsEmbeddingSearchReady() bool {
	if s == nil || s.db == nil {
		return false
	}
	cfg := s.GetEmbeddingConfig()
	return cfg.Enabled && cfg.APIBase != "" && cfg.Model != "" && cfg.IndexedCount > 0
}

// ==================== 向量序列化与余弦相似度（纯 Go 零依赖）====================

func normalizeFloat32Vec(raw []float32) []float32 {
	if len(raw) == 0 {
		return nil
	}
	var sum float64
	for _, v := range raw {
		sum += float64(v) * float64(v)
	}
	norm := math.Sqrt(sum)
	if norm == 0 || math.IsNaN(norm) || math.IsInf(norm, 0) {
		return nil
	}
	out := make([]float32, len(raw))
	inv := float32(1.0 / norm)
	for i, v := range raw {
		out[i] = v * inv
	}
	return out
}

func encodeFloat32Vec(vec []float32) []byte {
	buf := make([]byte, len(vec)*4)
	for i, v := range vec {
		binary.LittleEndian.PutUint32(buf[i*4:], math.Float32bits(v))
	}
	return buf
}

func decodeFloat32Vec(blob []byte) []float32 {
	if len(blob) == 0 || len(blob)%4 != 0 {
		return nil
	}
	n := len(blob) / 4
	out := make([]float32, n)
	for i := 0; i < n; i++ {
		out[i] = math.Float32frombits(binary.LittleEndian.Uint32(blob[i*4:]))
	}
	return out
}

func dotProductFloat32(a, b []float32) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var sum float64
	for i := range a {
		sum += float64(a[i]) * float64(b[i])
	}
	return sum
}

func buildMemoryEmbeddingText(m *VaultMemory) (text string, hash string) {
	var b strings.Builder
	b.WriteString(m.Title)
	b.WriteByte('\n')
	if m.Slug != "" {
		b.WriteString("slug: ")
		b.WriteString(m.Slug)
		b.WriteByte('\n')
	}
	if len(m.Aliases) > 0 {
		b.WriteString("aliases: ")
		b.WriteString(strings.Join(m.Aliases, ", "))
		b.WriteByte('\n')
	}
	if len(m.Tags) > 0 {
		b.WriteString("tags: ")
		b.WriteString(strings.Join(m.Tags, ", "))
		b.WriteByte('\n')
	}
	if m.Summary != "" {
		b.WriteString(m.Summary)
		b.WriteByte('\n')
	}
	b.WriteString(m.Content)
	full := strings.TrimSpace(b.String())
	runes := []rune(full)
	if len(runes) > vaultEmbedMaxInputRunes {
		full = string(runes[:vaultEmbedMaxInputRunes])
	}
	sum := sha256.Sum256([]byte(full))
	return full, hex.EncodeToString(sum[:])
}

// ==================== OpenAI 兼容 /embeddings 客户端 ====================

func (s *VaultStore) fetchEmbeddingVector(ctx context.Context, cfg VaultEmbeddingConfig, input string) ([]float32, error) {
	base, err := validateEmbeddingAPIBase(cfg.APIBase)
	if err != nil || base == "" {
		return nil, errors.New("embedding api_base 无效或未配置")
	}
	endpoint := base
	if !strings.HasSuffix(endpoint, "/embeddings") {
		endpoint += "/embeddings"
	}
	reqBody, _ := json.Marshal(map[string]interface{}{
		"model": cfg.Model,
		"input": input,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey := s.getEmbeddingAPIKey(); apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	client := &http.Client{
		Timeout: time.Duration(cfg.TimeoutMS) * time.Millisecond,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // 禁止重定向，防 SSRF 绕过
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, vaultEmbedMaxRespBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, fmt.Errorf("embedding API HTTP %d: %s", resp.StatusCode, msg)
	}
	var parsed struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
		Embedding []float32 `json:"embedding"` // 兼容旧版 Ollama /api/embeddings 返回结构
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("解析 embedding 响应失败: %w", err)
	}
	var vec []float32
	if len(parsed.Data) > 0 && len(parsed.Data[0].Embedding) > 0 {
		vec = parsed.Data[0].Embedding
	} else if len(parsed.Embedding) > 0 {
		vec = parsed.Embedding
	}
	norm := normalizeFloat32Vec(vec)
	if len(norm) == 0 {
		return nil, errors.New("embedding 响应未返回有效向量")
	}
	return norm, nil
}

// ==================== 缓存加载、单条同步与全量重建 ====================

func (s *VaultStore) loadEmbeddingCache(model string) map[string][]float32 {
	s.embedMu.RLock()
	if s.embedLoaded && s.embedModel == model {
		cp := s.embedCache
		s.embedMu.RUnlock()
		return cp
	}
	s.embedMu.RUnlock()

	cache := make(map[string][]float32, 128)
	rows, err := s.db.Query(`SELECT memory_id, vec_blob FROM vault_memory_embeddings WHERE model = ?`, model)
	if err == nil {
		for rows.Next() {
			var mid string
			var blob []byte
			if rows.Scan(&mid, &blob) == nil {
				if v := decodeFloat32Vec(blob); len(v) > 0 {
					cache[mid] = v
				}
			}
		}
		rows.Close()
	}

	s.embedMu.Lock()
	s.embedCache = cache
	s.embedModel = model
	s.embedLoaded = true
	s.embedMu.Unlock()
	return cache
}

func (s *VaultStore) putEmbeddingCache(memoryID, model string, vec []float32) {
	s.embedMu.Lock()
	defer s.embedMu.Unlock()
	if s.embedModel != model {
		s.embedModel = model
		s.embedCache = make(map[string][]float32, 64)
		s.embedLoaded = false
	}
	if s.embedCache == nil {
		s.embedCache = make(map[string][]float32, 64)
	}
	s.embedCache[memoryID] = vec
}

func (s *VaultStore) removeEmbeddingCache(memoryID string) {
	s.embedMu.Lock()
	if s.embedCache != nil {
		delete(s.embedCache, memoryID)
	}
	s.embedMu.Unlock()
}

// SyncMemoryEmbedding 同步单条记忆的向量（内容哈希未变则自动跳过，零冗余费用）
func (s *VaultStore) SyncMemoryEmbedding(ctx context.Context, memoryID string) (updated bool, dim int, err error) {
	cfg := s.GetEmbeddingConfig()
	if !cfg.Enabled || cfg.APIBase == "" || cfg.Model == "" {
		return false, 0, nil
	}
	m, err := s.GetMemoryBySlugOrID(memoryID)
	if err != nil {
		return false, 0, err
	}
	if m.Status == "archived" {
		s.mu.Lock()
		_, _ = s.db.Exec(`DELETE FROM vault_memory_embeddings WHERE memory_id = ?`, m.ID)
		s.mu.Unlock()
		s.removeEmbeddingCache(m.ID)
		return false, 0, nil
	}
	text, hash := buildMemoryEmbeddingText(m)

	var prevModel, prevHash string
	var prevDim int
	if qerr := s.db.QueryRow(`SELECT model, content_hash, dim FROM vault_memory_embeddings WHERE memory_id = ?`, m.ID).Scan(&prevModel, &prevHash, &prevDim); qerr == nil {
		if prevModel == cfg.Model && prevHash == hash && prevDim > 0 {
			return false, prevDim, nil
		}
	}

	vec, err := s.fetchEmbeddingVector(ctx, cfg, text)
	if err != nil {
		_ = s.SetMeta(vaultMetaEmbedLastErr, err.Error())
		return false, 0, err
	}
	now := vaultNowUTC()
	blob := encodeFloat32Vec(vec)
	s.mu.Lock()
	_, err = s.db.Exec(`
		INSERT INTO vault_memory_embeddings (memory_id, model, dim, content_hash, vec_blob, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(memory_id) DO UPDATE SET
			model = excluded.model,
			dim = excluded.dim,
			content_hash = excluded.content_hash,
			vec_blob = excluded.vec_blob,
			updated_at = excluded.updated_at`,
		m.ID, cfg.Model, len(vec), hash, blob, now,
	)
	s.mu.Unlock()
	if err != nil {
		return false, 0, err
	}
	s.putEmbeddingCache(m.ID, cfg.Model, vec)
	_ = s.SetMeta(vaultMetaEmbedLastSyncAt, now)
	_ = s.SetMeta(vaultMetaEmbedLastErr, "")
	return true, len(vec), nil
}

// ReindexAllMemoryEmbeddings 手动全量/增量同步所有活跃记忆向量
func (s *VaultStore) ReindexAllMemoryEmbeddings(ctx context.Context) (*VaultEmbeddingReindexResult, error) {
	cfg := s.GetEmbeddingConfig()
	if !cfg.Enabled || cfg.APIBase == "" || cfg.Model == "" {
		return nil, fmt.Errorf("%w: 请先启用并配置 Embedding API 地址与模型名", vaultErrInvalidArg)
	}
	mems, err := s.ListMemoriesByOptions(VaultMemoryListOpts{Status: "active"})
	if err != nil {
		return nil, err
	}
	res := &VaultEmbeddingReindexResult{
		Total: len(mems),
		Model: cfg.Model,
	}
	for _, m := range mems {
		if ctx.Err() != nil {
			res.LastError = ctx.Err().Error()
			break
		}
		callCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutMS)*time.Millisecond)
		updated, dim, serr := s.SyncMemoryEmbedding(callCtx, m.ID)
		cancel()
		if dim > 0 {
			res.Dim = dim
		}
		if serr != nil {
			res.Failed++
			res.LastError = serr.Error()
			continue
		}
		if updated {
			res.Indexed++
		} else {
			res.Skipped++
		}
	}
	// 强制刷新缓存计数
	s.embedMu.Lock()
	s.embedLoaded = false
	s.embedMu.Unlock()
	vaultEventsHub.publishChange("embedding", "reindex", "", fmt.Sprintf("indexed=%d skipped=%d failed=%d", res.Indexed, res.Skipped, res.Failed), "web_user", "")
	return res, nil
}

// SearchMemoriesSemantic 使用内存余弦相似度检索最相关记忆（自动过滤归档并支持 superseded 重定向）
func (s *VaultStore) SearchMemoriesSemantic(ctx context.Context, query, tag string, limit int, includeArchived bool) ([]VaultSearchHit, error) {
	cfg := s.GetEmbeddingConfig()
	if !cfg.Enabled || cfg.APIBase == "" || cfg.Model == "" {
		return nil, nil
	}
	cache := s.loadEmbeddingCache(cfg.Model)
	if len(cache) == 0 {
		return nil, nil
	}
	qVec, err := s.fetchEmbeddingVector(ctx, cfg, strings.TrimSpace(query))
	if err != nil {
		return nil, err
	}
	type scoredID struct {
		id  string
		sim float64
	}
	cands := make([]scoredID, 0, 16)
	for mid, vec := range cache {
		sim := dotProductFloat32(qVec, vec)
		if sim >= cfg.MinScore {
			cands = append(cands, scoredID{id: mid, sim: sim})
		}
	}
	if len(cands) == 0 {
		return nil, nil
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].sim > cands[j].sim })
	if limit <= 0 {
		limit = 10
	}
	if len(cands) > limit*2 {
		cands = cands[:limit*2]
	}

	tagLower := strings.ToLower(strings.TrimSpace(tag))
	hits := make([]VaultSearchHit, 0, limit)
	seen := make(map[string]bool, limit)
	for _, c := range cands {
		m, err := s.GetMemoryBySlugOrID(c.id)
		if err != nil || m == nil {
			continue
		}
		if m.Status == "archived" && !includeArchived {
			continue
		}
		if tagLower != "" && !vaultHasTag(m.Tags, tagLower) {
			continue
		}
		redirectedFrom := ""
		if m.Status == "superseded" && !includeArchived {
			target := s.resolveSupersededMemoryTarget(m.SupersededBy)
			if target == nil {
				continue
			}
			redirectedFrom = m.Slug
			m = target
		}
		if seen[m.ID] {
			continue
		}
		seen[m.ID] = true
		summary := m.Summary
		if summary == "" {
			runes := []rune(strings.TrimSpace(m.Content))
			if len(runes) > 120 {
				summary = string(runes[:120]) + "..."
			} else {
				summary = string(runes)
			}
		}
		score := int(math.Round(c.sim*55)) + vaultSearchCompositeBoost(m.Pinned, m.Locked, m.ReadCount, m.UpdatedAt)
		hits = append(hits, VaultSearchHit{
			Type:           "memory",
			ID:             m.ID,
			Key:            m.Slug,
			Title:          m.Title,
			Category:       m.Category,
			Summary:        summary,
			MatchMode:      "semantic_rrf",
			RedirectedFrom: redirectedFrom,
			Tags:           m.Tags,
			UpdatedAt:      m.UpdatedAt,
			Score:          score,
		})
		if len(hits) >= limit {
			break
		}
	}
	return hits, nil
}

// ==================== 后台受控异步向量同步协程 ====================

func (s *VaultStore) startEmbeddingWorker() {
	if s == nil || s.embedCtx == nil || s.embedCh == nil {
		return
	}
	s.embedWG.Add(1)
	go func() {
		defer s.embedWG.Done()
		for {
			select {
			case <-s.embedCtx.Done():
				return
			case mid := <-s.embedCh:
				if mid == "" || s.embedCtx.Err() != nil {
					continue
				}
				cfg := s.GetEmbeddingConfig()
				if !cfg.Enabled || cfg.APIBase == "" || cfg.Model == "" {
					continue
				}
				callCtx, cancel := context.WithTimeout(s.embedCtx, time.Duration(cfg.TimeoutMS)*time.Millisecond)
				if _, _, err := s.SyncMemoryEmbedding(callCtx, mid); err != nil && s.embedCtx.Err() == nil {
					log.Printf("VAULT 异步向量同步失败 (id=%s): %v", mid, err)
				}
				cancel()
			}
		}
	}()
}

func (s *VaultStore) stopEmbeddingWorker() {
	if s == nil || s.embedCancel == nil {
		return
	}
	s.embedCancel()
	s.embedWG.Wait()
}

// ScheduleMemoryEmbeddingSync 非阻塞投递单条记忆的异步向量更新（队列满时丢弃，可后续通过全量重建补齐）
func (s *VaultStore) ScheduleMemoryEmbeddingSync(memoryID string) {
	if s == nil || s.embedCh == nil || strings.TrimSpace(memoryID) == "" {
		return
	}
	select {
	case s.embedCh <- strings.TrimSpace(memoryID):
	default:
	}
}
