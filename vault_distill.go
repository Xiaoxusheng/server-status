package main

// vault_distill.go 基于已配置 OpenAI 兼容 LLM 端点的自动蒸馏引擎：
//   - 将待提炼收件箱（Capture Inbox）与近 24 小时 Agent 记忆变更自动提炼为结构化待审卡片；
//   - 管理员在 Web 端查看摘要、分类、理由与正文预览后，一键「批准入库」即可安全创建/追加/更新正式记忆并自动标记来源收件箱为 promoted；
//   - 支持接入每日定时调度（随 vaultDigestScheduler 触发），也可手动按需触发；
//   - 严格沿用 SSRF 防护（validateEmbeddingAPIBase）、禁止重定向、512KB 响应上限、AES-256-GCM 加密 API Key 与私钥写入拦截。

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	vaultMetaDistillEnabled    = "vault_distill_enabled"
	vaultMetaDistillAPIBase    = "vault_distill_api_base"
	vaultMetaDistillModel      = "vault_distill_model"
	vaultMetaDistillAPIKeyEnc  = "vault_distill_api_key_enc"
	vaultMetaDistillAutoDaily  = "vault_distill_auto_daily"
	vaultMetaDistillTimeoutMS  = "vault_distill_timeout_ms"
	vaultMetaDistillLastDate   = "vault_distill_last_date"
	vaultMetaDistillLastAt     = "vault_distill_last_at"
	vaultMetaDistillLastStatus = "vault_distill_last_status"

	vaultDistillDefaultTimeoutMS = 30000
	vaultDistillMaxRespBytes     = 512 * 1024
	vaultDistillMaxProposalsRun  = 8
)

var (
	vaultDistillSlugCleanRe = regexp.MustCompile(`[^a-z0-9._-]+`)
	vaultDistillNoiseRe     = regexp.MustCompile(`(?i)^\s*(?:session\s+ended\s*:\s*completed|completed|ok|done)\s*$`)
)

// VaultDistillConfig LLM 自动蒸馏持久化配置（API Key 仅返回 has_api_key 标记，绝不回传明文）
type VaultDistillConfig struct {
	Enabled          bool   `json:"enabled"`
	APIBase          string `json:"api_base"`
	Model            string `json:"model"`
	HasAPIKey        bool   `json:"has_api_key"`
	AutoDaily        bool   `json:"auto_daily"`
	TimeoutMS        int    `json:"timeout_ms"`
	LastRunDate      string `json:"last_run_date,omitempty"`
	LastRunAt        string `json:"last_run_at,omitempty"`
	LastStatus       string `json:"last_status,omitempty"`
	PendingCount     int    `json:"pending_count"`
	EmbeddingAPIBase string `json:"embedding_api_base,omitempty"` // 便于前端一键复用已配的 LLM 网关地址
}

// VaultDistillConfigInput 更新 LLM 自动蒸馏配置入参
type VaultDistillConfigInput struct {
	Enabled     bool   `json:"enabled"`
	APIBase     string `json:"api_base"`
	Model       string `json:"model"`
	APIKey      string `json:"api_key"`
	ClearAPIKey bool   `json:"clear_api_key"`
	AutoDaily   bool   `json:"auto_daily"`
	TimeoutMS   int    `json:"timeout_ms"`
}

// VaultDistillProposal 自动蒸馏生成的待审记忆卡片
type VaultDistillProposal struct {
	ID         string   `json:"id"`
	SourceType string   `json:"source_type"` // inbox | daily_diff | all
	SourceIDs  []string `json:"source_ids"`
	TargetSlug string   `json:"target_slug"`
	Operation  string   `json:"operation"` // create | append | update
	Title      string   `json:"title"`
	Category   string   `json:"category"`
	Tags       []string `json:"tags"`
	Aliases    []string `json:"aliases"`
	Summary    string   `json:"summary"`
	Content    string   `json:"content"`
	Rationale  string   `json:"rationale"`
	Status     string   `json:"status"` // pending | approved | rejected
	ReviewedBy string   `json:"reviewed_by,omitempty"`
	ReviewNote string   `json:"review_note,omitempty"`
	CreatedAt  string   `json:"created_at"`
	UpdatedAt  string   `json:"updated_at"`
}

// VaultDistillApproveInput 批准待审卡片时的可选微调覆盖项（全部可选，留空沿用卡片原值）
type VaultDistillApproveInput struct {
	TargetSlug string   `json:"target_slug,omitempty"`
	Operation  string   `json:"operation,omitempty"`
	Title      string   `json:"title,omitempty"`
	Category   string   `json:"category,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Aliases    []string `json:"aliases,omitempty"`
	Summary    string   `json:"summary,omitempty"`
	Content    string   `json:"content,omitempty"`
	ReviewNote string   `json:"review_note,omitempty"`
}

// VaultDistillRunResult 一次自动蒸馏执行结果
type VaultDistillRunResult struct {
	Source       string                 `json:"source"`
	InputCount   int                    `json:"input_count"`
	CreatedCount int                    `json:"created_count"`
	SkippedCount int                    `json:"skipped_count"`
	Proposals    []VaultDistillProposal `json:"proposals"`
	Message      string                 `json:"message"`
}

// ==================== 配置读写 ====================

func (s *VaultStore) GetDistillConfig() VaultDistillConfig {
	cfg := VaultDistillConfig{
		TimeoutMS: vaultDistillDefaultTimeoutMS,
	}
	if s == nil || s.db == nil {
		return cfg
	}
	if v, _ := s.GetMeta(vaultMetaDistillEnabled); v == "1" || strings.EqualFold(v, "true") {
		cfg.Enabled = true
	}
	cfg.APIBase, _ = s.GetMeta(vaultMetaDistillAPIBase)
	cfg.Model, _ = s.GetMeta(vaultMetaDistillModel)
	if v, _ := s.GetMeta(vaultMetaDistillAutoDaily); v == "1" || strings.EqualFold(v, "true") {
		cfg.AutoDaily = true
	}
	if v, _ := s.GetMeta(vaultMetaDistillTimeoutMS); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 3000 && n <= 120000 {
			cfg.TimeoutMS = n
		}
	}
	if enc, _ := s.GetMeta(vaultMetaDistillAPIKeyEnc); strings.TrimSpace(enc) != "" {
		cfg.HasAPIKey = true
	} else if strings.TrimSpace(os.Getenv("VAULT_DISTILL_API_KEY")) != "" {
		cfg.HasAPIKey = true
	}
	cfg.LastRunDate, _ = s.GetMeta(vaultMetaDistillLastDate)
	cfg.LastRunAt, _ = s.GetMeta(vaultMetaDistillLastAt)
	cfg.LastStatus, _ = s.GetMeta(vaultMetaDistillLastStatus)
	cfg.EmbeddingAPIBase, _ = s.GetMeta(vaultMetaEmbedAPIBase)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_distill_proposals WHERE status = 'pending'`).Scan(&cfg.PendingCount)
	return cfg
}

func (s *VaultStore) getDistillAPIKey() string {
	if s != nil && s.db != nil {
		if encB64, _ := s.GetMeta(vaultMetaDistillAPIKeyEnc); strings.TrimSpace(encB64) != "" {
			if blob, err := base64.StdEncoding.DecodeString(encB64); err == nil {
				if plain, derr := vaultDecryptSecret("vault_distill_api_key", blob); derr == nil && strings.TrimSpace(plain) != "" {
					return strings.TrimSpace(plain)
				}
			}
		}
	}
	if env := strings.TrimSpace(os.Getenv("VAULT_DISTILL_API_KEY")); env != "" {
		return env
	}
	// 若用户未单独设置蒸馏 Key 但复用了同一网关地址，不自动跨用环境变量，避免静默串权
	return ""
}

func (s *VaultStore) SaveDistillConfig(in VaultDistillConfigInput) (VaultDistillConfig, error) {
	base, err := validateEmbeddingAPIBase(in.APIBase)
	if err != nil {
		return VaultDistillConfig{}, err
	}
	model := strings.TrimSpace(in.Model)
	if in.Enabled && (base == "" || model == "") {
		return VaultDistillConfig{}, fmt.Errorf("%w: 启用自动蒸馏时必须填写 api_base 与 model", vaultErrInvalidArg)
	}
	timeoutMS := in.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = vaultDistillDefaultTimeoutMS
	}
	if timeoutMS < 3000 {
		timeoutMS = 3000
	} else if timeoutMS > 120000 {
		timeoutMS = 120000
	}

	enVal := "0"
	if in.Enabled {
		enVal = "1"
	}
	autoVal := "0"
	if in.AutoDaily {
		autoVal = "1"
	}
	_ = s.SetMeta(vaultMetaDistillEnabled, enVal)
	_ = s.SetMeta(vaultMetaDistillAPIBase, base)
	_ = s.SetMeta(vaultMetaDistillModel, model)
	_ = s.SetMeta(vaultMetaDistillAutoDaily, autoVal)
	_ = s.SetMeta(vaultMetaDistillTimeoutMS, strconv.Itoa(timeoutMS))

	if in.ClearAPIKey {
		_ = s.SetMeta(vaultMetaDistillAPIKeyEnc, "")
	} else if k := strings.TrimSpace(in.APIKey); k != "" {
		enc, eerr := vaultEncryptSecret("vault_distill_api_key", k)
		if eerr != nil {
			return VaultDistillConfig{}, fmt.Errorf("加密自动蒸馏 API Key 失败: %w", eerr)
		}
		_ = s.SetMeta(vaultMetaDistillAPIKeyEnc, base64.StdEncoding.EncodeToString(enc))
	}

	vaultEventsHub.publishChange("distill", "config_update", "", model, "web_user", "")
	return s.GetDistillConfig(), nil
}

// ==================== 待审卡片存储 CRUD ====================

func scanVaultDistillProposal(scan func(dest ...interface{}) error) (*VaultDistillProposal, error) {
	var p VaultDistillProposal
	var srcJSON, tagsJSON, aliasesJSON string
	if err := scan(
		&p.ID, &p.SourceType, &srcJSON, &p.TargetSlug, &p.Operation,
		&p.Title, &p.Category, &tagsJSON, &aliasesJSON,
		&p.Summary, &p.Content, &p.Rationale,
		&p.Status, &p.ReviewedBy, &p.ReviewNote, &p.CreatedAt, &p.UpdatedAt,
	); err != nil {
		return nil, err
	}
	p.SourceIDs = vaultUnmarshalStringSlice(srcJSON)
	p.Tags = vaultUnmarshalStringSlice(tagsJSON)
	p.Aliases = vaultUnmarshalStringSlice(aliasesJSON)
	return &p, nil
}

func (s *VaultStore) ListDistillProposals(status string, limit int) ([]VaultDistillProposal, error) {
	if s == nil || s.db == nil {
		return []VaultDistillProposal{}, nil
	}
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}
	sqlStr := `
		SELECT id, source_type, source_ids_json, target_slug, operation,
		       title, category, tags_json, aliases_json,
		       summary, content, rationale, status, reviewed_by, review_note, created_at, updated_at
		FROM vault_distill_proposals WHERE 1=1`
	var args []interface{}
	if st := strings.ToLower(strings.TrimSpace(status)); st != "" && st != "all" {
		sqlStr += ` AND status = ?`
		args = append(args, st)
	}
	sqlStr += ` ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]VaultDistillProposal, 0, limit)
	for rows.Next() {
		item, serr := scanVaultDistillProposal(rows.Scan)
		if serr != nil {
			return nil, serr
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

func (s *VaultStore) GetDistillProposal(id string) (*VaultDistillProposal, error) {
	row := s.db.QueryRow(`
		SELECT id, source_type, source_ids_json, target_slug, operation,
		       title, category, tags_json, aliases_json,
		       summary, content, rationale, status, reviewed_by, review_note, created_at, updated_at
		FROM vault_distill_proposals WHERE id = ? LIMIT 1`, strings.TrimSpace(id))
	item, err := scanVaultDistillProposal(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, vaultErrNotFound
	}
	return item, err
}

// ==================== LLM 调用与结构化解析 ====================

type distillLLMRawItem struct {
	TargetSlug string   `json:"target_slug"`
	Operation  string   `json:"operation"`
	Title      string   `json:"title"`
	Category   string   `json:"category"`
	Tags       []string `json:"tags"`
	Aliases    []string `json:"aliases"`
	Summary    string   `json:"summary"`
	Content    string   `json:"content"`
	Rationale  string   `json:"rationale"`
	SourceIDs  []string `json:"source_ids"`
}

func vaultNormalizeDistillSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, " ", "-")
	s = strings.ReplaceAll(s, "/", "-")
	s = vaultDistillSlugCleanRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-._")
	if len(s) > 72 {
		s = strings.TrimRight(s[:72], "-._")
	}
	if s == "" || !vaultIdentifierRe.MatchString(s) {
		return "distill-" + time.Now().UTC().Format("20060102-150405")
	}
	return s
}

func extractJSONFromLLMContent(raw string) string {
	txt := strings.TrimSpace(raw)
	if idx := strings.Index(txt, "```"); idx >= 0 {
		rest := txt[idx+3:]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		if end := strings.Index(rest, "```"); end >= 0 {
			txt = strings.TrimSpace(rest[:end])
		}
	}
	// 兜底提取最外层 JSON 对象或数组
	objStart := strings.IndexByte(txt, '{')
	arrStart := strings.IndexByte(txt, '[')
	if objStart >= 0 && (arrStart < 0 || objStart < arrStart) {
		if objEnd := strings.LastIndexByte(txt, '}'); objEnd > objStart {
			return txt[objStart : objEnd+1]
		}
	} else if arrStart >= 0 {
		if arrEnd := strings.LastIndexByte(txt, ']'); arrEnd > arrStart {
			return txt[arrStart : arrEnd+1]
		}
	}
	return txt
}

func parseDistillLLMItems(rawContent string) ([]distillLLMRawItem, error) {
	cleaned := extractJSONFromLLMContent(rawContent)
	if cleaned == "" {
		return nil, errors.New("LLM 未返回有效内容")
	}
	var wrapper struct {
		Proposals []distillLLMRawItem `json:"proposals"`
	}
	if err := json.Unmarshal([]byte(cleaned), &wrapper); err == nil && wrapper.Proposals != nil {
		return wrapper.Proposals, nil
	}
	var list []distillLLMRawItem
	if err := json.Unmarshal([]byte(cleaned), &list); err == nil {
		return list, nil
	}
	return nil, errors.New("无法解析 LLM 返回的 JSON 提案结构")
}

func (s *VaultStore) callDistillLLM(ctx context.Context, cfg VaultDistillConfig, systemPrompt, userPrompt string) (string, error) {
	return s.callDistillLLMWithImages(ctx, cfg, systemPrompt, userPrompt, nil)
}

func (s *VaultStore) callDistillLLMWithImages(ctx context.Context, cfg VaultDistillConfig, systemPrompt, userPrompt string, imageDataURLs []string) (string, error) {
	base, err := validateEmbeddingAPIBase(cfg.APIBase)
	if err != nil || base == "" {
		return "", fmt.Errorf("%w: 自动蒸馏 api_base 未配置或无效", vaultErrInvalidArg)
	}
	endpoint := base + "/chat/completions"
	if strings.HasSuffix(base, "/chat/completions") {
		endpoint = base
	}

	var userContent interface{} = userPrompt
	if len(imageDataURLs) > 0 {
		parts := make([]map[string]interface{}, 0, len(imageDataURLs)+1)
		parts = append(parts, map[string]interface{}{
			"type": "text",
			"text": userPrompt,
		})
		for _, du := range imageDataURLs {
			du = strings.TrimSpace(du)
			if du == "" {
				continue
			}
			parts = append(parts, map[string]interface{}{
				"type": "image_url",
				"image_url": map[string]string{
					"url": du,
				},
			})
		}
		userContent = parts
	}

	reqBody := map[string]interface{}{
		"model":       cfg.Model,
		"temperature": 0.2,
		"messages": []map[string]interface{}{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userContent},
		},
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}

	timeout := time.Duration(cfg.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = vaultDistillDefaultTimeoutMS * time.Millisecond
	}
	// 多模态截图识别耗时略长，保底放宽到 45 秒避免刚解读一半超时
	if len(imageDataURLs) > 0 && timeout < 45*time.Second {
		timeout = 45 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if key := s.getDistillAPIKey(); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}

	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("禁止跨跳转重定向")
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("请求 LLM 蒸馏端点失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, vaultDistillMaxRespBytes))
	if err != nil {
		return "", fmt.Errorf("读取 LLM 响应失败: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("LLM 端点返回 HTTP %d: %s", resp.StatusCode, vaultTruncateRunes(string(body), 240))
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("解析 LLM 响应 JSON 失败: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return "", errors.New("LLM 响应中无 choices 输出")
	}
	return parsed.Choices[0].Message.Content, nil
}

// RunDistillation 触发一次自动蒸馏：source 支持 inbox / daily_diff / all。
// 仅产出待审卡片落入 vault_distill_proposals，绝不跳过管理员直接修改正式记忆。
func (s *VaultStore) RunDistillation(ctx context.Context, source, actorName string) (*VaultDistillRunResult, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("vault store 未初始化")
	}
	source = strings.ToLower(strings.TrimSpace(source))
	if source == "" {
		source = "all"
	}
	if source != "inbox" && source != "daily_diff" && source != "all" {
		return nil, fmt.Errorf("%w: source 仅支持 inbox / daily_diff / all", vaultErrInvalidArg)
	}

	cfg := s.GetDistillConfig()
	if !cfg.Enabled || strings.TrimSpace(cfg.APIBase) == "" || strings.TrimSpace(cfg.Model) == "" {
		return nil, fmt.Errorf("%w: 请先在「蒸馏配置」中启用并填写 OpenAI 兼容 LLM 端点与模型名", vaultErrInvalidArg)
	}

	// 1. 收集输入素材（先查完所有表再调 LLM，不长时间持锁）
	var inputBlocks []string
	validSourceIDs := make(map[string]bool)
	inputCount := 0

	if source == "inbox" || source == "all" {
		items, err := s.ListCaptureInbox("pending", "", 20)
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			sum := strings.TrimSpace(it.Summary)
			if sum == "" || vaultDistillNoiseRe.MatchString(sum) {
				continue
			}
			inputCount++
			validSourceIDs[it.ID] = true
			inputBlocks = append(inputBlocks, fmt.Sprintf(
				"[收件箱 %s] 项目=%s 来源=%s 时间=%s\n内容：%s",
				it.ID, it.Project, it.SourceAgent, it.CreatedAt, vaultTruncateRunes(sum, 1200),
			))
		}
	}

	if source == "daily_diff" || source == "all" {
		digest, err := s.BuildAgentMemoryDigest(24)
		if err == nil && digest != nil {
			for _, ch := range digest.Changes {
				inputCount++
				srcKey := "mem:" + ch.Slug
				validSourceIDs[srcKey] = true
				var diffPreview []string
				for i, dl := range ch.DiffPreview {
					if i >= 12 {
						break
					}
					diffPreview = append(diffPreview, dl.Type+": "+dl.Text)
				}
				inputBlocks = append(inputBlocks, fmt.Sprintf(
					"[近24h变更 %s] 标题=%s 操作=%s 改动=+%d/-%d 备注=%s\n片段：\n%s",
					srcKey, ch.Title, ch.Operation, ch.AddedLines, ch.RemovedLines,
					strings.Join(ch.ChangeNotes, "; "), strings.Join(diffPreview, "\n"),
				))
			}
		}
	}

	now := vaultNowUTC()
	if inputCount == 0 {
		msg := "暂无可蒸馏的有效收件箱条目或近 24 小时变更"
		_ = s.SetMeta(vaultMetaDistillLastAt, now)
		_ = s.SetMeta(vaultMetaDistillLastStatus, msg)
		return &VaultDistillRunResult{
			Source:    source,
			Proposals: []VaultDistillProposal{},
			Message:   msg,
		}, nil
	}

	// 附带现有活跃记忆索引（最多 40 条 slug + title），引导 LLM 优先 append/update 已有条目避免造重复记忆
	existingIndex := make([]string, 0, 40)
	existingMap := make(map[string]*VaultMemory)
	if mems, merr := s.ListMemoriesByOptions(VaultMemoryListOpts{Status: "active", Limit: 120}); merr == nil {
		for i := range mems {
			m := mems[i]
			existingMap[strings.ToLower(m.Slug)] = &m
			if len(existingIndex) < 40 {
				existingIndex = append(existingIndex, fmt.Sprintf("- %s (%s): %s", m.Slug, m.Category, vaultTruncateRunes(m.Title, 40)))
			}
		}
	}

	sysPrompt := `你是严谨的工程知识库蒸馏助手。请将输入的工作日志、收件箱线索或近期变更，提炼为高信噪比、可跨 Agent 复用的结构化记忆提案。
要求：
1. 丢弃无信息量的噪声（如单纯完成通知、临时调试废话）。如果全部为噪声，返回 {"proposals": []}。
2. 严禁包含任何明文密码、API Key、Token 或私钥。
3. 优先对照「已有记忆索引」：若属于已有项目/服务器/规范的增量经验，operation 用 "append" 并复用对应 target_slug；全新独立主题用 "create" 并给规范英文小写短横线 slug；正文涉及相关已有条目时请自然插入 [[slug]] 双向链接。
4. 为每条提案补齐 2-4 个中英文检索别名（aliases），提升后续跨 Agent 检索命中率。
5. 仅输出严格 JSON，格式如下：
{"proposals":[{"target_slug":"project-xxx","operation":"create|append|update","title":"简洁中文标题","category":"project|server|network|command|preference|note","tags":["标签1"],"aliases":["中文别名","english-alias"],"summary":"一句话检索摘要","content":"精炼 Markdown 正文（含背景、结论、可执行命令或规避方案，相关条目用 [[slug]] 互链）","rationale":"为什么值得入库的一句话理由","source_ids":["inb_xxx"]}]}`

	userPrompt := fmt.Sprintf("【已有活跃记忆索引】\n%s\n\n【待蒸馏原始素材（共 %d 条）】\n%s",
		strings.Join(existingIndex, "\n"), inputCount, strings.Join(inputBlocks, "\n\n---\n\n"))

	llmRaw, err := s.callDistillLLM(ctx, cfg, sysPrompt, userPrompt)
	if err != nil {
		_ = s.SetMeta(vaultMetaDistillLastAt, now)
		_ = s.SetMeta(vaultMetaDistillLastStatus, "失败: "+vaultTruncateRunes(err.Error(), 180))
		return nil, err
	}

	rawItems, err := parseDistillLLMItems(llmRaw)
	if err != nil {
		_ = s.SetMeta(vaultMetaDistillLastAt, now)
		_ = s.SetMeta(vaultMetaDistillLastStatus, "解析失败: "+err.Error())
		return nil, err
	}

	// 读取现有 pending 提案用于去重
	existingPending, _ := s.ListDistillProposals("pending", 100)
	pendingDup := make(map[string]bool, len(existingPending))
	for _, ep := range existingPending {
		pendingDup[strings.ToLower(ep.TargetSlug)+"|"+strings.ToLower(strings.TrimSpace(ep.Title))] = true
	}

	created := make([]VaultDistillProposal, 0, len(rawItems))
	skipped := 0

	s.mu.Lock()
	for _, item := range rawItems {
		if len(created) >= vaultDistillMaxProposalsRun {
			skipped++
			continue
		}
		content := strings.TrimSpace(item.Content)
		title := strings.TrimSpace(item.Title)
		if content == "" || title == "" {
			skipped++
			continue
		}
		// 安全红线：拦截私钥
		if vaultContainsPrivateKey(content) || vaultContainsPrivateKey(item.Summary) || vaultContainsPrivateKey(title) {
			skipped++
			continue
		}
		slug := vaultNormalizeDistillSlug(item.TargetSlug)
		op := strings.ToLower(strings.TrimSpace(item.Operation))
		if op != "create" && op != "append" && op != "update" {
			op = "create"
		}
		if _, exists := existingMap[strings.ToLower(slug)]; exists {
			if op == "create" {
				op = "append"
			}
		} else {
			op = "create"
		}
		cat := strings.ToLower(strings.TrimSpace(item.Category))
		if !vaultValidCategory[cat] {
			cat = "note"
		}
		dupKey := strings.ToLower(slug) + "|" + strings.ToLower(title)
		if pendingDup[dupKey] {
			skipped++
			continue
		}
		pendingDup[dupKey] = true

		// 过滤合法 source_ids
		var srcIDs []string
		for _, sid := range item.SourceIDs {
			sid = strings.TrimSpace(sid)
			if sid != "" && (len(validSourceIDs) == 0 || validSourceIDs[sid]) {
				srcIDs = append(srcIDs, sid)
			}
		}

		prop := VaultDistillProposal{
			ID:         vaultRandomID("dst"),
			SourceType: source,
			SourceIDs:  srcIDs,
			TargetSlug: slug,
			Operation:  op,
			Title:      vaultTruncateRunes(title, 120),
			Category:   cat,
			Tags:       vaultNormalizeTags(item.Tags),
			Aliases:    vaultNormalizeTags(item.Aliases),
			Summary:    vaultTruncateRunes(strings.TrimSpace(item.Summary), 320),
			Content:    content,
			Rationale:  vaultTruncateRunes(strings.TrimSpace(item.Rationale), 400),
			Status:     "pending",
			CreatedAt:  now,
			UpdatedAt:  now,
		}
		_, ierr := s.db.Exec(`
			INSERT INTO vault_distill_proposals (
				id, source_type, source_ids_json, target_slug, operation,
				title, category, tags_json, aliases_json, summary, content, rationale,
				status, reviewed_by, review_note, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '', '', ?, ?)`,
			prop.ID, prop.SourceType, vaultMarshalJSON(prop.SourceIDs, "[]"), prop.TargetSlug, prop.Operation,
			prop.Title, prop.Category, vaultMarshalJSON(prop.Tags, "[]"), vaultMarshalJSON(prop.Aliases, "[]"),
			prop.Summary, prop.Content, prop.Rationale, prop.CreatedAt, prop.UpdatedAt,
		)
		if ierr != nil {
			skipped++
			continue
		}
		created = append(created, prop)
	}
	s.mu.Unlock()

	msg := fmt.Sprintf("分析 %d 条素材，生成 %d 张待审卡片（跳过 %d 条重复或低质项）", inputCount, len(created), skipped)
	_ = s.SetMeta(vaultMetaDistillLastAt, now)
	_ = s.SetMeta(vaultMetaDistillLastStatus, msg)
	if len(created) > 0 {
		vaultEventsHub.publishChange("distill", "run", created[0].ID, fmt.Sprintf("%d proposals", len(created)), "web_user", actorName)
	}
	return &VaultDistillRunResult{
		Source:       source,
		InputCount:   inputCount,
		CreatedCount: len(created),
		SkippedCount: skipped,
		Proposals:    created,
		Message:      msg,
	}, nil
}

// ApproveDistillProposal 管理员一键批准待审卡片：安全写入正式记忆并自动标记关联收件箱为 promoted。
func (s *VaultStore) ApproveDistillProposal(id string, in VaultDistillApproveInput, actorName string) (*VaultDistillProposal, *VaultMemory, error) {
	prop, err := s.GetDistillProposal(id)
	if err != nil {
		return nil, nil, err
	}
	if prop.Status != "pending" {
		return nil, nil, fmt.Errorf("%w: 该提案当前状态为 %s，不可重复批准", vaultErrInvalidArg, prop.Status)
	}

	slug := strings.TrimSpace(in.TargetSlug)
	if slug == "" {
		slug = prop.TargetSlug
	}
	slug, err = vaultValidateIdentifier(slug, "目标 slug")
	if err != nil {
		return nil, nil, err
	}
	op := strings.ToLower(strings.TrimSpace(in.Operation))
	if op == "" {
		op = prop.Operation
	}
	if op != "create" && op != "append" && op != "update" {
		op = "create"
	}
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = prop.Title
	}
	cat := strings.ToLower(strings.TrimSpace(in.Category))
	if cat == "" {
		cat = prop.Category
	}
	if !vaultValidCategory[cat] {
		cat = "note"
	}
	tags := prop.Tags
	if len(in.Tags) > 0 {
		tags = vaultNormalizeTags(in.Tags)
	}
	aliases := prop.Aliases
	if len(in.Aliases) > 0 {
		aliases = vaultNormalizeTags(in.Aliases)
	}
	summary := strings.TrimSpace(in.Summary)
	if summary == "" {
		summary = prop.Summary
	}
	content := strings.TrimSpace(in.Content)
	if content == "" {
		content = prop.Content
	}
	if content == "" {
		return nil, nil, fmt.Errorf("%w: 正文不能为空", vaultErrInvalidArg)
	}
	if vaultContainsPrivateKey(content) || vaultContainsPrivateKey(summary) {
		return nil, nil, fmt.Errorf("%w: 检测到私钥内容，禁止写入共享记忆", vaultErrInvalidArg)
	}

	now := vaultNowUTC()
	var savedMem *VaultMemory
	existing, gerr := s.GetMemoryBySlugOrID(slug)
	if errors.Is(gerr, vaultErrNotFound) {
		created, cerr := s.CreateMemoryWithActor(VaultMemory{
			Slug:       slug,
			Title:      title,
			Category:   cat,
			Tags:       tags,
			Aliases:    aliases,
			Summary:    summary,
			Content:    content,
			VerifiedAt: now,
			Status:     "active",
		}, "web_user", actorName)
		if cerr != nil {
			return nil, nil, cerr
		}
		savedMem = created
	} else if gerr != nil {
		return nil, nil, gerr
	} else {
		if existing.Locked {
			return nil, nil, fmt.Errorf("%w: 目标记忆 %s 已锁定，请先解锁或修改目标 slug", vaultErrLocked, existing.Slug)
		}
		next := *existing
		if title != "" && op != "append" {
			next.Title = title
		}
		if cat != "" && op != "append" {
			next.Category = cat
		}
		if summary != "" && (op != "append" || next.Summary == "") {
			next.Summary = summary
		}
		if len(tags) > 0 {
			next.Tags = vaultNormalizeTags(append(append([]string(nil), existing.Tags...), tags...))
		}
		if len(aliases) > 0 {
			next.Aliases = vaultNormalizeTags(append(append([]string(nil), existing.Aliases...), aliases...))
		}
		if op == "update" {
			next.Content = content
		} else {
			base := strings.TrimRight(existing.Content, "\r\n")
			if base != "" {
				next.Content = base + "\n\n" + content
			} else {
				next.Content = content
			}
		}
		next.VerifiedAt = now
		updated, uerr := s.UpdateMemoryWithActor(existing.ID, next, "web_user", actorName, "distill.approve:"+prop.ID)
		if uerr != nil {
			return nil, nil, uerr
		}
		savedMem = updated
	}

	// 更新提案状态为 approved
	reviewNote := vaultTruncateRunes(strings.TrimSpace(in.ReviewNote), 400)
	s.mu.Lock()
	_, uerr := s.db.Exec(`
		UPDATE vault_distill_proposals
		SET status = 'approved', target_slug = ?, operation = ?, title = ?, category = ?,
		    tags_json = ?, aliases_json = ?, summary = ?, content = ?,
		    reviewed_by = ?, review_note = ?, updated_at = ?
		WHERE id = ?`,
		savedMem.Slug, op, title, cat,
		vaultMarshalJSON(tags, "[]"), vaultMarshalJSON(aliases, "[]"), summary, content,
		vaultTruncateRunes(actorName, 80), reviewNote, now, prop.ID,
	)
	s.mu.Unlock()
	if uerr != nil {
		return nil, savedMem, uerr
	}

	// 自动将关联的收件箱条目流转为 promoted
	for _, sid := range prop.SourceIDs {
		if strings.HasPrefix(sid, "inb_") {
			_, _ = s.ResolveCaptureInboxItem(sid, "promoted", savedMem.ID, actorName, "AI 自动蒸馏批准入库 ("+savedMem.Slug+")")
		}
	}

	updatedProp, _ := s.GetDistillProposal(prop.ID)
	if updatedProp == nil {
		prop.Status = "approved"
		prop.TargetSlug = savedMem.Slug
		prop.ReviewedBy = actorName
		prop.ReviewNote = reviewNote
		prop.UpdatedAt = now
		updatedProp = prop
	}
	vaultEventsHub.publishChange("distill", "approve", prop.ID, savedMem.Slug, "web_user", actorName)
	return updatedProp, savedMem, nil
}

// RejectDistillProposal 驳回待审卡片（不改正式记忆）
func (s *VaultStore) RejectDistillProposal(id, note, actorName string) (*VaultDistillProposal, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, vaultErrInvalidArg
	}
	now := vaultNowUTC()
	s.mu.Lock()
	res, err := s.db.Exec(`
		UPDATE vault_distill_proposals
		SET status = 'rejected', reviewed_by = ?, review_note = ?, updated_at = ?
		WHERE id = ?`,
		vaultTruncateRunes(actorName, 80), vaultTruncateRunes(strings.TrimSpace(note), 400), now, id,
	)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	updated, gerr := s.GetDistillProposal(id)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("distill", "reject", updated.ID, updated.TargetSlug, "web_user", actorName)
	}
	return updated, gerr
}

// RunScheduledDistillationIfDue 每日定时自动蒸馏钩子（由日报调度器复用触发，幂等按日期防重）
func (s *VaultStore) RunScheduledDistillationIfDue(today string) {
	if s == nil || s.db == nil || strings.TrimSpace(today) == "" {
		return
	}
	cfg := s.GetDistillConfig()
	if !cfg.Enabled || !cfg.AutoDaily || cfg.APIBase == "" || cfg.Model == "" {
		return
	}
	if cfg.LastRunDate == today {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	res, err := s.RunDistillation(ctx, "all", "daily-scheduler")
	if err != nil {
		log.Printf("⚠️ 每日自动蒸馏执行失败: %v", err)
		return
	}
	_ = s.SetMeta(vaultMetaDistillLastDate, today)
	log.Printf("✨ 每日自动蒸馏完成: %s", res.Message)
}
