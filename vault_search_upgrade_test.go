package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mcpCallText(t *testing.T, mux *http.ServeMux, token, body string) string {
	t.Helper()
	rec := mcpCall(t, mux, token, "", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("mcpCall HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err == nil && len(env.Result.Content) > 0 {
		return env.Result.Content[0].Text
	}
	return rec.Body.String()
}

func TestVaultMixedTokenizerAndFiveTypeFallback(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	// 记忆：无空格中文短语 + 标点混排 + 中英混排
	if _, err := st.CreateMemory(VaultMemory{
		Slug:     "server-jp-proxy",
		Title:    "日本东京服务器代理协议（VLESS+REALITY）",
		Category: "server",
		Tags:     []string{"tokyo", "proxy", "vless"},
		Summary:  "东京节点 VLESS REALITY 出站配置",
		Content:  "server-status 部署在东京节点，采用 VLESS+REALITY 协议。",
	}); err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}
	// 服务器资产
	if _, err := st.CreateServer(VaultServer{
		Alias:    "jp-tokyo",
		Name:     "日本东京节点",
		Host:     "203.0.113.10",
		Port:     22,
		SSHUser:  "root",
		Region:   "东京",
		RoleTags: []string{"proxy", "vps"},
		Services: []VaultServerService{{Name: "xray", Port: "443", Note: "VLESS 节点"}},
	}); err != nil {
		t.Fatalf("CreateServer failed: %v", err)
	}
	// 密钥（允许 Agent 读取）
	if _, err := st.CreateSecret(VaultSecretInput{
		Name:          "monitor-admin-pass",
		Title:         "监控后台口令",
		SecretType:    "password",
		Env:           "dev",
		Tags:          []string{"monitor", "dashboard"},
		Description:   "监控看板登录密码",
		Value:         "test-secret-value-12345",
		AgentReadable: true,
	}); err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}
	// 接力棒
	if _, _, err := st.UpsertHandoff(VaultHandoff{
		Project: "home-soft-router",
		Title:   "家里软路由 OpenClash 节点切换",
		Status:  "in_progress",
		Summary: "软路由接入东京新节点",
	}); err != nil {
		t.Fatalf("UpsertHandoff failed: %v", err)
	}
	// Prompt
	if _, err := st.CreatePrompt(VaultPrompt{
		Name:        "go-code-review",
		Title:       "Go 后端代码安全审查清单",
		Category:    "review",
		Description: "用于 Go 服务上线前审查",
		Tags:        []string{"go", "review"},
		Template:    "请审查 {{module}} 的并发与 SQL 安全",
		Enabled:     true,
	}); err != nil {
		t.Fatalf("CreatePrompt failed: %v", err)
	}

	tok := &VaultToken{
		Name:        "agent-test",
		Scopes:      []string{"server:read", "memory:read", "secret:read"},
		AllowedEnvs: []string{"dev"},
	}

	// 1. 无空格中文长串（"东京服务器代理" -> 2-gram 召回 "日本东京服务器代理协议"）
	hits, err := st.Search(tok, "东京服务器代理", "memory", "", 10)
	if err != nil || len(hits) == 0 || hits[0].Key != "server-jp-proxy" {
		t.Fatalf("expected CJK continuous phrase hit server-jp-proxy, got %+v err=%v", hits, err)
	}

	// 2. 中英混排连字符（"server-status部署"）
	hits, err = st.Search(tok, "server-status部署", "memory", "", 10)
	if err != nil || len(hits) == 0 || hits[0].Key != "server-jp-proxy" {
		t.Fatalf("expected mixed CJK+ASCII hit server-jp-proxy, got %+v err=%v", hits, err)
	}

	// 3. 多词搜 server（"东京 vps"）
	hits, err = st.Search(tok, "东京 vps", "server", "", 10)
	if err != nil || len(hits) == 0 || hits[0].Key != "jp-tokyo" {
		t.Fatalf("expected multi-word server hit jp-tokyo, got %+v err=%v", hits, err)
	}

	// 4. 多词 + 同义词搜 secret（"监控 密钥" -> 命中 "monitor-admin-pass" 口令/密码）
	hits, err = st.Search(tok, "监控 密钥", "secret", "", 10)
	if err != nil || len(hits) == 0 || hits[0].Key != "monitor-admin-pass" {
		t.Fatalf("expected multi-word secret hit monitor-admin-pass, got %+v err=%v", hits, err)
	}

	// 5. 同义词搜 handoff（"mihomo" -> 同义词扩展匹配 "软路由" / "OpenClash"）
	hits, err = st.Search(tok, "mihomo", "handoff", "", 10)
	if err != nil || len(hits) == 0 || hits[0].Key != "home-soft-router" {
		t.Fatalf("expected synonym handoff hit home-soft-router, got %+v err=%v", hits, err)
	}

	// 6. 短词多词搜 prompt（"go 审查"）
	hits, err = st.Search(tok, "go 审查", "prompt", "", 10)
	if err != nil || len(hits) == 0 || hits[0].Key != "go-code-review" {
		t.Fatalf("expected short-token prompt hit go-code-review, got %+v err=%v", hits, err)
	}
}

func TestVaultLifecycleRedirectMergeBatchDedupAndAutoGuard(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	m1, err := st.CreateMemory(VaultMemory{
		Slug:     "server-old-box",
		Title:    "旧机器记录",
		Category: "server",
		Tags:     []string{"vps", "legacy"},
		Summary:  "旧机器规格记录",
		Content:  "旧机器 IP 与规格明细",
	})
	if err != nil {
		t.Fatalf("create m1 failed: %v", err)
	}
	m2, err := st.CreateMemory(VaultMemory{
		Slug:     "server-new-box",
		Title:    "新机器完整档案",
		Category: "server",
		Tags:     []string{"vps", "tokyo"},
		Summary:  "新机器完整配置",
		Content:  "已接入监控与 [[related-doc]]。",
	})
	if err != nil {
		t.Fatalf("create m2 failed: %v", err)
	}
	if _, err := st.CreateMemory(VaultMemory{
		Slug:     "related-doc",
		Title:    "关联拓扑文档",
		Category: "network",
		Summary:  "一跳关联文档摘要",
		Content:  "被 server-new-box 链接。",
	}); err != nil {
		t.Fatalf("create related-doc failed: %v", err)
	}
	mArch, err := st.CreateMemory(VaultMemory{
		Slug:     "course-done-2025",
		Title:    "已结课作业",
		Category: "project",
		Status:   "archived",
		Summary:  "历史作业",
		Content:  "独特词 archivedunique999",
	})
	if err != nil {
		t.Fatalf("create mArch failed: %v", err)
	}
	// 超长记忆（>12KB）测试 get_memory 自动大纲护栏
	longBody := "# 第一节 架构\n" + strings.Repeat("架构细节内容行。\n", 450) + "\n## 第二节 排障\n" + strings.Repeat("排障记录行。\n", 450)
	if _, err := st.CreateMemory(VaultMemory{
		Slug:     "huge-doc",
		Title:    "超长手册",
		Category: "note",
		Summary:  "超过 12KB 的大文档",
		Content:  longBody,
	}); err != nil {
		t.Fatalf("create huge-doc failed: %v", err)
	}

	// 1. 合并 m1 -> m2：m1 自动变为 superseded + superseded_by=server-new-box
	merged, err := st.MergeMemories(m1.ID, m2.ID, "web_user", "admin")
	if err != nil {
		t.Fatalf("MergeMemories failed: %v", err)
	}
	if merged.Source.Status != "superseded" || merged.Source.SupersededBy != "server-new-box" {
		t.Fatalf("expected source superseded->server-new-box, got %+v", merged.Source)
	}
	if !strings.Contains(merged.Target.Content, "旧机器 IP 与规格明细") {
		t.Fatalf("target content missing merged text")
	}

	// 2. 检索 archived 默认隐藏；include_archived=true 可见；检索 old-box 自动重定向到 new-box 并带一跳 related_slugs
	_, plainTok, err := st.CreateToken(VaultTokenInput{
		Name:   "agent-gov",
		Scopes: []string{"server:read", "memory:read", "memory:write", "secret:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	compact := func(s string) string {
		var buf bytes.Buffer
		if json.Compact(&buf, []byte(s)) == nil {
			return buf.String()
		}
		return s
	}

	resArch := compact(mcpCallText(t, mux, plainTok, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"archivedunique999"}}}`))
	if !strings.Contains(resArch, `"count":0`) || !strings.Contains(resArch, `"suggestions"`) {
		t.Fatalf("archived memory should be hidden and return 0-hit suggestions: %s", resArch)
	}
	resArchInc := compact(mcpCallText(t, mux, plainTok, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"archivedunique999","include_archived":true}}}`))
	if !strings.Contains(resArchInc, mArch.Slug) {
		t.Fatalf("include_archived=true should find archived memory: %s", resArchInc)
	}
	if _, err := st.CreateMemory(VaultMemory{
		Slug:         "legacy-redirect-src",
		Title:        "独立废弃条目",
		Category:     "server",
		Status:       "superseded",
		SupersededBy: "server-new-box",
		Summary:      "已被替代的旧记录",
		Content:      "独有关键词 legacyredirect888",
	}); err != nil {
		t.Fatalf("create legacy-redirect-src failed: %v", err)
	}
	resMerged := compact(mcpCallText(t, mux, plainTok, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"server-old-box","type":"memory"}}}`))
	if !strings.Contains(resMerged, `"key":"server-new-box"`) || !strings.Contains(resMerged, `"related-doc"`) {
		t.Fatalf("expected merged alias search hit server-new-box + related_slugs, got: %s", resMerged)
	}
	resRedir := compact(mcpCallText(t, mux, plainTok, `{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"legacyredirect888","type":"memory"}}}`))
	if !strings.Contains(resRedir, `"key":"server-new-box"`) || !strings.Contains(resRedir, `"redirected_from":"legacy-redirect-src"`) || !strings.Contains(resRedir, `"related-doc"`) {
		t.Fatalf("expected superseded redirect + related_slugs, got: %s", resRedir)
	}

	// 3. get_memory 命中 superseded 自动重定向；no_redirect=true 返回旧条
	resGetRedir := compact(mcpCallText(t, mux, plainTok, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_memory","arguments":{"slug":"server-old-box"}}}`))
	if !strings.Contains(resGetRedir, `"slug":"server-new-box"`) || !strings.Contains(resGetRedir, `"redirected_from":"server-old-box"`) {
		t.Fatalf("get_memory should redirect superseded memory: %s", resGetRedir)
	}
	resGetRaw := compact(mcpCallText(t, mux, plainTok, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_memory","arguments":{"slug":"server-old-box","no_redirect":true}}}`))
	if !strings.Contains(resGetRaw, `"slug":"server-old-box"`) {
		t.Fatalf("get_memory no_redirect=true should return original slug: %s", resGetRaw)
	}

	// 4. get_memory >12KB 自动触发大纲护栏，full=true 返回全文
	resGuard := compact(mcpCallText(t, mux, plainTok, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_memory","arguments":{"slug":"huge-doc"}}}`))
	if !strings.Contains(resGuard, `"truncated_guard":true`) || !strings.Contains(resGuard, `第二节 排障`) {
		t.Fatalf("expected auto guard on >12KB doc, got: %s", resGuard)
	}
	resFull := compact(mcpCallText(t, mux, plainTok, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_memory","arguments":{"slug":"huge-doc","full":true}}}`))
	if strings.Contains(resFull, `"truncated_guard":true`) {
		t.Fatalf("full=true should bypass auto guard")
	}

	// 5. upsert_memory 写入前查重提醒
	resDedup := compact(mcpCallText(t, mux, plainTok, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"upsert_memory","arguments":{"slug":"server-new-box-dup","title":"新机器完整档案","category":"server","tags":["vps","tokyo"],"summary":"新机器完整配置","content":"重复记录"}}}`))
	if !strings.Contains(resDedup, `"similar_existing"`) || !strings.Contains(resDedup, `"server-new-box"`) {
		t.Fatalf("expected similar_existing dedup warning, got: %s", resDedup)
	}

	// 6. 批量治理（verify / lock / add_tag / archive / activate）
	bRes, err := st.BatchUpdateMemories([]string{m2.ID, mArch.ID}, "add_tag", "batch-checked", "web_user", "admin")
	if err != nil || bRes.Updated != 2 {
		t.Fatalf("BatchUpdateMemories add_tag failed: %+v err=%v", bRes, err)
	}
	bLock, err := st.BatchUpdateMemories([]string{m2.ID}, "lock", "", "web_user", "admin")
	if err != nil || bLock.Updated != 1 {
		t.Fatalf("BatchUpdateMemories lock failed: %+v err=%v", bLock, err)
	}
	gotM2, _ := st.GetMemoryBySlugOrID(m2.ID)
	if !gotM2.Locked || !vaultHasTag(gotM2.Tags, "batch-checked") {
		t.Fatalf("expected locked + batch-checked tag on m2, got %+v", gotM2)
	}
}

func TestVaultSQLiteVectorHybridRRF(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	// SSRF 校验：拒绝云元数据地址
	if _, err := st.SaveEmbeddingConfig(VaultEmbeddingConfigInput{
		Enabled: true,
		APIBase: "http://169.254.169.254/latest",
		Model:   "bge-m3",
	}); err == nil {
		t.Fatalf("expected SSRF metadata URL to be rejected")
	}

	// 启动本地 mock OpenAI /embeddings 服务：把语义主题映射到正交单位向量
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model string `json:"model"`
			Input string `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		vec := []float32{0.1, 0.1, 0.98}
		if strings.Contains(req.Input, "UDP 黑洞") || strings.Contains(req.Input, "带宽限速") {
			vec = []float32{0.99, 0.05, 0.02}
		} else if strings.Contains(req.Input, "原子发布") || strings.Contains(req.Input, "线上部署步骤") {
			vec = []float32{0.05, 0.99, 0.02}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": []map[string]interface{}{{"embedding": vec}},
		})
	}))
	defer mockSrv.Close()

	cfg, err := st.SaveEmbeddingConfig(VaultEmbeddingConfigInput{
		Enabled:   true,
		APIBase:   mockSrv.URL + "/v1",
		Model:     "mock-bge-m3",
		APIKey:    "sk-test-secret-do-not-leak",
		TimeoutMS: 3000,
		MinScore:  0.5,
	})
	if err != nil {
		t.Fatalf("SaveEmbeddingConfig failed: %v", err)
	}
	if !cfg.HasAPIKey || !cfg.Enabled {
		t.Fatalf("unexpected embedding config: %+v", cfg)
	}

	if _, err := st.CreateMemory(VaultMemory{
		Slug:     "net-udp-blackhole",
		Title:    "UDP 黑洞判决",
		Category: "network",
		Summary:  "跨海路径全端口丢弃实测",
		Content:  "UDP 黑洞导致速率受限。",
	}); err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}
	if _, err := st.CreateMemory(VaultMemory{
		Slug:     "ops-atomic-release",
		Title:    "Linux 原子发布流程",
		Category: "command",
		Summary:  "静态编译与平滑重启步骤",
		Content:  "先备份二进制再原子发布。",
	}); err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}

	rep, err := st.ReindexAllMemoryEmbeddings(context.Background())
	if err != nil || rep.Indexed != 2 || rep.Failed != 0 || rep.Dim != 3 {
		t.Fatalf("ReindexAllMemoryEmbeddings unexpected: %+v err=%v", rep, err)
	}

	// 纯语义查询（字面完全不重叠："带宽限速" -> 语义命中 "UDP 黑洞判决"）
	hits := st.searchMemoriesHybrid("带宽限速", "", 5)
	if len(hits) == 0 || hits[0].Key != "net-udp-blackhole" || hits[0].MatchMode != "semantic_rrf" {
		t.Fatalf("expected semantic_rrf hit net-udp-blackhole, got %+v", hits)
	}
}

func TestVaultSessionBootstrapAuditDriftAndHookTranscript(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	// 1. 准备项目资产、密钥、互链记忆、收件箱线索，测试升级版 session_bootstrap
	if _, err := st.CreateServer(VaultServer{
		Alias:    "home-box",
		Name:     "家里主服务器",
		Host:     "127.0.0.1",
		Port:     22,
		SSHUser:  "root",
		RoleTags: []string{"home", "vault"},
		Services: []VaultServerService{{Name: "myapp", Port: "19999"}},
	}); err != nil {
		t.Fatalf("CreateServer failed: %v", err)
	}
	if _, err := st.CreateMemory(VaultMemory{
		Slug:     "project-myapp",
		Title:    "MyApp 架构档案",
		Category: "project",
		Summary:  "MyApp 监听 19999 端口，参考 [[shared-db-runbook]] 和 [[nonexistent-link]]",
		Content:  "主服务 myapp 运行在 home-box:19999，关联 [[shared-db-runbook]] 与 [[nonexistent-link]]。",
	}); err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}
	if _, err := st.CreateMemory(VaultMemory{
		Slug:     "shared-db-runbook",
		Title:    "数据库排障手册",
		Category: "note",
		Summary:  "连接池与慢查询定位",
		Content:  "独立运维排障手册，未直接包含项目名，靠 [[slug]] 图谱被一跳发现。",
	}); err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}
	if _, err := st.CreateSecret(VaultSecretInput{
		Name:          "myapp-dev-key",
		Title:         "MyApp 测试 Key",
		SecretType:    "api_key",
		Env:           "dev",
		Tags:          []string{"myapp"},
		Description:   "用于 myapp 集成测试",
		Value:         "super-secret-plain-999",
		AgentReadable: true,
	}); err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}
	if _, err := st.CreateCaptureInboxItem(VaultCaptureInboxItem{
		SourceAgent: "test-agent",
		Project:     "myapp",
		Summary:     "今天修复了 myapp 的超时重试问题",
	}); err != nil {
		t.Fatalf("CreateCaptureInboxItem failed: %v", err)
	}

	_, plainTok, err := st.CreateToken(VaultTokenInput{
		Name:        "boot-agent",
		Scopes:      []string{"server:read", "memory:read", "secret:read"},
		AllowedEnvs: []string{"dev"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	bootRes := mcpCallText(t, mux, plainTok, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"session_bootstrap","arguments":{"project":"myapp","scene":"backend_go"}}}`)
	for _, want := range []string{"project_memories", "related_memories", "shared-db-runbook", "project_servers", "home-box", "project_secrets", "myapp-dev-key", "pending_inbox_count"} {
		if !strings.Contains(bootRes, want) {
			t.Fatalf("session_bootstrap missing %q in response: %s", want, bootRes)
		}
	}
	if strings.Contains(bootRes, "super-secret-plain-999") {
		t.Fatalf("session_bootstrap must NEVER leak plaintext secret!")
	}

	// 2. 静态体检死链检测 + 实机端口漂移自动吹哨
	origScanner := vaultAuditPortScanner
	vaultAuditPortScanner = func() ([]PortInfo, error) {
		return []PortInfo{{Port: 9000, Protocol: "tcp"}}, nil // 19999 未监听 -> 漂移
	}
	defer func() { vaultAuditPortScanner = origScanner }()

	auditRep, err := st.RunMemoryAudit(60)
	if err != nil {
		t.Fatalf("RunMemoryAudit failed: %v", err)
	}
	hasBrokenLink := false
	hasDrift := false
	for _, f := range auditRep.Findings {
		if f.Check == "broken_wikilinks" && f.Slug == "project-myapp" {
			hasBrokenLink = true
		}
		if f.Check == "config_drift" && f.Slug == "home-box" {
			hasDrift = true
		}
	}
	if !hasBrokenLink || !hasDrift {
		t.Fatalf("expected broken_wikilinks & config_drift findings, got %+v", auditRep.Findings)
	}

	driftRep, err := st.ScanLocalPortDrift(true)
	if err != nil || driftRep.AutoFlaggedCount != 1 {
		t.Fatalf("expected 1 auto_drift flag created, got %+v err=%v", driftRep, err)
	}
	// 二次扫描去重：不得重复吹哨
	driftRep2, err := st.ScanLocalPortDrift(true)
	if err != nil || driftRep2.AutoFlaggedCount != 0 {
		t.Fatalf("expected deduped 0 flags on second scan, got %+v err=%v", driftRep2, err)
	}

	// 3. Hook transcript JSONL 提取 & 空噪声过滤
	if !isBoilerplateHookSummary("session ended: completed") {
		t.Fatalf("expected boilerplate summary to be filtered")
	}
	if isBoilerplateHookSummary("完成了 SQLite 混合检索与同义词扩展改造并全量单测通过") {
		t.Fatalf("substantive summary should not be treated as boilerplate")
	}
	tmpPath := filepath.Join(t.TempDir(), "transcript.jsonl")
	jsonl := strings.Join([]string{
		`{"role":"user","content":"帮我修复代理超时问题"}`,
		`{"role":"assistant","content":"已定位为 IPv6 走 WARP 导致延迟高，改为 direct4 后恢复正常。"}`,
	}, "\n")
	if err := os.WriteFile(tmpPath, []byte(jsonl), 0o600); err != nil {
		t.Fatalf("write transcript failed: %v", err)
	}
	extracted := extractVaultTranscriptSummary(tmpPath)
	if !strings.Contains(extracted, "代理超时问题") || !strings.Contains(extracted, "direct4") {
		t.Fatalf("unexpected extracted transcript summary: %q", extracted)
	}
}

func TestVaultInsightsBindAliasAndNewWebAPIs(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	mem, err := st.CreateMemory(VaultMemory{
		Slug:     "guide-caddy",
		Title:    "Caddy 配置手册",
		Category: "network",
		Summary:  "自动 HTTPS 配置",
		Content:  "Caddyfile 配置说明。",
	})
	if err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}

	// 模拟 0 命中搜索 + 紧接换词命中 + 60 秒内 get_memory
	st.RecordAccessLog("agent_token", "agent-a", "127.0.0.1", "mcp.search", "vault", "神秘网关词xyz", "allow", "type=all hits=0", false)
	st.RecordAccessLog("agent_token", "agent-a", "127.0.0.1", "mcp.search", "vault", "Caddy", "allow", "type=all hits=1", false)
	st.RecordAccessLog("agent_token", "agent-a", "127.0.0.1", "mcp.get_memory", "memory", "guide-caddy", "allow", "", false)
	st.RecordAccessLog("agent_token", "unknown", "127.0.0.1", "mcp.auth", "mcp", "", "deny", "invalid_token", false)

	rep1, err := st.GetVaultInsights(30)
	if err != nil {
		t.Fatalf("GetVaultInsights failed: %v", err)
	}
	if rep1.SearchTotal7d != 2 || rep1.EffectiveHitRate < 99.0 || rep1.SearchAdoptionRate < 99.0 {
		t.Fatalf("unexpected insights metrics: 7d=%d eff=%.1f adopt=%.1f", rep1.SearchTotal7d, rep1.EffectiveHitRate, rep1.SearchAdoptionRate)
	}
	if len(rep1.ZeroHitQueries) != 1 || rep1.ZeroHitQueries[0].NowCovered {
		t.Fatalf("expected 1 uncovered zero hit query, got %+v", rep1.ZeroHitQueries)
	}

	// 一键绑定别名后，立即变为 NowCovered=true
	if _, err := st.AppendMemoryAlias(mem.ID, "神秘网关词xyz", "web_user", "admin"); err != nil {
		t.Fatalf("AppendMemoryAlias failed: %v", err)
	}
	rep2, err := st.GetVaultInsights(30)
	if err != nil || len(rep2.ZeroHitQueries) != 1 || !rep2.ZeroHitQueries[0].NowCovered {
		t.Fatalf("expected NowCovered=true after binding alias, got %+v", rep2.ZeroHitQueries)
	}

	// 忽略噪声词后从待处理列表消失，进入 IgnoredZeroHits
	if _, err := st.IgnoreZeroHitQuery("神秘网关词xyz", "已处理"); err != nil {
		t.Fatalf("IgnoreZeroHitQuery failed: %v", err)
	}
	rep3, err := st.GetVaultInsights(30)
	if err != nil || len(rep3.ZeroHitQueries) != 0 || len(rep3.IgnoredZeroHits) != 1 {
		t.Fatalf("expected zero-hit ignored cleanly, got zeros=%+v ignored=%+v", rep3.ZeroHitQueries, rep3.IgnoredZeroHits)
	}

	// 验证新增 Web API 未登录一律 401（RBAC 门禁不漏防）
	for _, ep := range []struct{ method, path string }{
		{"GET", "/api/vault/synonyms"},
		{"POST", "/api/vault/synonyms"},
		{"POST", "/api/vault/memories/batch"},
		{"POST", "/api/vault/memories/merge"},
		{"GET", "/api/vault/embedding/config"},
		{"POST", "/api/vault/drift/scan"},
		{"POST", "/api/vault/inbox/quick"},
		{"GET", "/vault-quick"},
	} {
		req := httptest.NewRequest(ep.method, ep.path, bytes.NewReader([]byte(`{}`)))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusFound {
			t.Fatalf("%s %s without auth expected 401/302, got %d", ep.method, ep.path, rec.Code)
		}
	}
}
