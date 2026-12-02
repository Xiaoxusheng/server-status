package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVaultUpsertMemoryOptimisticLock(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	_, plainTok, err := st.CreateToken(VaultTokenInput{
		Name:   "cas-agent",
		Scopes: []string{"memory:read", "memory:write"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	// 1. 首次创建
	created, op, err := st.UpsertMemoryByAgentWithCAS(VaultMemory{
		Slug:     "cas-doc",
		Title:    "乐观锁测试记忆",
		Category: "project",
		Content:  "初始版本正文",
	}, false, "", "agent-a", "init")
	if err != nil || op != "create" {
		t.Fatalf("initial create failed: op=%s err=%v", op, err)
	}

	// 2. 携带匹配的 expected_updated_at 追加成功
	time.Sleep(1100 * time.Millisecond) // 确保 RFC3339 秒级时间戳前进
	updated, op, err := st.UpsertMemoryByAgentWithCAS(VaultMemory{
		Slug:    "cas-doc",
		Content: "agent-a 追加段落",
	}, true, created.UpdatedAt, "agent-a", "append-1")
	if err != nil || op != "append" {
		t.Fatalf("matching CAS append failed: op=%s err=%v", op, err)
	}
	if updated.UpdatedAt == created.UpdatedAt {
		t.Fatalf("expected updated_at to advance: old=%s new=%s", created.UpdatedAt, updated.UpdatedAt)
	}

	// 3. 另一 Agent 携带过期的 expected_updated_at 被拒绝且返回当前最新版本
	cur, _, err := st.UpsertMemoryByAgentWithCAS(VaultMemory{
		Slug:    "cas-doc",
		Content: "agent-b 过期覆盖尝试",
	}, false, created.UpdatedAt, "agent-b", "stale-write")
	if !errors.Is(err, vaultErrVersionConflict) {
		t.Fatalf("expected vaultErrVersionConflict, got: %v", err)
	}
	if cur == nil || cur.UpdatedAt != updated.UpdatedAt {
		t.Fatalf("expected returned current memory updated_at=%s, got %+v", updated.UpdatedAt, cur)
	}

	// 4. 不存在的 slug 却携带 expected_updated_at 时同样应拒绝
	if _, _, err := st.UpsertMemoryByAgentWithCAS(VaultMemory{
		Slug:    "cas-nonexistent",
		Content: "ghost write",
	}, false, created.UpdatedAt, "agent-b", "ghost"); !errors.Is(err, vaultErrVersionConflict) {
		t.Fatalf("expected conflict for missing slug with expected_updated_at, got: %v", err)
	}

	// 5. MCP 端到端调用：传入过期 expected_updated_at 应返回结构化 version_conflict
	mcpBody, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name": "upsert_memory",
			"arguments": map[string]interface{}{
				"slug":                "cas-doc",
				"content":             "并发覆盖尝试",
				"expected_updated_at": created.UpdatedAt,
				"reason":              "test cas",
			},
		},
	})
	txt := mcpCallText(t, mux, plainTok, string(mcpBody))
	if !strings.Contains(txt, "version_conflict") || !strings.Contains(txt, updated.UpdatedAt) {
		t.Fatalf("expected structured version_conflict with current_updated_at=%s, got: %s", updated.UpdatedAt, txt)
	}
}

func TestVaultKnowledgeGraph(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	// 创建枢纽记忆（包含有效互链与 1 处死链）
	if _, err := st.CreateMemory(VaultMemory{
		Slug:     "project-demo-app",
		Title:    "Demo 应用架构",
		Category: "project",
		Tags:     []string{"demo-app", "edge-node"},
		Content:  "部署在 edge-node 上，参考 [[demo-runbook]] 与不存在的 [[ghost-missing-doc]]。",
	}); err != nil {
		t.Fatalf("CreateMemory hub failed: %v", err)
	}
	if _, err := st.CreateMemory(VaultMemory{
		Slug:     "demo-runbook",
		Title:    "Demo 运维手册",
		Category: "command",
		Content:  "回链到 [[project-demo-app]]。",
	}); err != nil {
		t.Fatalf("CreateMemory leaf failed: %v", err)
	}
	if _, err := st.CreateMemory(VaultMemory{
		Slug:         "demo-legacy",
		Title:        "旧版方案",
		Category:     "project",
		Status:       "superseded",
		SupersededBy: "project-demo-app",
		Content:      "已被新版替代。",
	}); err != nil {
		t.Fatalf("CreateMemory legacy failed: %v", err)
	}
	if _, err := st.CreateMemory(VaultMemory{
		Slug:     "lonely-note",
		Title:    "孤岛笔记",
		Category: "note",
		Content:  "正文中顺手提了一句 198.51.100.10 但不属于任何服务器档案，不应误连成星状噪声。",
	}); err != nil {
		t.Fatalf("CreateMemory orphan failed: %v", err)
	}
	if _, err := st.CreateMemory(VaultMemory{
		Slug:     "demo-app-daily-2026-10-12",
		Title:    "Demo 每日日志",
		Category: "note",
		Tags:     []string{"demo-app"},
		Content:  "今日排障日志，应归属到 project-demo-app 而非直接拉线到服务器。",
	}); err != nil {
		t.Fatalf("CreateMemory child failed: %v", err)
	}

	if _, err := st.CreateServer(VaultServer{
		Alias:    "edge-node",
		Name:     "边缘节点",
		Host:     "198.51.100.10",
		Port:     22,
		SSHUser:  "root",
		Region:   "测试区",
		Services: []VaultServerService{{Name: "demo-app", Port: "8080"}},
	}); err != nil {
		t.Fatalf("CreateServer failed: %v", err)
	}
	if _, _, err := st.UpsertHandoff(VaultHandoff{
		Project: "demo-app",
		Title:   "Demo v2 升级",
		Status:  "in_progress",
		Branch:  "master",
		Summary: "部署到 edge-node",
	}); err != nil {
		t.Fatalf("UpsertHandoff failed: %v", err)
	}

	g, err := st.BuildKnowledgeGraph(false)
	if err != nil {
		t.Fatalf("BuildKnowledgeGraph failed: %v", err)
	}
	if g.Stats.MemoryCount != 5 || g.Stats.ServerCount != 1 || g.Stats.HandoffCount != 1 || g.Stats.BrokenCount != 1 {
		t.Fatalf("unexpected graph node stats: %+v", g.Stats)
	}
	if g.Stats.WikilinkCount != 2 || g.Stats.BrokenLinkCount != 1 || g.Stats.SupersededCount != 1 {
		t.Fatalf("unexpected graph edge stats: %+v", g.Stats)
	}
	if g.Stats.ProjectLinkCount < 3 {
		t.Fatalf("expected project_server/project_handoff/hierarchy edges >= 3, got %+v", g.Stats)
	}
	// 验证每日日志归属主项目（hierarchy），不会误直接连向服务器造成星状噪声
	foundHierarchy := false
	for _, e := range g.Edges {
		if e.Kind == "hierarchy" && e.Label == "项目子文档" {
			foundHierarchy = true
		}
	}
	if !foundHierarchy {
		t.Fatalf("expected hierarchy edge from demo-app-daily-2026-10-12 to project-demo-app, edges=%+v", g.Edges)
	}
	if g.Stats.OrphanCount != 1 {
		t.Fatalf("expected exactly 1 orphan memory, got %d", g.Stats.OrphanCount)
	}
	foundOrphan := false
	for _, n := range g.Nodes {
		if n.Slug == "lonely-note" && n.IsOrphan {
			foundOrphan = true
		}
	}
	if !foundOrphan {
		t.Fatalf("expected lonely-note marked as orphan")
	}
	if len(g.TopHubs) == 0 {
		t.Fatalf("expected non-empty TopHubs")
	}
}

func TestVaultAutoDistillationFlow(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	// 1. SSRF 校验必须拦截云元数据地址
	if _, err := st.SaveDistillConfig(VaultDistillConfigInput{
		Enabled: true,
		APIBase: "http://169.254.169.254/latest/v1",
		Model:   "mock-model",
	}); !errors.Is(err, vaultErrInvalidArg) {
		t.Fatalf("expected SSRF block on metadata URL, got: %v", err)
	}

	// 2. 写入一条有价值的收件箱线索 + 一条空壳噪声
	inb, err := st.CreateCaptureInboxItem(VaultCaptureInboxItem{
		SourceAgent: "test-agent",
		Project:     "demo-svc",
		Summary:     "排查 demo-svc SQLite 锁表问题：将 MaxOpenConns 固定为 1 并启用 WAL + busy_timeout=5000 后完全恢复。",
	})
	if err != nil {
		t.Fatalf("CreateCaptureInboxItem failed: %v", err)
	}
	if _, err := st.CreateCaptureInboxItem(VaultCaptureInboxItem{
		SourceAgent: "test-agent",
		Project:     "demo-svc",
		Summary:     "session ended: completed",
	}); err != nil {
		t.Fatalf("CreateCaptureInboxItem noise failed: %v", err)
	}

	// 3. 启动本地 Mock OpenAI 兼容服务端，返回 1 条正常提案 + 1 条含私钥的危险提案
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		respObj := map[string]interface{}{
			"choices": []map[string]interface{}{
				{
					"message": map[string]string{
						"content": "```json\n" + `{
  "proposals": [
    {
      "target_slug": "demo-svc-sqlite-lock-fix",
      "operation": "create",
      "title": "Demo 服务 SQLite 锁表排障结论",
      "category": "project",
      "tags": ["sqlite", "demo-svc"],
      "aliases": ["SQLite锁表", "busy_timeout"],
      "summary": "固定 MaxOpenConns=1 并启用 WAL + busy_timeout=5000",
      "content": "## 排障结论\n\n将连接池 MaxOpenConns 固定为 1，并启用 WAL 与 busy_timeout=5000。",
      "rationale": "高频复用的数据库可靠性约定",
      "source_ids": ["` + inb.ID + `"]
    },
    {
      "target_slug": "unsafe-key-leak",
      "operation": "create",
      "title": "私钥泄漏拦截测试",
      "category": "note",
      "content": "-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef\n-----END OPENSSH PRIVATE KEY-----",
      "rationale": "should be blocked"
    }
  ]
}` + "\n```",
					},
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(respObj)
	}))
	defer srv.Close()

	cfg, err := st.SaveDistillConfig(VaultDistillConfigInput{
		Enabled:   true,
		APIBase:   srv.URL + "/v1",
		Model:     "test-chat-model",
		APIKey:    "sk-test-secret-key-1234",
		AutoDaily: true,
		TimeoutMS: 5000,
	})
	if err != nil {
		t.Fatalf("SaveDistillConfig failed: %v", err)
	}
	if !cfg.Enabled || !cfg.HasAPIKey || !cfg.AutoDaily {
		t.Fatalf("unexpected saved distill config: %+v", cfg)
	}

	// 4. 运行蒸馏：仅应保留 1 条合法提案，私钥提案被拦截
	res, err := st.RunDistillation(context.Background(), "inbox", "admin")
	if err != nil {
		t.Fatalf("RunDistillation failed: %v", err)
	}
	if gotAuth != "Bearer sk-test-secret-key-1234" {
		t.Fatalf("expected Authorization Bearer header, got %q", gotAuth)
	}
	if res.InputCount != 1 {
		t.Fatalf("expected noise inbox skipped and InputCount=1, got %d", res.InputCount)
	}
	if res.CreatedCount != 1 || res.SkippedCount != 1 {
		t.Fatalf("expected 1 created and 1 skipped (private key), got: %+v", res)
	}

	// 5. 重复运行应自动去重，不再生成重复 pending 卡片
	res2, err := st.RunDistillation(context.Background(), "inbox", "admin")
	if err != nil {
		t.Fatalf("second RunDistillation failed: %v", err)
	}
	if res2.CreatedCount != 0 {
		t.Fatalf("expected deduplication CreatedCount=0, got %d", res2.CreatedCount)
	}

	// 6. 一键批准入库：正式记忆应落库、带 verified_at，且来源收件箱自动变为 promoted
	prop := res.Proposals[0]
	approvedProp, mem, err := st.ApproveDistillProposal(prop.ID, VaultDistillApproveInput{
		ReviewNote: "实机核实通过",
	}, "admin")
	if err != nil {
		t.Fatalf("ApproveDistillProposal failed: %v", err)
	}
	if approvedProp.Status != "approved" || mem.Slug != "demo-svc-sqlite-lock-fix" || mem.VerifiedAt == "" {
		t.Fatalf("unexpected approve result: prop=%+v mem=%+v", approvedProp, mem)
	}
	inbAfter, err := st.GetCaptureInboxItem(inb.ID)
	if err != nil || inbAfter.Status != "promoted" || inbAfter.PromotedMemoryID != mem.ID {
		t.Fatalf("expected source inbox item promoted, got: %+v err=%v", inbAfter, err)
	}

	// 7. 驳回路径测试
	inb2, _ := st.CreateCaptureInboxItem(VaultCaptureInboxItem{
		SourceAgent: "test-agent",
		Project:     "demo-svc",
		Summary:     "另一条可蒸馏测试记录，验证驳回后不会写入记忆库。",
	})
	_ = inb2
	res3, err := st.RunDistillation(context.Background(), "inbox", "admin")
	if err != nil || len(res3.Proposals) != 1 {
		t.Fatalf("third RunDistillation failed: res=%+v err=%v", res3, err)
	}
	rej, err := st.RejectDistillProposal(res3.Proposals[0].ID, "暂不需要", "admin")
	if err != nil || rej.Status != "rejected" {
		t.Fatalf("RejectDistillProposal failed: %+v err=%v", rej, err)
	}
}

func TestVaultCLIDataDirDiscovery(t *testing.T) {
	tmp := t.TempDir()
	cwdDir := filepath.Join(tmp, "cwd")
	exeDir := filepath.Join(tmp, "exe")
	fallbackDir := filepath.Join(tmp, "fallback")
	for _, d := range []string{cwdDir, exeDir, fallbackDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. 显式 SERVER_STATUS_HOME 优先，即便库尚未创建
	dir, err := resolveVaultCLIDataDir(filepath.Join(tmp, "custom"), cwdDir, exeDir, fallbackDir, false)
	if err != nil || dir != filepath.Join(tmp, "custom") {
		t.Fatalf("expected explicit envHome, got dir=%q err=%v", dir, err)
	}

	// 2. 全部候选目录均无 agent_vault.db 且 allowInit=false 时必须报错（不再静默建空库）
	// 注意：仅当本机不存在 /home/os/agent_vault.db 时可验证纯缺失路径
	if _, statErr := os.Stat(filepath.Join("/home/os", "agent_vault.db")); statErr != nil {
		if _, err := resolveVaultCLIDataDir("", cwdDir, exeDir, fallbackDir, false); err == nil {
			t.Fatalf("expected error when no existing agent_vault.db and allowInit=false")
		}
		// allowInit=true 允许回落到 fallbackDir
		dir, err := resolveVaultCLIDataDir("", cwdDir, exeDir, fallbackDir, true)
		if err != nil || dir != fallbackDir {
			t.Fatalf("expected fallbackDir with allowInit=true, got dir=%q err=%v", dir, err)
		}
	}

	// 3. 在 exeDir 放入 agent_vault.db，应自动发现 exeDir
	if err := os.WriteFile(filepath.Join(exeDir, "agent_vault.db"), []byte("sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, err = resolveVaultCLIDataDir("", cwdDir, exeDir, fallbackDir, false)
	if err != nil || dir != filepath.Clean(exeDir) {
		t.Fatalf("expected exeDir discovery, got dir=%q err=%v", dir, err)
	}

	// 4. 在 cwdDir 也放入 agent_vault.db，cwd 优先级高于 exeDir
	if err := os.WriteFile(filepath.Join(cwdDir, "agent_vault.db"), []byte("sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, err = resolveVaultCLIDataDir("", cwdDir, exeDir, fallbackDir, false)
	if err != nil || dir != filepath.Clean(cwdDir) {
		t.Fatalf("expected cwdDir discovery, got dir=%q err=%v", dir, err)
	}
}

func TestVaultV230WebAPIRBAC(t *testing.T) {
	_, mux := setupVaultTestEnv(t)

	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/vault/graph"},
		{http.MethodGet, "/api/vault/distill/config"},
		{http.MethodPut, "/api/vault/distill/config"},
		{http.MethodGet, "/api/vault/distill/proposals"},
		{http.MethodPost, "/api/vault/distill/run"},
		{http.MethodPost, "/api/vault/distill/proposals/dst_1/approve"},
		{http.MethodPost, "/api/vault/distill/proposals/dst_1/reject"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s expected 401, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}
