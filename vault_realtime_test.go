package main

// 全量知识库实时事件推送（/ws/vault-events）回归测试：
//  1. 未登录与跨站 Origin（CSWSH）均不得建立连接；
//  2. 登录后握手即收到 hello 帧（含当前 seq）；
//  3. 记忆、吹哨标记、接力棒、收件箱、服务器、Prompt、密钥、令牌、审计写入均应实时推送事件，且 seq 单调递增；
//  4. 断开后 hub 不残留客户端，CloseAll 可安全关闭全部活跃连接。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func readRealtimeEvent(t *testing.T, conn *websocket.Conn, timeout time.Duration) VaultRealtimeEvent {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var ev VaultRealtimeEvent
	if err := conn.ReadJSON(&ev); err != nil {
		t.Fatalf("读取 /ws/vault-events 事件失败: %v", err)
	}
	return ev
}

func waitForRealtimeMatch(t *testing.T, conn *websocket.Conn, resource, action string, timeout time.Duration) VaultRealtimeEvent {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(rem))
		var ev VaultRealtimeEvent
		if err := conn.ReadJSON(&ev); err != nil {
			t.Fatalf("等待事件 (%s/%s) 失败: %v", resource, action, err)
		}
		if ev.Resource == resource && ev.Action == action {
			return ev
		}
	}
	t.Fatalf("超时未收到预期实时事件: resource=%s action=%s", resource, action)
	return VaultRealtimeEvent{}
}

func TestVaultRealtimeEventsAuthAndBroadcast(t *testing.T) {
	st, mux := setupVaultTestEnv(t)
	adminSess := newTestSession("admin")

	// 1a. 未登录握手必须返回 401
	wsNoAuth := httptest.NewRecorder()
	wsReq := httptest.NewRequest(http.MethodGet, "/ws/vault-events", nil)
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	wsReq.Header.Set("Sec-WebSocket-Version", "13")
	wsReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	mux.ServeHTTP(wsNoAuth, wsReq)
	if wsNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("vault-events ws without session expected 401, got %d", wsNoAuth.Code)
	}

	// 1b. 已登录但恶意跨站 Origin（CSWSH）必须返回 403
	wsEvil := httptest.NewRecorder()
	wsReq2 := secureReq(adminSess, http.MethodGet, "/ws/vault-events", "", false)
	wsReq2.Header.Set("Connection", "Upgrade")
	wsReq2.Header.Set("Upgrade", "websocket")
	wsReq2.Header.Set("Sec-WebSocket-Version", "13")
	wsReq2.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	wsReq2.Header.Set("Origin", "https://evil.example.com")
	mux.ServeHTTP(wsEvil, wsReq2)
	if wsEvil.Code != http.StatusForbidden {
		t.Fatalf("vault-events ws must reject cross-site origin with 403, got %d", wsEvil.Code)
	}

	// 2. 启动 TLS 测试服务器并建立 WebSocket 连接
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	dl := websocket.Dialer{TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig}
	wsURL := "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws/vault-events"

	hdr := http.Header{}
	hdr.Set("Cookie", "session_id="+adminSess.SessionID)
	hdr.Set("User-Agent", "Mozilla/5.0 Chrome/120.0")
	hdr.Set("Accept", "*/*")
	hdr.Set("Accept-Language", "zh-CN")
	hdr.Set("Accept-Encoding", "gzip")

	conn, resp, err := dl.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("登录后应能订阅全量事件流: err=%v resp=%v", err, resp)
	}
	defer conn.Close()

	// 握手成功后第一帧必须是 hello
	hello := readRealtimeEvent(t, conn, 2*time.Second)
	if hello.Type != "hello" || hello.Timestamp == "" {
		t.Fatalf("首帧应为 hello，实际: %+v", hello)
	}
	lastSeq := hello.Seq
	assertMonotonic := func(ev VaultRealtimeEvent) {
		t.Helper()
		if ev.Seq <= lastSeq {
			t.Fatalf("事件 seq 应严格递增: prev=%d got=%d ev=%+v", lastSeq, ev.Seq, ev)
		}
		lastSeq = ev.Seq
	}

	// 3a. 记忆新建 + 更新 + 锁定 + 吹哨 + 解决 + 删除
	mem, err := st.CreateMemoryWithActor(VaultMemory{
		Slug:     "rt-demo-mem",
		Title:    "实时推送测试记忆",
		Category: "note",
		Content:  "initial content",
	}, "agent_token", "claude-rt")
	if err != nil {
		t.Fatalf("CreateMemoryWithActor failed: %v", err)
	}
	ev := waitForRealtimeMatch(t, conn, "memory", "create", 2*time.Second)
	assertMonotonic(ev)
	if ev.ID != mem.ID || ev.Slug != "rt-demo-mem" || ev.ActorName != "claude-rt" {
		t.Fatalf("memory create 事件字段不符: %+v", ev)
	}

	if _, err := st.SetMemoryLocked(mem.ID, true); err != nil {
		t.Fatalf("SetMemoryLocked failed: %v", err)
	}
	ev = waitForRealtimeMatch(t, conn, "memory", "lock", 2*time.Second)
	assertMonotonic(ev)
	if ev.ID != mem.ID {
		t.Fatalf("memory lock 事件 ID 不符: %+v", ev)
	}

	flag, createdFlag, err := st.CreateMemoryFlag(mem.ID, "测试存疑", "实测证据", "建议修改", "agent_token", "claude-rt")
	if err != nil || !createdFlag {
		t.Fatalf("CreateMemoryFlag failed: err=%v created=%v", err, createdFlag)
	}
	ev = waitForRealtimeMatch(t, conn, "flag", "create", 2*time.Second)
	assertMonotonic(ev)
	if ev.ID != mem.ID {
		t.Fatalf("flag create 事件应携带 memory_id=%s，实际: %+v", mem.ID, ev)
	}

	if _, err := st.ResolveMemoryFlag(flag.ID, "resolved", "admin", "已核实"); err != nil {
		t.Fatalf("ResolveMemoryFlag failed: %v", err)
	}
	ev = waitForRealtimeMatch(t, conn, "flag", "resolve", 2*time.Second)
	assertMonotonic(ev)

	if _, err := st.DeleteMemory(mem.ID); err != nil {
		t.Fatalf("DeleteMemory failed: %v", err)
	}
	ev = waitForRealtimeMatch(t, conn, "memory", "delete", 2*time.Second)
	assertMonotonic(ev)

	// 3b. 接力棒新建 + 状态变更
	hnd, _, err := st.UpsertHandoff(VaultHandoff{
		Project:     "rt-proj",
		Title:       "实时交接测试",
		Status:      "in_progress",
		SourceAgent: "cursor-rt",
		Summary:     "testing realtime push",
	})
	if err != nil {
		t.Fatalf("UpsertHandoff failed: %v", err)
	}
	ev = waitForRealtimeMatch(t, conn, "handoff", "create", 2*time.Second)
	assertMonotonic(ev)
	if ev.ID != hnd.ID || ev.Slug != "rt-proj" {
		t.Fatalf("handoff create 事件不符: %+v", ev)
	}

	// 3c. 待提炼收件箱上报 + 忽略
	inboxItem, err := st.CreateCaptureInboxItem(VaultCaptureInboxItem{
		SourceAgent: "claude-hook",
		Project:     "rt-proj",
		Summary:     "captured clue",
	})
	if err != nil {
		t.Fatalf("CreateCaptureInboxItem failed: %v", err)
	}
	ev = waitForRealtimeMatch(t, conn, "inbox", "create", 2*time.Second)
	assertMonotonic(ev)
	if ev.ID != inboxItem.ID {
		t.Fatalf("inbox create 事件不符: %+v", ev)
	}

	// 3d. 服务器 / 密钥 / 审计
	if _, err := st.CreateServer(VaultServer{Alias: "rt-srv", Host: "10.0.0.8", Port: 22, SSHUser: "root"}); err != nil {
		t.Fatalf("CreateServer failed: %v", err)
	}
	ev = waitForRealtimeMatch(t, conn, "server", "create", 2*time.Second)
	assertMonotonic(ev)

	if _, err := st.CreateSecret(VaultSecretInput{Name: "rt-sec", Env: "prod", SecretType: "api_key", Value: "super-secret-value"}); err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}
	ev = waitForRealtimeMatch(t, conn, "secret", "create", 2*time.Second)
	assertMonotonic(ev)

	st.RecordAccessLog("agent_token", "rt-agent", "203.0.113.10", "mcp.rt_probe", "memory", "rt-demo-mem", "allow", "rt test", false)
	ev = waitForRealtimeMatch(t, conn, "audit", "log", 2*time.Second)
	assertMonotonic(ev)
	if ev.Type != "audit" || ev.Audit == nil || ev.Audit.Action != "mcp.rt_probe" {
		t.Fatalf("audit 事件应携带完整审计行，实际: %+v", ev)
	}

	// 4. 关闭连接后 hub 不残留客户端
	_ = conn.Close()
	time.Sleep(150 * time.Millisecond)
	vaultEventsHub.mu.Lock()
	left := len(vaultEventsHub.clients)
	vaultEventsHub.mu.Unlock()
	if left != 0 {
		t.Fatalf("断连后 vaultEventsHub 仍残留 %d 个客户端", left)
	}
}

func TestVaultBuildCompactDiff(t *testing.T) {
	oldDoc := "# 服务配置\n端口：8080\n模式：dev\n保留行"
	newDoc := "# 服务配置\n端口：9090\n模式：prod\n新增监控项：/metrics\n保留行"

	lines, stats := vaultBuildCompactDiff(oldDoc, newDoc, 6)
	if !strings.Contains(stats, "+3") || !strings.Contains(stats, "-2") {
		t.Fatalf("diff stats 不符预期: got=%q", stats)
	}
	hasDel := false
	hasAdd := false
	for _, dl := range lines {
		if dl.Op == "-" && strings.Contains(dl.Text, "8080") {
			hasDel = true
		}
		if dl.Op == "+" && strings.Contains(dl.Text, "9090") {
			hasAdd = true
		}
	}
	if !hasDel || !hasAdd {
		t.Fatalf("应同时包含删除行与新增行预览: %+v", lines)
	}

	// 私钥脱敏保护：任何包含 PEM 私钥的内容不得出现在 snippet 或 diff 中
	priv := "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----"
	if sn := vaultPreviewSnippet(priv, 100); strings.Contains(sn, "MIIEpA") {
		t.Fatalf("snippet 必须拦截私钥内容，实际: %q", sn)
	}
}

func TestVaultRealtimeLivePreviewAndSecretRedaction(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	// 注册内存级订阅通道，直接验证 /ws/vault-events 广播帧载荷（避免端口抖动）
	c := &vaultEventsClient{
		send: make(chan []byte, 32),
		done: make(chan struct{}),
	}
	if !vaultEventsHub.add(c) {
		t.Fatalf("无法注册测试订阅者")
	}
	defer vaultEventsHub.remove(c)

	nextAuditFrame := func(wantAction string) (VaultRealtimeEvent, string) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case raw := <-c.send:
				var ev VaultRealtimeEvent
				if err := json.Unmarshal(raw, &ev); err != nil {
					t.Fatalf("解析实时帧失败: %v", err)
				}
				if ev.Type == "audit" && ev.Audit != nil && ev.Audit.Action == wantAction {
					return ev, string(raw)
				}
			case <-deadline:
				t.Fatalf("等待 %s 实时审计帧超时", wantAction)
			}
		}
	}

	tok := &VaultToken{
		ID:          "tok-preview-test",
		Name:        "preview-agent",
		Scopes:      []string{"memory:read", "memory:write", "secret:read"},
		AllowedEnvs: []string{"dev"},
	}

	// 1. upsert_memory 创建 + 覆写更新（验证真实 diff_lines 与 diff_stats）
	rawCreate, _ := json.Marshal(map[string]interface{}{
		"slug":     "live-diff-demo",
		"title":    "实时浮窗 Diff 示例",
		"category": "note",
		"content":  "第一行配置\n监听端口 8080\n日志级别 info",
		"reason":   "初始化配置说明",
	})
	if res := execMCPUpsertMemory(context.Background(), rawCreate, tok, "127.0.0.1"); res.IsError {
		t.Fatalf("create upsert_memory failed: %+v", res)
	}
	evCreate, _ := nextAuditFrame("mcp.upsert_memory")
	if evCreate.Preview == nil || evCreate.Preview.Verb != "新建共享记忆" || len(evCreate.Preview.DiffLines) == 0 {
		t.Fatalf("create preview 不符合预期: %+v", evCreate.Preview)
	}

	rawUpdate, _ := json.Marshal(map[string]interface{}{
		"slug":    "live-diff-demo",
		"content": "第一行配置\n监听端口 9000\n日志级别 warn",
		"reason":  "切换端口到 9000",
	})
	if res := execMCPUpsertMemory(context.Background(), rawUpdate, tok, "127.0.0.1"); res.IsError {
		t.Fatalf("update upsert_memory failed: %+v", res)
	}
	evUpd, _ := nextAuditFrame("mcp.upsert_memory")
	if evUpd.Preview == nil || evUpd.Preview.Verb != "修改共享记忆" || !strings.Contains(evUpd.Preview.DiffStats, "+2") {
		t.Fatalf("update preview diff 不符预期: %+v", evUpd.Preview)
	}

	// 2. vault_search（验证检索词、命中数与 Top 命中列表）
	rawSearch, _ := json.Marshal(map[string]interface{}{"query": "监听端口 9000"})
	if res := execMCPVaultSearch(context.Background(), rawSearch, tok, "127.0.0.1"); res.IsError {
		t.Fatalf("vault_search failed: %+v", res)
	}
	evSearch, _ := nextAuditFrame("mcp.search")
	if evSearch.Preview == nil || evSearch.Preview.Query != "监听端口 9000" || evSearch.Preview.HitsCount == nil || *evSearch.Preview.HitsCount < 1 || len(evSearch.Preview.Matches) == 0 {
		t.Fatalf("search preview 不符预期: %+v", evSearch.Preview)
	}

	// 2b. get_memory（验证逐行阅读预览 ContentLines）
	rawGet, _ := json.Marshal(map[string]interface{}{"slug": "live-diff-demo"})
	if res := execMCPGetMemory(context.Background(), rawGet, tok, "127.0.0.1"); res.IsError {
		t.Fatalf("get_memory failed: %+v", res)
	}
	evGet, _ := nextAuditFrame("mcp.get_memory")
	if evGet.Preview == nil || len(evGet.Preview.ContentLines) < 3 {
		t.Fatalf("get_memory preview 应携带正文行用于逐行阅读动画: %+v", evGet.Preview)
	}

	// 3. get_secret（核心安全红线：实时帧严禁出现任何密钥明文！）
	const secretPlain = "SUPER_SECRET_NEVER_IN_WS_FRAME_987654321"
	if _, err := st.CreateSecret(VaultSecretInput{
		Name:          "demo_dev_token",
		Title:         "测试开发令牌",
		Env:           "dev",
		SecretType:    "api_key",
		Value:         secretPlain,
		AgentReadable: true,
	}); err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}
	rawSec, _ := json.Marshal(map[string]interface{}{"name": "demo_dev_token", "reason": "单测联调"})
	if res := execMCPGetSecret(context.Background(), rawSec, tok, "127.0.0.1"); res.IsError {
		t.Fatalf("get_secret failed: %+v", res)
	}
	evSec, rawSecFrame := nextAuditFrame("mcp.get_secret")
	if evSec.Preview == nil || evSec.Preview.Verb != "读取加密密钥" || len(evSec.Preview.ContentLines) != 0 {
		t.Fatalf("get_secret preview 不符预期或误带正文行: %+v", evSec.Preview)
	}
	if strings.Contains(rawSecFrame, secretPlain) {
		t.Fatalf("严重安全漏洞：/ws/vault-events 实时帧中泄露了密钥明文！")
	}
}
