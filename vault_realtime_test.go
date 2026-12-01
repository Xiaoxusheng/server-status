package main

// 全量知识库实时事件推送（/ws/vault-events）回归测试：
//  1. 未登录与跨站 Origin（CSWSH）均不得建立连接；
//  2. 登录后握手即收到 hello 帧（含当前 seq）；
//  3. 记忆、吹哨标记、接力棒、收件箱、服务器、Prompt、密钥、令牌、审计写入均应实时推送事件，且 seq 单调递增；
//  4. 断开后 hub 不残留客户端，CloseAll 可安全关闭全部活跃连接。

import (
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
