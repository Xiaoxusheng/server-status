package main

// 审计流水实时推送（/ws/vault-audit）回归测试：
//  1. 未登录不得建立连接（鉴权与 /api/vault/audit 一致）；
//  2. 登录后新写入的审计记录应实时到达，字段与列表接口一致；
//  3. 断开后 hub 不残留客户端（避免广播打到已关闭连接）。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestVaultAuditStreamPushAndAuth(t *testing.T) {
	st, mux := setupVaultTestEnv(t)
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	dl := websocket.Dialer{TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig}
	wsURL := "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws/vault-audit"

	// 1. 未登录：握手必须失败
	if _, resp, err := dl.Dial(wsURL, nil); err == nil {
		t.Fatalf("未登录应无法订阅审计流，resp=%v", resp)
	}

	// 2. 登录后订阅，并持续写入直到收到第一帧（handler 的 add 在 Upgrade 之后，
	//    握手返回与登记存在极小窗口，用重试消除偶发假失败）
	hdr := http.Header{}
	hdr.Set("Cookie", "session_id="+newTestSession("admin").SessionID)
	hdr.Set("User-Agent", "Mozilla/5.0 Chrome/120.0")
	hdr.Set("Accept", "*/*")
	hdr.Set("Accept-Language", "zh-CN")
	hdr.Set("Accept-Encoding", "gzip")

	conn, resp, err := dl.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("登录后应能订阅审计流: err=%v resp=%v", err, resp)
	}
	defer conn.Close()

	deadline := time.Now().Add(3 * time.Second)
	var entry VaultAccessLog
	for {
		st.RecordAccessLog("agent_token", "ws-test", "203.0.113.9", "mcp.audit_probe", "memory", "demo-slug", "allow", "unit test", false)
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if err := conn.ReadJSON(&entry); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("3 秒内未收到审计流推送")
		}
	}
	if entry.Action != "mcp.audit_probe" || entry.ActorName != "ws-test" ||
		entry.ActorType != "agent_token" || entry.Decision != "allow" ||
		entry.TargetName != "demo-slug" || entry.ID == "" || entry.CreatedAt == "" {
		t.Fatalf("推送字段与写入不一致: %+v", entry)
	}

	// 3. 关闭后 hub 应清空该连接
	conn.Close()
	time.Sleep(150 * time.Millisecond)
	vaultAuditHub.mu.Lock()
	left := len(vaultAuditHub.clients)
	vaultAuditHub.mu.Unlock()
	if left != 0 {
		t.Fatalf("断连后 hub 仍残留 %d 个客户端", left)
	}
}
