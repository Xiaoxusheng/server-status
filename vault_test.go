package main

// Agent 记忆与密钥库（Vault + MCP）单元测试与安全回归测试。
// 覆盖：AES-256-GCM + AAD 防篡改、脱敏边界、CRUD、Agent Token 生命周期、
// 四重密钥权限闸门、MCP Streamable HTTP 协议与限流、Web RBAC + CSRF 防护。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func setupVaultTestEnv(t *testing.T) (*VaultStore, *http.ServeMux) {
	t.Helper()
	setupSecurityEnv(t)

	// 补充只读角色用户用于 RBAC 测试
	userManager.Lock()
	userManager.UserInfos["viewer"] = &Users{
		Username:    "viewer",
		IsActive:    true,
		Permissions: []string{"vault:view"},
	}
	userManager.Unlock()

	oldStore := vaultStore
	oldAuditFile := auditLogPath()
	oldKey := encryptionKey
	oldLimiter := mcpFailLimiter
	oldFlagLimiter := vaultFlagRateLimiterInst
	oldTokenLimiter := vaultTokenRateLimiterInst

	dir := t.TempDir()
	setAuditLogPath(filepath.Join(dir, "audit.log"))
	encryptionKey = "test-strong-vault-encryption-key-0123456789abcdef"
	mcpFailLimiter = &vaultMCPFailLimiter{records: make(map[string]*vaultMCPFailRecord)}
	// 限流器用例间隔离：滑窗计数是包级全局状态，不重置会跨用例累计误触发 429
	vaultFlagRateLimiterInst = &vaultFlagRateLimiter{events: make(map[string][]time.Time)}
	vaultTokenRateLimiterInst = &vaultFlagRateLimiter{events: make(map[string][]time.Time)}

	st, err := NewVaultStore(filepath.Join(dir, "agent_vault.db"))
	if err != nil {
		t.Fatalf("NewVaultStore failed: %v", err)
	}
	vaultStore = st

	t.Cleanup(func() {
		_ = st.Close()
		vaultStore = oldStore
		setAuditLogPath(oldAuditFile)
		encryptionKey = oldKey
		mcpFailLimiter = oldLimiter
		vaultFlagRateLimiterInst = oldFlagLimiter
		vaultTokenRateLimiterInst = oldTokenLimiter
	})

	mux := http.NewServeMux()
	registerVaultRoutes(mux)
	return st, mux
}

func TestVaultCryptoAADAndMasking(t *testing.T) {
	setupVaultTestEnv(t)

	enc, err := vaultEncryptSecret("sec_aaa", "sk-live-super-secret-value-9988")
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	plain, err := vaultDecryptSecret("sec_aaa", enc)
	if err != nil || plain != "sk-live-super-secret-value-9988" {
		t.Fatalf("decrypt mismatch: plain=%q err=%v", plain, err)
	}
	// 使用不同记录 ID（AAD 不匹配）必须解密失败，防止跨行密文替换
	if _, err := vaultDecryptSecret("sec_bbb", enc); err == nil {
		t.Fatal("expected AAD mismatch to fail decryption")
	}
	// 篡改密文末尾字节必须失败
	tampered := append([]byte(nil), enc...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := vaultDecryptSecret("sec_aaa", tampered); err == nil {
		t.Fatal("expected tampered ciphertext to fail decryption")
	}

	cases := []struct {
		in   string
		want string
	}{
		{"", "****"},
		{"12345678", "****"},
		{"123456789", "12****89"},
		{"sk-1234567890abcd", "sk-****abcd"},
		{"LINE1=a\nLINE2=b\n\nLINE3=c", "[multiline: 3 lines]"},
	}
	for _, tc := range cases {
		if got := vaultMaskSecret(tc.in); got != tc.want {
			t.Errorf("vaultMaskSecret(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestVaultCRUDAndFourGateSecretAuth(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	// 1. 服务器 CRUD
	srv, err := st.CreateServer(VaultServer{
		Alias:    "node-tokyo",
		Name:     "东京节点",
		Host:     "203.0.113.21",
		Port:     48043,
		SSHUser:  "root",
		Region:   "东京",
		RoleTags: []string{"Prod", "Proxy"},
		Services: []VaultServerService{{Name: "nginx", Port: "443", Dir: "/etc/nginx"}},
	})
	if err != nil {
		t.Fatalf("CreateServer failed: %v", err)
	}
	if _, err := st.CreateServer(VaultServer{Alias: "node-tokyo", Name: "dup", Host: "203.0.113.22"}); err == nil {
		t.Fatal("expected duplicate alias conflict")
	}
	gotSrv, err := st.GetServerByAliasOrID("node-tokyo")
	if err != nil || gotSrv.ID != srv.ID || len(gotSrv.Services) != 1 {
		t.Fatalf("GetServerByAliasOrID unexpected: %+v err=%v", gotSrv, err)
	}

	// 2. 记忆 CRUD
	mem, err := st.CreateMemory(VaultMemory{
		Slug:     "deploy-guide",
		Title:    "部署规范",
		Category: "project",
		Tags:     []string{"go", "docker"},
		Summary:  "Docker Compose 部署约定",
		Content:  "使用 docker compose up -d --build",
		Pinned:   true,
	})
	if err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}
	if gotMem, err := st.GetMemoryBySlugOrID(mem.Slug); err != nil || !gotMem.Pinned {
		t.Fatalf("GetMemoryBySlugOrID unexpected: %+v err=%v", gotMem, err)
	}

	// 3. 加密密钥：三条不同权限属性
	secDevOpen, err := st.CreateSecret(VaultSecretInput{
		Name:          "openai_dev",
		Title:         "OpenAI Dev Key",
		SecretType:    "api_key",
		Env:           "dev",
		Tags:          []string{"llm", "dev"},
		Value:         "sk-dev-1234567890wxyz",
		AgentReadable: true,
	})
	if err != nil {
		t.Fatalf("CreateSecret dev open failed: %v", err)
	}
	secDevClosed, err := st.CreateSecret(VaultSecretInput{
		Name:          "db_dev_closed",
		Title:         "DB Dev Password",
		SecretType:    "password",
		Env:           "dev",
		Tags:          []string{"db"},
		Value:         "very-secret-db-pass",
		AgentReadable: false,
	})
	if err != nil {
		t.Fatalf("CreateSecret dev closed failed: %v", err)
	}
	secProdOpen, err := st.CreateSecret(VaultSecretInput{
		Name:          "stripe_prod",
		Title:         "Stripe Prod",
		SecretType:    "api_key",
		Env:           "prod",
		Tags:          []string{"payment"},
		Value:         "sk_live_prod_99999999",
		AgentReadable: true,
	})
	if err != nil {
		t.Fatalf("CreateSecret prod open failed: %v", err)
	}

	// 更新元数据但不传 Value 应保留原密文
	if _, err := st.UpdateSecret(secDevOpen.ID, VaultSecretInput{
		Name:          "openai_dev",
		Title:         "OpenAI Dev Updated",
		SecretType:    "api_key",
		Env:           "dev",
		Tags:          []string{"llm", "dev"},
		AgentReadable: true,
	}); err != nil {
		t.Fatalf("UpdateSecret without value failed: %v", err)
	}
	rev, err := st.RevealSecret("openai_dev", "admin")
	if err != nil || rev.Value != "sk-dev-1234567890wxyz" {
		t.Fatalf("expected original value preserved, got %q err=%v", rev.Value, err)
	}

	// 4. Token 签发与四重闸门校验
	tok, plainTok, err := st.CreateToken(VaultTokenInput{
		Name:        "antigravity-win",
		Scopes:      []string{"server:read", "memory:read", "secret:read"},
		AllowedEnvs: []string{"dev", "test"},
		AllowedTags: []string{"llm"},
	}, "admin")
	if err != nil || !strings.HasPrefix(plainTok, vaultTokenPrefixTag) {
		t.Fatalf("CreateToken failed: tok=%+v err=%v", tok, err)
	}
	authTok, _, err := st.AuthenticateToken(plainTok, "127.0.0.1")
	if err != nil || authTok.ID != tok.ID {
		t.Fatalf("AuthenticateToken failed: %v", err)
	}

	// 命中全部闸门
	if ok, reason := authTok.CheckSecretAccess(secDevOpen); !ok {
		t.Fatalf("expected dev/llm open secret allowed, got deny: %s", reason)
	}
	// agent_readable=false 被拦截
	if ok, reason := authTok.CheckSecretAccess(secDevClosed); ok || reason != "agent_readable_disabled" {
		t.Fatalf("expected agent_readable_disabled, got ok=%v reason=%s", ok, reason)
	}
	// env=prod 不在 allowed_envs
	if ok, reason := authTok.CheckSecretAccess(secProdOpen); ok || reason != "env_not_allowed" {
		t.Fatalf("expected env_not_allowed, got ok=%v reason=%s", ok, reason)
	}
	// tag 不在 allowed_tags
	secDevOtherTag, err := st.CreateSecret(VaultSecretInput{
		Name:          "oss_dev",
		Title:         "OSS Dev",
		Env:           "dev",
		Tags:          []string{"storage"},
		Value:         "oss-secret-value-12345",
		AgentReadable: true,
	})
	if err != nil {
		t.Fatalf("CreateSecret oss_dev failed: %v", err)
	}
	if ok, reason := authTok.CheckSecretAccess(secDevOtherTag); ok || reason != "tag_not_allowed" {
		t.Fatalf("expected tag_not_allowed, got ok=%v reason=%s", ok, reason)
	}

	// 吊销后立刻失效
	if _, err := st.RevokeToken(tok.ID); err != nil {
		t.Fatalf("RevokeToken failed: %v", err)
	}
	if _, reason, err := st.AuthenticateToken(plainTok, "127.0.0.1"); err == nil || reason != "token_revoked" {
		t.Fatalf("expected token_revoked, got err=%v reason=%s", err, reason)
	}

	// 已过期令牌必须被拒
	past := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	_, expPlain, err := st.CreateToken(VaultTokenInput{
		Name:      "expired-agent",
		Scopes:    []string{"memory:read"},
		ExpiresAt: past,
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken expired failed: %v", err)
	}
	if _, reason, err := st.AuthenticateToken(expPlain, "127.0.0.1"); err == nil || reason != "token_expired" {
		t.Fatalf("expected token_expired, got err=%v reason=%s", err, reason)
	}
}

func mcpCall(t *testing.T, mux *http.ServeMux, token, origin, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
	req.RemoteAddr = "203.0.113.10:54321"
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// mcpToolText 提取 tools/call 响应里 content[0].text 的内层文本。
// MCP 工具结果是「JSON-RPC result.content[].text 再包一层 JSON 字符串」，
// 直接对原始 body 断言会因转义（\"deduplicated\": false）而永远匹配不到。
func mcpToolText(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var resp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || len(resp.Result.Content) == 0 {
		return rec.Body.String()
	}
	return resp.Result.Content[0].Text
}

func TestVaultMCPProtocolSecurityAndTools(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	_, _ = st.CreateServer(VaultServer{
		Alias:   "jump-sg",
		Name:    "新加坡跳板机",
		Host:    "198.51.100.15",
		Port:    22,
		SSHUser: "root",
		Region:  "新加坡",
	})
	_, _ = st.CreateMemory(VaultMemory{
		Slug:     "ssh-rules",
		Title:    "SSH 免密规则",
		Category: "server",
		Summary:  "直接 ssh sg-jump",
		Content:  "所有跳板机使用 id_ed25519 免密",
	})
	_, _ = st.CreateSecret(VaultSecretInput{
		Name:          "dev_api_token",
		Title:         "测试 API Token",
		Env:           "dev",
		Tags:          []string{"api"},
		Description:   "联调测试用",
		Value:         "tok_dev_plaintext_secret_98765",
		AgentReadable: true,
	})
	_, _ = st.CreateSecret(VaultSecretInput{
		Name:          "prod_root_pass",
		Title:         "生产密码",
		Env:           "prod",
		Tags:          []string{"root"},
		Value:         "super-dangerous-prod-password",
		AgentReadable: true,
	})
	_, _ = st.CreateSecret(VaultSecretInput{
		Name:          "dev_locked_key",
		Title:         "未开放开发密钥",
		Env:           "dev",
		Tags:          []string{"api"},
		Value:         "locked-dev-secret-value",
		AgentReadable: false,
	})

	_, fullToken, err := st.CreateToken(VaultTokenInput{
		Name:        "codex-win",
		Scopes:      []string{"server:read", "memory:read", "secret:read"},
		AllowedEnvs: []string{"dev"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken full failed: %v", err)
	}
	_, memOnlyToken, err := st.CreateToken(VaultTokenInput{
		Name:   "readonly-agent",
		Scopes: []string{"memory:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken memOnly failed: %v", err)
	}

	// 1. 未认证 -> 401
	if rec := mcpCall(t, mux, "", "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 2. 恶意浏览器 Origin -> 403
	if rec := mcpCall(t, mux, fullToken, "https://evil.example.com", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for evil origin, got %d", rec.Code)
	}

	// 3. GET /mcp -> 405
	getReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	getReq.Header.Set("Authorization", "Bearer "+fullToken)
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /mcp, got %d", getRec.Code)
	}

	// 4. initialize + notifications/initialized + ping
	initRec := mcpCall(t, mux, fullToken, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if initRec.Code != http.StatusOK || !strings.Contains(initRec.Body.String(), `"home-vault"`) {
		t.Fatalf("initialize failed: code=%d body=%s", initRec.Code, initRec.Body.String())
	}
	notifRec := mcpCall(t, mux, fullToken, "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if notifRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for notification, got %d", notifRec.Code)
	}

	// 5. tools/list 按 Scope 动态裁剪：memOnlyToken 看不到 get_secret / list_servers
	listMemRec := mcpCall(t, mux, memOnlyToken, "", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if listMemRec.Code != http.StatusOK {
		t.Fatalf("tools/list failed: %d", listMemRec.Code)
	}
	bodyMemTools := listMemRec.Body.String()
	if strings.Contains(bodyMemTools, `"get_secret"`) || strings.Contains(bodyMemTools, `"list_servers"`) {
		t.Fatalf("memOnlyToken should not see secret/server tools: %s", bodyMemTools)
	}
	if !strings.Contains(bodyMemTools, `"get_memory"`) {
		t.Fatalf("memOnlyToken should see get_memory: %s", bodyMemTools)
	}

	// 6. vault_search 不泄露任何密钥明文，且自动过滤无权/关闭的密钥
	searchRec := mcpCall(t, mux, fullToken, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"dev"}}}`)
	if searchRec.Code != http.StatusOK {
		t.Fatalf("vault_search failed: %d %s", searchRec.Code, searchRec.Body.String())
	}
	searchBody := searchRec.Body.String()
	if strings.Contains(searchBody, "tok_dev_plaintext_secret_98765") || strings.Contains(searchBody, "locked-dev-secret-value") {
		t.Fatalf("vault_search leaked secret plaintext: %s", searchBody)
	}
	if !strings.Contains(searchBody, "dev_api_token") || strings.Contains(searchBody, "dev_locked_key") {
		t.Fatalf("vault_search visibility mismatch: %s", searchBody)
	}

	// 7. get_secret：授权的 dev_api_token 允许解密，prod 与 locked 必须拒绝
	okSecRec := mcpCall(t, mux, fullToken, "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_secret","arguments":{"name":"dev_api_token","reason":"unit test"}}}`)
	if okSecRec.Code != http.StatusOK || !strings.Contains(okSecRec.Body.String(), "tok_dev_plaintext_secret_98765") {
		t.Fatalf("expected authorized get_secret to return plaintext, got: %d %s", okSecRec.Code, okSecRec.Body.String())
	}
	if okSecRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on MCP response")
	}

	denyProdRec := mcpCall(t, mux, fullToken, "", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_secret","arguments":{"name":"prod_root_pass"}}}`)
	if strings.Contains(denyProdRec.Body.String(), "super-dangerous-prod-password") || strings.Contains(denyProdRec.Body.String(), "env_not_allowed") {
		// Oracle 收敛：对外仅统一拒绝信息，具体拒绝原因只进审计（防探测枚举）
		t.Fatalf("prod secret denial must not leak value or reason detail, got: %s", denyProdRec.Body.String())
	}
	if !strings.Contains(denyProdRec.Body.String(), "secret access denied") {
		t.Fatalf("prod secret denial should return unified message, got: %s", denyProdRec.Body.String())
	}

	denyLockedRec := mcpCall(t, mux, fullToken, "", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_secret","arguments":{"name":"dev_locked_key"}}}`)
	if strings.Contains(denyLockedRec.Body.String(), "locked-dev-secret-value") || strings.Contains(denyLockedRec.Body.String(), "agent_readable_disabled") {
		t.Fatalf("locked secret denial must not leak value or reason detail, got: %s", denyLockedRec.Body.String())
	}

	// 8. 审计流水不得包含任何密钥明文
	logs, err := st.ListAccessLogs("", "", "", "", 50)
	if err != nil || len(logs) == 0 {
		t.Fatalf("expected audit logs recorded, err=%v len=%d", err, len(logs))
	}
	rawLogs, _ := json.Marshal(logs)
	if strings.Contains(string(rawLogs), "tok_dev_plaintext_secret_98765") || strings.Contains(string(rawLogs), "super-dangerous-prod-password") {
		t.Fatalf("audit logs leaked plaintext secret!")
	}

	// 9. 防爆破限流：同一 IP 连续失败 10 次触发 429
	for i := 0; i < vaultMCPFailMaxAttempts; i++ {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":99,"method":"ping"}`))
		req.RemoteAddr = "198.51.100.77:1234"
		req.Header.Set("Authorization", "Bearer svt_invalid_token_value_1234567890")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, rec.Code)
		}
	}
	lockedReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":100,"method":"ping"}`))
	lockedReq.RemoteAddr = "198.51.100.77:1234"
	lockedReq.Header.Set("Authorization", "Bearer "+fullToken)
	lockedRec := httptest.NewRecorder()
	mux.ServeHTTP(lockedRec, lockedReq)
	if lockedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after brute-force failures, got %d", lockedRec.Code)
	}
}

func TestVaultWebAPIRBACAndCSRF(t *testing.T) {
	st, mux := setupVaultTestEnv(t)
	sec, err := st.CreateSecret(VaultSecretInput{
		Name:  "web_only_key",
		Title: "Web 专属密钥",
		Env:   "prod",
		Value: "web-plaintext-value-55555",
	})
	if err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}

	// 1. 未登录 -> 401
	unauthReq := httptest.NewRequest(http.MethodGet, "/api/vault/summary", nil)
	unauthReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0")
	unauthReq.Header.Set("Accept", "application/json")
	unauthReq.Header.Set("Accept-Language", "zh-CN")
	unauthReq.Header.Set("Accept-Encoding", "gzip")
	unauthRec := httptest.NewRecorder()
	mux.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth, got %d", unauthRec.Code)
	}

	// 2. 只读权限（vault:view）：可列表（不含明文），不可 reveal（403）
	viewerSess := newTestSession("viewer")
	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, secureReq(viewerSess, http.MethodGet, "/api/vault/secrets", "", false))
	if listRec.Code != http.StatusOK {
		t.Fatalf("viewer list secrets expected 200, got %d", listRec.Code)
	}
	if strings.Contains(listRec.Body.String(), "web-plaintext-value-55555") {
		t.Fatal("list secrets API must never expose plaintext")
	}

	revealDeniedRec := httptest.NewRecorder()
	mux.ServeHTTP(revealDeniedRec, secureReq(viewerSess, http.MethodPost, "/api/vault/secrets/"+sec.ID+"/reveal", "", true))
	if revealDeniedRec.Code != http.StatusForbidden {
		t.Fatalf("viewer reveal expected 403, got %d", revealDeniedRec.Code)
	}

	// 3. admin 无 CSRF 写请求 -> 403
	adminSess := newTestSession("admin")
	noCSRFRec := httptest.NewRecorder()
	mux.ServeHTTP(noCSRFRec, secureReq(adminSess, http.MethodPost, "/api/vault/secrets/"+sec.ID+"/reveal", "", false))
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("admin reveal without CSRF expected 403, got %d", noCSRFRec.Code)
	}

	// 4. admin 带 CSRF 显式 reveal -> 200 + 明文 + no-store
	okRevealRec := httptest.NewRecorder()
	mux.ServeHTTP(okRevealRec, secureReq(adminSess, http.MethodPost, "/api/vault/secrets/"+sec.ID+"/reveal", "", true))
	if okRevealRec.Code != http.StatusOK || !strings.Contains(okRevealRec.Body.String(), "web-plaintext-value-55555") {
		t.Fatalf("admin reveal failed: code=%d body=%s", okRevealRec.Code, okRevealRec.Body.String())
	}
	if okRevealRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on reveal")
	}
}

func TestVaultWebSearchAndTokenPreview(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	_, _ = st.CreateServer(VaultServer{Alias: "home-box", Name: "家庭主节点", Host: "203.0.113.10"})
	_, _ = st.CreateMemory(VaultMemory{Slug: "go-std", Title: "Go 后端规范", Category: "project", Content: "分层架构"})
	_, _ = st.CreateSecret(VaultSecretInput{
		Name: "llm_dev_key", Title: "LLM 开发密钥", Env: "dev", Tags: []string{"llm"},
		Value: "sk-dev-never-in-search-123456", AgentReadable: true,
	})
	_, _ = st.CreateSecret(VaultSecretInput{
		Name: "db_prod_pass", Title: "生产库密码", Env: "prod", Tags: []string{"db"},
		Value: "prod-never-in-preview-987654", AgentReadable: true,
	})
	_, _ = st.CreateSecret(VaultSecretInput{
		Name: "dev_closed_key", Title: "未开放开发密钥", Env: "dev", Tags: []string{"llm"},
		Value: "closed-never-in-preview-555555", AgentReadable: false,
	})
	tok, _, err := st.CreateToken(VaultTokenInput{
		Name:        "agent-dev",
		Scopes:      []string{"server:read", "memory:read", "secret:read"},
		AllowedEnvs: []string{"dev"},
		AllowedTags: []string{"llm"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	viewerSess := newTestSession("viewer")

	// 1. Web 全局搜索：跨类型命中且绝不泄露任何密钥明文
	searchRec := httptest.NewRecorder()
	mux.ServeHTTP(searchRec, secureReq(viewerSess, http.MethodGet, "/api/vault/search?q=dev", "", false))
	if searchRec.Code != http.StatusOK {
		t.Fatalf("web search expected 200, got %d", searchRec.Code)
	}
	body := searchRec.Body.String()
	if !strings.Contains(body, "llm_dev_key") || !strings.Contains(body, "dev_closed_key") {
		t.Fatalf("web search should return matching secret metadata: %s", body)
	}
	if strings.Contains(body, "sk-dev-never-in-search-123456") || strings.Contains(body, "closed-never-in-preview-555555") {
		t.Fatalf("web search leaked secret plaintext!")
	}

	// 2. Token 权限预览：精确命中 llm_dev_key，且将 prod / closed 计入 blocked_by_reason，不含明文
	prevRec := httptest.NewRecorder()
	mux.ServeHTTP(prevRec, secureReq(viewerSess, http.MethodGet, "/api/vault/tokens/"+tok.ID+"/preview", "", false))
	if prevRec.Code != http.StatusOK {
		t.Fatalf("token preview expected 200, got %d %s", prevRec.Code, prevRec.Body.String())
	}
	prevBody := prevRec.Body.String()
	if strings.Contains(prevBody, "sk-dev-never-in-search-123456") || strings.Contains(prevBody, "prod-never-in-preview-987654") {
		t.Fatalf("token preview leaked secret plaintext!")
	}
	var envResp struct {
		Code int               `json:"code"`
		Data VaultTokenPreview `json:"data"`
	}
	if err := json.Unmarshal(prevRec.Body.Bytes(), &envResp); err != nil {
		t.Fatalf("unmarshal preview failed: %v", err)
	}
	if !envResp.Data.Active || len(envResp.Data.AccessibleSecrets) != 1 || envResp.Data.AccessibleSecrets[0].Name != "llm_dev_key" {
		t.Fatalf("unexpected accessible secrets: %+v", envResp.Data.AccessibleSecrets)
	}
	if envResp.Data.BlockedByReason["env_not_allowed"] != 1 || envResp.Data.BlockedByReason["agent_readable_disabled"] != 1 {
		t.Fatalf("unexpected blocked summary: %+v", envResp.Data.BlockedByReason)
	}

	// 3. 审计日志关键词搜索
	st.RecordAccessLog("agent_token", "agent-dev", "203.0.113.5", "mcp.get_secret", "secret", "db_prod_pass", "deny", "env_not_allowed", false)
	auditRec := httptest.NewRecorder()
	mux.ServeHTTP(auditRec, secureReq(viewerSess, http.MethodGet, "/api/vault/audit?q=db_prod_pass", "", false))
	if auditRec.Code != http.StatusOK || !strings.Contains(auditRec.Body.String(), "db_prod_pass") {
		t.Fatalf("audit keyword query failed: code=%d body=%s", auditRec.Code, auditRec.Body.String())
	}
}

func TestVaultMCPMemoryWriteGuardrails(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	// 管理员预先创建一条置顶核心记忆
	_, err := st.CreateMemory(VaultMemory{
		Slug:     "core-guide",
		Title:    "核心规范",
		Category: "project",
		Tags:     []string{"standard"},
		Summary:  "核心原则",
		Content:  "第一条规则",
		Pinned:   true,
	})
	if err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}

	_, roToken, err := st.CreateToken(VaultTokenInput{
		Name:   "ro-agent",
		Scopes: []string{"memory:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken ro failed: %v", err)
	}
	rwTok, rwToken, err := st.CreateToken(VaultTokenInput{
		Name:   "rw-agent",
		Scopes: []string{"memory:read", "memory:write"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken rw failed: %v", err)
	}

	// 1. 只读令牌在 tools/list 中看不到 upsert_memory，且直接调用必须被拒绝
	roList := mcpCall(t, mux, roToken, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if strings.Contains(roList.Body.String(), `"upsert_memory"`) {
		t.Fatalf("read-only token should not see upsert_memory: %s", roList.Body.String())
	}
	roWrite := mcpCall(t, mux, roToken, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"upsert_memory","arguments":{"slug":"unauth-note","content":"hello"}}}`)
	if !strings.Contains(roWrite.Body.String(), `"isError":true`) {
		t.Fatalf("read-only token write must fail: %s", roWrite.Body.String())
	}

	// 2. 授权写入令牌能看到 upsert_memory，并可新建记忆（pinned 强制 false）
	rwList := mcpCall(t, mux, rwToken, "", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	if !strings.Contains(rwList.Body.String(), `"upsert_memory"`) {
		t.Fatalf("rw token should see upsert_memory: %s", rwList.Body.String())
	}
	createRec := mcpCall(t, mux, rwToken, "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"upsert_memory","arguments":{"slug":"agent-finding-1","title":"排障结论","category":"server","tags":["ops"],"summary":"端口冲突","content":"## 结论\n端口 8090 已被占用","reason":"记录新排查结果"}}}`)
	if createRec.Code != http.StatusOK || strings.Contains(createRec.Body.String(), `"isError":true`) {
		t.Fatalf("create memory via MCP failed: %s", createRec.Body.String())
	}
	created, err := st.GetMemoryBySlugOrID("agent-finding-1")
	if err != nil || created.Pinned || created.Title != "排障结论" {
		t.Fatalf("unexpected created memory: %+v err=%v", created, err)
	}

	// 3. append=true 追加到管理员置顶记忆：必须保留原内容、合并标签且不破坏 pinned=true
	appendRec := mcpCall(t, mux, rwToken, "", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"upsert_memory","arguments":{"slug":"core-guide","tags":["extra"],"content":"第二条补充规则","append":true}}}`)
	if appendRec.Code != http.StatusOK || strings.Contains(appendRec.Body.String(), `"isError":true`) {
		t.Fatalf("append memory failed: %s", appendRec.Body.String())
	}
	appended, err := st.GetMemoryBySlugOrID("core-guide")
	if err != nil || !appended.Pinned || !strings.Contains(appended.Content, "第一条规则") || !strings.Contains(appended.Content, "第二条补充规则") {
		t.Fatalf("append did not preserve original content/pinned: %+v err=%v", appended, err)
	}
	if !vaultHasTag(appended.Tags, "standard") || !vaultHasTag(appended.Tags, "extra") {
		t.Fatalf("append did not merge tags: %+v", appended.Tags)
	}

	// 4. 拦截 PEM 私钥内容，防止误写入普通共享记忆
	pkRec := mcpCall(t, mux, rwToken, "", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"upsert_memory","arguments":{"slug":"bad-key-note","content":"-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"}}}`)
	if !strings.Contains(pkRec.Body.String(), `"isError":true`) {
		t.Fatalf("expected private key content to be blocked: %s", pkRec.Body.String())
	}
	if _, err := st.GetMemoryBySlugOrID("bad-key-note"); err == nil {
		t.Fatal("blocked private key note must not be persisted")
	}

	// 5. Token 权限预览准确反映 CanWriteMemories
	prev, err := st.PreviewTokenAccess(rwTok.ID)
	if err != nil || !prev.CanWriteMemories {
		t.Fatalf("expected CanWriteMemories=true in preview, got %+v err=%v", prev, err)
	}
}

func TestVaultMemoryRevisionsAndRollback(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	mem, err := st.CreateMemory(VaultMemory{
		Slug:     "deploy-guide",
		Title:    "部署规范 v0",
		Category: "project",
		Tags:     []string{"deploy"},
		Summary:  "初始摘要",
		Content:  "第一版正文",
		Pinned:   true,
	})
	if err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}

	// 1. Web 编辑 -> 生成 v1 快照（保存「第一版正文」）
	_, err = st.UpdateMemoryWithActor(mem.ID, VaultMemory{
		Slug:     mem.Slug,
		Title:    "部署规范 v1",
		Category: "project",
		Tags:     []string{"deploy"},
		Summary:  "更新摘要",
		Content:  "第二版正文",
		Pinned:   true,
	}, "web_user", "admin", "web.update")
	if err != nil {
		t.Fatalf("UpdateMemoryWithActor failed: %v", err)
	}

	// 2. Agent 追加 -> 生成 v2 快照（保存「第二版正文」，记录 agent_token）
	_, op, err := st.UpsertMemoryByAgent(VaultMemory{
		Slug:    mem.Slug,
		Content: "第三版追加段落",
	}, true, "codex-agent", "补充灰度检查")
	if err != nil || op != "append" {
		t.Fatalf("UpsertMemoryByAgent append failed: op=%s err=%v", op, err)
	}

	// 3. Web API 查看历史列表：viewer 可读，按版本号倒序返回 v2, v1
	viewerSess := newTestSession("viewer")
	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, secureReq(viewerSess, http.MethodGet, "/api/vault/memories/"+mem.ID+"/revisions", "", false))
	if listRec.Code != http.StatusOK {
		t.Fatalf("list revisions expected 200, got %d %s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Code int                   `json:"code"`
		Data []VaultMemoryRevision `json:"data"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal revisions failed: %v", err)
	}
	if len(listResp.Data) != 2 || listResp.Data[0].Version != 2 || listResp.Data[1].Version != 1 {
		t.Fatalf("unexpected revisions: %+v", listResp.Data)
	}
	if listResp.Data[0].ActorType != "agent_token" || listResp.Data[0].ActorName != "codex-agent" {
		t.Fatalf("expected agent actor on v2 snapshot, got %+v", listResp.Data[0])
	}
	v1Rev := listResp.Data[1]

	// 4. viewer 无权回滚 -> 403；admin 无 CSRF -> 403
	denyRec := httptest.NewRecorder()
	mux.ServeHTTP(denyRec, secureReq(viewerSess, http.MethodPost, "/api/vault/memories/"+mem.ID+"/revisions/"+v1Rev.ID+"/rollback", "", true))
	if denyRec.Code != http.StatusForbidden {
		t.Fatalf("viewer rollback expected 403, got %d", denyRec.Code)
	}
	adminSess := newTestSession("admin")
	noCSRFRec := httptest.NewRecorder()
	mux.ServeHTTP(noCSRFRec, secureReq(adminSess, http.MethodPost, "/api/vault/memories/"+mem.ID+"/revisions/"+v1Rev.ID+"/rollback", "", false))
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("admin rollback without CSRF expected 403, got %d", noCSRFRec.Code)
	}

	// 5. admin 带 CSRF 回滚到 v1 -> 恢复「第一版正文」且回滚前内容自动存为 v3（回滚可逆）
	rbRec := httptest.NewRecorder()
	mux.ServeHTTP(rbRec, secureReq(adminSess, http.MethodPost, "/api/vault/memories/"+mem.ID+"/revisions/"+v1Rev.ID+"/rollback", "", true))
	if rbRec.Code != http.StatusOK {
		t.Fatalf("admin rollback expected 200, got %d %s", rbRec.Code, rbRec.Body.String())
	}
	restored, err := st.GetMemoryBySlugOrID(mem.ID)
	if err != nil || restored.Content != "第一版正文" || !restored.Pinned {
		t.Fatalf("unexpected restored memory: %+v err=%v", restored, err)
	}
	revsAfter, err := st.ListMemoryRevisions(mem.ID, 20)
	if err != nil || len(revsAfter) != 3 || revsAfter[0].Version != 3 || !strings.Contains(revsAfter[0].Content, "第三版追加段落") {
		t.Fatalf("rollback should snapshot pre-rollback content as v3: %+v err=%v", revsAfter, err)
	}

	// 6. 超过 20 个版本时自动滚动裁剪，仅保留最新 20 版
	for i := 0; i < 23; i++ {
		_, err := st.UpdateMemoryWithActor(mem.ID, VaultMemory{
			Slug:     mem.Slug,
			Title:    mem.Title,
			Category: "project",
			Content:  "iter-content-" + strconv.Itoa(i),
			Pinned:   true,
		}, "web_user", "admin", "iter")
		if err != nil {
			t.Fatalf("iter update %d failed: %v", i, err)
		}
	}
	pruned, err := st.ListMemoryRevisions(mem.ID, 50)
	if err != nil || len(pruned) != vaultMaxRevisionsPerMem {
		t.Fatalf("expected pruned length %d, got %d err=%v", vaultMaxRevisionsPerMem, len(pruned), err)
	}
	if pruned[0].Version != 26 || pruned[len(pruned)-1].Version != 7 {
		t.Fatalf("expected versions 26..7, got %d..%d", pruned[0].Version, pruned[len(pruned)-1].Version)
	}
}

func TestVaultHandoffsCRUDAndMCP(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	_, roToken, err := st.CreateToken(VaultTokenInput{
		Name:   "ro-handoff-agent",
		Scopes: []string{"memory:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken ro failed: %v", err)
	}
	_, rwToken, err := st.CreateToken(VaultTokenInput{
		Name:   "rw-handoff-agent",
		Scopes: []string{"memory:read", "memory:write"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken rw failed: %v", err)
	}

	// 1. 只读令牌可见 list_handoffs/get_handoff，不可见/不可调 save_handoff
	roList := mcpCall(t, mux, roToken, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if !strings.Contains(roList.Body.String(), `"list_handoffs"`) || !strings.Contains(roList.Body.String(), `"get_handoff"`) {
		t.Fatalf("ro token should see list_handoffs/get_handoff: %s", roList.Body.String())
	}
	if strings.Contains(roList.Body.String(), `"save_handoff"`) {
		t.Fatalf("ro token must not see save_handoff: %s", roList.Body.String())
	}
	roSave := mcpCall(t, mux, roToken, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"save_handoff","arguments":{"project":"demo-app","summary":"unauth"}}}`)
	if !strings.Contains(roSave.Body.String(), `"isError":true`) {
		t.Fatalf("ro token save_handoff must fail: %s", roSave.Body.String())
	}

	// 2. 写入令牌通过 save_handoff 创建接力棒（自动填充 source_agent）
	save1 := mcpCall(t, mux, rwToken, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"save_handoff","arguments":{"project":"demo-app","title":"订单回调幂等","branch":"feat/order-idempotent","summary":"后端已完成","done":["迁移表结构","补充单测"],"next_steps":["联调前端下单"],"touched_files":["backend/order.go"]}}}`)
	if save1.Code != http.StatusOK || strings.Contains(save1.Body.String(), `"isError":true`) {
		t.Fatalf("save_handoff create failed: %s", save1.Body.String())
	}
	h1, err := st.GetHandoff("demo-app")
	if err != nil || h1.SourceAgent != "rw-handoff-agent" || h1.Branch != "feat/order-idempotent" || len(h1.Done) != 2 {
		t.Fatalf("unexpected handoff after create: %+v err=%v", h1, err)
	}

	// 3. 局部更新（只改 status 和 blockers）：未传字段必须保持原值不被清空
	save2 := mcpCall(t, mux, rwToken, "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"save_handoff","arguments":{"project":"demo-app","status":"blocked","blockers":["等待测试环境域名解析"]}}}`)
	if save2.Code != http.StatusOK || strings.Contains(save2.Body.String(), `"isError":true`) {
		t.Fatalf("save_handoff partial update failed: %s", save2.Body.String())
	}
	h2, err := st.GetHandoff("demo-app")
	if err != nil || h2.Status != "blocked" || h2.Branch != "feat/order-idempotent" || len(h2.Done) != 2 || len(h2.Blockers) != 1 {
		t.Fatalf("partial save_handoff did not preserve untouched fields: %+v err=%v", h2, err)
	}

	// 4. 拦截私钥内容写入接力棒备注
	pkHandoff := mcpCall(t, mux, rwToken, "", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"save_handoff","arguments":{"project":"bad-proj","notes":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}}}`)
	if !strings.Contains(pkHandoff.Body.String(), `"isError":true`) {
		t.Fatalf("private key in handoff notes must be blocked: %s", pkHandoff.Body.String())
	}

	// 5. 再建一条已完成接力单：active 过滤应只返回 blocked 项，all 按 blocked > done 排序
	_, _, err = st.UpsertHandoff(VaultHandoff{Project: "finished-app", Title: "已完结项目", Status: "done"})
	if err != nil {
		t.Fatalf("UpsertHandoff done failed: %v", err)
	}
	activeList := mcpCall(t, mux, roToken, "", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_handoffs","arguments":{}}}`)
	if !strings.Contains(activeList.Body.String(), "demo-app") || strings.Contains(activeList.Body.String(), "finished-app") {
		t.Fatalf("default active list_handoffs mismatch: %s", activeList.Body.String())
	}
	getRec := mcpCall(t, mux, roToken, "", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_handoff","arguments":{"project":"demo-app"}}}`)
	if !strings.Contains(getRec.Body.String(), "等待测试环境域名解析") {
		t.Fatalf("get_handoff failed: %s", getRec.Body.String())
	}

	// 6. Web 全局搜索与 Web API 状态切换/删除
	adminSess := newTestSession("admin")
	searchRec := httptest.NewRecorder()
	mux.ServeHTTP(searchRec, secureReq(adminSess, http.MethodGet, "/api/vault/search?q=demo-app", "", false))
	if searchRec.Code != http.StatusOK || !strings.Contains(searchRec.Body.String(), `"type":"handoff"`) {
		t.Fatalf("web search should include handoff hit: code=%d body=%s", searchRec.Code, searchRec.Body.String())
	}
	statusRec := httptest.NewRecorder()
	mux.ServeHTTP(statusRec, secureReq(adminSess, http.MethodPost, "/api/vault/handoffs/"+h2.ID+"/status", `{"status":"done"}`, true))
	if statusRec.Code != http.StatusOK {
		t.Fatalf("update handoff status expected 200, got %d %s", statusRec.Code, statusRec.Body.String())
	}
	delRec := httptest.NewRecorder()
	mux.ServeHTTP(delRec, secureReq(adminSess, http.MethodDelete, "/api/vault/handoffs/"+h2.ID, "", true))
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete handoff expected 200, got %d %s", delRec.Code, delRec.Body.String())
	}
}

func TestVaultMCPOpsReadAndLogScrubbing(t *testing.T) {
	// 1. 验证容器日志脱敏正则不遗漏常见敏感格式
	rawLog := "starting app\nDB_PASSWORD=SuperSecretPass123\napi_key: 'sk-live-9876543210'\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456.sig\ndsn=postgres://appuser:p4ssw0rd!@db.example.com:5432/mydb?sslmode=disable\nok"
	scrubbed := vaultScrubLogSecrets(rawLog)
	for _, secret := range []string{"SuperSecretPass123", "sk-live-9876543210", "eyJhbGciOiJIUzI1NiJ9", "p4ssw0rd!"} {
		if strings.Contains(scrubbed, secret) {
			t.Fatalf("vaultScrubLogSecrets leaked %q in: %s", secret, scrubbed)
		}
	}
	if !strings.Contains(scrubbed, "[REDACTED]") || !strings.Contains(scrubbed, "db.example.com:5432/mydb") {
		t.Fatalf("unexpected scrubbed output: %s", scrubbed)
	}

	// 2. 验证 ops:read 权限隔离与工具调用
	st, mux := setupVaultTestEnv(t)
	_, noOpsToken, err := st.CreateToken(VaultTokenInput{
		Name:   "no-ops-agent",
		Scopes: []string{"server:read", "memory:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken no-ops failed: %v", err)
	}
	opsTok, opsToken, err := st.CreateToken(VaultTokenInput{
		Name:   "ops-copilot-agent",
		Scopes: []string{"server:read", "ops:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken ops failed: %v", err)
	}

	noOpsList := mcpCall(t, mux, noOpsToken, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	for _, toolName := range []string{`"server_health"`, `"docker_status"`, `"ports_and_services"`, `"recent_alerts"`} {
		if strings.Contains(noOpsList.Body.String(), toolName) {
			t.Fatalf("token without ops:read must not see %s", toolName)
		}
	}
	denyHealth := mcpCall(t, mux, noOpsToken, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"server_health","arguments":{}}}`)
	if !strings.Contains(denyHealth.Body.String(), `"isError":true`) {
		t.Fatalf("server_health without ops:read must fail: %s", denyHealth.Body.String())
	}

	opsList := mcpCall(t, mux, opsToken, "", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	for _, toolName := range []string{`"server_health"`, `"docker_status"`, `"ports_and_services"`, `"recent_alerts"`} {
		if !strings.Contains(opsList.Body.String(), toolName) {
			t.Fatalf("ops:read token should see %s: %s", toolName, opsList.Body.String())
		}
	}
	prev, err := st.PreviewTokenAccess(opsTok.ID)
	if err != nil || !prev.CanReadOps {
		t.Fatalf("expected CanReadOps=true in preview, got %+v err=%v", prev, err)
	}

	healthRec := mcpCall(t, mux, opsToken, "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"server_health","arguments":{}}}`)
	if healthRec.Code != http.StatusOK || strings.Contains(healthRec.Body.String(), `"isError":true`) || !strings.Contains(healthRec.Body.String(), "cpu_usage_pct") {
		t.Fatalf("server_health failed: %s", healthRec.Body.String())
	}
	alertsRec := mcpCall(t, mux, opsToken, "", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"recent_alerts","arguments":{"limit":5}}}`)
	if alertsRec.Code != http.StatusOK || strings.Contains(alertsRec.Body.String(), `"isError":true`) || !strings.Contains(alertsRec.Body.String(), "alerts_count") {
		t.Fatalf("recent_alerts failed: %s", alertsRec.Body.String())
	}
}

func TestVaultMCPPromptsProtocolAndWebAPI(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	_, err := st.CreatePrompt(VaultPrompt{
		Name:        "pre-release-review",
		Title:       "上线前安全审查",
		Category:    "review",
		Description: "检查认证、权限与敏感日志",
		Tags:        []string{"security", "release"},
		Arguments: []VaultPromptArg{
			{Name: "target", Description: "目标模块", Required: true},
			{Name: "focus", Description: "重点关注", Required: false},
		},
		Template: "请对 {{target}} 做上线前安全审查。\n重点：{{focus}}",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("CreatePrompt enabled failed: %v", err)
	}
	_, err = st.CreatePrompt(VaultPrompt{
		Name:     "hidden-draft",
		Title:    "停用草稿",
		Category: "general",
		Template: "不应出现在 MCP 列表",
		Enabled:  false,
	})
	if err != nil {
		t.Fatalf("CreatePrompt disabled failed: %v", err)
	}

	_, tok, err := st.CreateToken(VaultTokenInput{
		Name:   "prompt-agent",
		Scopes: []string{"memory:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	// 1. initialize 声明 prompts 能力
	initRec := mcpCall(t, mux, tok, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if initRec.Code != http.StatusOK || !strings.Contains(initRec.Body.String(), `"prompts"`) {
		t.Fatalf("initialize should advertise prompts capability: %s", initRec.Body.String())
	}

	// 2. 原生 prompts/list 只返回启用模板
	listRec := mcpCall(t, mux, tok, "", `{"jsonrpc":"2.0","id":2,"method":"prompts/list"}`)
	if !strings.Contains(listRec.Body.String(), `"pre-release-review"`) || strings.Contains(listRec.Body.String(), `"hidden-draft"`) {
		t.Fatalf("prompts/list mismatch: %s", listRec.Body.String())
	}

	// 3. 原生 prompts/get 缺必填参数报错，补齐后正确渲染
	missRec := mcpCall(t, mux, tok, "", `{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"pre-release-review","arguments":{}}}`)
	if !strings.Contains(missRec.Body.String(), `"error"`) {
		t.Fatalf("missing required arg should return JSON-RPC error: %s", missRec.Body.String())
	}
	getRec := mcpCall(t, mux, tok, "", `{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"pre-release-review","arguments":{"target":"auth-api","focus":"CSRF与越权"}}}`)
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "请对 auth-api 做上线前安全审查") || !strings.Contains(getRec.Body.String(), "CSRF与越权") {
		t.Fatalf("prompts/get render failed: %s", getRec.Body.String())
	}

	// 4. 兜底工具 list_prompts & get_prompt 同样可用
	toolGet := mcpCall(t, mux, tok, "", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_prompt","arguments":{"name":"pre-release-review","arguments":{"target":"billing"}}}}`)
	if toolGet.Code != http.StatusOK || strings.Contains(toolGet.Body.String(), `"isError":true`) || !strings.Contains(toolGet.Body.String(), "billing") {
		t.Fatalf("get_prompt tool failed: %s", toolGet.Body.String())
	}

	// 5. Web API 检索、启停与删除
	adminSess := newTestSession("admin")
	searchRec := httptest.NewRecorder()
	mux.ServeHTTP(searchRec, secureReq(adminSess, http.MethodGet, "/api/vault/search?q=pre-release", "", false))
	if searchRec.Code != http.StatusOK || !strings.Contains(searchRec.Body.String(), `"type":"prompt"`) {
		t.Fatalf("web search should return prompt hit: code=%d body=%s", searchRec.Code, searchRec.Body.String())
	}
	p, _ := st.GetPromptByNameOrID("pre-release-review")
	toggleRec := httptest.NewRecorder()
	mux.ServeHTTP(toggleRec, secureReq(adminSess, http.MethodPost, "/api/vault/prompts/"+p.ID+"/toggle", `{"enabled":false}`, true))
	if toggleRec.Code != http.StatusOK {
		t.Fatalf("toggle prompt expected 200, got %d %s", toggleRec.Code, toggleRec.Body.String())
	}
	delRec := httptest.NewRecorder()
	mux.ServeHTTP(delRec, secureReq(adminSess, http.MethodDelete, "/api/vault/prompts/"+p.ID, "", true))
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete prompt expected 200, got %d %s", delRec.Code, delRec.Body.String())
	}
}

func TestVaultSecurityEmailAlertsAndCooldown(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	// 注入测试用邮件捕获器，避免真实 SMTP 外发
	origNotifier := vaultSecNotifier
	var sentMu sync.Mutex
	type sentMsg struct{ subject, body string }
	var sent []sentMsg
	doneCh := make(chan struct{}, 16)

	mockNotifier := newVaultSecurityNotifier()
	mockNotifier.cooldown = 15 * time.Minute
	mockNotifier.mailResolver = func() *alertEmailConfig {
		return &alertEmailConfig{Host: "smtp.example.com", Port: 465, To: []string{"ops@example.com"}}
	}
	mockNotifier.sender = func(_ *alertEmailConfig, subject, htmlBody string) error {
		sentMu.Lock()
		sent = append(sent, sentMsg{subject: subject, body: htmlBody})
		sentMu.Unlock()
		doneCh <- struct{}{}
		return nil
	}
	vaultSecNotifier = mockNotifier
	t.Cleanup(func() { vaultSecNotifier = origNotifier })

	waitSent := func(want int) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			sentMu.Lock()
			n := len(sent)
			sentMu.Unlock()
			if n >= want {
				return
			}
			select {
			case <-doneCh:
			case <-deadline:
				t.Fatalf("timed out waiting for %d security alert emails, got %d", want, n)
			}
		}
	}

	// 1. 非法 Origin 拦截 -> 发送 1 封；立即重放同一来源 -> 冷却抑制不重复发
	_ = mcpCall(t, mux, "svt_dummy", "https://evil.example.com", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	waitSent(1)
	_ = mcpCall(t, mux, "svt_dummy", "https://evil.example.com", `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	time.Sleep(40 * time.Millisecond)
	sentMu.Lock()
	if len(sent) != 1 {
		sentMu.Unlock()
		t.Fatalf("expected cooldown to suppress duplicate origin alert, got %d emails", len(sent))
	}
	sentMu.Unlock()

	// 2. Agent 越权读 prod 密钥 -> 发送高危拦截邮件，且绝不包含密钥明文
	_, err := st.CreateSecret(VaultSecretInput{
		Name: "prod_payment_secret", Title: "生产支付密钥", Env: "prod",
		Value: "prod-top-secret-never-in-email-88888", AgentReadable: true,
	})
	if err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}
	_, devTok, err := st.CreateToken(VaultTokenInput{
		Name: "dev-agent-alert", Scopes: []string{"secret:read"}, AllowedEnvs: []string{"dev"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	_ = mcpCall(t, mux, devTok, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_secret","arguments":{"name":"prod_payment_secret"}}}`)
	waitSent(2)
	sentMu.Lock()
	secEmail := sent[1]
	sentMu.Unlock()
	if !strings.Contains(secEmail.subject, "高危拦截") || !strings.Contains(secEmail.body, "prod_payment_secret") {
		t.Fatalf("unexpected secret denied alert email: %+v", secEmail)
	}
	if strings.Contains(secEmail.body, "prod-top-secret-never-in-email-88888") {
		t.Fatal("alert email must never contain secret plaintext")
	}

	// 3. 连续 10 次无效令牌撞库触发 429 锁定 -> 触发 1 封防爆破锁定邮件
	for i := 0; i < vaultMCPFailMaxAttempts; i++ {
		_ = mcpCall(t, mux, "svt_invalid_brute_force_token_1234567890", "", `{"jsonrpc":"2.0","id":4,"method":"ping"}`)
	}
	waitSent(3)
	sentMu.Lock()
	lockEmail := sent[2]
	sentMu.Unlock()
	if !strings.Contains(lockEmail.subject, "防爆破锁定") {
		t.Fatalf("unexpected lockout alert email: %+v", lockEmail)
	}
}

func TestVaultFailoverClientSwitchAndProbeBack(t *testing.T) {
	// 验证纯 IP 入口自动借用同列表公网域名作 SNI
	sni := inferVaultTLSServerName([]string{"https://198.51.100.10:9000/mcp", "https://vault.example.com:9000/mcp"}, "")
	if sni != "vault.example.com" {
		t.Fatalf("expected inferred SNI vault.example.com, got %q", sni)
	}

	var primaryUp atomic.Bool
	var primaryHits, secondaryHits atomic.Int32

	srvPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		if !primaryUp.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"down"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"node":"primary"}}`))
	}))
	defer srvPrimary.Close()

	srvSecondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondaryHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"node":"secondary"}}`))
	}))
	defer srvSecondary.Close()

	now := time.Now()
	fc := newVaultFailoverClient(&vaultClientConfig{
		URLs:  []string{srvPrimary.URL, srvSecondary.URL},
		Token: "svt_test_token_12345678901234567890",
	})
	fc.probeBackWait = 5 * time.Minute
	fc.nowFunc = func() time.Time { return now }
	fc.logSwitch = nil

	// 1. 主节点返回 503（已建立连接）：POST 非幂等，响应原样透传、不换端点重发
	code, body, used, err := fc.PostJSON(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil || code != http.StatusServiceUnavailable || used != srvPrimary.URL || !strings.Contains(string(body), "down") {
		t.Fatalf("503 response should pass through without failover: code=%d used=%s body=%s err=%v", code, used, string(body), err)
	}

	// 2. 主节点连接层不可达（服务关闭=网络错误）-> 自动故障转移到备节点并粘滞
	srvPrimary.Close()
	code, body, used, err = fc.PostJSON(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	if err != nil || code != http.StatusOK || used != srvSecondary.URL || !strings.Contains(string(body), "secondary") {
		t.Fatalf("failover to secondary failed: code=%d used=%s body=%s err=%v", code, used, string(body), err)
	}

	// 3. 第二次请求直接打粘滞的备节点，不浪费时间打挂掉的主节点
	pBefore := primaryHits.Load()
	code, _, used, err = fc.PostJSON(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"ping"}`))
	if err != nil || code != http.StatusOK || used != srvSecondary.URL || primaryHits.Load() != pBefore {
		t.Fatalf("expected sticky secondary without hitting primary: primaryHits %d->%d used=%s", pBefore, primaryHits.Load(), used)
	}

	// 4. 超过回探间隔 -> 回探主节点（已关闭=网络错误）-> 继续粘滞备节点
	now = now.Add(6 * time.Minute)
	code, _, used, err = fc.PostJSON(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"ping"}`))
	if err != nil || code != http.StatusOK || used != srvSecondary.URL {
		t.Fatalf("probe-back should stay on secondary while primary unreachable: code=%d used=%s err=%v", code, used, err)
	}
}

func TestVaultEnvFetchRedactorAndDotEnv(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	_, err := st.CreateSecret(VaultSecretInput{
		Name: "dev_db_dsn", Title: "测试库连接串", SecretType: "db_dsn", Env: "dev",
		Tags: []string{"proj-a"}, Meta: map[string]string{"app_region": "ap-east"},
		Value: "postgres://u:SuperSecret999@db.example.com/app", AgentReadable: true,
	})
	if err != nil {
		t.Fatalf("CreateSecret dsn failed: %v", err)
	}
	_, err = st.CreateSecret(VaultSecretInput{
		Name: "dev_bundle", Title: "测试环境变量组", SecretType: "env_bundle", Env: "dev",
		Tags:  []string{"proj-a"},
		Value: "# comment\nOPENAI_API_KEY=sk-test-abcdef123456\nexport APP_MODE=\"staging test\"\n", AgentReadable: true,
	})
	if err != nil {
		t.Fatalf("CreateSecret bundle failed: %v", err)
	}
	_, err = st.CreateSecret(VaultSecretInput{
		Name: "prod_only_key", Title: "生产密钥", SecretType: "api_key", Env: "prod",
		Tags: []string{"proj-a"}, Value: "prod-should-never-sync-00000", AgentReadable: true,
	})
	if err != nil {
		t.Fatalf("CreateSecret prod failed: %v", err)
	}

	_, devTok, err := st.CreateToken(VaultTokenInput{
		Name: "env-cli-agent", Scopes: []string{"secret:read"}, AllowedEnvs: []string{"dev"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	srv := httptest.NewServer(mux)
	defer srv.Close()

	fc := newVaultFailoverClient(&vaultClientConfig{
		URLs:  []string{srv.URL + "/mcp"},
		Token: devTok,
	})

	fetched, err := fetchVaultEnvVars(
		context.Background(), fc, "", "proj-a", "dev",
		map[string]string{"dev_db_dsn": "DATABASE_URL"}, true, "unit-test",
	)
	if err != nil {
		t.Fatalf("fetchVaultEnvVars failed: %v", err)
	}
	if fetched.Vars["DATABASE_URL"] != "postgres://u:SuperSecret999@db.example.com/app" ||
		fetched.Vars["OPENAI_API_KEY"] != "sk-test-abcdef123456" ||
		fetched.Vars["APP_MODE"] != "staging test" ||
		fetched.Vars["APP_REGION"] != "ap-east" {
		t.Fatalf("unexpected fetched vars: %+v", fetched.Vars)
	}
	if _, leakedProd := fetched.Vars["PROD_ONLY_KEY"]; leakedProd {
		t.Fatal("prod secret must never be fetched by dev token")
	}

	// 验证流式输出脱敏器拦截所有拉取到的明文值（含多行 env_bundle 拆出的子值）
	var buf bytes.Buffer
	rw := newVaultRedactingWriter(&buf, fetched.RedactValues)
	_, _ = rw.Write([]byte("connect "))
	_, _ = rw.Write([]byte("postgres://u:SuperSecret999@db.example.com/app\nkey=sk-test-abcdef123456"))
	rw.Flush()
	out := buf.String()
	if strings.Contains(out, "SuperSecret999") || strings.Contains(out, "sk-test-abcdef123456") {
		t.Fatalf("redactor leaked secret plaintext: %s", out)
	}
	if strings.Count(out, "[VAULT_REDACTED]") != 2 {
		t.Fatalf("expected 2 redactions, got: %s", out)
	}

	// 验证 .env 格式化正确转义带空格的值
	dotenv := formatDotEnvFile(fetched.Vars, fetched.SourceSecrets)
	if !strings.Contains(dotenv, `APP_MODE="staging test"`) || !strings.Contains(dotenv, "OPENAI_API_KEY=sk-test-abcdef123456") {
		t.Fatalf("unexpected dotenv output:\n%s", dotenv)
	}
}

func TestVaultMemoryLockingAndSourceTracking(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	// 1. 拒绝含异常控制字符的写入，防止转义污染入库
	if _, err := st.CreateMemory(VaultMemory{
		Slug:     "dirty-mem",
		Title:    "污染测试",
		Category: "note",
		Content:  "bad \x07gent_vault.db and \x00600",
	}); err == nil {
		t.Fatal("expected control-character memory to be rejected")
	}

	// 2. 管理员创建核心记忆并记录来源
	mem, err := st.CreateMemoryWithActor(VaultMemory{
		Slug:     "core-rules",
		Title:    "全局核心规范",
		Category: "preference",
		Summary:  "代码与实机高于记忆",
		Content:  "规则第一版",
		Pinned:   true,
	}, "web_user", "admin")
	if err != nil {
		t.Fatalf("CreateMemoryWithActor failed: %v", err)
	}
	if mem.UpdatedByType != "web_user" || mem.UpdatedBy != "admin" || mem.Locked {
		t.Fatalf("unexpected initial source/lock state: %+v", mem)
	}

	// 3. Web API 锁定：viewer -> 403，admin + CSRF -> 200
	viewerSess := newTestSession("viewer")
	adminSess := newTestSession("admin")
	denyLock := httptest.NewRecorder()
	mux.ServeHTTP(denyLock, secureReq(viewerSess, http.MethodPost, "/api/vault/memories/"+mem.ID+"/lock", `{"locked":true}`, true))
	if denyLock.Code != http.StatusForbidden {
		t.Fatalf("viewer lock expected 403, got %d", denyLock.Code)
	}
	okLock := httptest.NewRecorder()
	mux.ServeHTTP(okLock, secureReq(adminSess, http.MethodPost, "/api/vault/memories/"+mem.ID+"/lock", `{"locked":true}`, true))
	if okLock.Code != http.StatusOK {
		t.Fatalf("admin lock expected 200, got %d %s", okLock.Code, okLock.Body.String())
	}

	// 4. Web 普通编辑不传 locked 字段时，必须保持原锁定状态
	updBody := `{"slug":"core-rules","title":"全局核心规范","category":"preference","summary":"代码与实机高于记忆","content":"规则第二版","pinned":true}`
	updRec := httptest.NewRecorder()
	mux.ServeHTTP(updRec, secureReq(adminSess, http.MethodPut, "/api/vault/memories/"+mem.ID, updBody, true))
	if updRec.Code != http.StatusOK {
		t.Fatalf("admin update expected 200, got %d %s", updRec.Code, updRec.Body.String())
	}
	afterUpd, err := st.GetMemoryBySlugOrID(mem.ID)
	if err != nil || !afterUpd.Locked || afterUpd.Content != "规则第二版" {
		t.Fatalf("web update should preserve locked=true: %+v err=%v", afterUpd, err)
	}

	// 5. MCP upsert_memory 尝试修改/追加已锁定记忆必须被拦截并提示 flag_memory
	_, rwToken, err := st.CreateToken(VaultTokenInput{
		Name:   "codex-writer",
		Scopes: []string{"memory:read", "memory:write"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	lockBlockRec := mcpCall(t, mux, rwToken, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"upsert_memory","arguments":{"slug":"core-rules","content":"尝试覆写","append":true}}}`)
	if !strings.Contains(lockBlockRec.Body.String(), `"isError":true`) || !strings.Contains(lockBlockRec.Body.String(), "memory_locked") || !strings.Contains(lockBlockRec.Body.String(), "flag_memory") {
		t.Fatalf("expected locked memory upsert to fail with memory_locked & flag_memory hint, got: %s", lockBlockRec.Body.String())
	}

	// 6. 解锁后 Agent 写入成功，且 updated_by_type / updated_by 正确追踪为 agent_token
	if _, err := st.SetMemoryLocked(mem.ID, false); err != nil {
		t.Fatalf("SetMemoryLocked(false) failed: %v", err)
	}
	agentWriteRec := mcpCall(t, mux, rwToken, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"upsert_memory","arguments":{"slug":"core-rules","content":"Agent 补充条款","append":true,"reason":"实测验证"}}}`)
	if agentWriteRec.Code != http.StatusOK || strings.Contains(agentWriteRec.Body.String(), `"isError":true`) {
		t.Fatalf("unlocked agent upsert failed: %s", agentWriteRec.Body.String())
	}
	afterAgent, err := st.GetMemoryBySlugOrID(mem.ID)
	if err != nil || afterAgent.UpdatedByType != "agent_token" || afterAgent.UpdatedBy != "codex-writer" {
		t.Fatalf("expected agent source tracking, got: %+v err=%v", afterAgent, err)
	}
	agentList, err := st.ListMemoriesFiltered("", "", "", false, false, "agent_token", 10)
	if err != nil || len(agentList) != 1 || agentList[0].Slug != "core-rules" {
		t.Fatalf("ListMemoriesFiltered(agent_token) unexpected: %+v err=%v", agentList, err)
	}
}

func TestVaultMemoryFlagsAndMCPGovernance(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	mem, err := st.CreateMemoryWithActor(VaultMemory{
		Slug:     "server-topology",
		Title:    "服务器拓扑",
		Category: "server",
		Summary:  "端口 8080",
		Content:  "服务监听 8080",
		Locked:   true,
	}, "web_user", "admin")
	if err != nil {
		t.Fatalf("CreateMemoryWithActor failed: %v", err)
	}

	_, roToken, err := st.CreateToken(VaultTokenInput{
		Name:   "readonly-scout",
		Scopes: []string{"memory:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	// 1. 只读 Agent 亦可调用 flag_memory 吹哨标记，且同原因幂等去重
	flagBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"flag_memory","arguments":{"slug":"server-topology","reason":"线上端口已改为 9000","evidence":"ss -tlnp 显示 :9000","suggested_fix":"将 8080 更新为 9000"}}}`
	f1 := mcpCall(t, mux, roToken, "", flagBody)
	if f1.Code != http.StatusOK || strings.Contains(f1.Body.String(), `"isError":true`) || !strings.Contains(mcpToolText(t, f1), `"deduplicated": false`) {
		t.Fatalf("first flag_memory failed: %s", f1.Body.String())
	}
	f2 := mcpCall(t, mux, roToken, "", flagBody)
	if f2.Code != http.StatusOK || !strings.Contains(mcpToolText(t, f2), `"deduplicated": true`) {
		t.Fatalf("duplicate flag_memory should deduplicate: %s", f2.Body.String())
	}

	// 2. get_memory 返回 open_flags 与 governance_notice 警告
	getRec := mcpCall(t, mux, roToken, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_memory","arguments":{"slug":"server-topology"}}}`)
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "governance_notice") || !strings.Contains(getRec.Body.String(), "线上端口已改为 9000") {
		t.Fatalf("get_memory should include open_flags and governance_notice: %s", getRec.Body.String())
	}

	// 3. list_memories(flagged_only=true) 精准筛出存疑条目
	listRec := mcpCall(t, mux, roToken, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_memories","arguments":{"flagged_only":true}}}`)
	listText := mcpToolText(t, listRec)
	if !strings.Contains(listText, `"server-topology"`) || !strings.Contains(listText, `"open_flags_count": 1`) {
		t.Fatalf("list_memories flagged_only mismatch: %s", listRec.Body.String())
	}

	// 4. Web API 核实解决存疑标记后，open_flags_count 归零
	flags, err := st.ListMemoryFlags(mem.ID, "open", 10)
	if err != nil || len(flags) != 1 {
		t.Fatalf("expected 1 open flag, got %d err=%v", len(flags), err)
	}
	adminSess := newTestSession("admin")
	resRec := httptest.NewRecorder()
	mux.ServeHTTP(resRec, secureReq(adminSess, http.MethodPost, "/api/vault/memory-flags/"+flags[0].ID+"/resolve", `{"status":"resolved","resolve_note":"已核实修正"}`, true))
	if resRec.Code != http.StatusOK {
		t.Fatalf("resolve flag expected 200, got %d %s", resRec.Code, resRec.Body.String())
	}
	after, err := st.GetMemoryBySlugOrID(mem.ID)
	if err != nil || after.OpenFlagsCount != 0 {
		t.Fatalf("expected open_flags_count=0 after resolve, got %+v err=%v", after, err)
	}
}

func TestVaultMemoryStaticAuditAndBuiltinPrompt(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	// 1. 验证内置 memory-quality-audit Prompt 自动幂等预置并可渲染
	p, err := st.GetPromptByNameOrID("memory-quality-audit")
	if err != nil || !p.Enabled {
		t.Fatalf("expected builtin memory-quality-audit prompt to exist and be enabled: %+v err=%v", p, err)
	}
	rendered, err := RenderVaultPrompt(p, map[string]string{"scope": "server-status", "stale_days": "30"})
	if err != nil || !strings.Contains(rendered, "server-status") || !strings.Contains(rendered, "代码/实机高于记忆") {
		t.Fatalf("unexpected rendered audit prompt: err=%v len=%d", err, len(rendered))
	}

	// 2. 构造多种待检异常：疑似密钥（绝不回显）、空正文、重复标题、异常控制字符（模拟历史遗留脏行）
	_, _ = st.CreateMemory(VaultMemory{
		Slug: "dup-a", Title: "重复标题", Category: "note", Summary: "", Content: "",
	})
	_, _ = st.CreateMemory(VaultMemory{
		Slug: "dup-b", Title: "重复标题", Category: "note", Summary: "含疑似凭据",
		Content: "token=ghp_1234567890abcdefghijklmnopqrstuvwxyz",
	})
	legacyMem, err := st.CreateMemory(VaultMemory{
		Slug: "legacy-dirty", Title: "历史脏数据", Category: "project", Summary: "待清理", Content: "clean",
	})
	if err != nil {
		t.Fatalf("CreateMemory legacy-dirty failed: %v", err)
	}
	// 直接模拟升级前的控制字符污染行
	if _, err := st.db.Exec(`UPDATE vault_memories SET content = ? WHERE id = ?`, "bad \x07gent_vault.db", legacyMem.ID); err != nil {
		t.Fatalf("inject legacy control char failed: %v", err)
	}

	report, err := st.RunMemoryAudit(60)
	if err != nil {
		t.Fatalf("RunMemoryAudit failed: %v", err)
	}
	checks := map[string]bool{}
	for _, f := range report.Findings {
		checks[f.Check] = true
		if strings.Contains(f.Message, "ghp_1234567890") {
			t.Fatalf("audit finding must never echo plaintext secret: %s", f.Message)
		}
	}
	for _, want := range []string{"dirty_control_chars", "possible_secret", "empty_content", "duplicate_title", "missing_summary"} {
		if !checks[want] {
			t.Errorf("expected audit check %q in findings, got checks=%v", want, checks)
		}
	}

	// 3. MCP audit_memories 与 Web /api/vault/memories/audit 均正常返回
	_, roToken, _ := st.CreateToken(VaultTokenInput{Name: "audit-reader", Scopes: []string{"memory:read"}}, "admin")
	mcpRec := mcpCall(t, mux, roToken, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"audit_memories","arguments":{"stale_days":30}}}`)
	if mcpRec.Code != http.StatusOK || !strings.Contains(mcpRec.Body.String(), "dirty_control_chars") {
		t.Fatalf("MCP audit_memories failed: %s", mcpRec.Body.String())
	}
	viewerSess := newTestSession("viewer")
	webRec := httptest.NewRecorder()
	mux.ServeHTTP(webRec, secureReq(viewerSess, http.MethodGet, "/api/vault/memories/audit?stale_days=30", "", false))
	if webRec.Code != http.StatusOK || !strings.Contains(webRec.Body.String(), "memory-quality-audit") {
		t.Fatalf("Web audit API failed: code=%d body=%s", webRec.Code, webRec.Body.String())
	}
}

func TestVaultAgentMemoryDigestAndAPI(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	// 1. 行级 Diff 基础校验
	added, removed, preview := computeVaultLineDiff("line1\nold\nline3", "line1\nnew1\nnew2\nline3", 10)
	if added != 2 || removed != 1 || len(preview) != 3 {
		t.Fatalf("unexpected diff result: +%d -%d preview=%+v", added, removed, preview)
	}

	// 2. 空窗口时自动日报应静默跳过；force=true 时允许发送
	var sentCount int
	var lastSubject, lastBody string
	sched := &vaultDigestScheduler{
		mailResolver: func() *alertEmailConfig {
			return &alertEmailConfig{To: []string{"ops@example.com"}}
		},
		sender: func(_ *alertEmailConfig, subject, htmlBody string) error {
			sentCount++
			lastSubject = subject
			lastBody = htmlBody
			return nil
		},
		nowFunc: func() time.Time {
			return time.Date(2026, 11, 30, 10, 0, 0, 0, time.Local) // 周一 10:00
		},
	}

	skipRes, err := sched.SendNow(st, 24, false)
	if err != nil || skipRes.Sent || !skipRes.Skipped || sentCount != 0 {
		t.Fatalf("expected silent skip when no changes: res=%+v err=%v sent=%d", skipRes, err, sentCount)
	}

	// 3. Agent 新建 + 更新记忆 + 提交吹哨后，Digest 精准聚合 Diff 并发送邮件
	_, _, err = st.UpsertMemoryByAgent(VaultMemory{
		Slug: "agent-new-note", Title: "Agent 新建笔记", Category: "note", Content: "第一行\n第二行",
	}, false, "codex-win", "记录新结论")
	if err != nil {
		t.Fatalf("agent create failed: %v", err)
	}
	baseMem, err := st.CreateMemoryWithActor(VaultMemory{
		Slug: "shared-ops", Title: "运维备忘", Category: "server", Content: "old-port=8080",
	}, "web_user", "admin")
	if err != nil {
		t.Fatalf("admin create failed: %v", err)
	}
	_, _, err = st.UpsertMemoryByAgent(VaultMemory{
		Slug: "shared-ops", Content: "new-port=9000",
	}, true, "zcode-win", "端口迁移核实")
	if err != nil {
		t.Fatalf("agent append failed: %v", err)
	}
	_, _, err = st.CreateMemoryFlag(baseMem.ID, "请复核防火墙放行", "firewall-cmd --list-ports", "", "agent_token", "zcode-win")
	if err != nil {
		t.Fatalf("CreateMemoryFlag failed: %v", err)
	}

	digest, err := st.BuildAgentMemoryDigest(24)
	if err != nil {
		t.Fatalf("BuildAgentMemoryDigest failed: %v", err)
	}
	if len(digest.Changes) != 2 || len(digest.OpenFlags) != 1 {
		t.Fatalf("unexpected digest counts: changes=%d flags=%d", len(digest.Changes), len(digest.OpenFlags))
	}

	sendRes, err := sched.SendNow(st, 24, false)
	if err != nil || !sendRes.Sent || sentCount != 1 {
		t.Fatalf("expected digest email sent: res=%+v err=%v sent=%d", sendRes, err, sentCount)
	}
	if !strings.Contains(lastSubject, "2 处改动") || !strings.Contains(lastBody, "new-port=9000") || !strings.Contains(lastBody, "请复核防火墙放行") {
		t.Fatalf("unexpected digest email content: subject=%q", lastSubject)
	}

	// 4. Web API 预览与配置保存
	adminSess := newTestSession("admin")
	cfgRec := httptest.NewRecorder()
	mux.ServeHTTP(cfgRec, secureReq(adminSess, http.MethodPut, "/api/vault/digest/config", `{"enabled":true,"hour":8}`, true))
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("save digest config expected 200, got %d %s", cfgRec.Code, cfgRec.Body.String())
	}
	if got := st.GetDigestConfig(); !got.Enabled || got.Hour != 8 {
		t.Fatalf("unexpected saved digest config: %+v", got)
	}
	prevRec := httptest.NewRecorder()
	mux.ServeHTTP(prevRec, secureReq(adminSess, http.MethodGet, "/api/vault/digest/preview?hours=24", "", false))
	if prevRec.Code != http.StatusOK || !strings.Contains(prevRec.Body.String(), "agent-new-note") {
		t.Fatalf("digest preview API failed: code=%d body=%s", prevRec.Code, prevRec.Body.String())
	}
}

// TestVaultSecretUsageLedger 密钥使用台账：取用计数 / 最近使用方 / 疑似废弃判定与观察期保护
func TestVaultSecretUsageLedger(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	sec, err := st.CreateSecret(VaultSecretInput{
		Name:          "ledger_key",
		Title:         "台账样例",
		SecretType:    "api_key",
		Env:           "dev",
		Tags:          []string{"ledger"},
		Value:         "sk-ledger-1234567890",
		AgentReadable: true,
	})
	if err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}

	// 初始：未取用、观察期不足不判废弃
	meta, err := st.GetSecretMetaByNameOrID("ledger_key")
	if err != nil {
		t.Fatalf("GetSecretMetaByNameOrID failed: %v", err)
	}
	if meta.AccessCount != 0 || meta.LastAccessedBy != "" || meta.SuspectUnused {
		t.Fatalf("unexpected initial ledger: count=%d by=%q suspect=%v", meta.AccessCount, meta.LastAccessedBy, meta.SuspectUnused)
	}

	// 两次取用（Web + Agent 各一笔），台账应累加并记录最近使用方
	if _, err = st.RevealSecret("ledger_key", "admin"); err != nil {
		t.Fatalf("RevealSecret(web) failed: %v", err)
	}
	rev, err := st.RevealSecret(sec.ID, "antigravity-win")
	if err != nil || rev.Value != "sk-ledger-1234567890" {
		t.Fatalf("RevealSecret(agent) failed: rev=%+v err=%v", rev, err)
	}
	if rev.AccessCount != 2 || rev.LastAccessedBy != "antigravity-win" || rev.LastAccessedAt == "" {
		t.Fatalf("unexpected reveal ledger: %+v", rev)
	}
	if meta, err = st.GetSecretMetaByNameOrID("ledger_key"); err != nil || meta.AccessCount != 2 || meta.LastAccessedBy != "antigravity-win" {
		t.Fatalf("ledger not persisted: %+v err=%v", meta, err)
	}

	// 疑似废弃判定：创建满 90 天且长期未取用 → true
	stale := time.Now().UTC().AddDate(0, 0, -100).Format(time.RFC3339)
	if _, err := st.db.Exec(`UPDATE vault_secrets SET created_at = ? WHERE id = ?`, stale, sec.ID); err != nil {
		t.Fatalf("backdate created_at failed: %v", err)
	}
	if _, err := st.db.Exec(`UPDATE vault_secrets SET last_accessed_at = ? WHERE id = ?`, stale, sec.ID); err != nil {
		t.Fatalf("backdate last_accessed_at failed: %v", err)
	}
	if meta, err = st.GetSecretMetaByNameOrID("ledger_key"); err != nil || !meta.SuspectUnused {
		t.Fatalf("expected suspect_unused=true, got %+v err=%v", meta, err)
	}
	// 最近取用过 → false
	fresh := time.Now().UTC().Format(time.RFC3339)
	if _, err := st.db.Exec(`UPDATE vault_secrets SET last_accessed_at = ? WHERE id = ?`, fresh, sec.ID); err != nil {
		t.Fatalf("refresh last_accessed_at failed: %v", err)
	}
	if meta, err = st.GetSecretMetaByNameOrID("ledger_key"); err != nil || meta.SuspectUnused {
		t.Fatalf("expected suspect_unused=false after fresh access, got %+v err=%v", meta, err)
	}
	// 观察期保护：新建密钥即使 last_accessed_at 很老也不判废弃
	if _, err := st.db.Exec(`UPDATE vault_secrets SET created_at = ? WHERE id = ?`, fresh, sec.ID); err != nil {
		t.Fatalf("restore created_at failed: %v", err)
	}
	if meta, err = st.GetSecretMetaByNameOrID("ledger_key"); err != nil || meta.SuspectUnused {
		t.Fatalf("expected suspect_unused=false for young secret, got %+v err=%v", meta, err)
	}

	// ListSecrets 应带出台账字段
	list, err := st.ListSecrets("", "", "", "", false)
	if err != nil || len(list) == 0 {
		t.Fatalf("ListSecrets failed: n=%d err=%v", len(list), err)
	}
	found := false
	for _, s := range list {
		if s.ID == sec.ID {
			found = true
			if s.AccessCount != 2 || s.LastAccessedBy != "antigravity-win" {
				t.Fatalf("unexpected list ledger: %+v", s)
			}
		}
	}
	if !found {
		t.Fatal("secret missing from ListSecrets")
	}
}

// TestVaultMemoryHeatAndColdAudit 记忆热度计数与 cold_memory 体检观察期保护
func TestVaultMemoryHeatAndColdAudit(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	mem, err := st.CreateMemory(VaultMemory{
		Slug:     "heat-note",
		Title:    "热度样例",
		Category: "note",
		Content:  "被 Agent 反复读取的正文",
	})
	if err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}

	// 初始热度为 0
	got, err := st.GetMemoryBySlugOrID("heat-note")
	if err != nil || got.ReadCount != 0 || got.LastReadAt != "" {
		t.Fatalf("unexpected initial heat: %+v err=%v", got, err)
	}

	// MCP 读取计数累加
	st.RecordMemoryRead(got.ID)
	st.RecordMemoryRead(got.ID)
	if got, err = st.GetMemoryBySlugOrID("heat-note"); err != nil || got.ReadCount != 2 || got.LastReadAt == "" {
		t.Fatalf("expected read_count=2, got %+v err=%v", got, err)
	}
	list, err := st.ListMemories("", "", "", 0)
	if err != nil {
		t.Fatalf("ListMemories failed: %v", err)
	}
	heated := false
	for _, m := range list {
		if m.ID == mem.ID {
			heated = m.ReadCount == 2 && m.LastReadAt != ""
		}
	}
	if !heated {
		t.Fatal("list_memories did not carry heat fields")
	}

	// 观察期未满：即使 created_at 很老也不产出 cold_memory
	old := time.Now().UTC().AddDate(0, 0, -100).Format(time.RFC3339)
	if _, err := st.db.Exec(`UPDATE vault_memories SET created_at = ? WHERE id = ?`, old, mem.ID); err != nil {
		t.Fatalf("backdate created_at failed: %v", err)
	}
	rep, err := st.RunMemoryAudit(60)
	if err != nil {
		t.Fatalf("RunMemoryAudit failed: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Check == "cold_memory" && f.Slug == "heat-note" {
			t.Fatal("cold_memory must not fire before observation window")
		}
	}

	// 观察期起点回拨 100 天 + 最近读取也回拨 100 天（累计 2 次但近期无人读）→ 产出 cold_memory
	if err := st.SetMeta(vaultMetaHeatSince, old); err != nil {
		t.Fatalf("SetMeta heat_since failed: %v", err)
	}
	if _, err := st.db.Exec(`UPDATE vault_memories SET last_read_at = ? WHERE id = ?`, old, mem.ID); err != nil {
		t.Fatalf("backdate last_read_at failed: %v", err)
	}
	rep, err = st.RunMemoryAudit(60)
	if err != nil {
		t.Fatalf("RunMemoryAudit failed: %v", err)
	}
	found := false
	for _, f := range rep.Findings {
		if f.Check == "cold_memory" && f.Slug == "heat-note" {
			found = true
			if !strings.Contains(f.Message, "累计被读 2 次") {
				t.Fatalf("cold_memory message missing heat count: %s", f.Message)
			}
		}
	}
	if !found {
		t.Fatal("expected cold_memory finding after observation window")
	}

	// 置顶条目跳过冷记忆体检
	if _, err := st.db.Exec(`UPDATE vault_memories SET pinned = 1 WHERE id = ?`, mem.ID); err != nil {
		t.Fatalf("pin memory failed: %v", err)
	}
	rep, err = st.RunMemoryAudit(60)
	if err != nil {
		t.Fatalf("RunMemoryAudit failed: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Check == "cold_memory" && f.Slug == "heat-note" {
			t.Fatal("pinned memory must be skipped by cold_memory")
		}
	}
}

// TestVaultMemoryArchive 记忆归档：日期段落切分 / 预览 / 归档往返 / 快照回滚 / 体检转绿 / API 鉴权
func TestVaultMemoryArchive(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	oldDate := time.Now().UTC().AddDate(0, 0, -100).Format("2006-01-02")
	newDate := time.Now().UTC().AddDate(0, 0, -3).Format("2006-01-02")
	content := "# 项目记忆\n\n## " + oldDate + " 旧排查流水\n- 结论A\n- 结论B\n\n## 部署约定（无日期段保留）\n- 保持最新结论\n\n### " + oldDate + " 旧子段\n- 子段C\n\n## " + newDate + " 近期流水\n- 结论D\n"
	mem, err := st.CreateMemory(VaultMemory{
		Slug:     "archive-note",
		Title:    "归档样例",
		Category: "note",
		Content:  content,
	})
	if err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}

	// 1. 切分：日期段 3 个（含 ### 子段），无日期段不入选；边界到下一标题
	secs := splitVaultDatedSections(content, 90, time.Now().UTC())
	if len(secs) != 3 {
		t.Fatalf("expected 3 dated sections, got %d: %+v", len(secs), secs)
	}
	if !secs[0].OldEnough || !secs[1].OldEnough || secs[2].OldEnough {
		t.Fatalf("unexpected old_enough flags: %+v", secs)
	}
	if strings.Contains(content[secs[0].Start:secs[0].End], "部署约定") {
		t.Fatal("section bounds must stop before undated heading")
	}

	// 2. 预览：hash + 默认建议
	preview, err := st.PreviewMemoryArchive("archive-note", 90)
	if err != nil || len(preview.Sections) != 3 || preview.ContentHash == "" {
		t.Fatalf("PreviewMemoryArchive unexpected: %+v err=%v", preview, err)
	}
	if preview.Sections[0].Index != 0 || preview.Sections[2].Index != 2 {
		t.Fatalf("preview indexes unexpected: %+v", preview.Sections)
	}

	// 3. 锁定条目拒绝归档
	if _, err := st.db.Exec(`UPDATE vault_memories SET locked = 1 WHERE id = ?`, mem.ID); err != nil {
		t.Fatalf("lock memory failed: %v", err)
	}
	if _, err := st.ArchiveMemorySections("archive-note", 90, []int{0, 1}, preview.ContentHash, "web_user", "admin"); err == nil {
		t.Fatal("locked memory must refuse archive")
	}
	if _, err := st.db.Exec(`UPDATE vault_memories SET locked = 0 WHERE id = ?`, mem.ID); err != nil {
		t.Fatalf("unlock memory failed: %v", err)
	}

	// 4. 内容漂移拒绝
	if _, err := st.ArchiveMemorySections("archive-note", 90, []int{0, 1}, "deadbeef", "web_user", "admin"); err == nil {
		t.Fatal("stale content hash must be rejected")
	}

	// 5. 归档往返：两个超期段落移出，近期段与无日期段保留
	archive, err := st.ArchiveMemorySections("archive-note", 90, []int{0, 1}, preview.ContentHash, "web_user", "admin")
	if err != nil || archive.SectionCount != 2 {
		t.Fatalf("ArchiveMemorySections failed: %+v err=%v", archive, err)
	}
	got, err := st.GetMemoryBySlugOrID("archive-note")
	if err != nil {
		t.Fatalf("GetMemoryBySlugOrID failed: %v", err)
	}
	if strings.Contains(got.Content, "结论A") || strings.Contains(got.Content, "子段C") {
		t.Fatal("archived sections must be removed from content")
	}
	if !strings.Contains(got.Content, "结论D") || !strings.Contains(got.Content, "部署约定") || !strings.Contains(got.Content, "已归档 2 段历史记录") {
		t.Fatalf("kept content must survive: %s", got.Content)
	}
	if len(got.Content) >= len(content) {
		t.Fatalf("content must shrink: %d -> %d", len(content), len(got.Content))
	}

	// 6. 归档记录可查，原文保留
	archives, err := st.ListMemoryArchives("archive-note")
	if err != nil || len(archives) != 1 || archives[0].SectionCount != 2 {
		t.Fatalf("ListMemoryArchives unexpected: %+v err=%v", archives, err)
	}
	full, err := st.GetMemoryArchive("archive-note", archives[0].ID)
	if err != nil || !strings.Contains(full.Content, "结论A") || !strings.Contains(full.Content, "子段C") {
		t.Fatalf("GetMemoryArchive content unexpected: %+v err=%v", full, err)
	}

	// 7. revisions 快照可回滚还原被归档段落
	revs, err := st.ListMemoryRevisions(mem.ID, 5)
	if err != nil || len(revs) == 0 {
		t.Fatalf("ListMemoryRevisions unexpected: %+v err=%v", revs, err)
	}
	if _, _, err := st.RollbackMemoryRevision(mem.ID, revs[0].ID, "admin"); err != nil {
		t.Fatalf("RollbackMemoryRevision failed: %v", err)
	}
	got, err = st.GetMemoryBySlugOrID("archive-note")
	if err != nil || !strings.Contains(got.Content, "结论A") {
		t.Fatalf("rollback must restore archived sections: %v", err)
	}

	// 8. 重新归档后体检不再报 append_bloat（模拟超过 12KB 的膨胀正文）
	big := content + strings.Repeat("\n- 追加流水行内容用于触发体积阈值测试数据 1234567890abcdefghij", 400)
	if _, err := st.UpdateMemoryWithActor(mem.ID, VaultMemory{Slug: "archive-note", Title: "归档样例", Category: "note", Content: big, UpdatedByType: "web_user"}, "web_user", "admin", "web.update"); err != nil {
		t.Fatalf("inflate content failed: %v", err)
	}
	rep, err := st.RunMemoryAudit(60)
	if err != nil {
		t.Fatalf("RunMemoryAudit failed: %v", err)
	}
	bloatFound := false
	for _, f := range rep.Findings {
		if f.Check == "append_bloat" && f.Slug == "archive-note" {
			bloatFound = true
		}
	}
	if !bloatFound {
		t.Fatal("expected append_bloat before archive")
	}
	preview2, err := st.PreviewMemoryArchive(mem.ID, 90)
	if err != nil {
		t.Fatalf("PreviewMemoryArchive failed: %v", err)
	}
	all := make([]int, 0, len(preview2.Sections))
	for _, s := range preview2.Sections {
		all = append(all, s.Index)
	}
	if _, err := st.ArchiveMemorySections(mem.ID, 90, all, preview2.ContentHash, "web_user", "admin"); err != nil {
		t.Fatalf("re-archive failed: %v", err)
	}
	rep, err = st.RunMemoryAudit(60)
	if err != nil {
		t.Fatalf("RunMemoryAudit failed: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Check == "append_bloat" && f.Slug == "archive-note" {
			t.Fatalf("append_bloat should clear after archive, msg=%s", f.Message)
		}
	}

	// 9. API 鉴权：未登录 401、viewer 403、admin 200
	noSessRec := httptest.NewRecorder()
	mux.ServeHTTP(noSessRec, httptest.NewRequest(http.MethodGet, "/api/vault/memories/"+mem.ID+"/archive/preview", nil))
	if noSessRec.Code != http.StatusUnauthorized {
		t.Fatalf("preview without session expected 401, got %d", noSessRec.Code)
	}
	adminSess := newTestSession("admin")
	viewerSess := newTestSession("viewer")
	denyRec := httptest.NewRecorder()
	mux.ServeHTTP(denyRec, secureReq(viewerSess, http.MethodPost, "/api/vault/memories/"+mem.ID+"/archive", `{"days":90,"sections":[0],"content_hash":"x"}`, true))
	if denyRec.Code != http.StatusForbidden {
		t.Fatalf("viewer archive expected 403, got %d", denyRec.Code)
	}
	okRec := httptest.NewRecorder()
	mux.ServeHTTP(okRec, secureReq(adminSess, http.MethodGet, "/api/vault/memories/"+mem.ID+"/archive/preview", "", false))
	if okRec.Code != http.StatusOK {
		t.Fatalf("admin preview expected 200, got %d %s", okRec.Code, okRec.Body.String())
	}
	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, secureReq(adminSess, http.MethodGet, "/api/vault/memories/"+mem.ID+"/archives", "", false))
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), "section_count") {
		t.Fatalf("admin archives list expected 200 with fields, got %d %s", listRec.Code, listRec.Body.String())
	}
}

// TestVaultMCPGetMemoryIncludeArchive get_memory include_archive=true 经 MCP 协议附带归档数组
func TestVaultMCPGetMemoryIncludeArchive(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	mem, err := st.CreateMemory(VaultMemory{
		Slug:     "mcp-arch",
		Title:    "MCP 归档样例",
		Category: "note",
		Content:  "## 2020-01-01 旧段\n- 内容X",
	})
	if err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}
	_, token, err := st.CreateToken(VaultTokenInput{
		Name:   "arch-agent",
		Scopes: []string{"memory:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	preview, err := st.PreviewMemoryArchive(mem.ID, 90)
	if err != nil || len(preview.Sections) != 1 {
		t.Fatalf("preview unexpected: %+v err=%v", preview, err)
	}
	if _, err := st.ArchiveMemorySections(mem.ID, 90, []int{0}, preview.ContentHash, "web_user", "admin"); err != nil {
		t.Fatalf("archive failed: %v", err)
	}

	// 默认（include_archive 缺省 false）：不返回 archives
	rec := mcpCall(t, mux, token, "", `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"get_memory","arguments":{"slug":"mcp-arch"}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("default get_memory failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "archives") {
		t.Fatalf("default get_memory should omit archives: %s", rec.Body.String())
	}

	// include_archive=true：archives 数组携带归档原文
	rec2 := mcpCall(t, mux, token, "", `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"get_memory","arguments":{"slug":"mcp-arch","include_archive":true}}}`)
	if rec2.Code != http.StatusOK {
		t.Fatalf("include_archive call failed: %d %s", rec2.Code, rec2.Body.String())
	}
	if !strings.Contains(rec2.Body.String(), "archives") || !strings.Contains(rec2.Body.String(), "内容X") {
		t.Fatalf("archives not returned via MCP: %s", rec2.Body.String())
	}
}

// TestVaultFTSSearch FTS5 全文检索：中文子串命中+高亮、短查询回退、触发器同步、pinned 加权
func TestVaultFTSSearch(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	if !st.vaultFTSSearchable() {
		t.Fatal("FTS5 trigram virtual table should be created by migrate")
	}

	pinned, err := st.CreateMemory(VaultMemory{
		Slug: "fts-pinned", Title: "部署规范备忘", Category: "command",
		Summary: "原子部署与备份", Pinned: true,
		Content: "灰度发布时先备份 agent_vault 数据库，再执行原子替换二进制与 systemctl restart。",
	})
	if err != nil {
		t.Fatalf("CreateMemory pinned failed: %v", err)
	}
	normal, err := st.CreateMemory(VaultMemory{
		Slug: "fts-normal", Title: "排障记录", Category: "note",
		Content: "昨晚隧道掉线，重播日志发现是证书续期时重启了转发进程，灰度期间注意先停 watchdog。",
	})
	if err != nil {
		t.Fatalf("CreateMemory normal failed: %v", err)
	}

	// 1. 中文 ≥3 字子串命中，snippet 带【】高亮
	hits := st.searchMemoriesHybrid("原子替换", "", 10)
	if len(hits) != 1 || hits[0].Key != "fts-pinned" {
		t.Fatalf("expected fts-pinned hit, got %+v", hits)
	}
	if !strings.Contains(hits[0].Snippet, "【") {
		t.Fatalf("snippet should highlight with 【】: %q", hits[0].Snippet)
	}

	// 1b. slug 列已入索引：按标识可搜
	hits = st.searchMemoriesHybrid("fts-pinned", "", 10)
	if len(hits) != 1 || hits[0].Key != "fts-pinned" {
		t.Fatalf("slug search unexpected: %+v", hits)
	}

	// 1c. 多词查询先走严格 AND：每个词都出现在同一条记忆时优先命中
	hits = st.searchMemoriesHybrid("原子替换 systemctl", "", 10)
	if len(hits) != 1 || hits[0].Key != "fts-pinned" {
		t.Fatalf("multi-word AND unexpected: %+v", hits)
	}
	if hits[0].MatchMode != "fts_and" {
		t.Fatalf("strict AND hit should be marked fts_and: %+v", hits)
	}

	// 1c-2. 严格 AND 无结果时按 OR 降级补齐（召回优先），降级结果必须带 fts_or 标记，
	// 便于前端区分"精确命中"与"降级召回"。
	hits = st.searchMemoriesHybrid("原子替换 watchdog", "", 10)
	if len(hits) != 2 {
		t.Fatalf("progressive OR fallback unexpected: %+v", hits)
	}
	for _, h := range hits {
		if h.MatchMode != "fts_or" {
			t.Fatalf("relaxed hit should be marked fts_or: %+v", h)
		}
	}

	// 2. 两处都含的关键词：pinned 加权后排前
	hits = st.searchMemoriesHybrid("灰度", "", 10)
	if len(hits) != 2 || hits[0].Key != "fts-pinned" {
		t.Fatalf("pinned boost ordering unexpected: %+v", hits)
	}

	// 3. 短查询（2 字）回退包含匹配
	hits = st.searchMemoriesHybrid("掉线", "", 10)
	if len(hits) != 1 || hits[0].Key != "fts-normal" {
		t.Fatalf("short query fallback unexpected: %+v", hits)
	}

	// 4. 更新正文后索引同步：旧词不再命中，新词命中
	if _, err := st.UpdateMemoryWithActor(normal.ID, VaultMemory{
		Slug: "fts-normal", Title: "排障记录", Category: "note",
		Content: "昨晚隧道掉线，根因是磁盘打满导致录制中断，已清理并加监控。",
	}, "web_user", "admin", "web.update"); err != nil {
		t.Fatalf("update memory failed: %v", err)
	}
	hits = st.searchMemoriesHybrid("证书续期", "", 10)
	if len(hits) != 0 {
		t.Fatalf("stale keyword must not hit after update: %+v", hits)
	}
	hits = st.searchMemoriesHybrid("磁盘打满", "", 10)
	if len(hits) != 1 || hits[0].Key != "fts-normal" {
		t.Fatalf("new keyword must hit after update: %+v", hits)
	}

	// 5. 删除记忆后索引同步
	if _, err := st.DeleteMemory(pinned.ID); err != nil {
		t.Fatalf("delete memory failed: %v", err)
	}
	hits = st.searchMemoriesHybrid("原子替换", "", 10)
	if len(hits) != 0 {
		t.Fatalf("deleted memory must not hit: %+v", hits)
	}

	// 6. ASCII ≥3 字符查询同样走 FTS
	hits = st.searchMemoriesHybrid("watchdog", "", 10)
	if len(hits) > 0 {
		t.Fatalf("removed keyword must not hit: %+v", hits)
	}
}

// TestVaultFTSHandoffsPrompts FTS5 扩展：接力棒/Prompt 全文检索、template 高亮、索引同步与回退
func TestVaultFTSHandoffsPrompts(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	handoff, _, err := st.UpsertHandoff(VaultHandoff{
		Project:   "server-status",
		Title:     "知识库运营增强",
		Status:    "in_progress",
		Branch:    "master",
		Summary:   "密钥台账与检索增强",
		Done:      []string{"整库备份上线，含云盘上传通道"},
		NextSteps: []string{"等用户在面板验收归档功能"},
	})
	if err != nil {
		t.Fatalf("UpsertHandoff failed: %v", err)
	}
	prompt, err := st.CreatePrompt(VaultPrompt{
		Name:        "release-checklist",
		Title:       "发布检查清单",
		Category:    "release",
		Description: "发布前逐项自查",
		Tags:        []string{"release", "checklist"},
		Template:    "发布前请确认：灰度发布已验证，回滚方案已备好。",
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("CreatePrompt failed: %v", err)
	}

	// 1. 接力棒 done 列表内容命中（无 snippet，JSON 列不出高亮）
	hits := st.searchHandoffsHybrid("云盘上传通道", "", 10)
	if len(hits) != 1 || hits[0].Key != "server-status" || hits[0].Snippet != "" {
		t.Fatalf("handoff hit unexpected: %+v", hits)
	}

	// 2. Prompt template 命中且 snippet 带【】高亮
	hits = st.searchPromptsHybrid("回滚方案已备好", "", true, 10)
	if len(hits) != 1 || hits[0].Key != "release-checklist" {
		t.Fatalf("prompt hit unexpected: %+v", hits)
	}
	if !strings.Contains(hits[0].Snippet, "【") {
		t.Fatalf("prompt snippet should highlight: %q", hits[0].Snippet)
	}

	// 3. 命中只在 name/title 时 snippet 无高亮 → 清空，回退 description 展示
	hits = st.searchPromptsHybrid("发布检查清单", "", true, 10)
	if len(hits) != 1 || hits[0].Snippet != "" {
		t.Fatalf("name-only hit should clear snippet: %+v", hits)
	}

	// 4. 2 字短查询回退包含匹配
	hits = st.searchHandoffsHybrid("验收", "", 10)
	if len(hits) != 1 || hits[0].Key != "server-status" {
		t.Fatalf("short query fallback unexpected: %+v", hits)
	}

	// 5. 状态更新后索引同步（FTS status 列来自 JOIN，验证可命中且状态刷新）
	if _, err := st.UpdateHandoffStatus(handoff.Project, "ready_for_review"); err != nil {
		t.Fatalf("UpdateHandoffStatus failed: %v", err)
	}
	hits = st.searchHandoffsHybrid("云盘上传通道", "", 10)
	if len(hits) != 1 || hits[0].Category != "ready_for_review" {
		t.Fatalf("status sync unexpected: %+v", hits)
	}

	// 6. Search/SearchAllForWeb 集成：type 过滤命中 + 全局检索出 handoff/prompt
	tok, _, err := st.CreateToken(VaultTokenInput{Name: "fts-agent", Scopes: []string{"memory:read"}}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	all, err := st.Search(tok, "灰度发布", "all", "", 30)
	if err != nil {
		t.Fatalf("Search failed: %v", err)
	}
	foundPrompt := false
	for _, h := range all {
		if h.Type == "prompt" && h.Key == "release-checklist" {
			foundPrompt = true
		}
	}
	if !foundPrompt {
		t.Fatalf("Search(all) should include prompt hit: %+v", all)
	}
	handoffHits, err := st.SearchAllForWeb("云盘上传通道", 50)
	if err != nil {
		t.Fatalf("SearchAllForWeb failed: %v", err)
	}
	foundHandoff := false
	for _, h := range handoffHits {
		if h.Type == "handoff" && h.Key == "server-status" {
			foundHandoff = true
		}
	}
	if !foundHandoff {
		t.Fatalf("SearchAllForWeb should include handoff hit: %+v", handoffHits)
	}

	// 7. 删除 Prompt 后索引同步
	if _, err := st.DeletePrompt(prompt.ID); err != nil {
		t.Fatalf("DeletePrompt failed: %v", err)
	}
	hits = st.searchPromptsHybrid("回滚方案已备好", "", true, 10)
	if len(hits) != 0 {
		t.Fatalf("deleted prompt must not hit: %+v", hits)
	}
}

// TestVaultAuditArchive 审计流水滚动裁剪时自动归档：主表保 5000、溢出行进归档表、归档按期清理
func TestVaultAuditArchive(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	// 5100 条写入触发滚动裁剪（每 100 条一次）
	for i := 0; i < 5100; i++ {
		st.RecordAccessLog("agent_token", "archive-agent", "192.0.2.10", "mcp.test", "memory", fmt.Sprintf("t%d", i), "allow", "", false)
	}
	var live int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM vault_access_logs`).Scan(&live); err != nil {
		t.Fatalf("count live failed: %v", err)
	}
	if live > vaultMaxAuditRows {
		t.Fatalf("live rows should be capped at %d, got %d", vaultMaxAuditRows, live)
	}
	var archived int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM vault_audit_archive`).Scan(&archived); err != nil {
		t.Fatalf("count archive failed: %v", err)
	}
	if archived < 5100-live {
		t.Fatalf("archived rows should cover overflow: archived=%d live=%d", archived, live)
	}
	// 归档行内容完整：溢出的 t0 一定进了归档（同秒 created_at 并列，不能按时间排序取"最早"）
	var actor, action string
	if err := st.db.QueryRow(`SELECT actor_name, action FROM vault_audit_archive WHERE target_name = 't0'`).Scan(&actor, &action); err != nil {
		t.Fatalf("archived t0 missing: %v", err)
	}
	if actor != "archive-agent" || action != "mcp.test" {
		t.Fatalf("archived row fields unexpected: actor=%s action=%s", actor, action)
	}

	// 回填一条超期归档行，再触发一轮裁剪 → 应被 365 天保留期清理
	old := time.Now().UTC().AddDate(0, 0, -400).Format(time.RFC3339)
	if _, err := st.db.Exec(`INSERT INTO vault_audit_archive (id, created_at, actor_type, actor_name, client_ip, action, target_type, target_name, decision, reason, archived_at)
		VALUES ('arc_old', ?, 'agent_token', 'old-agent', '192.0.2.9', 'mcp.old', 'memory', 'old', 'allow', '', ?)`, old, old); err != nil {
		t.Fatalf("seed old archive row failed: %v", err)
	}
	for i := 0; i < 100; i++ {
		st.RecordAccessLog("agent_token", "archive-agent", "192.0.2.10", "mcp.test", "memory", fmt.Sprintf("u%d", i), "allow", "", false)
	}
	var oldCount int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM vault_audit_archive WHERE id = 'arc_old'`).Scan(&oldCount); err != nil {
		t.Fatalf("check pruned row failed: %v", err)
	}
	if oldCount != 0 {
		t.Fatal("expired archive row should be pruned")
	}

	// 统计接口
	stats, err := st.AuditArchiveStats()
	if err != nil || stats.LiveRows <= 0 || stats.ArchivedRows <= 0 || len(stats.Monthly) == 0 {
		t.Fatalf("AuditArchiveStats unexpected: %+v err=%v", stats, err)
	}
}

// TestVaultOpsDigestSummary 运营摘要聚合：总调用/拒绝/最活跃动作/密钥取用 TOP
func TestVaultOpsDigestSummary(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	for i := 0; i < 3; i++ {
		st.RecordAccessLog("agent_token", "digest-agent", "192.0.2.10", "mcp.get_memory", "memory", "some-slug", "allow", "", false)
	}
	st.RecordAccessLog("agent_token", "digest-agent", "192.0.2.10", "mcp.get_secret", "secret", "api_key_a", "allow", "env=dev", false)
	st.RecordAccessLog("agent_token", "digest-agent", "192.0.2.10", "mcp.get_secret", "secret", "api_key_a", "allow", "env=dev", false)
	st.RecordAccessLog("agent_token", "bad-actor", "192.0.2.99", "mcp.get_secret", "secret", "prod_key", "deny", "env_not_allowed", false)

	ops, err := st.OpsDigestSummary(time.Now().UTC().Add(-24 * time.Hour))
	if err != nil {
		t.Fatalf("OpsDigestSummary failed: %v", err)
	}
	if ops.TotalCalls != 6 || ops.DenyCount != 1 {
		t.Fatalf("unexpected ops counts: %+v", ops)
	}
	foundAction := false
	for _, nc := range ops.TopActions {
		if nc.Name == "mcp.get_memory" && nc.Count == 3 {
			foundAction = true
		}
	}
	if !foundAction {
		t.Fatalf("top actions missing mcp.get_memory: %+v", ops.TopActions)
	}
	if len(ops.SecretTops) != 1 || ops.SecretTops[0].Name != "api_key_a" || ops.SecretTops[0].Count != 2 {
		t.Fatalf("secret tops unexpected: %+v", ops.SecretTops)
	}

	// 日报渲染：有活动即包含运营摘要小节
	subject, body := renderVaultDigestEmail(&VaultAgentMemoryDigest{GeneratedAt: time.Now().UTC().Format(time.RFC3339), WindowHours: 24}, nil, ops, time.Now().UTC())
	if !strings.Contains(body, "近 24h 运营摘要") || !strings.Contains(body, "vault 调用 6 次") || !strings.Contains(body, "api_key_a×2") {
		t.Fatalf("ops section missing in digest email: subject=%q", subject)
	}
}

// TestVaultDigestOpsSummaryHasContent 有 vault 活动但零记忆变更时，日报不再静默（运营摘要计入 hasContent）
func TestVaultDigestOpsSummaryHasContent(t *testing.T) {
	st, _ := setupVaultTestEnv(t)
	st.RecordAccessLog("agent_token", "ops-agent", "192.0.2.10", "mcp.get_memory", "memory", "slug-x", "allow", "", false)

	var sentCount int
	var lastBody string
	sched := &vaultDigestScheduler{
		mailResolver: func() *alertEmailConfig {
			return &alertEmailConfig{To: []string{"ops@example.com"}}
		},
		sender: func(_ *alertEmailConfig, subject, htmlBody string) error {
			sentCount++
			lastBody = htmlBody
			return nil
		},
		nowFunc: func() time.Time {
			return time.Date(2026, 11, 30, 10, 0, 0, 0, time.Local)
		},
	}
	res, err := sched.SendNow(st, 24, false)
	if err != nil || !res.Sent || res.Skipped || sentCount != 1 {
		t.Fatalf("ops-only activity should send digest: res=%+v err=%v sent=%d", res, err, sentCount)
	}
	if !strings.Contains(lastBody, "近 24h 运营摘要") {
		t.Fatal("digest body should contain ops summary section")
	}
}

// TestVaultCLIOpsInspect vault-cli 巡检底层方法：疑似废弃密钥与冷记忆候选预览
func TestVaultCLIOpsInspect(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	sec, err := st.CreateSecret(VaultSecretInput{
		Name: "old_unused", Title: "老旧未用", SecretType: "api_key", Env: "dev", Value: "sk-old-unused-123456", AgentReadable: true,
	})
	if err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}
	old := time.Now().UTC().AddDate(0, 0, -120).Format(time.RFC3339)
	if _, err := st.db.Exec(`UPDATE vault_secrets SET created_at = ? WHERE id = ?`, old, sec.ID); err != nil {
		t.Fatalf("backdate failed: %v", err)
	}
	fresh, err := st.CreateSecret(VaultSecretInput{
		Name: "young_key", Title: "新密钥", SecretType: "api_key", Env: "dev", Value: "sk-young-12345678", AgentReadable: true,
	})
	if err != nil {
		t.Fatalf("CreateSecret young failed: %v", err)
	}

	unused, err := st.ListSuspectUnusedSecrets(0)
	if err != nil {
		t.Fatalf("ListSuspectUnusedSecrets failed: %v", err)
	}
	foundOld, foundYoung := false, false
	for _, s := range unused {
		if s.ID == sec.ID {
			foundOld = true
		}
		if s.ID == fresh.ID {
			foundYoung = true
		}
	}
	if !foundOld || foundYoung {
		t.Fatalf("suspect-unused filtering wrong: foundOld=%v foundYoung=%v list=%d", foundOld, foundYoung, len(unused))
	}

	coldMem, err := st.CreateMemory(VaultMemory{Slug: "cold-candidate", Title: "冷记忆候选", Category: "note", Content: "很久没人读"})
	if err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}
	hotMem, err := st.CreateMemory(VaultMemory{Slug: "hot-memory", Title: "热记忆", Category: "note", Content: "常被读取"})
	if err != nil {
		t.Fatalf("CreateMemory hot failed: %v", err)
	}
	st.RecordMemoryRead(hotMem.ID)
	if _, err := st.db.Exec(`UPDATE vault_memories SET created_at = ? WHERE id IN (?, ?)`, old, coldMem.ID, hotMem.ID); err != nil {
		t.Fatalf("backdate memories failed: %v", err)
	}
	pinnedMem, err := st.CreateMemory(VaultMemory{Slug: "pinned-cold", Title: "置顶但不热", Category: "note", Content: "置顶豁免", Pinned: true})
	if err != nil {
		t.Fatalf("CreateMemory pinned failed: %v", err)
	}
	if _, err := st.db.Exec(`UPDATE vault_memories SET created_at = ? WHERE id = ?`, old, pinnedMem.ID); err != nil {
		t.Fatalf("backdate pinned failed: %v", err)
	}

	cold, err := st.ListColdMemories(0)
	if err != nil {
		t.Fatalf("ListColdMemories failed: %v", err)
	}
	foundCold, foundHot, foundPinned := false, false, false
	for _, m := range cold {
		switch m.ID {
		case coldMem.ID:
			foundCold = true
		case hotMem.ID:
			foundHot = true
		case pinnedMem.ID:
			foundPinned = true
		}
	}
	if !foundCold || foundHot || foundPinned {
		t.Fatalf("cold filtering wrong: cold=%v hot=%v pinned=%v list=%d", foundCold, foundHot, foundPinned, len(cold))
	}
}

// TestVaultBackupAPIAndAuditWSGuards 备份 API 的 RBAC/CSRF 守卫与审计 WS 未授权/恶意 Origin 握手拒绝
func TestVaultBackupAPIAndAuditWSGuards(t *testing.T) {
	st, mux := setupVaultTestEnv(t)
	adminSess := newTestSession("admin")

	// 备份状态：未登录 401、无 CSRF 的 POST 403、管理员 GET 200
	noSessRec := httptest.NewRecorder()
	mux.ServeHTTP(noSessRec, httptest.NewRequest(http.MethodGet, "/api/vault/backup", nil))
	if noSessRec.Code != http.StatusUnauthorized {
		t.Fatalf("backup status without session expected 401, got %d", noSessRec.Code)
	}
	noCSRFRec := httptest.NewRecorder()
	mux.ServeHTTP(noCSRFRec, secureReq(adminSess, http.MethodPost, "/api/vault/backup/run", `{}`, false))
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("backup run without CSRF expected 403, got %d", noCSRFRec.Code)
	}
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, secureReq(adminSess, http.MethodGet, "/api/vault/backup", "", true))
	if getRec.Code != http.StatusOK {
		t.Fatalf("backup status with session expected 200, got %d %s", getRec.Code, getRec.Body.String())
	}

	// 审计 WS：未登录握手必须失败；已登录但恶意 Origin（CSWSH）也必须失败
	wsNoAuth := httptest.NewRecorder()
	wsReq := httptest.NewRequest(http.MethodGet, "/ws/vault-audit", nil)
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	wsReq.Header.Set("Sec-WebSocket-Version", "13")
	wsReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	mux.ServeHTTP(wsNoAuth, wsReq)
	if wsNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("audit ws without session expected 401, got %d", wsNoAuth.Code)
	}

	wsEvil := httptest.NewRecorder()
	wsReq2 := secureReq(adminSess, http.MethodGet, "/ws/vault-audit", "", false)
	wsReq2.Header.Set("Connection", "Upgrade")
	wsReq2.Header.Set("Upgrade", "websocket")
	wsReq2.Header.Set("Sec-WebSocket-Version", "13")
	wsReq2.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	wsReq2.Header.Set("Origin", "https://evil.example.com")
	mux.ServeHTTP(wsEvil, wsReq2)
	if wsEvil.Code != http.StatusForbidden {
		t.Fatalf("audit ws must reject cross-site origin (CSWSH) with 403, got %d", wsEvil.Code)
	}
	_ = st
}

// TestVaultBatch1SectionReadSearchAndTempToken 覆盖 Batch 1：
// 1. get_memory outline_only / section 按节读取（含代码围栏内 # 注释不误判）
// 2. vault_search 返回命中所处小节标题 section
// 3. save_handoff(status=done) 返回沉淀引导 distill_hint 与 RunMemoryAudit 检出 stale_handoff
// 4. issueTempVaultToken 临时令牌签发与非法 TTL 校验
func TestVaultBatch1SectionReadSearchAndTempToken(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	_, err := st.CreateMemory(VaultMemory{
		Slug:     "deploy-guide",
		Title:    "部署手册",
		Category: "note",
		Summary:  "服务部署与排障指南",
		Content: strings.Join([]string{
			"# 部署手册",
			"总览说明",
			"## 环境准备",
			"安装依赖与配置目录",
			"```bash",
			"# 这不是标题，是脚本注释",
			"echo hello",
			"```",
			"## 部署步骤",
			"执行 systemctl restart server-status 完成发布",
			"### 回滚方案",
			"切回上一版本二进制并重启",
			"## 常见故障",
			"检查端口冲突与 SQLite 权限",
		}, "\n"),
	})
	if err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}

	_, plainTok, err := st.CreateToken(VaultTokenInput{
		Name:   "batch1-agent",
		Scopes: []string{"memory:read", "memory:write", "ops:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	// 1. outline_only 仅返回大纲且不返回正文，跳过代码块内 # 注释
	outRec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_memory","arguments":{"slug":"deploy-guide","outline_only":true}}}`)
	if outRec.Code != http.StatusOK {
		t.Fatalf("outline_only status=%d body=%s", outRec.Code, outRec.Body.String())
	}
	outBody := outRec.Body.String()
	if !strings.Contains(outBody, "部署步骤") || !strings.Contains(outBody, "常见故障") {
		t.Fatalf("outline_only should list headings: %s", outBody)
	}
	if strings.Contains(outBody, "这不是标题") || strings.Contains(outBody, "systemctl restart") {
		t.Fatalf("outline_only should skip fenced comment and omit content: %s", outBody)
	}

	// 2. section 按节读取应包含子节（### 回滚方案）但不包含后续同级节（## 常见故障）
	secRec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_memory","arguments":{"slug":"deploy-guide","section":"部署步骤"}}}`)
	if secRec.Code != http.StatusOK {
		t.Fatalf("section status=%d body=%s", secRec.Code, secRec.Body.String())
	}
	secBody := secRec.Body.String()
	if !strings.Contains(secBody, "systemctl restart") || !strings.Contains(secBody, "回滚方案") {
		t.Fatalf("section should include matched section and subsection: %s", secBody)
	}
	if strings.Contains(secBody, "检查端口冲突") {
		t.Fatalf("section should not include next sibling section: %s", secBody)
	}

	// 3. 不存在的小节返回错误并附带 available_sections
	missRec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_memory","arguments":{"slug":"deploy-guide","section":"不存在的章节"}}}`)
	if !strings.Contains(missRec.Body.String(), "available_sections") {
		t.Fatalf("missing section should return available_sections: %s", missRec.Body.String())
	}

	// 4. vault_search 返回 section 字段定位命中小节（响应 JSON 序列化可能带空格/转义，按字段名与标题值宽松断言）
	searchRec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"systemctl"}}}`)
	if !strings.Contains(searchRec.Body.String(), "section") || !strings.Contains(searchRec.Body.String(), "部署步骤") {
		t.Fatalf("vault_search should report matched section heading: %s", searchRec.Body.String())
	}

	// 5. save_handoff(status=done) 返回 distill_hint
	doneRec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"save_handoff","arguments":{"project":"proj-done","title":"收尾任务","status":"done"}}}`)
	if !strings.Contains(doneRec.Body.String(), "distill_hint") {
		t.Fatalf("done handoff should include distill_hint: %s", doneRec.Body.String())
	}

	// 6. RunMemoryAudit 检出超期未更新的 in_progress 交接棒
	staleH, _, err := st.UpsertHandoff(VaultHandoff{
		Project: "proj-stale",
		Title:   "长期搁置任务",
		Status:  "in_progress",
		Summary: "两周前暂停",
	})
	if err != nil {
		t.Fatalf("UpsertHandoff failed: %v", err)
	}
	oldTS := time.Now().UTC().AddDate(0, 0, -20).Format(time.RFC3339)
	if _, err := st.db.Exec(`UPDATE vault_handoffs SET updated_at = ? WHERE id = ?`, oldTS, staleH.ID); err != nil {
		t.Fatalf("backdate handoff failed: %v", err)
	}
	auditRep, err := st.RunMemoryAudit(60)
	if err != nil {
		t.Fatalf("RunMemoryAudit failed: %v", err)
	}
	foundStaleHandoff := false
	for _, f := range auditRep.Findings {
		if f.Check == "stale_handoff" && f.Slug == "proj-stale" {
			foundStaleHandoff = true
			break
		}
	}
	if !foundStaleHandoff {
		t.Fatalf("expected stale_handoff finding for proj-stale, got %+v", auditRep.Findings)
	}

	// 7. issueTempVaultToken 正常签发与非法 TTL 拒绝
	tempTok, tempPlain, tempTTL, err := issueTempVaultToken(st, []string{"--ttl=2h", "--scope=ops:read,memory:read", "--name=temp-audit"})
	if err != nil {
		t.Fatalf("issueTempVaultToken failed: %v", err)
	}
	if tempTTL != 2*time.Hour || !strings.HasPrefix(tempPlain, "svt_") || tempTok.ExpiresAt == "" {
		t.Fatalf("unexpected temp token result: ttl=%v plain=%s expires=%s", tempTTL, tempPlain, tempTok.ExpiresAt)
	}
	if _, _, _, err := issueTempVaultToken(st, []string{"--ttl=200h"}); err == nil {
		t.Fatal("expected error for ttl > 72h")
	}
}

// TestVaultBatch2AliasesTTLRotationAndDrift 覆盖 Batch 2：
// 1. 记忆 aliases 别名写入、FTS5（≥3 rune）与短词（2 字中文）检索命中
// 2. 记忆 verified_at / ttl_days 保质期过期在 get_memory 与 RunMemoryAudit 中的提醒
// 3. 密钥 rotate_after_days 轮换周期在 RunMemoryAudit 中产出 secret_rotation_due
// 4. RunMemoryAudit 本地服务器端口配置漂移检测 config_drift
func TestVaultBatch2AliasesTTLRotationAndDrift(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	_, plainTok, err := st.CreateToken(VaultTokenInput{
		Name:   "batch2-agent",
		Scopes: []string{"memory:read", "memory:write", "server:read", "ops:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	// 1. 通过 MCP upsert_memory 写入 aliases / ttl_days / verified=true
	upRec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"upsert_memory","arguments":{"slug":"gateway-routing","title":"网关路由配置","category":"network","aliases":["反代","caddy-proxy"],"ttl_days":30,"verified":true,"content":"所有公网流量经统一入口转发"}}}`)
	// 响应 JSON 为转义内嵌且序列化带空格，按字段名与值宽松断言
	if upRec.Code != http.StatusOK || !strings.Contains(upRec.Body.String(), "operation") || !strings.Contains(upRec.Body.String(), "create") {
		t.Fatalf("upsert_memory with aliases/ttl failed: %d %s", upRec.Code, upRec.Body.String())
	}

	// FTS5 检索 ≥3 rune 别名
	ftsRec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"caddy-proxy"}}}`)
	if !strings.Contains(ftsRec.Body.String(), "gateway-routing") {
		t.Fatalf("FTS5 should find memory by alias caddy-proxy: %s", ftsRec.Body.String())
	}
	// 短词回退检索 2 字中文别名
	shortRec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"反代"}}}`)
	if !strings.Contains(shortRec.Body.String(), "gateway-routing") {
		t.Fatalf("legacy search should find memory by 2-char Chinese alias 反代: %s", shortRec.Body.String())
	}

	// 2. 回拨 verified_at 45 天，验证 get_memory 返回 ttl_expired=true 与 RunMemoryAudit 检出 ttl_expired
	old45 := time.Now().UTC().AddDate(0, 0, -45).Format(time.RFC3339)
	if _, err := st.db.Exec(`UPDATE vault_memories SET verified_at = ? WHERE slug = ?`, old45, "gateway-routing"); err != nil {
		t.Fatalf("backdate verified_at failed: %v", err)
	}
	getRec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_memory","arguments":{"slug":"gateway-routing"}}}`)
	if !strings.Contains(getRec.Body.String(), "ttl_expired") || !strings.Contains(getRec.Body.String(), "超过保质期") {
		t.Fatalf("get_memory should report ttl_expired notice: %s", getRec.Body.String())
	}

	// 3. 创建带 rotate_after_days=30 的密钥并回拨 updated_at 40 天
	sec, err := st.CreateSecret(VaultSecretInput{
		Name:            "demo-rotate-key",
		Title:           "测试轮换密钥",
		SecretType:      "api_key",
		Env:             "dev",
		Value:           "sk-test-rotate-123456",
		RotateAfterDays: 30,
	})
	if err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}
	if sec.RotateAfterDays != 30 {
		t.Fatalf("expected RotateAfterDays=30, got %d", sec.RotateAfterDays)
	}
	old40 := time.Now().UTC().AddDate(0, 0, -40).Format(time.RFC3339)
	if _, err := st.db.Exec(`UPDATE vault_secrets SET updated_at = ? WHERE id = ?`, old40, sec.ID); err != nil {
		t.Fatalf("backdate secret updated_at failed: %v", err)
	}

	// 4. 创建本机服务器档案（含一个在监听的 8080 和一个未监听的 19999）并注入模拟端口扫描器
	if _, err := st.CreateServer(VaultServer{
		Alias: "local-host",
		Name:  "本机宿主机",
		Host:  "127.0.0.1",
		Port:  22,
		Services: []VaultServerService{
			{Name: "web-ok", Port: "8080"},
			{Name: "ghost-svc", Port: "19999"},
		},
	}); err != nil {
		t.Fatalf("CreateServer failed: %v", err)
	}
	oldScanner := vaultAuditPortScanner
	vaultAuditPortScanner = func() ([]PortInfo, error) {
		return []PortInfo{{Port: 8080, Protocol: "tcp"}}, nil
	}
	t.Cleanup(func() { vaultAuditPortScanner = oldScanner })

	rep, err := st.RunMemoryAudit(60)
	if err != nil {
		t.Fatalf("RunMemoryAudit failed: %v", err)
	}
	gotTTL, gotRot, gotDrift, badDrift := false, false, false, false
	for _, f := range rep.Findings {
		switch f.Check {
		case "ttl_expired":
			if f.Slug == "gateway-routing" {
				gotTTL = true
			}
		case "secret_rotation_due":
			if f.Slug == "demo-rotate-key" {
				gotRot = true
			}
		case "config_drift":
			if strings.Contains(f.Message, "19999") {
				gotDrift = true
			}
			if strings.Contains(f.Message, "8080") {
				badDrift = true
			}
		}
	}
	if !gotTTL || !gotRot || !gotDrift || badDrift {
		t.Fatalf("unexpected Batch 2 audit findings: ttl=%v rot=%v drift=%v badDrift=%v findings=%+v", gotTTL, gotRot, gotDrift, badDrift, rep.Findings)
	}
}

// TestVaultMCPGetMemoryBatchAndDefaultLimit 验证：
// 1. list_memories 默认返回上限提升至 50（25 条不被截断）
// 2. get_memory slugs 批量读取（最多 5 条、支持部分未命中 not_found、超 5 条报错）
// 3. outline_only 不虚增 read_count，正式读取才递增 read_count
func TestVaultMCPGetMemoryBatchAndDefaultLimit(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	for i := 1; i <= 25; i++ {
		_, err := st.CreateMemory(VaultMemory{
			Slug:     fmt.Sprintf("mem-item-%02d", i),
			Title:    fmt.Sprintf("测试记忆 %02d", i),
			Category: "note",
			Content:  fmt.Sprintf("# 标题 %02d\n正文内容 %02d", i, i),
		})
		if err != nil {
			t.Fatalf("CreateMemory %d failed: %v", i, err)
		}
	}

	_, plainTok, err := st.CreateToken(VaultTokenInput{
		Name:   "batch-read-agent",
		Scopes: []string{"memory:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	// 1. list_memories 默认 limit=50，25 条全部返回
	listRec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_memories","arguments":{}}}`)
	// 响应 JSON 为转义内嵌且冒号后带空格，按转义形态精确断言
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), `\"count\": 25`) {
		t.Fatalf("list_memories default limit should return all 25 items: %d %s", listRec.Code, listRec.Body.String())
	}

	// 2. outline_only 不计入 read_count
	_ = mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_memory","arguments":{"slug":"mem-item-01","outline_only":true}}}`)
	m1, err := st.GetMemoryBySlugOrID("mem-item-01")
	if err != nil || m1.ReadCount != 0 {
		t.Fatalf("outline_only must not increment read_count, got %d (err=%v)", m1.ReadCount, err)
	}

	// 3. slugs 批量读取 2 条存在的 + 1 条不存在的
	batchRec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_memory","arguments":{"slugs":["mem-item-01","mem-item-02","mem-missing"]}}}`)
	body := batchRec.Body.String()
	if batchRec.Code != http.StatusOK || !strings.Contains(body, "mem-item-01") || !strings.Contains(body, "mem-item-02") || !strings.Contains(body, "mem-missing") {
		t.Fatalf("batch get_memory unexpected response: %d %s", batchRec.Code, body)
	}
	m1, _ = st.GetMemoryBySlugOrID("mem-item-01")
	m2, _ := st.GetMemoryBySlugOrID("mem-item-02")
	if m1.ReadCount != 1 || m2.ReadCount != 1 {
		t.Fatalf("expected both memories read_count=1 after batch read, got m1=%d m2=%d", m1.ReadCount, m2.ReadCount)
	}

	// 4. 超过 5 条拒绝
	tooManyRec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_memory","arguments":{"slugs":["mem-item-01","mem-item-02","mem-item-03","mem-item-04","mem-item-05","mem-item-06"]}}}`)
	if !strings.Contains(tooManyRec.Body.String(), "最多批量读取 5 条") {
		t.Fatalf("expected >5 slugs error, got: %s", tooManyRec.Body.String())
	}
}

// TestVaultSessionBootstrapAndHandoffTimeline 验证：
// 1. UpsertHandoff 连续更新自动记录 recent_timeline（最新在前、上限 5 条）
// 2. session_bootstrap(project, scene) 一次返回已完成接力棒+时间线、匹配场景的子规范（不拉无关子规范）与项目相关记忆
func TestVaultSessionBootstrapAndHandoffTimeline(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	for _, m := range []VaultMemory{
		{Slug: "dev-standard-index", Title: "全局开发规范总纲", Category: "preference", Pinned: true, Locked: true, Content: "# 总纲\n硬红线内容"},
		{Slug: "dev-standard-backend-go", Title: "Go 后端开发规范", Category: "project", Tags: []string{"backend", "go"}, Pinned: true, Content: "# Go 规范\n参数化 SQL 与并发安全"},
		{Slug: "dev-standard-frontend", Title: "前端开发规范", Category: "project", Tags: []string{"frontend", "ui"}, Pinned: true, Content: "# 前端规范\n暗色适配"},
		{Slug: "server-status-notes", Title: "server-status 架构笔记", Category: "project", Summary: "server-status 部署与端口说明", Content: "server-status 单二进制部署在 9000 端口"},
	} {
		if _, err := st.CreateMemory(m); err != nil {
			t.Fatalf("CreateMemory %s failed: %v", m.Slug, err)
		}
	}

	for i := 1; i <= 7; i++ {
		status := "in_progress"
		if i == 7 {
			status = "done"
		}
		_, _, err := st.UpsertHandoff(VaultHandoff{
			Project:     "server-status",
			Title:       "Vault 迭代",
			Status:      status,
			SourceAgent: "workbuddy-win",
			Summary:     fmt.Sprintf("阶段 %d 完成", i),
		})
		if err != nil {
			t.Fatalf("UpsertHandoff %d failed: %v", i, err)
		}
	}
	h, err := st.GetHandoff("server-status")
	if err != nil {
		t.Fatalf("GetHandoff failed: %v", err)
	}
	if len(h.RecentTimeline) != vaultMaxHandoffTimeline {
		t.Fatalf("expected %d timeline entries, got %d (%+v)", vaultMaxHandoffTimeline, len(h.RecentTimeline), h.RecentTimeline)
	}
	if h.RecentTimeline[0].Summary != "阶段 6 完成" {
		t.Fatalf("expected newest timeline entry '阶段 6 完成', got %q", h.RecentTimeline[0].Summary)
	}

	// 验证 Web 端 UpdateHandoffByID 与 UpdateHandoffStatus 同样追加时间线
	if _, err := st.UpdateHandoffByID(h.ID, VaultHandoff{
		Project:     "server-status",
		Title:       "Vault 迭代",
		Status:      "in_progress",
		SourceAgent: "web_user",
		Summary:     "Web 编辑第 8 版",
	}); err != nil {
		t.Fatalf("UpdateHandoffByID failed: %v", err)
	}
	h2, err := st.UpdateHandoffStatus(h.ID, "ready_for_review")
	if err != nil {
		t.Fatalf("UpdateHandoffStatus failed: %v", err)
	}
	if len(h2.RecentTimeline) != vaultMaxHandoffTimeline || h2.RecentTimeline[0].Summary != "Web 编辑第 8 版" {
		t.Fatalf("expected UpdateHandoffByID/Status to append timeline, got %+v", h2.RecentTimeline)
	}

	_, plainTok, err := st.CreateToken(VaultTokenInput{
		Name:   "bootstrap-agent",
		Scopes: []string{"memory:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	rec := mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"session_bootstrap","arguments":{"project":"server-status","scene":"backend_go"}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("session_bootstrap failed: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"阶段 7 完成", "阶段 6 完成", "dev-standard-index", "dev-standard-backend-go", "参数化 SQL 与并发安全", "server-status-notes"} {
		if !strings.Contains(body, want) {
			t.Fatalf("session_bootstrap missing %q in response: %s", want, body)
		}
	}
	if strings.Contains(body, "暗色适配") {
		t.Fatalf("backend_go bootstrap should not include frontend full content: %s", body)
	}
	if !strings.Contains(body, "dev-standard-frontend") {
		t.Fatalf("dev-standard-frontend should appear in other_pinned: %s", body)
	}
}

// TestVaultInsightsFuzzyHandoffNeedsReviewAndSyncRules 覆盖：
// 1. AI 修改记忆自动标 needs_review=true，管理员刷新 verified_at 后消除
// 2. ResolveHandoffFuzzy 支持口语中文名与记忆别名关联匹配接力棒
// 3. GetVaultInsights 聚合 0 命中搜索词、命中率、高频记忆与多 Agent 活跃度
// 4. buildVaultRulesMarkdown 生成口语化规则与置顶规范索引
func TestVaultInsightsFuzzyHandoffNeedsReviewAndSyncRules(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	created, _, err := st.UpsertMemoryByAgent(VaultMemory{
		Slug:     "server-status-arch",
		Title:    "服务器监控面板架构",
		Aliases:  []string{"监控面板", "server-status"},
		Category: "project",
		Pinned:   true,
		Summary:  "单二进制 Go 监控面板说明",
		Content:  "server-status 端口与部署说明",
	}, false, "workbuddy-win", "init")
	if err != nil {
		t.Fatalf("UpsertMemoryByAgent failed: %v", err)
	}
	if !created.NeedsReview {
		t.Fatalf("expected agent-written memory to have NeedsReview=true")
	}
	verified, err := st.UpdateMemoryWithActor(created.ID, VaultMemory{
		Slug:       created.Slug,
		Title:      created.Title,
		Aliases:    created.Aliases,
		Category:   created.Category,
		Pinned:     true,
		Summary:    created.Summary,
		Content:    created.Content,
		VerifiedAt: time.Now().UTC().Add(time.Second).Format(time.RFC3339),
	}, "web_user", "admin", "verify")
	if err != nil {
		t.Fatalf("UpdateMemoryWithActor failed: %v", err)
	}
	if verified.NeedsReview {
		t.Fatalf("expected NeedsReview=false after admin verification, got true")
	}

	if _, _, err := st.UpsertHandoff(VaultHandoff{
		Project:     "server-status",
		Title:       "监控面板迭代",
		Status:      "done",
		SourceAgent: "zcode-win",
		Summary:     "完成最新修复",
	}); err != nil {
		t.Fatalf("UpsertHandoff failed: %v", err)
	}
	h1, fuzzy1, err := st.ResolveHandoffFuzzy("监控面板")
	if err != nil || !fuzzy1 || h1.Project != "server-status" {
		t.Fatalf("expected fuzzy match by title to server-status, got h=%v fuzzy=%v err=%v", h1, fuzzy1, err)
	}
	h2, fuzzy2, err := st.ResolveHandoffFuzzy("服务器监控面板")
	if err != nil || !fuzzy2 || h2.Project != "server-status" {
		t.Fatalf("expected fuzzy match via memory alias/title to server-status, got h=%v fuzzy=%v err=%v", h2, fuzzy2, err)
	}

	_, plainTok, err := st.CreateToken(VaultTokenInput{
		Name:   "workbuddy-win",
		Scopes: []string{"memory:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	_ = mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"监控面板"}}}`)
	_ = mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"不存在的神秘词"}}}`)
	_ = mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"不存在的神秘词"}}}`)
	_ = mcpCall(t, mux, plainTok, "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"session_bootstrap","arguments":{"project":"监控面板","scene":"backend_go"}}}`)

	rep, err := st.GetVaultInsights(30)
	if err != nil {
		t.Fatalf("GetVaultInsights failed: %v", err)
	}
	if rep.SearchTotal != 3 || rep.SearchZeroHit != 2 {
		t.Fatalf("unexpected search stats: total=%d zero=%d", rep.SearchTotal, rep.SearchZeroHit)
	}
	if len(rep.ZeroHitQueries) == 0 || rep.ZeroHitQueries[0].Query != "不存在的神秘词" || rep.ZeroHitQueries[0].Count != 2 {
		t.Fatalf("unexpected zero_hit_queries: %+v", rep.ZeroHitQueries)
	}
	if len(rep.AgentActivity) == 0 || rep.AgentActivity[0].AgentName != "workbuddy-win" || rep.AgentActivity[0].CallsCount < 4 {
		t.Fatalf("unexpected agent_activity: %+v", rep.AgentActivity)
	}

	md := buildVaultRulesMarkdown(st)
	if !strings.Contains(md, "session_bootstrap") || !strings.Contains(md, "server-status-arch") {
		t.Fatalf("unexpected rules markdown: %s", md)
	}
}

// ==================== 功能 1/2/4/5 单元测试 ====================

func TestVaultMCPToolAnnotations(t *testing.T) {
	tok := &VaultToken{
		Name:   "test-agent",
		Scopes: []string{"server:read", "memory:read", "memory:write", "secret:read", "ops:read"},
	}
	tools := buildMCPToolsForToken(tok)
	if len(tools) == 0 {
		t.Fatal("expected non-empty MCP tools")
	}
	foundInboxList := false
	foundInboxResolve := false
	for _, td := range tools {
		if td.Annotations == nil {
			t.Fatalf("tool %s missing MCP ToolAnnotations", td.Name)
		}
		if td.Annotations.ReadOnlyHint == nil || td.Annotations.DestructiveHint == nil {
			t.Fatalf("tool %s missing readOnlyHint/destructiveHint", td.Name)
		}
		if td.Name == "vault_search" && !*td.Annotations.ReadOnlyHint {
			t.Fatalf("vault_search should be readOnlyHint=true")
		}
		if td.Name == "upsert_memory" && *td.Annotations.ReadOnlyHint {
			t.Fatalf("upsert_memory should be readOnlyHint=false")
		}
		if td.Name == "list_inbox" {
			foundInboxList = true
		}
		if td.Name == "resolve_inbox" {
			foundInboxResolve = true
		}
	}
	if !foundInboxList || !foundInboxResolve {
		t.Fatalf("expected list_inbox and resolve_inbox tools to be registered")
	}
}

func TestVaultSearchProgressiveRelaxation(t *testing.T) {
	s, err := NewVaultStore(filepath.Join(t.TempDir(), "vault_search_relax.db"))
	if err != nil {
		t.Fatalf("NewVaultStore failed: %v", err)
	}
	defer s.Close()

	_, err = s.CreateMemory(VaultMemory{
		Slug:     "nginx-proxy-guide",
		Title:    "Nginx 反向代理与 TLS 配置",
		Category: "network",
		Aliases:  []string{"反代", "nginx-tls"},
		Content:  "使用 Nginx 配置 HTTPS 反向代理与 WebSocket 转发。",
		Pinned:   true,
	})
	if err != nil {
		t.Fatalf("CreateMemory failed: %v", err)
	}

	// 含短词 + 不存在的组合词，旧实现会直接 0 命中；渐进降级应能稳定召回
	hits := s.searchMemoriesHybrid("nginx 不存在词", "", 5)
	if len(hits) == 0 || hits[0].Key != "nginx-proxy-guide" {
		t.Fatalf("expected progressive relaxation hit for nginx-proxy-guide, got %+v", hits)
	}
	// 纯 2-rune 短词组合
	shortHits := s.searchMemoriesHybrid("反代 转发", "", 5)
	if len(shortHits) == 0 || shortHits[0].Key != "nginx-proxy-guide" {
		t.Fatalf("expected token_fallback hit for short CJK words, got %+v", shortHits)
	}
}

func TestVaultWikiLinksBidirectional(t *testing.T) {
	s, err := NewVaultStore(filepath.Join(t.TempDir(), "vault_links.db"))
	if err != nil {
		t.Fatalf("NewVaultStore failed: %v", err)
	}
	defer s.Close()

	m1, err := s.CreateMemory(VaultMemory{
		Slug:     "dev-standard-index",
		Title:    "全局开发规范总纲",
		Category: "note",
		Content:  "请阅读 [[backend-go-spec|Go后端规范]] 与 [[missing-doc]]。\n```\n[[ignored-in-code]]\n```",
	})
	if err != nil {
		t.Fatalf("CreateMemory m1 failed: %v", err)
	}
	m2, err := s.CreateMemory(VaultMemory{
		Slug:     "backend-go-spec",
		Title:    "Go 后端开发规范",
		Category: "note",
		Content:  "回看总纲 [[dev-standard-index]]",
	})
	if err != nil {
		t.Fatalf("CreateMemory m2 failed: %v", err)
	}

	out1, back1 := s.GetMemoryGraphLinks(m1.ID, m1.Slug)
	if len(out1) != 2 {
		t.Fatalf("expected 2 out links (ignoring code fence), got %+v", out1)
	}
	if len(back1) != 1 || back1[0].Slug != "backend-go-spec" {
		t.Fatalf("expected backlink from backend-go-spec, got %+v", back1)
	}
	_, back2 := s.GetMemoryGraphLinks(m2.ID, m2.Slug)
	if len(back2) != 1 || back2[0].Slug != "dev-standard-index" {
		t.Fatalf("expected backlink from dev-standard-index, got %+v", back2)
	}
}

func TestVaultCaptureInboxFlow(t *testing.T) {
	s, err := NewVaultStore(filepath.Join(t.TempDir(), "vault_inbox.db"))
	if err != nil {
		t.Fatalf("NewVaultStore failed: %v", err)
	}
	defer s.Close()

	it1, err := s.CreateCaptureInboxItem(VaultCaptureInboxItem{
		SourceAgent:    "workbuddy-win",
		CWD:            `C:\Users\dev\server-status`,
		SessionID:      "sess-001",
		TranscriptPath: `C:\Users\dev\transcript.jsonl`,
		HookEvent:      "FinalStop",
		Summary:        "完成了 FTS5 降级检索改造",
	})
	if err != nil {
		t.Fatalf("CreateCaptureInboxItem failed: %v", err)
	}
	if it1.Project != "server-status" {
		t.Fatalf("expected inferred project server-status, got %q", it1.Project)
	}
	// 同 session_id 重复上报应幂等更新同一条 pending 记录
	it2, err := s.CreateCaptureInboxItem(VaultCaptureInboxItem{
		SourceAgent: "workbuddy-win",
		SessionID:   "sess-001",
		HookEvent:   "FinalStop",
		Summary:     "更新后的会话摘要",
	})
	if err != nil || it2.ID != it1.ID {
		t.Fatalf("expected idempotent update to %s, got %+v err=%v", it1.ID, it2, err)
	}
	res, err := s.ResolveCaptureInboxItem(it1.ID, "promoted", "mem_123", "admin", "已提炼")
	if err != nil || res.Status != "promoted" || res.PromotedMemoryID != "mem_123" {
		t.Fatalf("ResolveCaptureInboxItem failed: %+v err=%v", res, err)
	}
}

// TestVaultInboxAPIListAndDetail 锁住收件箱面板依赖的两条契约：
// 1) status=all 必须返回全部状态（前端「全部」页签直接透传 all，后端不能把空值默认成 pending）；
// 2) 列表不带 raw_payload（避免 100 条 × 16KB 拖慢首屏），单条详情接口必须能取到原始载荷。
func TestVaultInboxAPIListAndDetail(t *testing.T) {
	st, mux := setupVaultTestEnv(t)
	adminSess := newTestSession("admin")

	pending, err := st.CreateCaptureInboxItem(VaultCaptureInboxItem{
		SourceAgent: "workbuddy-win",
		Project:     "server-status",
		SessionID:   "sess-pending",
		HookEvent:   "FinalStop",
		Summary:     "待提炼线索",
		RawPayload:  `{"hook":"FinalStop","token":"should-not-leak-to-list"}`,
	})
	if err != nil {
		t.Fatalf("create pending item: %v", err)
	}
	done, err := st.CreateCaptureInboxItem(VaultCaptureInboxItem{
		SourceAgent: "zcode-win",
		Project:     "server-status",
		SessionID:   "sess-promoted",
		HookEvent:   "FinalStop",
		Summary:     "已转正线索",
	})
	if err != nil {
		t.Fatalf("create promoted item: %v", err)
	}
	if _, err := st.ResolveCaptureInboxItem(done.ID, "promoted", "mem_x", "admin", "已提炼"); err != nil {
		t.Fatalf("resolve promoted item: %v", err)
	}

	// 未登录一律 401
	noSess := httptest.NewRecorder()
	mux.ServeHTTP(noSess, httptest.NewRequest(http.MethodGet, "/api/vault/inbox?status=all", nil))
	if noSess.Code != http.StatusUnauthorized {
		t.Fatalf("inbox list without session expected 401, got %d", noSess.Code)
	}

	// status=all -> 两条都在
	allRec := httptest.NewRecorder()
	mux.ServeHTTP(allRec, secureReq(adminSess, http.MethodGet, "/api/vault/inbox?status=all", "", true))
	if allRec.Code != http.StatusOK {
		t.Fatalf("inbox list all expected 200, got %d %s", allRec.Code, allRec.Body.String())
	}
	var allResp struct {
		Data struct {
			Count int                     `json:"count"`
			Items []VaultCaptureInboxItem `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(allRec.Body.Bytes(), &allResp); err != nil {
		t.Fatalf("decode inbox list: %v", err)
	}
	if allResp.Data.Count != 2 || len(allResp.Data.Items) != 2 {
		t.Fatalf("status=all should return both items, got count=%d items=%d", allResp.Data.Count, len(allResp.Data.Items))
	}
	for _, it := range allResp.Data.Items {
		if it.RawPayload != "" {
			t.Fatalf("list must not carry raw_payload, got %q", it.RawPayload)
		}
	}

	// status=pending 只回一条
	pendRec := httptest.NewRecorder()
	mux.ServeHTTP(pendRec, secureReq(adminSess, http.MethodGet, "/api/vault/inbox?status=pending", "", true))
	var pendResp struct {
		Data struct {
			Items []VaultCaptureInboxItem `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(pendRec.Body.Bytes(), &pendResp); err != nil {
		t.Fatalf("decode pending list: %v", err)
	}
	if len(pendResp.Data.Items) != 1 || pendResp.Data.Items[0].ID != pending.ID {
		t.Fatalf("status=pending should return only the pending item, got %+v", pendResp.Data.Items)
	}

	// 单条详情：带 raw_payload
	detailRec := httptest.NewRecorder()
	mux.ServeHTTP(detailRec, secureReq(adminSess, http.MethodGet, "/api/vault/inbox/"+pending.ID, "", true))
	if detailRec.Code != http.StatusOK || !strings.Contains(detailRec.Body.String(), "should-not-leak-to-list") {
		t.Fatalf("inbox detail expected 200 with raw_payload, got %d %s", detailRec.Code, detailRec.Body.String())
	}

	// 不存在的 id -> 404
	missRec := httptest.NewRecorder()
	mux.ServeHTTP(missRec, secureReq(adminSess, http.MethodGet, "/api/vault/inbox/inbox_missing", "", true))
	if missRec.Code != http.StatusNotFound {
		t.Fatalf("missing inbox item expected 404, got %d %s", missRec.Code, missRec.Body.String())
	}
}

// TestVaultMemoryVerifiedAtNormalization 锁住「核验时间带毫秒导致待复核永不消失」的修复：
// 1) 读取路径（vaultApplyReviewState）按时间解析比较，不再依赖字符串字典序；
// 2) 管理员确认核验时用服务端时钟覆盖浏览器时钟，避免毫秒/时钟偏移写进库；
// 3) 启动迁移把历史带毫秒的 verified_at 规范为无毫秒 RFC3339，SQL 侧 string compare 才不会误判。
func TestVaultMemoryVerifiedAtNormalization(t *testing.T) {
	s, err := NewVaultStore(filepath.Join(t.TempDir(), "vault_verify.db"))
	if err != nil {
		t.Fatalf("NewVaultStore failed: %v", err)
	}
	defer s.Close()

	mem, err := s.CreateMemoryWithActor(VaultMemory{
		Slug: "verify-case", Title: "核验用例", Category: "note", Content: "第一版正文",
	}, "agent_token", "agent-a")
	if err != nil {
		t.Fatalf("create memory: %v", err)
	}
	// AI 写入且从未核验 -> 待复核（预期口径）
	if !mem.NeedsReview {
		t.Fatalf("agent 新建且未核验应标待复核: %+v", mem)
	}

	// 管理员确认核验，前端传来带毫秒的时间 -> 落库应为无毫秒的服务端时间，待复核消失
	confirm := *mem
	confirm.VerifiedAt = "2026-11-30T08:00:00.123Z"
	verified, err := s.UpdateMemoryWithActor(mem.ID, confirm, "web_user", "admin", "确认核验")
	if err != nil {
		t.Fatalf("web verify: %v", err)
	}
	if verified.NeedsReview {
		t.Fatalf("确认核验后不应再标待复核: verified_at=%q updated_at=%q", verified.VerifiedAt, verified.UpdatedAt)
	}
	if len(verified.VerifiedAt) != 20 || strings.Contains(verified.VerifiedAt, ".") {
		t.Fatalf("核验时间应规范为无毫秒 RFC3339，got %q", verified.VerifiedAt)
	}

	// SQL 派生口径（Summary 用字符串比较）必须同步为 0，否则列表与概览会互相矛盾
	sum, err := s.Summary()
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if sum.NeedsReviewMemoriesCount != 0 {
		t.Fatalf("核验后 SQL 口径仍报待复核 %d 条", sum.NeedsReviewMemoriesCount)
	}

	// Agent 再次改内容 -> 待复核回归（时间戳精确到秒，先跨过这一秒再改，否则同秒内无法区分先后）
	time.Sleep(1100 * time.Millisecond)
	upd, err := s.GetMemoryBySlugOrID(mem.ID)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	upd.Content = "第二版正文"
	agentEdited, err := s.UpdateMemoryWithActor(mem.ID, *upd, "agent_token", "agent-a", "agent 更新")
	if err != nil {
		t.Fatalf("agent update: %v", err)
	}
	if !agentEdited.NeedsReview {
		t.Fatalf("agent 覆盖内容后应重新标待复核")
	}

	// 历史脏数据：直接写入与 updated_at 同秒的带毫秒 verified_at，重启触发迁移后应被清洗且判定为已核验
	legacy := agentEdited.UpdatedAt
	if len(legacy) != 20 {
		t.Fatalf("预期 updated_at 为无毫秒 RFC3339，got %q", legacy)
	}
	if _, err := s.db.Exec(`UPDATE vault_memories SET verified_at = ? WHERE id = ?`, legacy[:19]+".456Z", mem.ID); err != nil {
		t.Fatalf("inject legacy verified_at: %v", err)
	}
	if err := s.migrate(); err != nil {
		t.Fatalf("re-run migrate: %v", err)
	}
	got, err := s.GetMemoryBySlugOrID(mem.ID)
	if err != nil {
		t.Fatalf("reload after migrate: %v", err)
	}
	if got.VerifiedAt != legacy {
		t.Fatalf("历史带毫秒核验时间应被清洗为 %q, got %q", legacy, got.VerifiedAt)
	}
	if got.NeedsReview {
		t.Fatalf("清洗后同秒核验不应判为待复核: verified_at=%q updated_at=%q", got.VerifiedAt, got.UpdatedAt)
	}
}

// TestVaultRepairFalseNeedsReview 覆盖历史数据修复：早期 Web 端核验写入的是浏览器时间（比服务器慢几秒），
// 同一次保存又把 updated_at 刷成服务器时间，导致「点过核验仍带待复核」。修复只认「核验后无新内容版本」的条目，
// 核验之后确实被改过内容的条目必须保持待复核。
func TestVaultRepairFalseNeedsReview(t *testing.T) {
	s, err := NewVaultStore(filepath.Join(t.TempDir(), "vault_repair.db"))
	if err != nil {
		t.Fatalf("NewVaultStore failed: %v", err)
	}
	defer s.Close()

	mk := func(slug string) *VaultMemory {
		m, err := s.CreateMemoryWithActor(VaultMemory{
			Slug: slug, Title: slug, Category: "note", Content: "正文",
		}, "agent_token", "agent-a")
		if err != nil {
			t.Fatalf("create %s: %v", slug, err)
		}
		return m
	}

	// A：核验时间比 updated_at 早 4 秒，且核验后没有任何新版本 -> 应被修复
	a := mk("repair-a")
	aUpd, _ := time.Parse(time.RFC3339, a.UpdatedAt)
	if _, err := s.db.Exec(`UPDATE vault_memories SET verified_at = ? WHERE id = ?`,
		aUpd.Add(-4*time.Second).Format(time.RFC3339), a.ID); err != nil {
		t.Fatalf("inject skew verified_at: %v", err)
	}

	// B：同样先核验，但之后 Agent 确实改过内容（留下新版本）-> 必须保持待复核
	b := mk("repair-b")
	bUpd, _ := time.Parse(time.RFC3339, b.UpdatedAt)
	if _, err := s.db.Exec(`UPDATE vault_memories SET verified_at = ? WHERE id = ?`,
		bUpd.Add(-4*time.Second).Format(time.RFC3339), b.ID); err != nil {
		t.Fatalf("inject skew verified_at: %v", err)
	}
	time.Sleep(1100 * time.Millisecond) // 时间戳精确到秒，跨秒后才能产生"核验之后"的版本
	bNow, _ := s.GetMemoryBySlugOrID(b.ID)
	bNow.Content = "核验之后又被 Agent 改过"
	if _, err := s.UpdateMemoryWithActor(b.ID, *bNow, "agent_token", "agent-a", "agent 更新"); err != nil {
		t.Fatalf("agent update b: %v", err)
	}

	if err := s.migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	gotA, _ := s.GetMemoryBySlugOrID(a.ID)
	if gotA.NeedsReview || gotA.VerifiedAt != gotA.UpdatedAt {
		t.Fatalf("A 应被修复为已核验（verified_at=updated_at），got verified=%q updated=%q needs_review=%v",
			gotA.VerifiedAt, gotA.UpdatedAt, gotA.NeedsReview)
	}
	gotB, _ := s.GetMemoryBySlugOrID(b.ID)
	if !gotB.NeedsReview {
		t.Fatalf("B 核验后内容被改过，必须保持待复核: verified=%q updated=%q", gotB.VerifiedAt, gotB.UpdatedAt)
	}
}
