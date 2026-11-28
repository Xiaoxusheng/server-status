package main

// Agent 记忆与密钥库（Vault + MCP）单元测试与安全回归测试。
// 覆盖：AES-256-GCM + AAD 防篡改、脱敏边界、CRUD、Agent Token 生命周期、
// 四重密钥权限闸门、MCP Streamable HTTP 协议与限流、Web RBAC + CSRF 防护。

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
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
	oldAuditFile := auditLogFile
	oldKey := encryptionKey
	oldLimiter := mcpFailLimiter

	dir := t.TempDir()
	auditLogFile = filepath.Join(dir, "audit.log")
	encryptionKey = "test-strong-vault-encryption-key-0123456789abcdef"
	mcpFailLimiter = &vaultMCPFailLimiter{records: make(map[string]*vaultMCPFailRecord)}

	st, err := NewVaultStore(filepath.Join(dir, "agent_vault.db"))
	if err != nil {
		t.Fatalf("NewVaultStore failed: %v", err)
	}
	vaultStore = st

	t.Cleanup(func() {
		_ = st.Close()
		vaultStore = oldStore
		auditLogFile = oldAuditFile
		encryptionKey = oldKey
		mcpFailLimiter = oldLimiter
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
	rev, err := st.RevealSecret("openai_dev")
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
	if strings.Contains(denyProdRec.Body.String(), "super-dangerous-prod-password") || !strings.Contains(denyProdRec.Body.String(), "env_not_allowed") {
		t.Fatalf("prod secret must be denied with env_not_allowed, got: %s", denyProdRec.Body.String())
	}

	denyLockedRec := mcpCall(t, mux, fullToken, "", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_secret","arguments":{"name":"dev_locked_key"}}}`)
	if strings.Contains(denyLockedRec.Body.String(), "locked-dev-secret-value") || !strings.Contains(denyLockedRec.Body.String(), "agent_readable_disabled") {
		t.Fatalf("locked secret must be denied with agent_readable_disabled, got: %s", denyLockedRec.Body.String())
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
