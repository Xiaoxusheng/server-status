package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func makeTestPNGBytes(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 22, G: 119, B: 255, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png encode failed: %v", err)
	}
	return buf.Bytes()
}

func TestVaultAgentLivePresenceInInsights(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	// agent-alpha：刚刚修改了记忆，紧接着有一次 prompts_list 探活；应优先显示「正在改」而非被列表探活覆盖
	st.RecordAccessLog("agent_token", "agent-alpha", "127.0.0.1", "mcp.upsert_memory", "memory", "sample-proxy-doc", "allow", "op=update", true)
	st.RecordAccessLog("agent_token", "agent-alpha", "127.0.0.1", "mcp.prompts_list", "prompt", "*", "allow", "count=5", false)

	// agent-idle：先写一条记录再回拨为 10 分钟前，应标记 active_now = false
	st.RecordAccessLog("agent_token", "agent-idle", "127.0.0.1", "mcp.get_memory", "memory", "old-doc", "allow", "", false)
	oldTS := time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339)
	st.mu.Lock()
	_, err := st.db.Exec(`UPDATE vault_access_logs SET created_at = ? WHERE actor_name = 'agent-idle'`, oldTS)
	st.mu.Unlock()
	if err != nil {
		t.Fatalf("update old log timestamp failed: %v", err)
	}

	rep, err := st.GetVaultInsights(30)
	if err != nil {
		t.Fatalf("GetVaultInsights failed: %v", err)
	}
	var alpha, idle *VaultAgentActivity
	for i := range rep.AgentActivity {
		a := &rep.AgentActivity[i]
		if a.AgentName == "agent-alpha" {
			alpha = a
		} else if a.AgentName == "agent-idle" {
			idle = a
		}
	}
	if alpha == nil {
		t.Fatalf("agent-alpha missing from insights")
	}
	if !alpha.ActiveNow {
		t.Fatalf("expected agent-alpha ActiveNow=true, idle=%d", alpha.IdleSeconds)
	}
	if alpha.CurrentSummary != "正在改 sample-proxy-doc" {
		t.Fatalf("expected CurrentSummary='正在改 sample-proxy-doc', got %q", alpha.CurrentSummary)
	}
	if len(alpha.RecentTargets) == 0 || alpha.RecentTargets[0] != "sample-proxy-doc" {
		t.Fatalf("expected RecentTargets to contain sample-proxy-doc, got %v", alpha.RecentTargets)
	}
	if idle == nil {
		t.Fatalf("agent-idle missing from insights")
	}
	if idle.ActiveNow {
		t.Fatalf("expected agent-idle ActiveNow=false, idle=%d", idle.IdleSeconds)
	}
}

func TestVaultConcurrentCollisionSentinelMCP(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	tokA, _, err := st.CreateToken(VaultTokenInput{
		Name:   "agent-alpha",
		Scopes: []string{"memory:read", "memory:write"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken A failed: %v", err)
	}
	tokB, _, err := st.CreateToken(VaultTokenInput{
		Name:   "agent-beta",
		Scopes: []string{"memory:read", "memory:write"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken B failed: %v", err)
	}

	// 订阅一个模拟客户端接收 WS collision 帧
	mockClient := &vaultEventsClient{
		send: make(chan []byte, 32),
		done: make(chan struct{}),
	}
	vaultEventsHub.add(mockClient)
	defer vaultEventsHub.remove(mockClient)

	drainCollisions := func() []VaultCollisionInfo {
		var out []VaultCollisionInfo
		for {
			select {
			case raw := <-mockClient.send:
				var ev VaultRealtimeEvent
				if json.Unmarshal(raw, &ev) == nil && ev.Type == "collision" && ev.Collision != nil {
					out = append(out, *ev.Collision)
				}
			default:
				return out
			}
		}
	}

	// 1. agent-alpha 写入共享记忆
	resWriteA := execMCPUpsertMemory(context.Background(), json.RawMessage(`{
		"slug": "shared-deploy-doc",
		"title": "共享部署文档",
		"category": "project",
		"content": "初版内容"
	}`), tokA, "127.0.0.1")
	if resWriteA.IsError {
		t.Fatalf("agent-alpha upsert failed: %+v", resWriteA)
	}
	if cols := drainCollisions(); len(cols) != 0 {
		t.Fatalf("initial write by single agent should not trigger collision, got %+v", cols)
	}

	// 2. 同一 Agent（agent-alpha）紧接着读取自己刚写的条目，不应触发并发碰撞
	payloadSelf, errMap, isErr := buildMCPMemoryPayload("shared-deploy-doc", false, "", false, false, false, tokA, "127.0.0.1")
	if isErr || errMap != nil || payloadSelf == nil {
		t.Fatalf("self read failed: errMap=%v", errMap)
	}
	if payloadSelf.CollisionWarning != nil {
		t.Fatalf("same agent read should not trigger collision: %+v", payloadSelf.CollisionWarning)
	}
	if cols := drainCollisions(); len(cols) != 0 {
		t.Fatalf("same agent read should not publish collision WS event, got %+v", cols)
	}

	// 3. 另一 Agent（agent-beta）在 3 分钟内读取同一条刚被写入的记忆 → 必须触发软提醒 + WS collision 帧
	payloadB, errMap, isErr := buildMCPMemoryPayload("shared-deploy-doc", false, "", false, false, false, tokB, "127.0.0.1")
	if isErr || errMap != nil || payloadB == nil {
		t.Fatalf("agent-beta read failed: errMap=%v", errMap)
	}
	if payloadB.CollisionWarning == nil {
		t.Fatalf("expected CollisionWarning on agent-beta read after agent-alpha write")
	}
	if payloadB.CollisionWarning.OtherAgent != "agent-alpha" || payloadB.CollisionWarning.CurrentAgent != "agent-beta" {
		t.Fatalf("unexpected collision actors: %+v", payloadB.CollisionWarning)
	}
	if !strings.Contains(payloadB.GovernanceNotice, "agent-alpha") {
		t.Fatalf("expected GovernanceNotice to mention agent-alpha, got %q", payloadB.GovernanceNotice)
	}
	cols := drainCollisions()
	if len(cols) != 1 || cols[0].Slug != "shared-deploy-doc" || cols[0].OtherAgent != "agent-alpha" {
		t.Fatalf("expected 1 WS collision event for read-after-write, got %+v", cols)
	}

	// 4. 另一 Agent（agent-beta）在 3 分钟内写入同一条记忆 → 必须触发写-写碰撞提醒 + WS collision 帧
	resWriteB := execMCPUpsertMemory(context.Background(), json.RawMessage(`{
		"slug": "shared-deploy-doc",
		"content": "beta 追加段落",
		"append": true
	}`), tokB, "127.0.0.1")
	if resWriteB.IsError {
		t.Fatalf("agent-beta append failed: %+v", resWriteB)
	}
	if len(resWriteB.Content) == 0 || !strings.Contains(resWriteB.Content[0].Text, "collision_warning") || !strings.Contains(resWriteB.Content[0].Text, "agent-alpha") {
		t.Fatalf("expected collision_warning in agent-beta upsert response, got: %+v", resWriteB.Content)
	}
	cols = drainCollisions()
	if len(cols) != 1 || cols[0].CurrentAction != "update" || cols[0].OtherAgent != "agent-alpha" {
		t.Fatalf("expected 1 WS collision event for write-after-write, got %+v", cols)
	}

	// 5. 两个不同 Agent 仅读取另一条从未写过的记忆（读-读）→ 不应误报碰撞
	_, err = st.CreateMemoryWithActor(VaultMemory{
		Slug:     "readonly-guide",
		Title:    "公共只读规范",
		Category: "preference",
		Content:  "所有人都会同时读",
	}, "web_user", "admin")
	if err != nil {
		t.Fatalf("create readonly-guide failed: %v", err)
	}
	_, _, _ = buildMCPMemoryPayload("readonly-guide", false, "", false, false, false, tokA, "127.0.0.1")
	pReadOnlyB, _, _ := buildMCPMemoryPayload("readonly-guide", false, "", false, false, false, tokB, "127.0.0.1")
	if pReadOnlyB == nil || pReadOnlyB.CollisionWarning != nil {
		t.Fatalf("read-read between two agents should NOT trigger collision: %+v", pReadOnlyB)
	}
	if cols := drainCollisions(); len(cols) != 0 {
		t.Fatalf("read-read should not publish WS collision, got %+v", cols)
	}
}

func TestVaultArticleSSRFAndExtractor(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1:9000/vault.html",
		"http://localhost/admin",
		"http://192.168.1.1/",
		"http://10.0.0.5/secret",
		"http://172.16.0.2/internal",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.64.0.1/cgnat",
		"http://[::1]/",
		"http://nas.local/api",
		"http://db.internal/",
		"ftp://example.com/file",
		"http://user:pass@example.com/doc",
	}
	for _, raw := range blocked {
		if _, err := vaultValidatePublicArticleURL(raw); err == nil {
			t.Errorf("expected SSRF URL to be blocked: %s", raw)
		}
	}
	if _, err := vaultValidatePublicArticleURL("https://example.com/blog/go-concurrency"); err != nil {
		t.Errorf("expected valid public URL to pass, got err=%v", err)
	}

	sampleHTML := []byte(`<!doctype html><html><head>
		<title>Go 并发避坑实战 &amp; 笔记</title>
		<meta name="description" content="总结 Go 并发常见坑点">
		<style>body{color:red;}</style>
	</head><body>
		<nav>导航链接 首页 登录</nav>
		<article>
			<h1>Go 并发避坑</h1>
			<p>第一条：严禁在 SQLite 单连接循环查询内再发起子查询。</p>
			<p>第二条：使用 context.WithTimeout 管控所有外部 HTTP 请求。</p>
		</article>
		<script>alert("xss")</script>
		<footer>版权声明</footer>
	</body></html>`)
	title, desc, body := vaultExtractReadableHTML(sampleHTML)
	if title != "Go 并发避坑实战 & 笔记" {
		t.Fatalf("unexpected title: %q", title)
	}
	if desc != "总结 Go 并发常见坑点" {
		t.Fatalf("unexpected desc: %q", desc)
	}
	if strings.Contains(body, "alert") || strings.Contains(body, "导航链接") || strings.Contains(body, "版权声明") {
		t.Fatalf("expected script/nav/footer stripped from body, got: %q", body)
	}
	if !strings.Contains(body, "第一条：严禁在 SQLite 单连接") || !strings.Contains(body, "context.WithTimeout") {
		t.Fatalf("expected readable paragraphs preserved, got: %q", body)
	}
}

func TestVaultValidateImageUpload(t *testing.T) {
	pngBytes := makeTestPNGBytes(t)

	mime, dataURL, size, err := vaultValidateImageUpload(pngBytes, "")
	if err != nil || mime != "image/png" || size != len(pngBytes) || !strings.HasPrefix(dataURL, "data:image/png;base64,") {
		t.Fatalf("raw png validation failed: mime=%s size=%d err=%v", mime, size, err)
	}

	// 模拟 iOS 快捷指令带换行的 Base64 编码输出
	b64WithNewlines := base64.StdEncoding.EncodeToString(pngBytes)
	b64WithNewlines = b64WithNewlines[:12] + "\r\n" + b64WithNewlines[12:]
	mime2, dataURL2, _, err := vaultValidateImageUpload(nil, b64WithNewlines)
	if err != nil || mime2 != "image/png" || !strings.HasPrefix(dataURL2, "data:image/png;base64,") {
		t.Fatalf("base64 png with newlines failed: mime=%s err=%v", mime2, err)
	}

	// 伪造 HTML/SVG 必须被魔数白名单拒绝
	if _, _, _, err := vaultValidateImageUpload([]byte("<svg onload=alert(1)></svg>"), ""); err == nil {
		t.Fatalf("expected SVG/HTML payload to be rejected")
	}
	// 超出 5MB 上限必须拒绝
	huge := make([]byte, vaultQuickMaxImageBytes+10)
	copy(huge, pngBytes)
	if _, _, _, err := vaultValidateImageUpload(huge, ""); err == nil {
		t.Fatalf("expected >5MB image to be rejected")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestVaultQuickIngestArticleAndMultimodalVisionDistill(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	// 预置一条已有记忆，测试蒸馏 Prompt 能否带入索引并生成 [[slug]] 互链
	_, err := st.CreateMemoryWithActor(VaultMemory{
		Slug:     "go-backend-standard",
		Title:    "Go 后端开发规范",
		Category: "preference",
		Content:  "SQLite 单连接规范",
	}, "web_user", "admin")
	if err != nil {
		t.Fatalf("seed memory failed: %v", err)
	}

	// 1. Mock 公网文章服务器（通过测试专用 override 客户端路由，无需真实外网也不削弱生产 SSRF 校验）
	articleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>优雅架构实战指南</title></head><body><main><p>采用分层设计与幂等重试可显著提升稳定性。</p></main></body></html>`))
	}))
	defer articleSrv.Close()

	origOverride := vaultArticleHTTPClientOverride
	vaultArticleHTTPClientOverride = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			cloned := req.Clone(req.Context())
			target, _ := http.NewRequestWithContext(req.Context(), req.Method, articleSrv.URL+req.URL.Path, nil)
			target.Header = cloned.Header
			return http.DefaultTransport.RoundTrip(target)
		}),
	}
	defer func() { vaultArticleHTTPClientOverride = origOverride }()

	// 2. Mock OpenAI 兼容多模态 LLM 服务器：校验收到 image_url + 抓取正文 + 已有记忆索引
	var sawImageURL bool
	var sawFetchedText bool
	var sawExistingSlug bool
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		for _, m := range body.Messages {
			if m.Role == "user" {
				rawStr := string(m.Content)
				if strings.Contains(rawStr, "data:image/png;base64,") && strings.Contains(rawStr, "image_url") {
					sawImageURL = true
				}
				if strings.Contains(rawStr, "采用分层设计与幂等重试") {
					sawFetchedText = true
				}
				if strings.Contains(rawStr, "go-backend-standard") {
					sawExistingSlug = true
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]interface{}{
			"choices": []map[string]interface{}{
				{
					"message": map[string]string{
						"content": `{"proposals":[{"target_slug":"arch-idempotent-guide","operation":"create","title":"优雅架构与幂等重试笔记","category":"note","tags":["架构","幂等"],"aliases":["幂等重试","idempotent-guide"],"summary":"来自手机随手记的架构与长图干货","content":"核心要点：分层设计与幂等重试。\n相关规范见 [[go-backend-standard]]。","rationale":"高价值架构经验"}]}`,
					},
				},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer llmSrv.Close()

	if _, err := st.SaveDistillConfig(VaultDistillConfigInput{
		Enabled:   true,
		APIBase:   llmSrv.URL + "/v1",
		Model:     "gpt-4o-mini-mock",
		TimeoutMS: 10000,
	}); err != nil {
		t.Fatalf("SaveDistillConfig failed: %v", err)
	}

	pngBytes := makeTestPNGBytes(t)
	res, err := st.HandleQuickIngest(context.Background(), VaultQuickIngestRequest{
		Project:     "architecture",
		URL:         "https://example.com/elegant-arch",
		Summary:     "手机刷到的干货，顺手截了张架构图",
		ImageBytes:  pngBytes,
		ImageName:   "arch.png",
		SyncDistill: true,
	}, "shortcut:ios", "agent_token", "ios-shortcut")
	if err != nil {
		t.Fatalf("HandleQuickIngest failed: %v", err)
	}
	if res.FetchedTitle != "优雅架构实战指南" || res.FetchedChars == 0 {
		t.Fatalf("expected fetched article title/text, got title=%q chars=%d err=%q", res.FetchedTitle, res.FetchedChars, res.FetchError)
	}
	if !res.HasImage || res.ImageMime != "image/png" {
		t.Fatalf("expected HasImage=true image/png, got %+v", res)
	}
	if strings.Contains(res.InboxItem.Summary, "data:image/png;base64,") {
		t.Fatalf("inbox summary must NOT store raw base64 image data")
	}
	if !sawImageURL || !sawFetchedText || !sawExistingSlug {
		t.Fatalf("LLM payload verification failed: sawImageURL=%v sawFetchedText=%v sawExistingSlug=%v", sawImageURL, sawFetchedText, sawExistingSlug)
	}
	if res.DistillResult == nil || res.DistillResult.CreatedCount != 1 {
		t.Fatalf("expected 1 created proposal, got %+v (err=%q)", res.DistillResult, res.DistillError)
	}
	prop := res.DistillResult.Proposals[0]
	if prop.TargetSlug != "arch-idempotent-guide" || !strings.Contains(prop.Content, "[[go-backend-standard]]") {
		t.Fatalf("unexpected proposal: %+v", prop)
	}
	if len(prop.SourceIDs) != 1 || prop.SourceIDs[0] != res.InboxItem.ID {
		t.Fatalf("expected proposal bound to inbox ID %s, got %v", res.InboxItem.ID, prop.SourceIDs)
	}

	// 管理员一键批准入库 → 应写入正式记忆并自动将收件箱条目标记 promoted
	approvedProp, savedMem, err := st.ApproveDistillProposal(prop.ID, VaultDistillApproveInput{}, "admin")
	if err != nil || approvedProp.Status != "approved" || savedMem == nil || savedMem.Slug != "arch-idempotent-guide" {
		t.Fatalf("ApproveDistillProposal failed: err=%v prop=%+v mem=%+v", err, approvedProp, savedMem)
	}
	refreshedInbox, err := st.GetCaptureInboxItem(res.InboxItem.ID)
	if err != nil || refreshedInbox.Status != "promoted" {
		t.Fatalf("expected inbox status promoted after approval, got status=%q err=%v", refreshedInbox.Status, err)
	}
}

func TestVaultAgentQuickIngestHTTPAuth(t *testing.T) {
	st, mux := setupVaultTestEnv(t)

	_, readTok, err := st.CreateToken(VaultTokenInput{
		Name:   "ios-readonly",
		Scopes: []string{"memory:read"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken readTok failed: %v", err)
	}
	_, writeTok, err := st.CreateToken(VaultTokenInput{
		Name:   "ios-shortcut",
		Scopes: []string{"memory:write"},
	}, "admin")
	if err != nil {
		t.Fatalf("CreateToken writeTok failed: %v", err)
	}

	bodyStr := `{"title":"手机随手记","summary":"测试 iOS 快捷指令通道","fetch_url":false,"auto_distill":false}`

	// 1. 未携带令牌 → 401
	req1 := httptest.NewRequest(http.MethodPost, "/api/vault/inbox/quick-ingest", strings.NewReader(bodyStr))
	req1.Header.Set("Content-Type", "application/json")
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d: %s", rec1.Code, rec1.Body.String())
	}

	// 2. 只有 memory:read 权限的令牌 → 403
	req2 := httptest.NewRequest(http.MethodPost, "/api/vault/inbox/quick-ingest", strings.NewReader(bodyStr))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Authorization", "Bearer "+readTok)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for readonly token, got %d: %s", rec2.Code, rec2.Body.String())
	}

	// 3. 拥有 memory:write 权限的令牌 → 200 且落库成功
	req3 := httptest.NewRequest(http.MethodPost, "/api/vault/inbox/quick-ingest", strings.NewReader(bodyStr))
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set("Authorization", "Bearer "+writeTok)
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 for write token, got %d: %s", rec3.Code, rec3.Body.String())
	}
	var resp struct {
		Code int                    `json:"code"`
		Data VaultQuickIngestResult `json:"data"`
	}
	if err := json.Unmarshal(rec3.Body.Bytes(), &resp); err != nil || resp.Code != 200 || resp.Data.InboxItem == nil {
		t.Fatalf("unexpected response body: %s (err=%v)", rec3.Body.String(), err)
	}
	if resp.Data.InboxItem.SourceAgent != "shortcut:ios-shortcut" {
		t.Fatalf("expected source_agent=shortcut:ios-shortcut, got %q", resp.Data.InboxItem.SourceAgent)
	}
}

func TestVaultFakeIPDNSAndXStatusFetch(t *testing.T) {
	// 1. 字面 Fake-IP（http://198.18.1.52/）仍必须被拒绝
	if _, err := vaultValidatePublicArticleURL("http://198.18.1.52/test"); err == nil {
		t.Fatalf("expected literal Fake-IP URL to be blocked")
	}
	if vaultIsDialableArticleIP(net.ParseIP("198.18.1.52"), false) {
		t.Fatalf("expected literal 198.18.1.52 to be rejected")
	}
	// 2. 公网域名经软路由 DNS 解析为 198.18.1.52 应放行；但任何私网/回环/元数据 IP 即使来自 DNS 仍必须严格拒绝
	if !vaultIsDialableArticleIP(net.ParseIP("198.18.1.52"), true) {
		t.Fatalf("expected domain-resolved transparent proxy Fake-IP 198.18.1.52 to be allowed")
	}
	for _, bad := range []string{"127.0.0.1", "192.168.1.10", "10.0.0.1", "172.16.0.5", "169.254.169.254", "100.64.0.1", "::1", "fc00::1"} {
		if vaultIsDialableArticleIP(net.ParseIP(bad), true) {
			t.Errorf("expected private/reserved IP %s to remain blocked even from DNS", bad)
		}
	}

	// 3. X/Twitter 链接识别
	u1, _ := url.Parse("https://x.com/alice_dev/status/123456789012345?s=12")
	usr, sid, ok := vaultParseXStatusURL(u1)
	if !ok || usr != "alice_dev" || sid != "123456789012345" {
		t.Fatalf("vaultParseXStatusURL failed: ok=%v usr=%q sid=%q", ok, usr, sid)
	}
	u2, _ := url.Parse("https://twitter.com/i/web/status/987654321098765")
	usr2, sid2, ok2 := vaultParseXStatusURL(u2)
	if !ok2 || usr2 != "i" || sid2 != "987654321098765" {
		t.Fatalf("vaultParseXStatusURL i/web failed: ok=%v usr=%q sid=%q", ok2, usr2, sid2)
	}
	u3, _ := url.Parse("https://example.com/alice/status/123456789")
	if _, _, ok3 := vaultParseXStatusURL(u3); ok3 {
		t.Fatalf("non-X domain should not match vaultParseXStatusURL")
	}

	// 4. Mock api.fxtwitter.com 提取推文 + X 长文 + 引用推文
	var requestedPath string
	fxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"code": 200,
			"message": "OK",
			"tweet": {
				"url": "https://x.com/alice_dev/status/123456789012345",
				"text": "整理了一份实战指南，干货都在长文里。",
				"created_at": "Wed Dec 02 15:00:00 +0000 2026",
				"author": {"name": "Alice", "screen_name": "alice_dev"},
				"article": {
					"title": "SQLite 并发调优实战",
					"content": {
						"blocks": [
							{"text": "第一步：开启 WAL 模式并设置 busy_timeout。"},
							{"text": "第二步：避免在 rows.Next 循环内嵌套子查询。"}
						]
					}
				},
				"quote": {
					"text": "原帖基准测试对比数据",
					"author": {"screen_name": "bob_ops"}
				}
			}
		}`))
	}))
	defer fxSrv.Close()

	origOverride := vaultArticleHTTPClientOverride
	vaultArticleHTTPClientOverride = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Hostname() != "api.fxtwitter.com" {
				t.Errorf("expected request to api.fxtwitter.com, got %s", req.URL.Hostname())
			}
			target, _ := http.NewRequestWithContext(req.Context(), req.Method, fxSrv.URL+req.URL.Path, nil)
			return http.DefaultTransport.RoundTrip(target)
		}),
	}
	defer func() { vaultArticleHTTPClientOverride = origOverride }()

	title, body, err := vaultFetchReadableArticle(context.Background(), "https://x.com/alice_dev/status/123456789012345?s=12")
	if err != nil {
		t.Fatalf("vaultFetchReadableArticle for X failed: %v", err)
	}
	if requestedPath != "/alice_dev/status/123456789012345" {
		t.Fatalf("unexpected fxtwitter path: %q", requestedPath)
	}
	if title != "X 长文：SQLite 并发调优实战" {
		t.Fatalf("unexpected X article title: %q", title)
	}
	if !strings.Contains(body, "开启 WAL 模式") || !strings.Contains(body, "@bob_ops") || !strings.Contains(body, "整理了一份实战指南") {
		t.Fatalf("expected article blocks + quote + tweet text in body, got: %q", body)
	}

	// 5. 模拟 iOS 快捷指令单分支「如果」将原 URL 透传进 image_base64 字段时，应自动忽略并正常按 URL 入箱
	st, _ := setupVaultTestEnv(t)
	autoDistillOff := false
	res, err := st.HandleQuickIngest(context.Background(), VaultQuickIngestRequest{
		URL:         "https://x.com/alice_dev/status/123456789012345?s=12",
		ImageBase64: "https://x.com/alice_dev/status/123456789012345?s=12",
		AutoDistill: &autoDistillOff,
	}, "shortcut:IOS", "agent_token", "IOS")
	if err != nil {
		t.Fatalf("expected iOS If-passthrough URL in image_base64 to succeed, got err=%v", err)
	}
	if res.HasImage {
		t.Fatalf("expected HasImage=false when image_base64 was passthrough URL")
	}
	if res.FetchedTitle != "X 长文：SQLite 并发调优实战" {
		t.Fatalf("expected X title fetched, got %q", res.FetchedTitle)
	}
}
