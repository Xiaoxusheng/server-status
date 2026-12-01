package main

// ==================== Agent 记忆与密钥库 Web 管理 API ====================
//
// 路由全部遵循全站安全链：authMiddleware（登录 + 会话绑定 CSRF）→ requirePermission（RBAC）→ securityMiddleware。
// 明文密钥仅可通过显式 POST /api/vault/secrets/{id}/reveal 获取，列表接口永不返回明文。

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const vaultMaxWebBodyBytes = 512 << 10 // 512KB

// registerVaultRoutes 注册 Agent 知识密钥库的页面、Web 管理 API 以及 MCP 端点
func registerVaultRoutes(mux *http.ServeMux) {
	// 页面路由（需登录 + vault:view 或 vault:manage 权限）
	mux.HandleFunc("GET /vault", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultPageHandler))))
	mux.HandleFunc("GET /vault.html", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultPageHandler))))

	// 概览、全局搜索与审计
	mux.HandleFunc("GET /api/vault/summary", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultSummaryHandler))))
	mux.HandleFunc("GET /api/vault/search", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultWebSearchHandler))))
	mux.HandleFunc("GET /api/vault/audit", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultAuditHandler))))
	// 审计流水实时推送（向后兼容旧订阅方）
	mux.HandleFunc("GET /ws/vault-audit", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultAuditWSHandler))))
	// 全量知识库实时事件推送（资源变更 + 审计流水统一通道，鉴权与 /ws/vault-audit 保持一致）
	mux.HandleFunc("GET /ws/vault-events", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultEventsWSHandler))))

	// 服务器资产 CRUD
	mux.HandleFunc("GET /api/vault/servers", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListServersHandler))))
	mux.HandleFunc("POST /api/vault/servers", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultCreateServerHandler))))
	mux.HandleFunc("PUT /api/vault/servers/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultUpdateServerHandler))))
	mux.HandleFunc("DELETE /api/vault/servers/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultDeleteServerHandler))))

	// 跨 Agent 共享记忆 CRUD、锁定保护、存疑吹哨标记、历史版本回滚与静态体检
	mux.HandleFunc("GET /api/vault/memories", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListMemoriesHandler))))
	mux.HandleFunc("GET /api/vault/memories/audit", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultAuditMemoriesHandler))))
	mux.HandleFunc("GET /api/vault/memories/{id}", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultGetMemoryHandler))))
	mux.HandleFunc("GET /api/vault/memories/{id}/links", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultGetMemoryLinksHandler))))
	mux.HandleFunc("POST /api/vault/memories", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultCreateMemoryHandler))))
	mux.HandleFunc("PUT /api/vault/memories/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultUpdateMemoryHandler))))
	mux.HandleFunc("DELETE /api/vault/memories/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultDeleteMemoryHandler))))
	mux.HandleFunc("POST /api/vault/memories/{id}/lock", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultToggleMemoryLockHandler))))
	mux.HandleFunc("GET /api/vault/memories/{id}/flags", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListMemoryFlagsHandler))))
	mux.HandleFunc("POST /api/vault/memories/{id}/flags", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultCreateMemoryFlagHandler))))
	mux.HandleFunc("GET /api/vault/memory-flags", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListAllMemoryFlagsHandler))))
	mux.HandleFunc("POST /api/vault/memory-flags/{flag_id}/resolve", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultResolveMemoryFlagHandler))))
	mux.HandleFunc("GET /api/vault/memories/{id}/revisions", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListMemoryRevisionsHandler))))
	mux.HandleFunc("POST /api/vault/memories/{id}/revisions/{rev_id}/rollback", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultRollbackMemoryRevisionHandler))))

	// 记忆历史段落归档（体检抽屉一键移出旧日期段，主表只留结论；归档 append-only 可查）
	mux.HandleFunc("GET /api/vault/memories/{id}/archive/preview", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultArchivePreviewHandler))))
	mux.HandleFunc("POST /api/vault/memories/{id}/archive", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultArchiveMemoryHandler))))
	mux.HandleFunc("GET /api/vault/memories/{id}/archives", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListMemoryArchivesHandler))))
	mux.HandleFunc("GET /api/vault/memories/{id}/archives/{aid}", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultGetMemoryArchiveHandler))))

	// Agent 记忆变更每日 Diff 日报
	mux.HandleFunc("GET /api/vault/digest/preview", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultDigestPreviewHandler))))
	mux.HandleFunc("GET /api/vault/bootstrap/preview", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultBootstrapPreviewHandler))))
	mux.HandleFunc("GET /api/vault/insights", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultInsightsHandler))))
	mux.HandleFunc("GET /api/vault/rules-bundle", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultRulesBundleHandler))))
	mux.HandleFunc("PUT /api/vault/digest/config", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultDigestConfigHandler))))
	mux.HandleFunc("POST /api/vault/digest/send", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultDigestSendHandler))))

	// Agent 知识库整库备份（本地快照 + 可选云盘上传）
	mux.HandleFunc("GET /api/vault/backup", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultBackupStatusHandler))))
	mux.HandleFunc("POST /api/vault/backup/run", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultBackupRunHandler))))
	mux.HandleFunc("PUT /api/vault/backup/config", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultBackupConfigHandler))))
	mux.HandleFunc("GET /api/vault/backup/download", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultBackupDownloadHandler))))

	// 跨 Agent 任务接力棒（Task Handoff）
	mux.HandleFunc("GET /api/vault/handoffs", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListHandoffsHandler))))
	mux.HandleFunc("POST /api/vault/handoffs", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultUpsertHandoffHandler))))
	mux.HandleFunc("PUT /api/vault/handoffs/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultUpdateHandoffHandler))))
	mux.HandleFunc("POST /api/vault/handoffs/{id}/status", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultUpdateHandoffStatusHandler))))
	mux.HandleFunc("DELETE /api/vault/handoffs/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultDeleteHandoffHandler))))

	// MCP Prompt 模板中心 CRUD
	mux.HandleFunc("GET /api/vault/prompts", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListPromptsHandler))))
	mux.HandleFunc("POST /api/vault/prompts", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultCreatePromptHandler))))
	mux.HandleFunc("PUT /api/vault/prompts/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultUpdatePromptHandler))))
	mux.HandleFunc("POST /api/vault/prompts/{id}/toggle", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultTogglePromptHandler))))
	mux.HandleFunc("DELETE /api/vault/prompts/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultDeletePromptHandler))))

	// 加密密钥 CRUD 与显式明文查看
	mux.HandleFunc("GET /api/vault/secrets", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListSecretsHandler))))
	mux.HandleFunc("POST /api/vault/secrets", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultCreateSecretHandler))))
	mux.HandleFunc("PUT /api/vault/secrets/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultUpdateSecretHandler))))
	mux.HandleFunc("DELETE /api/vault/secrets/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultDeleteSecretHandler))))
	mux.HandleFunc("POST /api/vault/secrets/{id}/reveal", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultRevealSecretHandler))))
	mux.HandleFunc("POST /api/vault/secrets/{id}/toggle-agent", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultToggleSecretAgentHandler))))

	// Agent 访问令牌管理
	mux.HandleFunc("GET /api/vault/tokens", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListTokensHandler))))
	mux.HandleFunc("GET /api/vault/tokens/{id}/preview", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultPreviewTokenHandler))))
	mux.HandleFunc("POST /api/vault/tokens", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultCreateTokenHandler))))
	mux.HandleFunc("PUT /api/vault/tokens/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultUpdateTokenHandler))))
	mux.HandleFunc("POST /api/vault/tokens/{id}/revoke", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultRevokeTokenHandler))))
	mux.HandleFunc("DELETE /api/vault/tokens/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultDeleteTokenHandler))))

	// 待提炼会话收件箱（Capture Inbox）：Web 端管理 + Agent Bearer Token 零 token Hook 上报
	mux.HandleFunc("GET /api/vault/inbox", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListInboxHandler))))
	mux.HandleFunc("GET /api/vault/inbox/{id}", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultGetInboxHandler))))
	mux.HandleFunc("POST /api/vault/inbox/{id}/promote", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultPromoteInboxHandler))))
	mux.HandleFunc("POST /api/vault/inbox/{id}/dismiss", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultDismissInboxHandler))))
	mux.HandleFunc("DELETE /api/vault/inbox/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultDeleteInboxHandler))))
	mux.HandleFunc("POST /api/vault/inbox/capture", vaultMCPMiddleware(vaultAgentCaptureInboxHandler))

	// MCP Streamable HTTP 端点（独立中间件，不走浏览器反爬头校验）
	mux.HandleFunc("POST /mcp", vaultMCPMiddleware(vaultMCPPostHandler))
	mux.HandleFunc("GET /mcp", vaultMCPMiddleware(vaultMCPMethodNotAllowedHandler))
	mux.HandleFunc("DELETE /mcp", vaultMCPMiddleware(vaultMCPDeleteHandler))
	mux.HandleFunc("OPTIONS /mcp", vaultMCPOptionsHandler)
}

func vaultRequireStore(w http.ResponseWriter) bool {
	if vaultStore == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "知识密钥库未初始化")
		return false
	}
	return true
}

func vaultDecodeJSON(w http.ResponseWriter, r *http.Request, dst interface{}) bool {
	r.Body = http.MaxBytesReader(w, r.Body, vaultMaxWebBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "请求体超过大小限制")
			return false
		}
		writeJSONError(w, http.StatusBadRequest, "请求 JSON 格式无效")
		return false
	}
	// 校验尾随数据：{"a":1} garbage 之类畸形请求不得只解析第一段就放行
	var extra interface{}
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "请求 JSON 含尾随数据")
		return false
	}
	return true
}

func vaultWriteStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, vaultErrInvalidArg):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, vaultErrNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, vaultErrConflict):
		writeJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, vaultErrContentDrift):
		writeJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, vaultErrLocked):
		writeJSONError(w, http.StatusLocked, err.Error())
	default:
		log.Printf("VAULT store error: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "服务器内部错误")
	}
}

func vaultWebActor(r *http.Request) (string, string) {
	username := "unknown"
	if s, ok := getSessionFromRequest(r); ok && s.Username != "" {
		username = s.Username
	}
	return username, getClientIP(r)
}

func vaultMCPPublicURL(r *http.Request) string {
	// 服务仅以 TLS 暴露，scheme 恒为 https；不信任 X-Forwarded-Proto（与 getClientIP 不信 XFF 同立场）
	scheme := "https"
	if r != nil && r.Host != "" {
		return fmt.Sprintf("%s://%s/mcp", scheme, r.Host)
	}
	if tlsDomain != "" && tlsDomain != "localhost" {
		return fmt.Sprintf("https://%s:%s/mcp", tlsDomain, listenPort())
	}
	return fmt.Sprintf("https://localhost:%s/mcp", listenPort())
}

// ==================== 页面与概览 ====================

func vaultPageHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if serveTemplateCached(w, r, "vault.html") {
		return
	}
	htmlData, err := os.ReadFile(filepath.Join(indexPath, "vault.html"))
	if err != nil {
		http.Error(w, "知识密钥库页面不存在", http.StatusNotFound)
		log.Printf("读取 vault.html 失败: %v", err)
		return
	}
	_, _ = w.Write(htmlData)
}

func vaultSummaryHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	sum, err := vaultStore.Summary()
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", map[string]interface{}{
		"summary": sum,
		"mcp_url": vaultMCPPublicURL(r),
	})
}

func vaultWebSearchHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	limit := 20
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		limit = n
	}
	items, err := vaultStore.SearchAllForWeb(q.Get("q"), limit)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", items)
}

func vaultAuditHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	q := r.URL.Query()
	limit := 80
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		limit = n
	}
	items, err := vaultStore.ListAccessLogs(q.Get("actor"), q.Get("action"), q.Get("decision"), q.Get("q"), limit)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", items)
}

// ==================== 服务器资产 ====================

func vaultListServersHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	q := r.URL.Query()
	items, err := vaultStore.ListServers(q.Get("region"), q.Get("tag"), q.Get("q"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", items)
}

func vaultCreateServerHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var in VaultServer
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	item, err := vaultStore.CreateServer(in)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "server.create", "server", item.Alias, "allow", "", true)
	writeJSON(w, http.StatusOK, "创建服务器资产成功", item)
}

func vaultUpdateServerHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	id := r.PathValue("id")
	var in VaultServer
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	item, err := vaultStore.UpdateServer(id, in)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "server.update", "server", item.Alias, "allow", "", true)
	writeJSON(w, http.StatusOK, "更新服务器资产成功", item)
}

func vaultDeleteServerHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	id := r.PathValue("id")
	deleted, err := vaultStore.DeleteServer(id)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "server.delete", "server", deleted.Alias, "allow", "", true)
	writeJSON(w, http.StatusOK, "删除服务器资产成功", map[string]string{"id": deleted.ID})
}

// ==================== 跨 Agent 记忆 ====================

func vaultListMemoriesHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	q := r.URL.Query()
	limit := 0
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		limit = n
	}
	flaggedOnly := q.Get("flagged") == "1" || strings.EqualFold(q.Get("flagged"), "true")
	lockedOnly := q.Get("locked") == "1" || strings.EqualFold(q.Get("locked"), "true")
	items, err := vaultStore.ListMemoriesFiltered(q.Get("category"), q.Get("tag"), q.Get("q"), flaggedOnly, lockedOnly, q.Get("updated_by_type"), limit)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", items)
}

func vaultAuditMemoriesHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	staleDays := 60
	if n, err := strconv.Atoi(r.URL.Query().Get("stale_days")); err == nil && n > 0 {
		staleDays = n
	}
	report, err := vaultStore.RunMemoryAudit(staleDays)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", report)
}

func vaultGetMemoryHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	item, err := vaultStore.GetMemoryBySlugOrID(r.PathValue("id"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", item)
}

func vaultCreateMemoryHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var in VaultMemory
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	user, ip := vaultWebActor(r)
	item, err := vaultStore.CreateMemoryWithActor(in, "web_user", user)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "memory.create", "memory", item.Slug, "allow", "", true)
	writeJSON(w, http.StatusOK, "创建记忆成功", item)
}

func vaultUpdateMemoryHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	id := r.PathValue("id")
	var in VaultMemory
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	user, ip := vaultWebActor(r)
	// 锁定状态只能通过专用 /lock 接口切换，普通编辑始终沿用原值，避免编辑表单误解锁
	if existing, gerr := vaultStore.GetMemoryBySlugOrID(id); gerr == nil {
		in.Locked = existing.Locked
	}
	item, err := vaultStore.UpdateMemoryWithActor(id, in, "web_user", user, "web.update")
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "memory.update", "memory", item.Slug, "allow", "", true)
	writeJSON(w, http.StatusOK, "更新记忆成功", item)
}

func vaultToggleMemoryLockHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var body struct {
		Locked bool `json:"locked"`
	}
	if !vaultDecodeJSON(w, r, &body) {
		return
	}
	item, err := vaultStore.SetMemoryLocked(r.PathValue("id"), body.Locked)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "memory.lock", "memory", item.Slug, "allow", fmt.Sprintf("locked=%v", item.Locked), true)
	msg := "已解除锁定，允许授权 Agent 写入"
	if item.Locked {
		msg = "已锁定该记忆，禁止 Agent 直接覆写（Agent 仍可调用 flag_memory 提建议）"
	}
	writeJSON(w, http.StatusOK, msg, item)
}

func vaultListMemoryFlagsHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	status := r.URL.Query().Get("status")
	items, err := vaultStore.ListMemoryFlags(r.PathValue("id"), status, 50)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", items)
}

func vaultCreateMemoryFlagHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var body struct {
		Reason       string `json:"reason"`
		Evidence     string `json:"evidence"`
		SuggestedFix string `json:"suggested_fix"`
	}
	if !vaultDecodeJSON(w, r, &body) {
		return
	}
	user, ip := vaultWebActor(r)
	flag, _, err := vaultStore.CreateMemoryFlag(r.PathValue("id"), body.Reason, body.Evidence, body.SuggestedFix, "web_user", user)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "memory.flag", "memory", flag.Slug, "allow", flag.Reason, true)
	writeJSON(w, http.StatusOK, "已标记存疑", flag)
}

func vaultListAllMemoryFlagsHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	q := r.URL.Query()
	limit := 80
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		limit = n
	}
	items, err := vaultStore.ListMemoryFlags("", q.Get("status"), limit)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", items)
}

func vaultResolveMemoryFlagHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var body struct {
		Status      string `json:"status"`
		ResolveNote string `json:"resolve_note"`
	}
	if !vaultDecodeJSON(w, r, &body) {
		return
	}
	user, ip := vaultWebActor(r)
	flag, err := vaultStore.ResolveMemoryFlag(r.PathValue("flag_id"), body.Status, user, body.ResolveNote)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "memory.flag_resolve", "memory", flag.Slug, "allow", "status="+flag.Status, true)
	msg := "已标记该存疑已核实解决"
	if flag.Status == "dismissed" {
		msg = "已驳回该存疑标记"
	}
	writeJSON(w, http.StatusOK, msg, flag)
}

func vaultDigestPreviewHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	hours := 24
	if n, err := strconv.Atoi(r.URL.Query().Get("hours")); err == nil && n > 0 {
		hours = n
	}
	digest, err := vaultStore.BuildAgentMemoryDigest(hours)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", map[string]interface{}{
		"digest":           digest,
		"config":           vaultStore.GetDigestConfig(),
		"email_configured": vaultSecurityAlertEmailConfigured(),
	})
}

func vaultDigestConfigHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
		Hour    int  `json:"hour"`
	}
	if !vaultDecodeJSON(w, r, &body) {
		return
	}
	cfg, err := vaultStore.SaveDigestConfig(body.Enabled, body.Hour)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "digest.config", "vault", "daily_digest", "allow", fmt.Sprintf("enabled=%v hour=%d", cfg.Enabled, cfg.Hour), true)
	writeJSON(w, http.StatusOK, "已保存每日记忆变更日报设置", cfg)
}

func vaultDigestSendHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var body struct {
		Hours int  `json:"hours"`
		Force bool `json:"force"`
	}
	// 空 body 允许（走默认 24h 窗口）；畸形/超限/尾随数据必须终止，不得既写错误响应又继续发信
	raw, rerr := io.ReadAll(http.MaxBytesReader(w, r.Body, vaultMaxWebBodyBytes))
	if rerr != nil {
		var mbe *http.MaxBytesError
		if errors.As(rerr, &mbe) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "请求体超过大小限制")
		} else {
			writeJSONError(w, http.StatusBadRequest, "读取请求体失败")
		}
		return
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求 JSON 格式无效")
			return
		}
	}
	if body.Hours <= 0 {
		body.Hours = 24
	}
	res, err := vaultDigestRunner.SendNow(vaultStore, body.Hours, body.Force)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "digest.send", "vault", "daily_digest", "allow", fmt.Sprintf("sent=%v changes=%d flags=%d", res.Sent, res.ChangesCount, res.OpenFlagsCount), true)
	writeJSON(w, http.StatusOK, res.Message, res)
}

func vaultDeleteMemoryHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	deleted, err := vaultStore.DeleteMemory(r.PathValue("id"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "memory.delete", "memory", deleted.Slug, "allow", "", true)
	writeJSON(w, http.StatusOK, "删除记忆成功", map[string]string{"id": deleted.ID})
}

func vaultListMemoryRevisionsHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	limit := 20
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 {
		limit = n
	}
	items, err := vaultStore.ListMemoryRevisions(r.PathValue("id"), limit)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", items)
}

func vaultRollbackMemoryRevisionHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	user, ip := vaultWebActor(r)
	restored, fromVer, err := vaultStore.RollbackMemoryRevision(r.PathValue("id"), r.PathValue("rev_id"), user)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "memory.rollback", "memory", restored.Slug, "allow", fmt.Sprintf("to=v%d", fromVer), true)
	writeJSON(w, http.StatusOK, fmt.Sprintf("已回滚到历史版本 v%d（回滚前内容也已自动快照）", fromVer), map[string]interface{}{
		"memory":                   restored,
		"rolled_back_from_version": fromVer,
	})
}

// ==================== 跨 Agent 任务接力棒 ====================

func vaultListHandoffsHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	q := r.URL.Query()
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if status == "all" {
		status = ""
	}
	limit := 0
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		limit = n
	}
	items, err := vaultStore.ListHandoffs(status, q.Get("q"), limit)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", items)
}

func vaultUpsertHandoffHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var in VaultHandoff
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	user, ip := vaultWebActor(r)
	if strings.TrimSpace(in.SourceAgent) == "" {
		in.SourceAgent = "web:" + user
	}
	item, op, err := vaultStore.UpsertHandoff(in)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "handoff."+op, "handoff", item.Project, "allow", "status="+item.Status, true)
	msg := "创建任务接力棒成功"
	if op == "update" {
		msg = "更新任务接力棒成功"
	}
	writeJSON(w, http.StatusOK, msg, item)
}

func vaultUpdateHandoffHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var in VaultHandoff
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	user, ip := vaultWebActor(r)
	if strings.TrimSpace(in.SourceAgent) == "" {
		in.SourceAgent = "web:" + user
	}
	item, err := vaultStore.UpdateHandoffByID(r.PathValue("id"), in)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "handoff.update", "handoff", item.Project, "allow", "status="+item.Status, true)
	writeJSON(w, http.StatusOK, "更新任务接力棒成功", item)
}

func vaultUpdateHandoffStatusHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if !vaultDecodeJSON(w, r, &body) {
		return
	}
	item, err := vaultStore.UpdateHandoffStatus(r.PathValue("id"), body.Status)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "handoff.status", "handoff", item.Project, "allow", "status="+item.Status, true)
	writeJSON(w, http.StatusOK, "已更新接力状态", item)
}

func vaultDeleteHandoffHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	deleted, err := vaultStore.DeleteHandoff(r.PathValue("id"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "handoff.delete", "handoff", deleted.Project, "allow", "", true)
	writeJSON(w, http.StatusOK, "删除任务接力棒成功", map[string]string{"id": deleted.ID})
}

// ==================== MCP Prompt 模板中心 ====================

func vaultListPromptsHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	q := r.URL.Query()
	items, err := vaultStore.ListPrompts(q.Get("category"), q.Get("tag"), q.Get("q"), false)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", items)
}

func vaultCreatePromptHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var in VaultPrompt
	in.Enabled = true
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	item, err := vaultStore.CreatePrompt(in)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "prompt.create", "prompt", item.Name, "allow", "", true)
	writeJSON(w, http.StatusOK, "创建 Prompt 模板成功", item)
}

func vaultUpdatePromptHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var in VaultPrompt
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	item, err := vaultStore.UpdatePrompt(r.PathValue("id"), in)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "prompt.update", "prompt", item.Name, "allow", "", true)
	writeJSON(w, http.StatusOK, "更新 Prompt 模板成功", item)
}

func vaultTogglePromptHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if !vaultDecodeJSON(w, r, &body) {
		return
	}
	item, err := vaultStore.SetPromptEnabled(r.PathValue("id"), body.Enabled)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "prompt.toggle", "prompt", item.Name, "allow", fmt.Sprintf("enabled=%v", item.Enabled), true)
	writeJSON(w, http.StatusOK, "已更新 Prompt 启用状态", item)
}

func vaultDeletePromptHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	deleted, err := vaultStore.DeletePrompt(r.PathValue("id"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "prompt.delete", "prompt", deleted.Name, "allow", "", true)
	writeJSON(w, http.StatusOK, "删除 Prompt 模板成功", map[string]string{"id": deleted.ID})
}

// ==================== 加密密钥 ====================

func vaultListSecretsHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	items, err := vaultStore.ListSecrets(q.Get("env"), q.Get("type"), q.Get("tag"), q.Get("q"), false)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", items)
}

func vaultCreateSecretHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var in VaultSecretInput
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	item, err := vaultStore.CreateSecret(in)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	reason := fmt.Sprintf("env=%s agent_readable=%v", item.Env, item.AgentReadable)
	vaultStore.RecordAccessLog("web_user", user, ip, "secret.create", "secret", item.Name, "allow", reason, true)
	writeJSON(w, http.StatusOK, "创建加密密钥成功", item)
}

func vaultUpdateSecretHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	var in VaultSecretInput
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	item, err := vaultStore.UpdateSecret(id, in)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	reason := fmt.Sprintf("env=%s agent_readable=%v rotated=%v", item.Env, item.AgentReadable, in.Value != "")
	vaultStore.RecordAccessLog("web_user", user, ip, "secret.update", "secret", item.Name, "allow", reason, true)
	writeJSON(w, http.StatusOK, "更新密钥成功", item)
}

func vaultDeleteSecretHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	deleted, err := vaultStore.DeleteSecret(r.PathValue("id"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "secret.delete", "secret", deleted.Name, "allow", "", true)
	writeJSON(w, http.StatusOK, "删除密钥成功", map[string]string{"id": deleted.ID})
}

func vaultRevealSecretHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	user, ip := vaultWebActor(r)
	rev, err := vaultStore.RevealSecret(r.PathValue("id"), user)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "web.reveal", "secret", rev.Name, "allow", "env="+rev.Env, true)
	writeJSON(w, http.StatusOK, "ok", rev)
}

func vaultToggleSecretAgentHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var body struct {
		AgentReadable bool `json:"agent_readable"`
	}
	if !vaultDecodeJSON(w, r, &body) {
		return
	}
	item, err := vaultStore.SetSecretAgentReadable(r.PathValue("id"), body.AgentReadable)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "secret.toggle_agent", "secret", item.Name, "allow", fmt.Sprintf("agent_readable=%v", item.AgentReadable), true)
	writeJSON(w, http.StatusOK, "已更新 Agent 读取开关", item)
}

// ==================== Agent Token ====================

func vaultListTokensHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	items, err := vaultStore.ListTokens()
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", items)
}

func vaultPreviewTokenHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	preview, err := vaultStore.PreviewTokenAccess(r.PathValue("id"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", preview)
}

func vaultCreateTokenHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var in VaultTokenInput
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	user, ip := vaultWebActor(r)
	tok, plain, err := vaultStore.CreateToken(in, user)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	reason := fmt.Sprintf("scopes=%v envs=%v", tok.Scopes, tok.AllowedEnvs)
	vaultStore.RecordAccessLog("web_user", user, ip, "token.create", "token", tok.Name, "allow", reason, true)
	writeJSON(w, http.StatusOK, "签发 Agent 令牌成功（明文仅展示一次，请立即保存）", map[string]interface{}{
		"token":       tok,
		"plain_token": plain,
		"mcp_url":     vaultMCPPublicURL(r),
	})
}

func vaultUpdateTokenHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var in VaultTokenInput
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	tok, err := vaultStore.UpdateToken(r.PathValue("id"), in)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	reason := fmt.Sprintf("enabled=%v scopes=%v envs=%v", tok.Enabled, tok.Scopes, tok.AllowedEnvs)
	vaultStore.RecordAccessLog("web_user", user, ip, "token.update", "token", tok.Name, "allow", reason, true)
	writeJSON(w, http.StatusOK, "更新令牌配置成功", tok)
}

func vaultRevokeTokenHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	tok, err := vaultStore.RevokeToken(r.PathValue("id"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "token.revoke", "token", tok.Name, "allow", "", true)
	writeJSON(w, http.StatusOK, "令牌已吊销", tok)
}

func vaultDeleteTokenHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	deleted, err := vaultStore.DeleteToken(r.PathValue("id"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "token.delete", "token", deleted.Name, "allow", "", true)
	writeJSON(w, http.StatusOK, "令牌已删除", map[string]string{"id": deleted.ID})
}

// vaultBootstrapPreviewHandler 供 Web 面板直观预览 session_bootstrap 会打包给 AI 的开工上下文（只读、不增加被读次数）
func vaultBootstrapPreviewHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	project := strings.TrimSpace(r.URL.Query().Get("project"))
	scene := strings.TrimSpace(r.URL.Query().Get("scene"))
	includeFull := r.URL.Query().Get("include_full") != "0"
	data, _ := buildSessionBootstrapData(project, scene, includeFull, false, nil)
	writeJSON(w, http.StatusOK, "ok", data)
}

// vaultInsightsHandler 返回最近 N 天 0 命中搜索词、命中率、高频读取记忆与多 Agent 活跃度
func vaultInsightsHandler(w http.ResponseWriter, r *http.Request) {
	if !vaultRequireStore(w) {
		return
	}
	days := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			days = v
		}
	}
	rep, err := vaultStore.GetVaultInsights(days)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", rep)
}

// vaultRulesBundleHandler 返回当前知识库的口语化规则 Markdown 与 MCP 接入地址，供 Web 面板一键复制
func vaultRulesBundleHandler(w http.ResponseWriter, r *http.Request) {
	if !vaultRequireStore(w) {
		return
	}
	writeJSON(w, http.StatusOK, "ok", map[string]interface{}{
		"markdown": buildVaultRulesMarkdown(vaultStore),
		"mcp_url":  vaultMCPPublicURL(r),
	})
}

// ==================== 功能 4：记忆双向链接 API ====================

func vaultGetMemoryLinksHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	item, err := vaultStore.GetMemoryBySlugOrID(r.PathValue("id"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	linksOut, backlinks := vaultStore.GetMemoryGraphLinks(item.ID, item.Slug)
	if linksOut == nil {
		linksOut = []VaultMemoryLink{}
	}
	if backlinks == nil {
		backlinks = []VaultMemoryLink{}
	}
	writeJSON(w, http.StatusOK, "ok", map[string]interface{}{
		"slug":      item.Slug,
		"links_out": linksOut,
		"backlinks": backlinks,
	})
}

// ==================== 功能 5：待提炼会话收件箱（Capture Inbox）API ====================

// vaultAgentCaptureInboxHandler 供本机 `server-status hook-capture` 通过 Agent Bearer Token 上报会话线索
func vaultAgentCaptureInboxHandler(w http.ResponseWriter, r *http.Request) {
	if !vaultRequireStore(w) {
		return
	}
	tok := vaultTokenFromContext(r.Context())
	if tok == nil {
		writeJSONError(w, http.StatusUnauthorized, "缺少有效 Agent 令牌")
		return
	}
	ip := getClientIP(r)
	if !tok.HasScope("memory:write") {
		vaultStore.RecordAccessLog("agent_token", tok.Name, ip, "inbox.capture", "inbox", "", "deny", "missing_scope_memory_write", true)
		writeJSONError(w, http.StatusForbidden, "当前令牌缺少 memory:write 权限")
		return
	}
	var in VaultCaptureInboxItem
	if !vaultDecodeJSON(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.SourceAgent) == "" {
		in.SourceAgent = tok.Name
	}
	item, err := vaultStore.CreateCaptureInboxItem(in)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("agent_token", tok.Name, ip, "inbox.capture", "inbox", item.Project, "allow", item.HookEvent, false)
	writeJSON(w, http.StatusOK, "已入待提炼收件箱", item)
}

func vaultListInboxHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	status := r.URL.Query().Get("status")
	if status == "" {
		status = "pending"
	}
	project := r.URL.Query().Get("project")
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	items, err := vaultStore.ListCaptureInbox(status, project, limit)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", map[string]interface{}{
		"count": len(items),
		"items": items,
	})
}

// vaultGetInboxHandler 返回单条收件箱记录（含原始上报载荷），供 Web 详情抽屉按需拉取
func vaultGetInboxHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	item, err := vaultStore.GetCaptureInboxItem(r.PathValue("id"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", item)
}

func vaultPromoteInboxHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	id := r.PathValue("id")
	inboxItem, err := vaultStore.GetCaptureInboxItem(id)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	var req struct {
		Slug       string   `json:"slug"`
		Title      string   `json:"title"`
		Category   string   `json:"category"`
		Tags       []string `json:"tags"`
		Summary    string   `json:"summary"`
		Content    string   `json:"content"`
		AppendMode bool     `json:"append_mode"`
		Note       string   `json:"note"`
	}
	if !vaultDecodeJSON(w, r, &req) {
		return
	}
	user, ip := vaultWebActor(r)
	promotedMemID := ""
	if slug := strings.TrimSpace(req.Slug); slug != "" {
		content := strings.TrimSpace(req.Content)
		if content == "" {
			content = inboxItem.Summary
		}
		title := strings.TrimSpace(req.Title)
		if title == "" {
			title = slug
		}
		cat := strings.TrimSpace(req.Category)
		if cat == "" {
			cat = "note"
		}
		if exist, gerr := vaultStore.GetMemoryBySlugOrID(slug); gerr == nil && exist != nil {
			updated := *exist
			if req.AppendMode {
				updated.Content = strings.TrimRight(updated.Content, "\n") + "\n\n" + content
			} else {
				updated.Content = content
			}
			if req.Summary != "" {
				updated.Summary = req.Summary
			}
			m, uerr := vaultStore.UpdateMemoryWithActor(exist.ID, updated, "web_user", user, "inbox.promote:"+inboxItem.ID)
			if uerr != nil {
				vaultWriteStoreError(w, uerr)
				return
			}
			promotedMemID = m.ID
		} else {
			m, cerr := vaultStore.CreateMemoryWithActor(VaultMemory{
				Slug:     slug,
				Title:    title,
				Category: cat,
				Tags:     req.Tags,
				Summary:  req.Summary,
				Content:  content,
			}, "web_user", user)
			if cerr != nil {
				vaultWriteStoreError(w, cerr)
				return
			}
			promotedMemID = m.ID
		}
	}
	resolved, rerr := vaultStore.ResolveCaptureInboxItem(id, "promoted", promotedMemID, user, req.Note)
	if rerr != nil {
		vaultWriteStoreError(w, rerr)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "inbox.promote", "inbox", resolved.ID, "allow", promotedMemID, true)
	writeJSON(w, http.StatusOK, "已转正并归档", resolved)
}

func vaultDismissInboxHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	user, ip := vaultWebActor(r)
	resolved, err := vaultStore.ResolveCaptureInboxItem(r.PathValue("id"), "dismissed", "", user, req.Note)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "inbox.dismiss", "inbox", resolved.ID, "allow", req.Note, false)
	writeJSON(w, http.StatusOK, "已忽略", resolved)
}

func vaultDeleteInboxHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	id := r.PathValue("id")
	if err := vaultStore.DeleteCaptureInboxItem(id); err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "inbox.delete", "inbox", id, "allow", "", false)
	writeJSON(w, http.StatusOK, "已删除", map[string]string{"id": id})
}
