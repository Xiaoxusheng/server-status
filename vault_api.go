package main

// ==================== Agent 记忆与密钥库 Web 管理 API ====================
//
// 路由全部遵循全站安全链：authMiddleware（登录 + 会话绑定 CSRF）→ requirePermission（RBAC）→ securityMiddleware。
// 明文密钥仅可通过显式 POST /api/vault/secrets/{id}/reveal 获取，列表接口永不返回明文。

import (
	"context"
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
	"time"
)

const vaultMaxWebBodyBytes = 512 << 10 // 512KB

// registerVaultRoutes 注册 Agent 知识密钥库的页面、Web 管理 API 以及 MCP 端点
func registerVaultRoutes(mux *http.ServeMux) {
	// 页面路由（需登录 + vault:view 或 vault:manage 权限）
	mux.HandleFunc("GET /vault", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultPageHandler))))
	mux.HandleFunc("GET /vault.html", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultPageHandler))))
	// 移动端 / 浏览器书签随手记快捷页（一键丢线索进 Capture Inbox）
	mux.HandleFunc("GET /vault-quick", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultQuickCapturePageHandler))))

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

	// 跨 Agent 共享记忆 CRUD、锁定保护、存疑吹哨标记、历史版本回滚、批量治理、合并与静态体检
	mux.HandleFunc("GET /api/vault/memories", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListMemoriesHandler))))
	mux.HandleFunc("GET /api/vault/memories/audit", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultAuditMemoriesHandler))))
	mux.HandleFunc("POST /api/vault/memories/batch", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultBatchMemoriesHandler))))
	mux.HandleFunc("POST /api/vault/memories/merge", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultMergeMemoriesHandler))))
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

	// Agent 记忆变更每日 Diff 日报、检索洞察、同义词词典、轻量语义向量与实机漂移巡检
	mux.HandleFunc("GET /api/vault/digest/preview", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultDigestPreviewHandler))))
	mux.HandleFunc("GET /api/vault/bootstrap/preview", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultBootstrapPreviewHandler))))
	mux.HandleFunc("GET /api/vault/insights", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultInsightsHandler))))
	mux.HandleFunc("POST /api/vault/insights/bind-alias", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultBindAliasHandler))))
	mux.HandleFunc("POST /api/vault/insights/ignore-query", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultIgnoreZeroHitHandler))))
	mux.HandleFunc("DELETE /api/vault/insights/ignore-query", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultUnignoreZeroHitHandler))))
	mux.HandleFunc("GET /api/vault/synonyms", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListSynonymsHandler))))
	mux.HandleFunc("POST /api/vault/synonyms", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultCreateSynonymHandler))))
	mux.HandleFunc("PUT /api/vault/synonyms/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultUpdateSynonymHandler))))
	mux.HandleFunc("DELETE /api/vault/synonyms/{id}", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultDeleteSynonymHandler))))
	mux.HandleFunc("GET /api/vault/embedding/config", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultGetEmbeddingConfigHandler))))
	mux.HandleFunc("PUT /api/vault/embedding/config", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultSaveEmbeddingConfigHandler))))
	mux.HandleFunc("POST /api/vault/embedding/reindex", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultReindexEmbeddingHandler))))
	mux.HandleFunc("GET /api/vault/graph", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultKnowledgeGraphHandler))))
	mux.HandleFunc("GET /api/vault/distill/config", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultGetDistillConfigHandler))))
	mux.HandleFunc("PUT /api/vault/distill/config", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultSaveDistillConfigHandler))))
	mux.HandleFunc("GET /api/vault/distill/proposals", authMiddleware(requireAnyPermission([]string{"vault:view", "vault:manage"}, securityMiddleware(vaultListDistillProposalsHandler))))
	mux.HandleFunc("POST /api/vault/distill/run", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultRunDistillHandler))))
	mux.HandleFunc("POST /api/vault/distill/proposals/{id}/approve", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultApproveDistillProposalHandler))))
	mux.HandleFunc("POST /api/vault/distill/proposals/{id}/reject", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultRejectDistillProposalHandler))))
	mux.HandleFunc("POST /api/vault/drift/scan", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultDriftScanHandler))))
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
	mux.HandleFunc("POST /api/vault/inbox/quick", authMiddleware(requirePermission("vault:manage", securityMiddleware(vaultQuickCaptureInboxHandler))))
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
	case errors.Is(err, vaultErrVersionConflict):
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
	needsReview := q.Get("needs_review") == "1" || strings.EqualFold(q.Get("needs_review"), "true")
	status := strings.TrimSpace(q.Get("status"))
	if status == "" {
		status = "all"
	}
	items, err := vaultStore.ListMemoriesByOptions(VaultMemoryListOpts{
		Category:      q.Get("category"),
		Tag:           q.Get("tag"),
		Query:         q.Get("q"),
		FlaggedOnly:   flaggedOnly,
		LockedOnly:    lockedOnly,
		NeedsReview:   needsReview,
		UpdatedByType: q.Get("updated_by_type"),
		Status:        status,
		Limit:         limit,
	})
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

// ==================== 全局同义词 / 0 命中闭环 / 批量治理 / 记忆合并 ====================

func vaultListSynonymsHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	items, err := vaultStore.ListSynonyms()
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", items)
}

func vaultCreateSynonymHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var req struct {
		GroupName string   `json:"group_name"`
		Terms     []string `json:"terms"`
		Enabled   *bool    `json:"enabled"`
	}
	if !vaultDecodeJSON(w, r, &req) {
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	item, err := vaultStore.CreateSynonymGroup(req.GroupName, req.Terms, enabled)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "synonym.create", "synonym", item.GroupName, "allow", strings.Join(item.Terms, ","), true)
	writeJSON(w, http.StatusOK, "创建同义词组成功", item)
}

func vaultUpdateSynonymHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var req struct {
		GroupName string   `json:"group_name"`
		Terms     []string `json:"terms"`
		Enabled   bool     `json:"enabled"`
	}
	if !vaultDecodeJSON(w, r, &req) {
		return
	}
	item, err := vaultStore.UpdateSynonymGroup(r.PathValue("id"), req.GroupName, req.Terms, req.Enabled)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "synonym.update", "synonym", item.GroupName, "allow", strings.Join(item.Terms, ","), true)
	writeJSON(w, http.StatusOK, "更新同义词组成功", item)
}

func vaultDeleteSynonymHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	id := r.PathValue("id")
	if err := vaultStore.DeleteSynonymGroup(id); err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "synonym.delete", "synonym", id, "allow", "", false)
	writeJSON(w, http.StatusOK, "已删除同义词组", map[string]string{"id": id})
}

func vaultBindAliasHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var req struct {
		MemoryID string `json:"memory_id"`
		Slug     string `json:"slug"`
		Alias    string `json:"alias"`
	}
	if !vaultDecodeJSON(w, r, &req) {
		return
	}
	target := strings.TrimSpace(req.MemoryID)
	if target == "" {
		target = strings.TrimSpace(req.Slug)
	}
	user, ip := vaultWebActor(r)
	mem, err := vaultStore.AppendMemoryAlias(target, req.Alias, "web_user", user)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "insights.bind_alias", "memory", mem.Slug, "allow", strings.TrimSpace(req.Alias), true)
	writeJSON(w, http.StatusOK, "已将检索词绑定到记忆别名", mem)
}

func vaultIgnoreZeroHitHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var req struct {
		Query string `json:"query"`
		Note  string `json:"note"`
	}
	if !vaultDecodeJSON(w, r, &req) {
		return
	}
	item, err := vaultStore.IgnoreZeroHitQuery(req.Query, req.Note)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "insights.ignore_zero_hit", "insights", item.QueryRaw, "allow", item.Note, false)
	writeJSON(w, http.StatusOK, "已忽略该噪声搜索词", item)
}

func vaultUnignoreZeroHitHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("query"))
	if q == "" {
		var req struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
		q = strings.TrimSpace(req.Query)
	}
	if err := vaultStore.UnignoreZeroHitQuery(q); err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "insights.unignore_zero_hit", "insights", q, "allow", "", false)
	writeJSON(w, http.StatusOK, "已恢复关注该搜索词", map[string]string{"query": q})
}

func vaultBatchMemoriesHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var req struct {
		IDs    []string `json:"ids"`
		Action string   `json:"action"` // verify / lock / unlock / archive / activate / add_tag
		Tag    string   `json:"tag"`
	}
	if !vaultDecodeJSON(w, r, &req) {
		return
	}
	user, ip := vaultWebActor(r)
	res, err := vaultStore.BatchUpdateMemories(req.IDs, req.Action, req.Tag, "web_user", user)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "memory.batch_"+res.Action, "memory", fmt.Sprintf("%d items", res.Updated), "allow", fmt.Sprintf("updated=%d skipped=%d", res.Updated, res.Skipped), true)
	writeJSON(w, http.StatusOK, fmt.Sprintf("批量操作完成：成功 %d 条", res.Updated), res)
}

func vaultMergeMemoriesHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var req struct {
		SourceID string `json:"source_id"`
		TargetID string `json:"target_id"`
	}
	if !vaultDecodeJSON(w, r, &req) {
		return
	}
	user, ip := vaultWebActor(r)
	res, err := vaultStore.MergeMemories(req.SourceID, req.TargetID, "web_user", user)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "memory.merge", "memory", res.Source.Slug+"->"+res.Target.Slug, "allow", "superseded", true)
	writeJSON(w, http.StatusOK, fmt.Sprintf("已将 %s 合并至 %s 并建立自动重定向", res.Source.Slug, res.Target.Slug), res)
}

// ==================== 轻量本地向量检索配置 & 重建 ====================

func vaultGetEmbeddingConfigHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	writeJSON(w, http.StatusOK, "ok", vaultStore.GetEmbeddingConfig())
}

func vaultSaveEmbeddingConfigHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var req VaultEmbeddingConfigInput
	if !vaultDecodeJSON(w, r, &req) {
		return
	}
	cfg, err := vaultStore.SaveEmbeddingConfig(req)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "embedding.config", "embedding", cfg.Model, "allow", fmt.Sprintf("enabled=%v", cfg.Enabled), true)
	writeJSON(w, http.StatusOK, "已保存语义向量检索配置", cfg)
}

func vaultReindexEmbeddingHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	res, err := vaultStore.ReindexAllMemoryEmbeddings(ctx)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "embedding.reindex", "embedding", res.Model, "allow", fmt.Sprintf("indexed=%d skipped=%d failed=%d", res.Indexed, res.Skipped, res.Failed), true)
	writeJSON(w, http.StatusOK, fmt.Sprintf("向量索引同步完成：新增/更新 %d，跳过 %d，失败 %d", res.Indexed, res.Skipped, res.Failed), res)
}

// ==================== 知识图谱 & LLM 自动蒸馏 ====================

func vaultKnowledgeGraphHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	inc := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("include_archived")))
	includeArchived := inc == "1" || inc == "true"
	graph, err := vaultStore.BuildKnowledgeGraph(includeArchived)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "获取知识图谱成功", graph)
}

func vaultGetDistillConfigHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	writeJSON(w, http.StatusOK, "获取自动蒸馏配置成功", vaultStore.GetDistillConfig())
}

func vaultSaveDistillConfigHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var req VaultDistillConfigInput
	if !vaultDecodeJSON(w, r, &req) {
		return
	}
	cfg, err := vaultStore.SaveDistillConfig(req)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "distill.config", "distill", cfg.Model, "allow", fmt.Sprintf("enabled=%v auto_daily=%v", cfg.Enabled, cfg.AutoDaily), true)
	writeJSON(w, http.StatusOK, "已保存自动蒸馏配置", cfg)
}

func vaultListDistillProposalsHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status == "" {
		status = "pending"
	}
	limit := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}
	items, err := vaultStore.ListDistillProposals(status, limit)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "获取自动蒸馏待审卡片成功", map[string]interface{}{
		"proposals": items,
		"count":     len(items),
		"config":    vaultStore.GetDistillConfig(),
	})
}

func vaultRunDistillHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var req struct {
		Source string `json:"source"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	user, ip := vaultWebActor(r)
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	res, err := vaultStore.RunDistillation(ctx, req.Source, user)
	if err != nil {
		if errors.Is(err, vaultErrInvalidArg) {
			vaultWriteStoreError(w, err)
			return
		}
		vaultStore.RecordAccessLog("web_user", user, ip, "distill.run", "distill", req.Source, "deny", err.Error(), true)
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "distill.run", "distill", res.Source, "allow", fmt.Sprintf("in=%d created=%d skipped=%d", res.InputCount, res.CreatedCount, res.SkippedCount), true)
	writeJSON(w, http.StatusOK, res.Message, res)
}

func vaultApproveDistillProposalHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	id := r.PathValue("id")
	var req VaultDistillApproveInput
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, vaultMaxWebBodyBytes)).Decode(&req)
	}
	user, ip := vaultWebActor(r)
	prop, mem, err := vaultStore.ApproveDistillProposal(id, req, user)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "distill.approve", "memory", mem.Slug, "allow", fmt.Sprintf("proposal=%s op=%s", prop.ID, prop.Operation), true)
	writeJSON(w, http.StatusOK, "已批准并写入正式记忆库", map[string]interface{}{
		"proposal": prop,
		"memory":   mem,
	})
}

func vaultRejectDistillProposalHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	id := r.PathValue("id")
	var req struct {
		Note string `json:"note"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req)
	}
	user, ip := vaultWebActor(r)
	prop, err := vaultStore.RejectDistillProposal(id, req.Note, user)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "distill.reject", "distill", prop.TargetSlug, "allow", fmt.Sprintf("proposal=%s", prop.ID), false)
	writeJSON(w, http.StatusOK, "已驳回该待审卡片", prop)
}

// ==================== 实机端口漂移巡检 ====================

func vaultDriftScanHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var req struct {
		AutoFlag bool `json:"auto_flag"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	rep, err := vaultStore.ScanLocalPortDrift(req.AutoFlag)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "drift.scan", "server", fmt.Sprintf("drifts=%d", len(rep.Drifts)), "allow", fmt.Sprintf("auto_flag=%v flagged=%d", req.AutoFlag, rep.AutoFlaggedCount), req.AutoFlag && rep.AutoFlaggedCount > 0)
	writeJSON(w, http.StatusOK, fmt.Sprintf("巡检完成：发现 %d 项端口漂移（自动吹哨 %d 条）", len(rep.Drifts), rep.AutoFlaggedCount), rep)
}

// ==================== 移动端 / 浏览器书签随手记快捷入口 ====================

func vaultQuickCaptureInboxHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var req struct {
		Project string `json:"project"`
		Title   string `json:"title"`
		URL     string `json:"url"`
		Summary string `json:"summary"`
	}
	if !vaultDecodeJSON(w, r, &req) {
		return
	}
	var parts []string
	if t := strings.TrimSpace(req.Title); t != "" {
		parts = append(parts, "标题："+t)
	}
	if u := strings.TrimSpace(req.URL); u != "" {
		parts = append(parts, "来源："+u)
	}
	if s := strings.TrimSpace(req.Summary); s != "" {
		parts = append(parts, s)
	}
	body := strings.Join(parts, "\n")
	if strings.TrimSpace(body) == "" {
		writeJSONError(w, http.StatusBadRequest, "请填写随手记内容或标题")
		return
	}
	user, ip := vaultWebActor(r)
	item, err := vaultStore.CreateCaptureInboxItem(VaultCaptureInboxItem{
		SourceAgent: "quick-capture:" + user,
		Project:     strings.TrimSpace(req.Project),
		HookEvent:   "QuickCapture",
		Summary:     body,
	})
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "inbox.quick_capture", "inbox", item.Project, "allow", item.ID, false)
	writeJSON(w, http.StatusOK, "已收进待提炼收件箱", item)
}

func vaultQuickCapturePageHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(vaultQuickCaptureHTML))
}

const vaultQuickCaptureHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
<title>Home-Vault 随手记</title>
<style>
  :root { --bg:#f8fafc; --card:#ffffff; --fg:#0f172a; --muted:#64748b; --bd:#e2e8f0; --accent:#2563eb; --ok:#16a34a; --err:#dc2626; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#0b1120; --card:#111827; --fg:#f1f5f9; --muted:#94a3b8; --bd:#1e293b; --accent:#3b82f6; --ok:#22c55e; --err:#f87171; }
  }
  * { box-sizing: border-box; }
  body { margin:0; padding:16px; background:var(--bg); color:var(--fg); font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }
  .wrap { max-width:560px; margin:0 auto; background:var(--card); border:1px solid var(--bd); border-radius:8px; padding:18px; }
  .hd { display:flex; align-items:center; justify-content:space-between; margin-bottom:14px; }
  .hd h1 { margin:0; font-size:16px; font-weight:600; }
  .hd a { color:var(--accent); text-decoration:none; font-size:12px; }
  label { display:block; font-size:12px; color:var(--muted); margin:10px 0 4px; }
  input, textarea { width:100%; padding:9px 10px; border:1px solid var(--bd); border-radius:6px; background:transparent; color:var(--fg); font:inherit; }
  textarea { min-height:140px; resize:vertical; }
  .row { display:flex; gap:8px; margin-top:14px; align-items:center; }
  button { padding:9px 16px; border:none; border-radius:6px; background:var(--accent); color:#fff; font:inherit; font-weight:500; cursor:pointer; }
  button:disabled { opacity:.6; cursor:not-allowed; }
  #msg { font-size:12px; margin-left:4px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hd">
    <h1>Home-Vault 随手记 → 收件箱</h1>
    <a href="/vault.html#inbox">打开知识库</a>
  </div>
  <form id="f">
    <label for="project">关联项目 / 分类（可选）</label>
    <input id="project" placeholder="如 server-status / vps / 灵感">
    <label for="title">标题（可选）</label>
    <input id="title" placeholder="一句话概括">
    <label for="url">来源链接（可选）</label>
    <input id="url" placeholder="https://...">
    <label for="summary">内容 / 线索（必填）</label>
    <textarea id="summary" placeholder="粘贴踩坑记录、VPS 续费信息、文章摘录或想法，晚上让 Agent 一键提炼进记忆库..." required></textarea>
    <div class="row">
      <button id="btn" type="submit">收入收件箱</button>
      <span id="msg"></span>
    </div>
  </form>
</div>
<script>
(function(){
  var p = new URLSearchParams(location.search);
  if (p.get('project')) document.getElementById('project').value = p.get('project');
  if (p.get('title')) document.getElementById('title').value = p.get('title');
  if (p.get('url')) document.getElementById('url').value = p.get('url');
  if (p.get('text')) document.getElementById('summary').value = p.get('text');
  function csrf(){ var m = document.cookie.match(/(?:^|; )csrf_token=([^;]*)/); return m ? decodeURIComponent(m[1]) : ''; }
  document.getElementById('f').addEventListener('submit', function(e){
    e.preventDefault();
    var btn = document.getElementById('btn'), msg = document.getElementById('msg');
    btn.disabled = true; msg.textContent = '提交中...'; msg.style.color = 'var(--muted)';
    var hdr = { 'Content-Type': 'application/json' };
    var tok = csrf(); if (tok) hdr['X-CSRF-Token'] = tok;
    fetch('/api/vault/inbox/quick', {
      method: 'POST', credentials: 'include', headers: hdr,
      body: JSON.stringify({
        project: document.getElementById('project').value,
        title: document.getElementById('title').value,
        url: document.getElementById('url').value,
        summary: document.getElementById('summary').value
      })
    }).then(function(r){ return r.json().then(function(d){ return {ok:r.ok, d:d}; }); })
      .then(function(res){
        if (!res.ok || !res.d || res.d.code !== 200) throw new Error((res.d && res.d.message) || '提交失败');
        msg.textContent = '已收入收件箱 ✓'; msg.style.color = 'var(--ok)';
        document.getElementById('title').value = '';
        document.getElementById('url').value = '';
        document.getElementById('summary').value = '';
      })
      .catch(function(err){ msg.textContent = err.message || '提交失败'; msg.style.color = 'var(--err)'; })
      .finally(function(){ btn.disabled = false; });
  });
})();
</script>
</body>
</html>`
