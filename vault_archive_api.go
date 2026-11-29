package main

// vault_archive_api.go 记忆归档 Web API：预览可归档段落、执行归档、查看归档记录。
// 预览/查看为 vault:view，执行归档需要 vault:manage（与记忆编辑同权限）。

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// vaultArchivePreviewHandler GET /api/vault/memories/{id}/archive/preview?days=90
func vaultArchivePreviewHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	days := 90
	if v := strings.TrimSpace(r.URL.Query().Get("days")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			days = n
		}
	}
	preview, err := vaultStore.PreviewMemoryArchive(r.PathValue("id"), days)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", preview)
}

// vaultArchiveMemoryHandler POST /api/vault/memories/{id}/archive
// body: {"days":90, "sections":[0,2], "content_hash":"..."}
func vaultArchiveMemoryHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var body struct {
		Days        int    `json:"days"`
		Sections    []int  `json:"sections"`
		ContentHash string `json:"content_hash"`
	}
	if !vaultDecodeJSON(w, r, &body) {
		return
	}
	user, ip := vaultWebActor(r)
	archive, err := vaultStore.ArchiveMemorySections(r.PathValue("id"), body.Days, body.Sections, body.ContentHash, "web_user", user)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	vaultStore.RecordAccessLog("web_user", user, ip, "memory.archive", "memory", archive.Slug, "allow",
		fmt.Sprintf("sections=%d chars=%d archive=%s", archive.SectionCount, archive.CharCount, archive.ID), true)
	writeJSON(w, http.StatusOK, fmt.Sprintf("已归档 %d 段（共 %d 字），正文已精简，可在历史快照一键回滚", archive.SectionCount, archive.CharCount), archive)
}

// vaultListMemoryArchivesHandler GET /api/vault/memories/{id}/archives
func vaultListMemoryArchivesHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	archives, err := vaultStore.ListMemoryArchives(r.PathValue("id"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", map[string]interface{}{"count": len(archives), "archives": archives})
}

// vaultGetMemoryArchiveHandler GET /api/vault/memories/{id}/archives/{aid}
func vaultGetMemoryArchiveHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	archive, err := vaultStore.GetMemoryArchive(r.PathValue("id"), r.PathValue("aid"))
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", archive)
}
