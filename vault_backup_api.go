package main

// vault_backup_api.go -- Agent 知识库备份相关 HTTP 接口

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
)

func vaultBackupStatusHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	files, err := vaultStore.ListBackupFiles()
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, "ok", map[string]interface{}{
		"config":      vaultStore.GetBackupConfig(),
		"files":       files,
		"encrypted":   vaultBackupPassphrase() != "",
		"dir":         vaultBackupDir(),
		"last_status": vaultStore.GetBackupConfig().LastStatus,
	})
}

func vaultBackupRunHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var body struct {
		Upload *bool `json:"upload"`
	}
	if !vaultDecodeJSON(w, r, &body) {
		return
	}
	upload := true
	if body.Upload != nil {
		upload = *body.Upload
	}
	res, err := vaultStore.RunVaultBackup(upload)
	if err != nil {
		user, ip := vaultWebActor(r)
		vaultStore.RecordAccessLog("web_user", user, ip, "backup.run", "vault", "agent_vault.db", "deny", err.Error(), true)
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "backup.run", "vault", res.File, "allow", res.Message, true)
	writeJSON(w, http.StatusOK, "备份完成："+res.Message, res)
}

func vaultBackupConfigHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	var body struct {
		Enabled    bool   `json:"enabled"`
		Hour       int    `json:"hour"`
		KeepLocal  int    `json:"keep_local"`
		KeepRemote int    `json:"keep_remote"`
		RemoteDir  string `json:"remote_dir"`
	}
	if !vaultDecodeJSON(w, r, &body) {
		return
	}
	cfg, err := vaultStore.SaveBackupConfig(VaultBackupConfig{
		Enabled:    body.Enabled,
		Hour:       body.Hour,
		KeepLocal:  body.KeepLocal,
		KeepRemote: body.KeepRemote,
		RemoteDir:  body.RemoteDir,
	})
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "backup.config", "vault", "policy", "allow",
		"enabled="+strconv.FormatBool(cfg.Enabled)+" hour="+strconv.Itoa(cfg.Hour), true)
	writeJSON(w, http.StatusOK, "已保存备份策略", cfg)
}

func vaultBackupDownloadHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	name := r.URL.Query().Get("name")
	full, err := resolveVaultBackupDownload(name)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "备份文件不存在或名称非法")
		return
	}
	f, err := os.Open(full)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "备份文件不存在")
		return
	}
	defer f.Close()
	info, statErr := f.Stat()
	if statErr != nil || info.Size() > vaultBackupMaxDownloadSize {
		writeJSONError(w, http.StatusBadRequest, "备份文件异常")
		return
	}
	user, ip := vaultWebActor(r)
	vaultStore.RecordAccessLog("web_user", user, ip, "backup.download", "vault", name, "allow", "", true)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+filepath.Base(full)+"\"")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, filepath.Base(full), info.ModTime(), f)
}
