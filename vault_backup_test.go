package main

// Agent 知识库备份回归测试：
//  1. 快照 + 加密 + 恢复：解出来的库必须能打开且数据完整；
//  2. 本地保留策略只留最新 N 份；
//  3. 备份策略参数校验；
//  4. OpenList 上传协议（登录 → fs/put → fs/list → fs/remove）用假服务端覆盖，
//     特别校验失败时 OpenList 仍返回 HTTP 200、必须解析 body.code。

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVaultBackupSnapshotEncryptAndRestore(t *testing.T) {
	st, _ := setupVaultTestEnv(t)

	dir := t.TempDir()
	t.Setenv("VAULT_BACKUP_DIR", dir)
	t.Setenv("VAULT_BACKUP_PASSPHRASE", "unit-test-passphrase")
	t.Setenv("VAULT_BACKUP_REMOTE", "")

	mem, err := st.CreateMemoryWithActor(VaultMemory{
		Slug: "backup-probe", Title: "备份探针", Category: "note",
		Summary: "验证备份可恢复", Content: "这条记录必须出现在恢复后的库里",
	}, "web_user", "admin")
	if err != nil {
		t.Fatalf("CreateMemoryWithActor failed: %v", err)
	}

	res, err := st.RunVaultBackup(false)
	if err != nil {
		t.Fatalf("RunVaultBackup failed: %v", err)
	}
	if !res.Encrypted || res.Size == 0 || res.SHA256 == "" {
		t.Fatalf("unexpected backup result: %+v", res)
	}
	backupPath := filepath.Join(dir, res.File)
	if _, err := os.Stat(backupPath); err != nil {
		t.Fatalf("备份文件不存在: %v", err)
	}
	if !strings.HasSuffix(res.File, ".db.gz.enc") {
		t.Fatalf("加密备份应带 .db.gz.enc 后缀，实际 %s", res.File)
	}

	restored := filepath.Join(dir, "restored.db")
	if err := RestoreVaultBackupFile(backupPath, restored, "unit-test-passphrase"); err != nil {
		t.Fatalf("RestoreVaultBackupFile failed: %v", err)
	}
	db, err := sql.Open("sqlite", restored)
	if err != nil {
		t.Fatalf("打开恢复库失败: %v", err)
	}
	defer db.Close()
	var content string
	if err := db.QueryRow(`SELECT content FROM vault_memories WHERE id = ?`, mem.ID).Scan(&content); err != nil {
		t.Fatalf("恢复库里找不到原记忆: %v", err)
	}
	if content != "这条记录必须出现在恢复后的库里" {
		t.Fatalf("恢复内容不一致: %q", content)
	}

	// 口令错误必须失败，且不能写出半截文件
	badDst := filepath.Join(dir, "bad.db")
	if err := RestoreVaultBackupFile(backupPath, badDst, "wrong-pass"); err == nil {
		t.Fatal("错误口令应解密失败")
	}
	if _, err := os.Stat(badDst); err == nil {
		t.Fatal("解密失败不应留下目标文件")
	}
}

func TestVaultBackupPruneKeepsNewest(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for i := 0; i < 5; i++ {
		name := filepath.Join(dir, vaultBackupFilePrefix+"2026010"+string(rune('1'+i))+"-030000.db.gz.enc")
		if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := now.Add(-time.Duration(5-i) * time.Hour)
		_ = os.Chtimes(name, ts, ts)
	}
	// 非备份文件名不应被清理
	keepFile := filepath.Join(dir, "README.txt")
	_ = os.WriteFile(keepFile, []byte("keep"), 0o600)

	if removed := pruneVaultBackups(dir, 2); removed != 3 {
		t.Fatalf("应清理 3 份，实际 %d", removed)
	}
	ents, _ := os.ReadDir(dir)
	backups := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), vaultBackupFilePrefix) {
			backups++
		}
	}
	if backups != 2 {
		t.Fatalf("应保留 2 份，实际 %d", backups)
	}
	if _, err := os.Stat(keepFile); err != nil {
		t.Fatal("非备份文件不应被删除")
	}
}

func TestVaultBackupConfigValidation(t *testing.T) {
	st, _ := setupVaultTestEnv(t)
	if _, err := st.SaveBackupConfig(VaultBackupConfig{Enabled: true, Hour: 24, KeepLocal: 7, KeepRemote: 7, RemoteDir: "/x"}); err == nil {
		t.Fatal("hour=24 应被拒绝")
	}
	if _, err := st.SaveBackupConfig(VaultBackupConfig{Enabled: true, Hour: 3, KeepLocal: 0, KeepRemote: 7, RemoteDir: "/x"}); err == nil {
		t.Fatal("keep_local=0 应被拒绝")
	}
	if _, err := st.SaveBackupConfig(VaultBackupConfig{Enabled: true, Hour: 3, KeepLocal: 7, KeepRemote: 7, RemoteDir: "relative/path"}); err == nil {
		t.Fatal("相对路径应被拒绝")
	}
	cfg, err := st.SaveBackupConfig(VaultBackupConfig{Enabled: true, Hour: 4, KeepLocal: 9, KeepRemote: 5, RemoteDir: "/home/备份/AgentVault"})
	if err != nil {
		t.Fatalf("合法配置保存失败: %v", err)
	}
	if cfg.Hour != 4 || cfg.KeepLocal != 9 || cfg.KeepRemote != 5 || cfg.RemoteDir != "/home/备份/AgentVault" {
		t.Fatalf("保存后读回不一致: %+v", cfg)
	}
}

// TestVaultOpenListPutProtocol 用假 OpenList 覆盖上传协议；失败分支返回 HTTP 200 + code=500 的坑必须被识别。
func TestVaultOpenListPutProtocol(t *testing.T) {
	var mu sync.Mutex
	var gotPath string
	var gotBody []byte
	failPut := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/auth/login":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in["username"] != "u" || in["password"] != "p" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"code": 400, "message": "bad credentials"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"code": 200, "data": map[string]string{"token": "tok-123"}})
		case "/api/fs/mkdir":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"code": 200})
		case "/api/fs/put":
			if r.Header.Get("Authorization") != "tok-123" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"code": 401, "message": "unauthorized"})
				return
			}
			if failPut {
				// 真实 OpenList 在配额不足时就是这个形态：HTTP 200 + code=500
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"code": 500, "message": "资源配额不足(00010012)"})
				return
			}
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			gotPath = r.Header.Get("File-Path")
			gotBody = raw
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"code": 200})
		case "/api/fs/list":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"code": 200, "data": map[string]interface{}{
				"content": []map[string]interface{}{
					{"name": "agent-vault-20260101-030000.db.gz.enc", "is_dir": false, "modified": "2026-01-01T03:00:00Z"},
				},
			}})
		case "/api/fs/remove":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"code": 200})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli := newVaultOpenListClient(&vaultBackupRemoteConfig{Base: srv.URL, User: "u", Pass: "p"})
	if err := cli.login(); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if err := cli.put("/home/备份/AgentVault/agent-vault-20260101-030000.db.gz.enc", []byte("payload")); err != nil {
		t.Fatalf("put failed: %v", err)
	}
	mu.Lock()
	path, body := gotPath, string(gotBody)
	mu.Unlock()
	if path == "" || !strings.Contains(path, "agent-vault-20260101-030000") {
		t.Fatalf("File-Path 头不正确: %q", path)
	}
	if body != "payload" {
		t.Fatalf("上传内容不一致: %q", body)
	}

	failPut = true
	err := cli.put("/home/备份/AgentVault/x.db.gz.enc", []byte("payload"))
	if err == nil || !strings.Contains(err.Error(), "配额") {
		t.Fatalf("HTTP 200 + code=500 必须被识别为失败，实际 err=%v", err)
	}
}

// TestPlanVaultRemotePrune 云端清理只按文件名时间戳排序，不依赖 ls 的列宽格式。
func TestPlanVaultRemotePrune(t *testing.T) {
	lsOut := `
当前目录: /备份/AgentVault
----
  #  文件大小       修改日期               文件(目录)
  1     151K  2026-11-27 03:00:00  agent-vault-20261127-030000.db.gz.enc
  2     151K  2026-11-28 03:00:00  agent-vault-20261128-030000.db.gz.enc
  3     151K  2026-11-29 03:00:00  agent-vault-20261129-030000.db.gz.enc
  4       12B  2026-11-29 12:28:49  aptest.txt
`
	old := planVaultRemotePrune(lsOut, 2)
	if len(old) != 1 || old[0] != "agent-vault-20261127-030000.db.gz.enc" {
		t.Fatalf("应只删最旧一份，实际 %v", old)
	}
	if got := planVaultRemotePrune(lsOut, 5); len(got) != 0 {
		t.Fatalf("未超保留数不应删除，实际 %v", got)
	}
}

// TestVaultBackupLoopStopNoDoubleClose 回归：StopVaultBackupLoop 的 cancel 与协程退出
// defer 都会关闭同一个 done 通道，未用 sync.Once 收口时停服必然 panic（close of closed
// channel，2026-11-30 线上重启实测）。该用例在旧实现下会让测试进程 panic 失败。
func TestVaultBackupLoopStopNoDoubleClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	StartVaultBackupLoop(ctx)
	StopVaultBackupLoop() // 关闭 done → 协程 select 命中后 defer 再关一次
	StopVaultBackupLoop() // 二次 Stop 不应 panic

	// 重复启停同样不能 panic（配置热更新 / 信号处理都会走到）
	StartVaultBackupLoop(context.Background())
	StopVaultBackupLoop()

	// 由父 context 先取消、协程自行退出的路径
	ctx2, cancel2 := context.WithCancel(context.Background())
	StartVaultBackupLoop(ctx2)
	cancel2()
	time.Sleep(50 * time.Millisecond)
	StopVaultBackupLoop()
}
