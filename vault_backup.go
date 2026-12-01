package main

// vault_backup.go -- Agent 知识库（agent_vault.db）定时备份、加密归档与云端上传
//
// 为什么单独做：vault_memory_revisions 只能救单条记忆正文，救不了令牌、密钥、
// 审计流水与接力棒；而整库一旦损坏或误删就不可恢复。这里做的是整库级快照。
//
// 链路：
//   VACUUM INTO 快照（WAL 安全、不锁服务）→ gzip → AES-256-GCM（可选口令）
//   → 本地保留 N 份 → 可选上传 OpenList（/api/fs/put）→ 云端保留 M 份
//
// 设计取舍：
//   - 本地永远先成功再上传：云端失败只影响异地副本，不影响本地备份；
//   - 加密用自描述头部 VAULTBAK1 + PBKDF2-SHA256 派生密钥，恢复由
//     `server-status vault-cli backup-restore` 完成，不依赖 openssl 版本差异；
//   - 上传走 OpenList 的 /api/fs/put 而不是 WebDAV PUT：实测 139Yun 等驱动
//     对 WebDAV PUT 直接返回 405，fs/put 才是驱动统一入口；
//   - 上传结果必须解析响应体里的 code：OpenList 在失败时仍返回 HTTP 200。

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	vaultMetaBackupEnabled = "backup_enabled"
	vaultMetaBackupHour    = "backup_hour"
	vaultMetaBackupKeep    = "backup_keep_local"
	vaultMetaBackupKeepRem = "backup_keep_remote"
	vaultMetaBackupRemote  = "backup_remote_dir"
	vaultMetaBackupLastDay = "backup_last_date"
	vaultMetaBackupLastAt  = "backup_last_at"
	vaultMetaBackupLastMsg = "backup_last_status"

	vaultBackupDefaultHour     = 3
	vaultBackupDefaultKeep     = 14
	vaultBackupDefaultKeepRem  = 7
	vaultBackupDefaultRemote   = "/home/备份/AgentVault" // OpenList 模式
	vaultBackupCliRemote       = "/备份/AgentVault"      // aliyunpan CLI 模式的默认目录
	vaultBackupFilePrefix      = "agent-vault-"
	vaultBackupMagic           = "VAULTBAK1"
	vaultBackupSaltLen         = 16
	vaultBackupKeyIter         = 200000
	vaultBackupCheckInterval   = 10 * time.Minute
	vaultBackupUploadTimeout   = 15 * time.Minute
	vaultBackupMaxDownloadSize = 1 << 30
)

// VaultBackupConfig 备份策略（不含任何密钥/口令，口令只从环境变量读取）
type VaultBackupConfig struct {
	Enabled       bool   `json:"enabled"`
	Hour          int    `json:"hour"`
	KeepLocal     int    `json:"keep_local"`
	KeepRemote    int    `json:"keep_remote"`
	RemoteDir     string `json:"remote_dir"`
	RemoteReady   bool   `json:"remote_ready"`
	LastDate      string `json:"last_date,omitempty"`
	LastAt        string `json:"last_at,omitempty"`
	LastStatus    string `json:"last_status,omitempty"`
	BackupDirPath string `json:"backup_dir"`
}

// VaultBackupFile 本地备份文件元信息
type VaultBackupFile struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time"`
}

// VaultBackupResult 单次备份结果
type VaultBackupResult struct {
	File       string `json:"file"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
	Encrypted  bool   `json:"encrypted"`
	Uploaded   bool   `json:"uploaded"`
	RemotePath string `json:"remote_path,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Message    string `json:"message"`
}

type vaultBackupRemoteConfig struct {
	Base string
	User string
	Pass string
}

func vaultBackupPassphrase() string {
	return strings.TrimSpace(os.Getenv("VAULT_BACKUP_PASSPHRASE"))
}

func vaultBackupRemoteConfigFromEnv() *vaultBackupRemoteConfig {
	base := strings.TrimSpace(os.Getenv("VAULT_BACKUP_REMOTE"))
	user := strings.TrimSpace(os.Getenv("VAULT_BACKUP_USER"))
	pass := os.Getenv("VAULT_BACKUP_PASS")
	if base == "" || user == "" || pass == "" {
		return nil
	}
	return &vaultBackupRemoteConfig{Base: strings.TrimRight(base, "/"), User: user, Pass: pass}
}

// vaultBackupUploader 返回上传通道：openlist（默认）或 aliyunpan（CLI）
func vaultBackupUploader() string {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("VAULT_BACKUP_UPLOADER")), "aliyunpan") {
		return "aliyunpan"
	}
	return "openlist"
}

func vaultBackupCLIPath() string {
	if p := strings.TrimSpace(os.Getenv("VAULT_BACKUP_CLI")); p != "" {
		return p
	}
	if p, err := exec.LookPath("aliyunpan"); err == nil {
		return p
	}
	return ""
}

func vaultBackupDir() string {
	if v := strings.TrimSpace(os.Getenv("VAULT_BACKUP_DIR")); v != "" {
		return v
	}
	return filepath.Join(dataRoot(), "backups", "agent-vault")
}

// GetBackupConfig 读取备份策略（默认启用、每天 03:00、本地留 14 份）
func (s *VaultStore) GetBackupConfig() VaultBackupConfig {
	cfg := VaultBackupConfig{
		Enabled:       true,
		Hour:          vaultBackupDefaultHour,
		KeepLocal:     vaultBackupDefaultKeep,
		KeepRemote:    vaultBackupDefaultKeepRem,
		RemoteDir:     vaultBackupDefaultRemoteFor(),
		BackupDirPath: vaultBackupDir(),
	}
	if s == nil {
		return cfg
	}
	if v, err := s.GetMeta(vaultMetaBackupEnabled); err == nil && v != "" {
		cfg.Enabled = v == "1" || strings.EqualFold(v, "true")
	}
	if v, err := s.GetMeta(vaultMetaBackupHour); err == nil && v != "" {
		if h, herr := strconv.Atoi(v); herr == nil && h >= 0 && h <= 23 {
			cfg.Hour = h
		}
	}
	if v, err := s.GetMeta(vaultMetaBackupKeep); err == nil && v != "" {
		if n, nerr := strconv.Atoi(v); nerr == nil && n >= 1 && n <= 365 {
			cfg.KeepLocal = n
		}
	}
	if v, err := s.GetMeta(vaultMetaBackupKeepRem); err == nil && v != "" {
		if n, nerr := strconv.Atoi(v); nerr == nil && n >= 1 && n <= 365 {
			cfg.KeepRemote = n
		}
	}
	if v, err := s.GetMeta(vaultMetaBackupRemote); err == nil && v != "" {
		cfg.RemoteDir = v
	}
	cfg.LastDate, _ = s.GetMeta(vaultMetaBackupLastDay)
	cfg.LastAt, _ = s.GetMeta(vaultMetaBackupLastAt)
	cfg.LastStatus, _ = s.GetMeta(vaultMetaBackupLastMsg)
	if vaultBackupUploader() == "aliyunpan" {
		cfg.RemoteReady = vaultBackupCLIPath() != ""
	} else {
		cfg.RemoteReady = vaultBackupRemoteConfigFromEnv() != nil
	}
	return cfg
}

// SaveBackupConfig 保存备份策略（仅策略，口令与云盘凭据不落库）
func (s *VaultStore) SaveBackupConfig(cfg VaultBackupConfig) (VaultBackupConfig, error) {
	if cfg.Hour < 0 || cfg.Hour > 23 {
		return VaultBackupConfig{}, fmt.Errorf("%w: 备份小时需在 0~23 之间", vaultErrInvalidArg)
	}
	if cfg.KeepLocal < 1 || cfg.KeepLocal > 365 {
		return VaultBackupConfig{}, fmt.Errorf("%w: 本地保留份数需在 1~365 之间", vaultErrInvalidArg)
	}
	if cfg.KeepRemote < 1 || cfg.KeepRemote > 365 {
		return VaultBackupConfig{}, fmt.Errorf("%w: 云端保留份数需在 1~365 之间", vaultErrInvalidArg)
	}
	remoteDir := strings.TrimSpace(cfg.RemoteDir)
	if remoteDir == "" {
		remoteDir = vaultBackupDefaultRemoteFor()
	}
	remoteDir = path.Clean(remoteDir)
	if !strings.HasPrefix(remoteDir, "/") || remoteDir == "/" || strings.HasPrefix(remoteDir, "/..") || strings.Contains(remoteDir, "/../") {
		return VaultBackupConfig{}, fmt.Errorf("%w: 云端目录必须是以 / 开头的合法绝对路径（禁止根目录与 .. 穿越段）", vaultErrInvalidArg)
	}
	enabled := "0"
	if cfg.Enabled {
		enabled = "1"
	}
	for k, v := range map[string]string{
		vaultMetaBackupEnabled: enabled,
		vaultMetaBackupHour:    strconv.Itoa(cfg.Hour),
		vaultMetaBackupKeep:    strconv.Itoa(cfg.KeepLocal),
		vaultMetaBackupKeepRem: strconv.Itoa(cfg.KeepRemote),
		vaultMetaBackupRemote:  remoteDir,
	} {
		if err := s.SetMeta(k, v); err != nil {
			return VaultBackupConfig{}, err
		}
	}
	cfgOut := s.GetBackupConfig()
	vaultEventsHub.publishChange("backup", "config", "", "", "", "")
	return cfgOut, nil
}

// ListBackupFiles 列出本地备份（按时间倒序）
func (s *VaultStore) ListBackupFiles() ([]VaultBackupFile, error) {
	dir := vaultBackupDir()
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []VaultBackupFile{}, nil
		}
		return nil, err
	}
	out := make([]VaultBackupFile, 0, len(ents))
	for _, e := range ents {
		if e.IsDir() || !strings.HasPrefix(e.Name(), vaultBackupFilePrefix) {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		out = append(out, VaultBackupFile{
			Name:    e.Name(),
			Size:    info.Size(),
			ModTime: info.ModTime().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModTime > out[j].ModTime })
	return out, nil
}

// createVaultSnapshot 用 VACUUM INTO 生成一致性快照（WAL 模式下也安全，不阻塞读）
func (s *VaultStore) createVaultSnapshot(tmpDB string) error {
	_ = os.Remove(tmpDB)
	s.mu.Lock()
	_, err := s.db.Exec(`VACUUM INTO ?`, tmpDB)
	s.mu.Unlock()
	return err
}

// encryptVaultBackup 输出 VAULTBAK1 自描述格式：magic(9) ‖ salt(16) ‖ nonce(12) ‖ GCM 密文
func encryptVaultBackup(plain []byte, passphrase string) ([]byte, error) {
	salt := make([]byte, vaultBackupSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, vaultBackupKeyIter, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(vaultBackupMagic)+len(salt)+len(nonce)+len(plain)+gcm.Overhead())
	out = append(out, vaultBackupMagic...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plain, []byte(vaultBackupMagic))
	return out, nil
}

// DecryptVaultBackup 解密备份文件（供 vault-cli backup-restore 使用）
func DecryptVaultBackup(enc []byte, passphrase string) ([]byte, error) {
	if len(enc) < len(vaultBackupMagic)+vaultBackupSaltLen+12 {
		return nil, fmt.Errorf("不是有效的 VAULTBAK1 备份文件")
	}
	if string(enc[:len(vaultBackupMagic)]) != vaultBackupMagic {
		return nil, fmt.Errorf("备份文件头不匹配（需要 VAULTBAK1）")
	}
	p := len(vaultBackupMagic)
	salt := enc[p : p+vaultBackupSaltLen]
	p += vaultBackupSaltLen
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, vaultBackupKeyIter, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(enc) < p+gcm.NonceSize() {
		return nil, fmt.Errorf("备份文件被截断")
	}
	nonce := enc[p : p+gcm.NonceSize()]
	p += gcm.NonceSize()
	return gcm.Open(nil, nonce, enc[p:], []byte(vaultBackupMagic))
}

// ==================== OpenList 上传（/api/fs/put）====================

type vaultOpenListClient struct {
	cfg   vaultBackupRemoteConfig
	http  *http.Client
	token string
}

func newVaultOpenListClient(cfg *vaultBackupRemoteConfig) *vaultOpenListClient {
	return &vaultOpenListClient{
		cfg: *cfg,
		http: &http.Client{
			Timeout: vaultBackupUploadTimeout,
			// 禁跟随重定向：302 可能把备份 PUT 与凭据带到非预期目的地
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *vaultOpenListClient) call(method, path string, body []byte, contentType string) (map[string]interface{}, error) {
	req, err := http.NewRequest(method, c.cfg.Base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.token != "" {
		req.Header.Set("Authorization", c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out map[string]interface{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("OpenList 返回非 JSON（HTTP %d）", resp.StatusCode)
	}
	if code, _ := out["code"].(float64); int(code) != http.StatusOK {
		msg, _ := out["message"].(string)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("OpenList: %s", msg)
	}
	return out, nil
}

func (c *vaultOpenListClient) login() error {
	payload, _ := json.Marshal(map[string]string{"username": c.cfg.User, "password": c.cfg.Pass})
	out, err := c.call(http.MethodPost, "/api/auth/login", payload, "application/json")
	if err != nil {
		return err
	}
	data, _ := out["data"].(map[string]interface{})
	tok, _ := data["token"].(string)
	if tok == "" {
		return fmt.Errorf("OpenList 登录未返回 token")
	}
	c.token = tok
	return nil
}

func (c *vaultOpenListClient) mkdir(dir string) error {
	payload, _ := json.Marshal(map[string]string{"path": dir})
	_, err := c.call(http.MethodPost, "/api/fs/mkdir", payload, "application/json")
	return err
}

// escapePath 逐段转义，保留 / 分隔符（OpenList 的 File-Path 头要求 URL 编码）
func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

func (c *vaultOpenListClient) put(remotePath string, data []byte) error {
	req, err := http.NewRequest(http.MethodPut, c.cfg.Base+"/api/fs/put", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.token)
	req.Header.Set("File-Path", escapePath(remotePath))
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out map[string]interface{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("上传返回非 JSON（HTTP %d）", resp.StatusCode)
	}
	if code, _ := out["code"].(float64); int(code) != http.StatusOK {
		msg, _ := out["message"].(string)
		return fmt.Errorf("上传失败: %s", msg)
	}
	return nil
}

func (c *vaultOpenListClient) list(dir string) ([]map[string]interface{}, error) {
	payload, _ := json.Marshal(map[string]interface{}{"path": dir, "page": 1, "per_page": 200, "refresh": false})
	out, err := c.call(http.MethodPost, "/api/fs/list", payload, "application/json")
	if err != nil {
		return nil, err
	}
	data, _ := out["data"].(map[string]interface{})
	items, _ := data["content"].([]interface{})
	res := make([]map[string]interface{}, 0, len(items))
	for _, it := range items {
		if m, ok := it.(map[string]interface{}); ok {
			res = append(res, m)
		}
	}
	return res, nil
}

func (c *vaultOpenListClient) remove(dir string, names []string) error {
	payload, _ := json.Marshal(map[string]interface{}{"dir": dir, "names": names})
	_, err := c.call(http.MethodPost, "/api/fs/remove", payload, "application/json")
	return err
}

// ==================== 备份主流程 ====================

var vaultBackupMu sync.Mutex

// RunVaultBackup 执行一次完整备份；upload=true 时在本地成功后尝试上传云端。
func (s *VaultStore) RunVaultBackup(upload bool) (*VaultBackupResult, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("知识密钥库未初始化")
	}
	vaultBackupMu.Lock()
	defer vaultBackupMu.Unlock()

	start := time.Now()
	cfg := s.GetBackupConfig()
	dir := cfg.BackupDirPath
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("创建备份目录失败: %w", err)
	}

	baseStamp := time.Now().Format("20060102-150405")
	stamp := baseStamp
	// 同秒重名防碰撞：.db.gz 与 .db.gz.enc 两个后缀都要检查，冲突时基于 baseStamp 追加 4 位 hex 后缀
	// （与 vaultBackupNameRe 的 (-[0-9a-f]{4})? 保持一致，避免远端清理遗漏）
	for i := 0; i < 16; i++ {
		gzProbe := filepath.Join(dir, vaultBackupFilePrefix+stamp+".db.gz")
		if !fileExists(gzProbe) && !fileExists(gzProbe+".enc") {
			break
		}
		suffix := make([]byte, 2)
		_, _ = rand.Read(suffix)
		stamp = baseStamp + "-" + hex.EncodeToString(suffix)
	}
	tmpDB := filepath.Join(dir, vaultBackupFilePrefix+stamp+".tmp.db")
	if err := s.createVaultSnapshot(tmpDB); err != nil {
		_ = os.Remove(tmpDB)
		return nil, fmt.Errorf("生成数据库快照失败: %w", err)
	}
	defer os.Remove(tmpDB)

	gzPath := filepath.Join(dir, vaultBackupFilePrefix+stamp+".db.gz")
	if err := gzipFile(tmpDB, gzPath); err != nil {
		_ = os.Remove(gzPath)
		return nil, fmt.Errorf("压缩快照失败: %w", err)
	}
	finalPath := gzPath
	encrypted := false
	if pass := vaultBackupPassphrase(); pass != "" {
		plain, rerr := os.ReadFile(gzPath)
		if rerr != nil {
			_ = os.Remove(gzPath)
			return nil, fmt.Errorf("读取压缩包失败: %w", rerr)
		}
		enc, eerr := encryptVaultBackup(plain, pass)
		if eerr != nil {
			// 加密失败必须清掉已落盘的明文压缩包，否则会被列表/下载接口暴露
			_ = os.Remove(gzPath)
			return nil, fmt.Errorf("加密备份失败: %w", eerr)
		}
		encPath := gzPath + ".enc"
		if werr := os.WriteFile(encPath, enc, 0o600); werr != nil {
			_ = os.Remove(gzPath)
			return nil, fmt.Errorf("写入加密备份失败: %w", werr)
		}
		_ = os.Remove(gzPath)
		finalPath = encPath
		encrypted = true
	}

	info, err := os.Stat(finalPath)
	if err != nil {
		return nil, fmt.Errorf("备份文件落盘校验失败: %w", err)
	}
	sum, _ := sha256File(finalPath)

	res := &VaultBackupResult{
		File:      filepath.Base(finalPath),
		Size:      info.Size(),
		SHA256:    sum,
		Encrypted: encrypted,
		Message:   "本地备份完成",
	}

	// 本地保留策略
	if removed := pruneVaultBackups(dir, cfg.KeepLocal); removed > 0 {
		res.Message += fmt.Sprintf("（清理 %d 份旧备份）", removed)
	}

	// 云端上传：失败不回滚本地，只把错误写进结果与状态
	if upload && cfg.RemoteReady {
		var remotePath string
		var uerr error
		if vaultBackupUploader() == "aliyunpan" {
			remotePath, uerr = uploadVaultBackupCLI(cfg.RemoteDir, finalPath, cfg.KeepRemote)
		} else if rc := vaultBackupRemoteConfigFromEnv(); rc != nil {
			remotePath, uerr = uploadVaultBackup(rc, cfg.RemoteDir, finalPath, cfg.KeepRemote)
		} else {
			uerr = fmt.Errorf("未配置 OpenList 凭据")
		}
		if uerr != nil {
			res.Message += "；云端上传失败: " + uerr.Error()
		} else {
			res.Uploaded = true
			res.RemotePath = remotePath
			res.Message += "；已上传云端"
		}
	} else if upload && !cfg.RemoteReady {
		res.Message += "；未配置云盘凭据，跳过上传"
	}

	now := time.Now()
	res.DurationMS = time.Since(start).Milliseconds()
	_ = s.SetMeta(vaultMetaBackupLastDay, now.Format("2006-01-02"))
	_ = s.SetMeta(vaultMetaBackupLastAt, now.UTC().Format(time.RFC3339))
	_ = s.SetMeta(vaultMetaBackupLastMsg, res.Message)
	vaultEventsHub.publishChange("backup", "run", "", res.File, "", "")
	return res, nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func pruneVaultBackups(dir string, keep int) int {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	type item struct {
		name string
		mod  time.Time
	}
	items := make([]item, 0, len(ents))
	for _, e := range ents {
		if e.IsDir() || !strings.HasPrefix(e.Name(), vaultBackupFilePrefix) || strings.HasSuffix(e.Name(), ".tmp.db") {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		items = append(items, item{name: e.Name(), mod: info.ModTime()})
	}
	if len(items) <= keep {
		return 0
	}
	sort.Slice(items, func(i, j int) bool { return items[i].mod.After(items[j].mod) })
	removed := 0
	for _, it := range items[keep:] {
		if os.Remove(filepath.Join(dir, it.name)) == nil {
			removed++
		}
	}
	return removed
}

func uploadVaultBackup(rc *vaultBackupRemoteConfig, remoteDir, localPath string, keepRemote int) (string, error) {
	data, err := os.ReadFile(localPath)
	if err != nil {
		return "", fmt.Errorf("读取待上传文件失败: %w", err)
	}
	cli := newVaultOpenListClient(rc)
	if err := cli.login(); err != nil {
		return "", fmt.Errorf("云盘登录失败: %w", err)
	}
	if err := cli.mkdir(strings.TrimRight(remoteDir, "/")); err != nil {
		// 目录已存在时不同驱动返回不同错误码，交给后续 put 判定
		log.Printf("VAULT backup mkdir %s: %v", remoteDir, err)
	}
	name := filepath.Base(localPath)
	remotePath := strings.TrimRight(remoteDir, "/") + "/" + name
	if err := cli.put(remotePath, data); err != nil {
		return "", err
	}
	pruneRemoteBackups(cli, remoteDir, keepRemote)
	return remotePath, nil
}

func pruneRemoteBackups(cli *vaultOpenListClient, dir string, keep int) {
	items, err := cli.list(dir)
	if err != nil {
		return
	}
	type item struct {
		name string
		mod  string
	}
	files := make([]item, 0, len(items))
	for _, it := range items {
		name, _ := it["name"].(string)
		isDir, _ := it["is_dir"].(bool)
		if isDir || !strings.HasPrefix(name, vaultBackupFilePrefix) {
			continue
		}
		mod, _ := it["modified"].(string)
		files = append(files, item{name: name, mod: mod})
	}
	if len(files) <= keep {
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod > files[j].mod })
	old := make([]string, 0, len(files)-keep)
	for _, f := range files[keep:] {
		old = append(old, f.name)
	}
	if len(old) > 0 {
		if err := cli.remove(dir, old); err != nil {
			log.Printf("VAULT backup 清理云端旧备份失败: %v", err)
		}
	}
}

func vaultBackupDefaultRemoteFor() string {
	if vaultBackupUploader() == "aliyunpan" {
		return vaultBackupCliRemote
	}
	return vaultBackupDefaultRemote
}

// uploadVaultBackupCLI 用 aliyunpan CLI 上传（token 由 CLI 自己维护，root 0600 配置）。
// 为什么不用 OpenList：aliyunpan 走开放平台自有 client_id，签发的 refresh_token 绑定应用，
// 填进 OpenList 的 AliyundriveOpen 一定会报 "empty token returned from official API"。
func uploadVaultBackupCLI(remoteDir, localPath string, keepRemote int) (string, error) {
	bin := vaultBackupCLIPath()
	if bin == "" {
		return "", fmt.Errorf("找不到 aliyunpan 可执行文件")
	}
	remoteDir = strings.TrimRight(strings.TrimSpace(remoteDir), "/")
	if remoteDir == "" {
		return "", fmt.Errorf("云端目录为空")
	}
	// 目录不存在时 CLI 会报错，这里忽略失败（已存在是最常见情况）
	_, _ = vaultRunCLI(bin, 60*time.Second, "mkdir", remoteDir)

	name := filepath.Base(localPath)
	if out, err := vaultRunCLI(bin, 10*time.Minute, "upload", "--np", "--ow", localPath, remoteDir); err != nil {
		return "", fmt.Errorf("aliyunpan 上传失败: %v %s", err, vaultCLIErrorSnippet(out, 200))
	}
	// 上传后回查一次，确认真的落到网盘（CLI 对部分失败仍返回 0）
	out, err := vaultRunCLI(bin, 2*time.Minute, "ls", remoteDir)
	if err != nil {
		return "", fmt.Errorf("上传后校验失败: %v", err)
	}
	if !strings.Contains(out, name) {
		return "", fmt.Errorf("上传后校验失败：云端目录里找不到 %s", name)
	}
	if keepRemote > 0 {
		pruneRemoteBackupsCLI(bin, remoteDir, keepRemote)
	}
	return remoteDir + "/" + name, nil
}

func vaultRunCLI(bin string, timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "LANG=C.UTF-8")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// vaultCLIErrorSnippet 摘取 CLI 失败输出里的“能用来定位问题”的部分。
// 为什么不是纯 tail：aliyunpan token 过期时，真正有用的首行是「尝试登录失败，请使用 login 命令重新登录」，
// 后面才是几十行 panic 堆栈；只取尾部 200 字符恰好把首行切掉，日志看起来像程序崩溃而非登录过期。
func vaultCLIErrorSnippet(out string, n int) string {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return ""
	}
	first := strings.TrimSpace(strings.SplitN(trimmed, "\n", 2)[0])
	if r := []rune(first); len(r) > 160 {
		first = string(r[:160]) + "…"
	}
	// 输出本身就很短时，首行已经是全部信息
	if r := []rune(trimmed); len(r) <= n {
		return trimmed
	}
	tail := tailString(trimmed, n)
	if tail == "" || strings.Contains(tail, first) {
		return first
	}
	return first + " … " + tail
}

func tailString(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[len(r)-n:])
}

var vaultBackupNameRe = regexp.MustCompile(`agent-vault-\d{8}-\d{6}(-[0-9a-f]{4})?\.db\.gz(\.enc)?`)

// planVaultRemotePrune 从 ls 输出里抽出备份文件名，按名字倒序保留最新 keep 份，返回待删除列表。
// 文件名本身带时间戳，字典序即时间序，不依赖 ls 的列宽格式。
func planVaultRemotePrune(lsOutput string, keep int) []string {
	seen := make(map[string]struct{})
	names := make([]string, 0, 8)
	for _, m := range vaultBackupNameRe.FindAllString(lsOutput, -1) {
		if _, ok := seen[m]; ok {
			continue
		}
		seen[m] = struct{}{}
		names = append(names, m)
	}
	if keep <= 0 || len(names) <= keep {
		return nil
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	return names[keep:]
}

func pruneRemoteBackupsCLI(bin, dir string, keep int) {
	out, err := vaultRunCLI(bin, 2*time.Minute, "ls", dir)
	if err != nil {
		return
	}
	old := planVaultRemotePrune(out, keep)
	if len(old) == 0 {
		return
	}
	// aliyunpan rm 只认完整路径，且任一路径不存在会整体失败，所以逐个删并忽略错误
	for _, name := range old {
		if _, err := vaultRunCLI(bin, 2*time.Minute, "rm", strings.TrimRight(dir, "/")+"/"+name); err != nil {
			log.Printf("VAULT backup 清理云端旧备份 %s 失败: %v", name, err)
		}
	}
}

// ==================== 定时调度 ====================

type vaultBackupScheduler struct {
	mu      sync.Mutex
	cancel  func()
	done    chan struct{} // 循环退出信号：Stop 时等待在途任务结束，避免与 vaultStore.Close 竞态
	nowFunc func() time.Time
	runner  func(st *VaultStore) (*VaultBackupResult, error)
}

var vaultBackupRunner = &vaultBackupScheduler{
	nowFunc: time.Now,
	runner:  func(st *VaultStore) (*VaultBackupResult, error) { return st.RunVaultBackup(true) },
}

// StartVaultBackupLoop 启动每日自动备份协程
func StartVaultBackupLoop(parent context.Context) {
	if parent == nil {
		parent = context.Background()
	}
	vaultBackupRunner.mu.Lock()
	if vaultBackupRunner.cancel != nil {
		vaultBackupRunner.cancel()
	}
	done := make(chan struct{})
	// 关闭收口到 sync.Once：cancel 与协程退出都会走到关闭，双 close 会在停服时 panic
	// （2026-11-30 线上重启实测：close of closed channel，导致 systemd 记 failed 状态）
	var doneOnce sync.Once
	closeDone := func() { doneOnce.Do(func() { close(done) }) }
	vaultBackupRunner.done = done
	vaultBackupRunner.cancel = closeDone
	vaultBackupRunner.mu.Unlock()

	go func() {
		defer closeDone()
		ticker := time.NewTicker(vaultBackupCheckInterval)
		defer ticker.Stop()
		timer := time.NewTimer(45 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-parent.Done():
				return
			case <-done:
				return
			case <-timer.C:
				vaultBackupRunner.checkAndRun(vaultStore)
			case <-ticker.C:
				vaultBackupRunner.checkAndRun(vaultStore)
			}
		}
	}()
}

func StopVaultBackupLoop() {
	vaultBackupRunner.mu.Lock()
	cancel := vaultBackupRunner.cancel
	done := vaultBackupRunner.done
	vaultBackupRunner.cancel = nil
	vaultBackupRunner.done = nil
	vaultBackupRunner.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			log.Printf("VAULT backup loop stop timeout")
		}
	}
}

func (b *vaultBackupScheduler) checkAndRun(st *VaultStore) {
	if st == nil {
		return
	}
	cfg := st.GetBackupConfig()
	if !cfg.Enabled {
		return
	}
	now := b.nowFunc()
	if cfg.LastDate == now.Format("2006-01-02") || now.Hour() < cfg.Hour {
		return
	}
	res, err := b.runner(st)
	if err != nil {
		log.Printf("VAULT 自动备份失败: %v", err)
		_ = st.SetMeta(vaultMetaBackupLastAt, now.UTC().Format(time.RFC3339))
		// 失败不写 LastDay：当日允许后续 tick 继续重试，仅记录失败状态
		_ = st.SetMeta(vaultMetaBackupLastMsg, "失败: "+err.Error())
		return
	}
	log.Printf("VAULT 自动备份完成: %s (%s)", res.File, res.Message)
}

// vaultRestoreMaxBytes 恢复时解压输出上限（防 gzip 炸弹 OOM；正常整库快照远小于该值）
const vaultRestoreMaxBytes = 1 << 30 // 1GB

// fileExists 本地路径存在性检查（备份防重名用）
func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// RestoreVaultBackupFile 解密（如需要）并解压备份到目标路径，供 vault-cli backup-restore 使用。
// 解压输出套 1GB 上限防 gzip 炸弹；先写临时文件再 Rename 原子落盘，不直接覆盖正在使用的库。
func RestoreVaultBackupFile(src, dst, passphrase string) error {
	st, serr := os.Stat(src)
	if serr != nil {
		return fmt.Errorf("读取备份文件失败: %w", serr)
	}
	if st.Size() > vaultRestoreMaxBytes {
		return fmt.Errorf("备份文件过大（%d 字节），超出恢复上限", st.Size())
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("读取备份文件失败: %w", err)
	}
	if len(raw) >= len(vaultBackupMagic) && string(raw[:len(vaultBackupMagic)]) == vaultBackupMagic {
		if passphrase == "" {
			return fmt.Errorf("备份已加密，请设置 VAULT_BACKUP_PASSPHRASE 环境变量")
		}
		raw, err = DecryptVaultBackup(raw, passphrase)
		if err != nil {
			return fmt.Errorf("解密失败（口令错误或文件损坏）: %w", err)
		}
	}
	if len(raw) > 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		zr, zerr := gzip.NewReader(bytes.NewReader(raw))
		if zerr != nil {
			return fmt.Errorf("解压失败: %w", zerr)
		}
		defer zr.Close()
		plain, rerr := io.ReadAll(io.LimitReader(zr, vaultRestoreMaxBytes+1))
		if rerr != nil {
			return fmt.Errorf("解压失败: %w", rerr)
		}
		if len(plain) > vaultRestoreMaxBytes {
			return fmt.Errorf("解压输出超过 %d 字节上限，疑似 gzip 炸弹，已中止", vaultRestoreMaxBytes)
		}
		raw = plain
	}
	if len(raw) < 16 || string(raw[:16]) != "SQLite format 3\x00" {
		return fmt.Errorf("解出的内容不是 SQLite 数据库")
	}
	tmpPath := dst + ".restore.tmp"
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return fmt.Errorf("写入临时文件失败: %w", err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("原子替换目标文件失败: %w", err)
	}
	return nil
}

// resolveVaultBackupDownload 校验下载名，避免路径穿越
func resolveVaultBackupDownload(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || strings.ContainsAny(name, `/\`) || !strings.HasPrefix(name, vaultBackupFilePrefix) {
		return "", fmt.Errorf("非法的备份文件名")
	}
	if !strings.HasSuffix(name, ".db.gz") && !strings.HasSuffix(name, ".db.gz.enc") {
		return "", fmt.Errorf("非法的备份文件类型")
	}
	full := filepath.Join(vaultBackupDir(), name)
	if _, err := os.Stat(full); err != nil {
		return "", err
	}
	return full, nil
}
