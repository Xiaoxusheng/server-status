package main

// ==================== 本地客户端子命令：多地址故障转移 Bridge & 零明文密钥注入器 ====================
//
// 1. `server-status mcp-bridge`
//    将本机 stdio JSON-RPC 转发至远程 /mcp；VAULT_MCP_URL 支持逗号分隔多地址（如 内网IP -> 公网IPv6 -> IPv4备用入口），
//    自动粘滞健康节点、快速建连超时（2s）切备用、并定时回探高优先级节点。
//    对纯 IP 入口可自动复用同列表域名或 VAULT_MCP_TLS_SERVER_NAME 作为 TLS SNI，在局域网直连时仍保持完整证书校验。
//
// 2. `server-status env-run [--secrets a,b] [--tag t] [--env dev] [--map k=ENV] -- <cmd> [args...]`
//    零明文进大模型：直接通过远程 /mcp 拉取已授权密钥注入子进程环境变量，全程不打印明文，
//    并默认对子进程 stdout/stderr 做流式脱敏（替换为 [VAULT_REDACTED]），防止单测报错把密钥回吐给 LLM。
//
// 3. `server-status env-sync [--secrets a,b] [--tag t] [--env dev] [--out .env.local]`
//    安全同步受控测试环境变量到本机 .env.local（0600 原子写入），自动检查 Git .gitignore 防误提交，
//    全程只输出已同步的变量名清单，绝不打印任何明文值。

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	vaultBridgeDialTimeout    = 2 * time.Second
	vaultBridgeTLSTimeout     = 2 * time.Second
	vaultBridgeRequestTimeout = 30 * time.Second
	vaultBridgeProbeBackAfter = 5 * time.Minute
)

// ==================== 本地 CLI 配置加载 ====================

type vaultClientConfig struct {
	URLs          []string `json:"urls"`
	Token         string   `json:"token"`
	TLSServerName string   `json:"tls_server_name,omitempty"`
	Insecure      bool     `json:"insecure,omitempty"`
}

func defaultVaultClientConfigPath() string {
	if envPath := strings.TrimSpace(os.Getenv("VAULT_CLI_CONFIG")); envPath != "" {
		return envPath
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".home-vault", "cli.json")
}

func parseVaultEndpointList(raw string, extras []string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, 4)
	addOne := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return
		}
		// 明文 http 仅允许回环地址：token 经公网 http 传输会被截获
		if u.Scheme == "http" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" && u.Hostname() != "localhost" {
			return
		}
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' }) {
		addOne(part)
	}
	for _, part := range extras {
		for _, sub := range strings.FieldsFunc(part, func(r rune) bool { return r == ',' || r == ';' }) {
			addOne(sub)
		}
	}
	return out
}

func loadVaultClientConfig(configPath, urlOverride string) (*vaultClientConfig, error) {
	cfg := &vaultClientConfig{}

	// 1. 先尝试读取本地配置文件（如 ~/.home-vault/cli.json），方便无环境变量终端与 Agent 直接运行 env-run/env-sync
	cfgFile := strings.TrimSpace(configPath)
	if cfgFile == "" {
		cfgFile = defaultVaultClientConfigPath()
	}
	if cfgFile != "" {
		if raw, err := os.ReadFile(cfgFile); err == nil {
			// 配置文件含明文 token：Unix 下对组/其他用户可读或可写时告警（放行 0600/0400 与 Windows）
			if runtime.GOOS != "windows" {
				if fi, serr := os.Stat(cfgFile); serr == nil && fi.Mode().Perm()&0077 != 0 {
					fmt.Fprintf(os.Stderr, "警告: %s 权限为 %v（建议 0600），其中包含明文 token\n", cfgFile, fi.Mode().Perm())
				}
			}
			if uerr := json.Unmarshal(raw, cfg); uerr != nil {
				return nil, fmt.Errorf("配置文件 %s JSON 解析失败: %w", cfgFile, uerr)
			}
		} else if strings.TrimSpace(configPath) != "" {
			return nil, fmt.Errorf("无法读取配置文件 %s: %w", cfgFile, err)
		}
	}

	// 2. 环境变量优先级高于配置文件
	if envURL := strings.TrimSpace(os.Getenv("VAULT_MCP_URL")); envURL != "" {
		cfg.URLs = parseVaultEndpointList(envURL, nil)
	} else {
		cfg.URLs = parseVaultEndpointList("", cfg.URLs)
	}
	if strings.TrimSpace(urlOverride) != "" {
		cfg.URLs = parseVaultEndpointList(urlOverride, nil)
	}
	if len(cfg.URLs) == 0 {
		cfg.URLs = []string{"https://localhost:9000/mcp"}
	}

	if envTok := strings.TrimSpace(os.Getenv("VAULT_MCP_TOKEN")); envTok != "" {
		cfg.Token = envTok
	}
	if envSNI := strings.TrimSpace(os.Getenv("VAULT_MCP_TLS_SERVER_NAME")); envSNI != "" {
		cfg.TLSServerName = envSNI
	}
	if os.Getenv("VAULT_MCP_INSECURE") == "1" {
		cfg.Insecure = true
	}

	if strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("缺少 VAULT_MCP_TOKEN（可通过环境变量或 ~/.home-vault/cli.json 配置）")
	}
	return cfg, nil
}

// ==================== 多地址自动故障转移客户端 ====================

type vaultFailoverClient struct {
	mu            sync.Mutex
	endpoints     []string
	clients       []*http.Client
	token         string
	activeIdx     int
	switchedAt    time.Time
	probeBackWait time.Duration
	nowFunc       func() time.Time
	logSwitch     func(fromIdx, toIdx int, toURL string, prevErr error)
}

func inferVaultTLSServerName(endpoints []string, explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	for _, raw := range endpoints {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		h := u.Hostname()
		if h != "" && h != "localhost" && net.ParseIP(h) == nil {
			return h
		}
	}
	return ""
}

func newVaultFailoverClient(cfg *vaultClientConfig) *vaultFailoverClient {
	urls := parseVaultEndpointList("", cfg.URLs)
	if len(urls) == 0 {
		urls = []string{"https://localhost:9000/mcp"}
	}
	sniForIP := inferVaultTLSServerName(urls, cfg.TLSServerName)

	clients := make([]*http.Client, len(urls))
	for i, rawURL := range urls {
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfg.Insecure,
		}
		if u, err := url.Parse(rawURL); err == nil {
			host := u.Hostname()
			// 连接局域网纯 IP 入口时自动沿用同组公网域名作 SNI，既 1ms 直连又不降级证书校验
			if net.ParseIP(host) != nil && sniForIP != "" && !cfg.Insecure {
				tlsCfg.ServerName = sniForIP
			}
		}
		dialer := &net.Dialer{
			Timeout:   vaultBridgeDialTimeout,
			KeepAlive: 30 * time.Second,
		}
		tr := &http.Transport{
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: vaultBridgeTLSTimeout,
			TLSClientConfig:     tlsCfg,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     60 * time.Second,
		}
		clients[i] = &http.Client{
			Timeout:   vaultBridgeRequestTimeout,
			Transport: tr,
			// 禁止跟随重定向：令牌经 302 转发可能把 Authorization 带到非预期目的地
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	return &vaultFailoverClient{
		endpoints:     urls,
		clients:       clients,
		token:         cfg.Token,
		activeIdx:     0,
		probeBackWait: vaultBridgeProbeBackAfter,
		nowFunc:       time.Now,
		logSwitch: func(fromIdx, toIdx int, toURL string, prevErr error) {
			if fromIdx != toIdx {
				log.Printf("mcp-bridge: endpoint failover #%d -> #%d (%s)", fromIdx, toIdx, toURL)
			}
		},
	}
}

func (c *vaultFailoverClient) candidateOrder() ([]int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.endpoints)
	if n <= 1 {
		return []int{0}, 0
	}
	order := make([]int, 0, n)
	seen := make([]bool, n)

	// 若当前处于备用入口且距上次切换已超过 probeBackWait，优先回探最高优先级入口（如回家自动切回局域网）
	if c.activeIdx > 0 && !c.switchedAt.IsZero() && c.nowFunc().Sub(c.switchedAt) >= c.probeBackWait {
		order = append(order, 0)
		seen[0] = true
	}
	if !seen[c.activeIdx] {
		order = append(order, c.activeIdx)
		seen[c.activeIdx] = true
	}
	for i := 0; i < n; i++ {
		if !seen[i] {
			order = append(order, i)
		}
	}
	return order, c.activeIdx
}

func (c *vaultFailoverClient) markActive(prevIdx, idx int, lastErr error) {
	c.mu.Lock()
	c.activeIdx = idx
	if idx > 0 {
		c.switchedAt = c.nowFunc()
	} else {
		c.switchedAt = time.Time{}
	}
	toURL := c.endpoints[idx]
	logger := c.logSwitch
	c.mu.Unlock()
	if prevIdx != idx && logger != nil {
		logger(prevIdx, idx, toURL, lastErr)
	}
}

// PostJSON 向候选端点按优先级依次发起 POST /mcp；仅网络层错误（建连/读失败）才切换下一候选，
// 已收到 HTTP 响应（含 502/503/504）直接返回——POST 非幂等，盲目重发有双执行风险
func (c *vaultFailoverClient) PostJSON(ctx context.Context, payload []byte) (int, []byte, string, error) {
	order, prevActive := c.candidateOrder()
	var lastErr error
	var lastStatus int
	var lastBody []byte
	var lastURL string

	for _, idx := range order {
		targetURL := c.endpoints[idx]
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+c.token)

		resp, err := c.clients[idx].Do(req)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", targetURL, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("%s: %w", targetURL, readErr)
			continue
		}

		// 已建立连接并拿到 HTTP 响应：POST 非幂等（tools/call 可能是写操作），
		// 502/503/504 不再换端点重发（504 场景上游可能已执行完成）——仅网络层错误才切换
		c.markActive(prevActive, idx, lastErr)
		return resp.StatusCode, body, targetURL, nil
	}

	if lastStatus != 0 {
		return lastStatus, lastBody, lastURL, nil
	}
	if lastErr == nil {
		lastErr = errors.New("所有 MCP 端点均不可达")
	}
	return 0, nil, "", lastErr
}

// CallTool 调用远程 MCP 工具并解包 JSON 文本结果
func (c *vaultFailoverClient) CallTool(ctx context.Context, toolName string, arguments interface{}) ([]byte, error) {
	reqBody, err := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name":      toolName,
			"arguments": arguments,
		},
	})
	if err != nil {
		return nil, err
	}
	status, raw, _, err := c.PostJSON(ctx, reqBody)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		return nil, fmt.Errorf("MCP 端点返回 HTTP %d: %s", status, strings.TrimSpace(string(raw)))
	}
	var rpcResp struct {
		Result *mcpToolResult `json:"result"`
		Error  *mcpRPCError   `json:"error"`
	}
	if err := json.Unmarshal(raw, &rpcResp); err != nil {
		return nil, fmt.Errorf("解析 MCP 响应失败: %w", err)
	}
	if rpcResp.Error != nil {
		return nil, fmt.Errorf("MCP 错误 (%d): %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}
	if rpcResp.Result == nil || len(rpcResp.Result.Content) == 0 {
		return nil, errors.New("MCP 工具返回空内容")
	}
	text := rpcResp.Result.Content[0].Text
	if rpcResp.Result.IsError {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal([]byte(text), &errObj) == nil && errObj.Error != "" {
			return nil, errors.New(errObj.Error)
		}
		return nil, errors.New(strings.TrimSpace(text))
	}
	return []byte(text), nil
}

// ==================== 1. 多地址故障转移 Stdio Bridge ====================

// runVaultMCPBridge 将本机 stdin/stdout 的行分隔 JSON-RPC 转发至远程 Streamable HTTP /mcp 端点。
// 配置环境变量：
//   - VAULT_MCP_URL（支持逗号分隔多地址自动故障转移，默认 https://localhost:9000/mcp）
//   - VAULT_MCP_TOKEN（必填，svt_ 开头的专属令牌）
//   - VAULT_MCP_TLS_SERVER_NAME（可选，直连局域网 IP 时用于证书 SNI 校验的域名）
//   - VAULT_MCP_INSECURE（可选，设为 1 时跳过 TLS 证书校验）
func runVaultMCPBridge() int {
	log.SetOutput(os.Stderr)
	cfg, err := loadVaultClientConfig("", "")
	if err != nil {
		log.Printf("mcp-bridge error: %v", err)
		return 1
	}
	fc := newVaultFailoverClient(cfg)

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	writer := bufio.NewWriter(os.Stdout)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		// 提取请求 ID 以便网络错误时返回合法 JSON-RPC 错误而不是让客户端挂死
		var meta struct {
			ID json.RawMessage `json:"id,omitempty"`
		}
		_ = json.Unmarshal(line, &meta)

		status, body, _, err := fc.PostJSON(context.Background(), line)
		if err != nil {
			writeBridgeError(writer, meta.ID, -32000, "连接家庭服务器失败: "+err.Error())
			continue
		}
		if status == http.StatusAccepted || status == http.StatusNoContent {
			continue
		}
		if status >= 400 {
			writeBridgeError(writer, meta.ID, -32001, fmt.Sprintf("服务端返回 HTTP %d: %s", status, strings.TrimSpace(string(body))))
			continue
		}

		// 压缩成单行 JSON 写入 stdout（MCP stdio 规范要求每条消息占一行，不能含裸换行）
		var compact bytes.Buffer
		if err := json.Compact(&compact, bytes.TrimSpace(body)); err != nil {
			trimmed := bytes.TrimSpace(body)
			if len(trimmed) == 0 {
				continue
			}
			_, _ = writer.Write(trimmed)
		} else {
			_, _ = writer.Write(compact.Bytes())
		}
		_ = writer.WriteByte('\n')
		_ = writer.Flush()
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		log.Printf("mcp-bridge stdin read error: %v", err)
		return 1
	}
	return 0
}

func writeBridgeError(w *bufio.Writer, id json.RawMessage, code int, msg string) {
	if len(id) == 0 || string(id) == "null" {
		log.Printf("mcp-bridge notification error (%d): %s", code, msg)
		return
	}
	b, _ := json.Marshal(mcpResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &mcpRPCError{Code: code, Message: msg},
	})
	_, _ = w.Write(b)
	_ = w.WriteByte('\n')
	_ = w.Flush()
}

// ==================== 2. 零明文密钥拉取、映射与流式脱敏 ====================

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

var vaultEnvKeyNonAlnumRe = regexp.MustCompile(`[^a-zA-Z0-9]+`)

func vaultEnvKeyName(raw string) string {
	s := vaultEnvKeyNonAlnumRe.ReplaceAllString(strings.TrimSpace(raw), "_")
	s = strings.Trim(s, "_")
	if s == "" {
		return "VAULT_SECRET"
	}
	return strings.ToUpper(s)
}

func parseEnvBundleLines(raw string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if k != "" {
			out[vaultEnvKeyName(k)] = v // 键名统一清洗为合法 ENV_VAR，防注入非法字符
		}
	}
	return out
}

func parseSecretKeyOverrides(rawFlags []string) (map[string]string, error) {
	out := make(map[string]string)
	for _, item := range rawFlags {
		idx := strings.IndexByte(item, '=')
		if idx <= 0 || idx == len(item)-1 {
			return nil, fmt.Errorf("无效的 --map 参数 %q（格式应为 secret_name=ENV_VAR）", item)
		}
		secName := strings.TrimSpace(item[:idx])
		envVar := strings.TrimSpace(item[idx+1:])
		if secName == "" || envVar == "" {
			return nil, fmt.Errorf("无效的 --map 参数 %q", item)
		}
		// 目标变量名统一清洗为合法 ENV_VAR，防注入非法字符
		out[secName] = vaultEnvKeyName(envVar)
	}
	return out, nil
}

type fetchedVaultEnv struct {
	Vars          map[string]string
	RedactValues  []string
	FetchedCount  int
	SourceSecrets []string
}

func fetchVaultEnvVars(
	ctx context.Context,
	fc *vaultFailoverClient,
	secretsCSV, tag, envFilter string,
	overrides map[string]string,
	includeMeta bool,
	reason string,
) (*fetchedVaultEnv, error) {
	seen := make(map[string]struct{})
	names := make([]string, 0, 8)
	addName := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" {
			return
		}
		if _, ok := seen[n]; ok {
			return
		}
		seen[n] = struct{}{}
		names = append(names, n)
	}

	for _, part := range strings.Split(secretsCSV, ",") {
		addName(part)
	}

	if strings.TrimSpace(tag) != "" || (len(names) == 0 && strings.TrimSpace(envFilter) != "") {
		listArgs := map[string]interface{}{}
		if strings.TrimSpace(tag) != "" {
			listArgs["tag"] = strings.TrimSpace(tag)
		}
		if strings.TrimSpace(envFilter) != "" {
			listArgs["env"] = strings.TrimSpace(envFilter)
		}
		rawList, err := fc.CallTool(ctx, "list_secrets", listArgs)
		if err != nil {
			return nil, fmt.Errorf("查询密钥清单失败: %w", err)
		}
		var listRes struct {
			Secrets []VaultSecret `json:"secrets"`
		}
		if err := json.Unmarshal(rawList, &listRes); err != nil {
			return nil, fmt.Errorf("解析密钥清单失败: %w", err)
		}
		for _, sec := range listRes.Secrets {
			addName(sec.Name)
		}
	}

	if len(names) == 0 {
		return nil, errors.New("未匹配到任何可注入密钥（请指定 --secrets 或 --tag，并确保密钥已开启「Agent 可读」且命中令牌白名单）")
	}

	res := &fetchedVaultEnv{
		Vars:          make(map[string]string),
		RedactValues:  make([]string, 0, len(names)*2),
		SourceSecrets: make([]string, 0, len(names)),
	}
	addRedact := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) >= 6 {
			res.RedactValues = append(res.RedactValues, v)
		}
	}

	for _, name := range names {
		rawSec, err := fc.CallTool(ctx, "get_secret", map[string]interface{}{
			"name":   name,
			"reason": reason,
		})
		if err != nil {
			return nil, fmt.Errorf("拉取密钥 %q 失败: %w", name, err)
		}
		var sec struct {
			Name       string            `json:"name"`
			SecretType string            `json:"secret_type"`
			Meta       map[string]string `json:"meta"`
			Value      string            `json:"value"`
		}
		if err := json.Unmarshal(rawSec, &sec); err != nil {
			return nil, fmt.Errorf("解析密钥 %q 响应失败: %w", name, err)
		}
		res.FetchedCount++
		res.SourceSecrets = append(res.SourceSecrets, sec.Name)

		if customKey, ok := overrides[sec.Name]; ok {
			res.Vars[customKey] = sec.Value
			addRedact(sec.Value)
		} else if sec.SecretType == "env_bundle" {
			parsed := parseEnvBundleLines(sec.Value)
			if len(parsed) == 0 {
				res.Vars[vaultEnvKeyName(sec.Name)] = sec.Value
				addRedact(sec.Value)
			} else {
				for k, v := range parsed {
					res.Vars[k] = v
					addRedact(v)
				}
			}
		} else {
			res.Vars[vaultEnvKeyName(sec.Name)] = sec.Value
			addRedact(sec.Value)
		}

		if includeMeta {
			for mk, mv := range sec.Meta {
				envK := vaultEnvKeyName(mk)
				if _, exists := res.Vars[envK]; !exists {
					res.Vars[envK] = mv
				}
			}
		}
	}

	// 按长度降序去重，确保更长的明文先被脱敏替换，避免局部残留
	sort.Slice(res.RedactValues, func(i, j int) bool {
		return len(res.RedactValues[i]) > len(res.RedactValues[j])
	})
	dedup := res.RedactValues[:0]
	seenR := make(map[string]struct{}, len(res.RedactValues))
	for _, v := range res.RedactValues {
		if _, ok := seenR[v]; ok {
			continue
		}
		seenR[v] = struct{}{}
		dedup = append(dedup, v)
	}
	res.RedactValues = dedup
	return res, nil
}

// vaultRedactingWriter 对子进程 stdout/stderr 做流式行级脱敏，防止密钥明文经由日志回漏进大模型上下文
type vaultRedactingWriter struct {
	mu      sync.Mutex
	dst     io.Writer
	secrets []string
	buf     []byte
}

func newVaultRedactingWriter(dst io.Writer, secrets []string) *vaultRedactingWriter {
	return &vaultRedactingWriter{dst: dst, secrets: secrets}
}

func (w *vaultRedactingWriter) scrub(s string) string {
	for _, sec := range w.secrets {
		if sec != "" && strings.Contains(s, sec) {
			s = strings.ReplaceAll(s, sec, "[VAULT_REDACTED]")
		}
	}
	return s
}

func (w *vaultRedactingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		idx := bytes.IndexByte(w.buf, '\n')
		if idx < 0 {
			break
		}
		line := string(w.buf[:idx+1])
		w.buf = w.buf[idx+1:]
		if _, err := io.WriteString(w.dst, w.scrub(line)); err != nil {
			return len(p), err
		}
	}
	// 无换行大块输出超过 8KB 时也及时冲刷：保留尾部 255 字节作滑窗重叠——
	// 密钥明文恰好跨冲刷边界时下一轮仍能匹配到完整串，不会被劈成两半漏脱敏
	if len(w.buf) >= 8192 {
		keep := len(w.buf)
		if keep > 255 {
			keep = 255
		}
		chunk := string(w.buf[:len(w.buf)-keep])
		w.buf = append(w.buf[:0], w.buf[len(w.buf)-keep:]...)
		if _, err := io.WriteString(w.dst, w.scrub(chunk)); err != nil {
			return len(p), err
		}
	}
	return len(p), nil
}

func (w *vaultRedactingWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) == 0 {
		return
	}
	chunk := string(w.buf)
	w.buf = w.buf[:0]
	_, _ = io.WriteString(w.dst, w.scrub(chunk))
}

func mergeProcessEnv(base []string, extra map[string]string) []string {
	merged := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		idx := strings.IndexByte(kv, '=')
		if idx > 0 {
			k := kv[:idx]
			if _, override := extra[k]; override {
				continue
			}
		}
		merged = append(merged, kv)
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		merged = append(merged, k+"="+extra[k])
	}
	return merged
}

// ==================== 3. 子命令 env-run ====================

func runVaultEnvRun(args []string) int {
	fs := flag.NewFlagSet("env-run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		configPath  string
		urlOverride string
		secretsCSV  string
		tag         string
		envFilter   string
		includeMeta bool
		noRedact    bool
		quiet       bool
		mapFlags    stringSliceFlag
	)
	fs.StringVar(&configPath, "config", "", "本地配置文件路径（默认 ~/.home-vault/cli.json）")
	fs.StringVar(&urlOverride, "url", "", "覆盖 VAULT_MCP_URL（支持逗号分隔多地址）")
	fs.StringVar(&secretsCSV, "secrets", "", "逗号分隔的密钥名（如 db_dev,openai_dev）")
	fs.StringVar(&tag, "tag", "", "按标签批量拉取已授权密钥")
	fs.StringVar(&envFilter, "env", "", "限定密钥环境（如 dev / test）")
	fs.BoolVar(&includeMeta, "include-meta", false, "同时把密钥的非敏感 meta 键值注入环境变量")
	fs.BoolVar(&noRedact, "no-redact", false, "关闭子进程输出明文脱敏（默认开启脱敏防回漏）")
	fs.BoolVar(&quiet, "quiet", false, "不打印注入摘要到 stderr")
	fs.Var(&mapFlags, "map", "自定义变量名映射（可重复，格式 secret_name=ENV_VAR）")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "用法: server-status env-run [--secrets a,b] [--tag proj] [--env dev] [--map name=ENV] -- <command> [args...]")
		return 2
	}
	overrides, err := parseSecretKeyOverrides(mapFlags)
	if err != nil {
		fmt.Fprintf(os.Stderr, "env-run error: %v\n", err)
		return 2
	}
	cfg, err := loadVaultClientConfig(configPath, urlOverride)
	if err != nil {
		fmt.Fprintf(os.Stderr, "env-run error: %v\n", err)
		return 1
	}

	fc := newVaultFailoverClient(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	fetched, err := fetchVaultEnvVars(ctx, fc, secretsCSV, tag, envFilter, overrides, includeMeta, "env-run: "+filepath.Base(cmdArgs[0]))
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "env-run error: %v\n", err)
		return 1
	}

	if !quiet {
		keys := make([]string, 0, len(fetched.Vars))
		for k := range fetched.Vars {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(os.Stderr, "[home-vault env-run] 已零明文注入 %d 个环境变量（来源 %d 条密钥）: %s\n",
			len(keys), fetched.FetchedCount, strings.Join(keys, ", "))
	}

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = mergeProcessEnv(os.Environ(), fetched.Vars)
	cmd.Stdin = os.Stdin
	if noRedact {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	} else {
		outW := newVaultRedactingWriter(os.Stdout, fetched.RedactValues)
		errW := newVaultRedactingWriter(os.Stderr, fetched.RedactValues)
		cmd.Stdout = outW
		cmd.Stderr = errW
		defer outW.Flush()
		defer errW.Flush()
	}

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "env-run exec error: %v\n", err)
		return 1
	}
	return 0
}

// ==================== 4. 子命令 env-sync ====================

func formatDotEnvValue(v string) string {
	if strings.ContainsAny(v, "\r\n") {
		escaped := strings.ReplaceAll(v, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		escaped = strings.ReplaceAll(escaped, "\r", "")
		escaped = strings.ReplaceAll(escaped, "\n", `\n`)
		return `"` + escaped + `"`
	}
	if v == "" || strings.ContainsAny(v, " \t#\"'$`") {
		escaped := strings.ReplaceAll(v, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		// 双引号值内的 $ 与反引号会被 shell/dotenv 展开注入，必须转义
		escaped = strings.ReplaceAll(escaped, "$", `\$`)
		escaped = strings.ReplaceAll(escaped, "`", "\\`")
		return `"` + escaped + `"`
	}
	return v
}

func formatDotEnvFile(vars map[string]string, sourceSecrets []string) string {
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Generated by home-vault env-sync (DO NOT COMMIT)\n")
	b.WriteString("# Sources: " + strings.Join(sourceSecrets, ", ") + "\n")
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(formatDotEnvValue(vars[k]))
		b.WriteByte('\n')
	}
	return b.String()
}

// checkGitIgnoreSafety 当目标路径位于 Git 仓库内时，检查是否已被跟踪或未被 .gitignore 忽略
func checkGitIgnoreSafety(outPath string) error {
	absPath, err := filepath.Abs(outPath)
	if err != nil {
		return nil
	}
	dir := filepath.Dir(absPath)
	// 目录可能尚不存在（--out 新目录/.env.local）：向上找最近一个已存在的祖先目录执行 git 检查，
	// 否则检查会被静默跳过、随后才建目录写密钥
	for {
		if _, err := os.Stat(dir); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
	inside := exec.Command("git", "-C", dir, "rev-parse", "--is-inside-work-tree")
	if out, err := inside.Output(); err != nil || strings.TrimSpace(string(out)) != "true" {
		return nil
	}
	if err := exec.Command("git", "-C", dir, "ls-files", "--error-unmatch", absPath).Run(); err == nil {
		return fmt.Errorf("安全拦截：%s 已被 Git 跟踪，禁止写入密钥文件（请先 git rm --cached 并加入 .gitignore，或显式传 --allow-tracked）", outPath)
	}
	if err := exec.Command("git", "-C", dir, "check-ignore", "-q", absPath).Run(); err != nil {
		return fmt.Errorf("安全拦截：%s 未命中 .gitignore，存在误提交风险（请先加入 .gitignore，或显式传 --allow-tracked）", outPath)
	}
	return nil
}

func runVaultEnvSync(args []string) int {
	fs := flag.NewFlagSet("env-sync", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		configPath   string
		urlOverride  string
		secretsCSV   string
		tag          string
		envFilter    string
		outPath      string
		includeMeta  bool
		dryRun       bool
		allowTracked bool
		mapFlags     stringSliceFlag
	)
	fs.StringVar(&configPath, "config", "", "本地配置文件路径（默认 ~/.home-vault/cli.json）")
	fs.StringVar(&urlOverride, "url", "", "覆盖 VAULT_MCP_URL（支持逗号分隔多地址）")
	fs.StringVar(&secretsCSV, "secrets", "", "逗号分隔的密钥名（如 db_dev,openai_dev）")
	fs.StringVar(&tag, "tag", "", "按标签批量同步已授权密钥（如 yanji）")
	fs.StringVar(&envFilter, "env", "", "限定密钥环境（如 dev / test）")
	fs.StringVar(&outPath, "out", ".env.local", "输出文件路径（默认 .env.local，权限 0600）")
	fs.BoolVar(&includeMeta, "include-meta", false, "同时写入密钥的非敏感 meta 键值")
	fs.BoolVar(&dryRun, "dry-run", false, "仅演练并列出将写入的变量名，不落盘、不输出明文")
	fs.BoolVar(&allowTracked, "allow-tracked", false, "跳过 Git .gitignore 安全校验（慎用）")
	fs.Var(&mapFlags, "map", "自定义变量名映射（可重复，格式 secret_name=ENV_VAR）")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	overrides, err := parseSecretKeyOverrides(mapFlags)
	if err != nil {
		fmt.Fprintf(os.Stderr, "env-sync error: %v\n", err)
		return 2
	}
	if !dryRun && !allowTracked {
		if err := checkGitIgnoreSafety(outPath); err != nil {
			fmt.Fprintf(os.Stderr, "env-sync error: %v\n", err)
			return 1
		}
	}
	cfg, err := loadVaultClientConfig(configPath, urlOverride)
	if err != nil {
		fmt.Fprintf(os.Stderr, "env-sync error: %v\n", err)
		return 1
	}

	fc := newVaultFailoverClient(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	fetched, err := fetchVaultEnvVars(ctx, fc, secretsCSV, tag, envFilter, overrides, includeMeta, "env-sync: "+filepath.Base(outPath))
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "env-sync error: %v\n", err)
		return 1
	}

	keys := make([]string, 0, len(fetched.Vars))
	for k := range fetched.Vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	if dryRun {
		fmt.Printf("[dry-run] 将写入 %s（共 %d 个变量，来源 %d 条密钥，明文隐藏）: %s\n",
			outPath, len(keys), fetched.FetchedCount, strings.Join(keys, ", "))
		return 0
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil && filepath.Dir(outPath) != "." {
		fmt.Fprintf(os.Stderr, "env-sync error: 创建目录失败: %v\n", err)
		return 1
	}
	content := formatDotEnvFile(fetched.Vars, fetched.SourceSecrets)
	// 用 CreateTemp（O_EXCL 随机名）落明文临时文件：固定纳秒名可被多用户主机预置/截断
	tmpFile, terr := os.CreateTemp(filepath.Dir(outPath), ".env.local.tmp-*")
	if terr != nil {
		fmt.Fprintf(os.Stderr, "env-sync error: 创建临时文件失败: %v\n", terr)
		return 1
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Chmod(0600); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		fmt.Fprintf(os.Stderr, "env-sync error: 设置临时文件权限失败: %v\n", err)
		return 1
	}
	if _, err := tmpFile.WriteString(content); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		fmt.Fprintf(os.Stderr, "env-sync error: 写入临时文件失败: %v\n", err)
		return 1
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		fmt.Fprintf(os.Stderr, "env-sync error: 关闭临时文件失败: %v\n", err)
		return 1
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		_ = os.Remove(tmpPath)
		fmt.Fprintf(os.Stderr, "env-sync error: 替换目标文件失败: %v\n", err)
		return 1
	}
	_ = os.Chmod(outPath, 0600)

	fmt.Printf("已同步 %d 个环境变量到 %s（来源 %d 条密钥，明文未回显）: %s\n",
		len(keys), outPath, fetched.FetchedCount, strings.Join(keys, ", "))
	return 0
}

// ==================== 4. `server-status hook-capture` 会话结束零 token 捕获 ====================

// PostJSONToPath 复用多地址故障转移 + 局域网 IP SNI 证书校验，向同源 REST 路径发送 JSON POST。
func (c *vaultFailoverClient) PostJSONToPath(ctx context.Context, apiPath string, payload []byte) ([]byte, int, error) {
	order, _ := c.candidateOrder()
	var lastErr error
	for _, idx := range order {
		rawEp := c.endpoints[idx]
		u, err := url.Parse(rawEp)
		if err != nil {
			lastErr = err
			continue
		}
		u.Path = apiPath
		u.RawQuery = ""
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		resp, err := c.clients[idx].Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
			continue
		}
		return body, resp.StatusCode, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no available vault endpoint")
	}
	return nil, 0, lastErr
}

// runVaultHookCapture 供 WorkBuddy / Claude Code 的 FinalStop / Stop Hook 调用：
// 零 LLM token 读取 stdin Hook JSON，提取 session_id / transcript_path / cwd / 最后回复摘要，
// 快速推送至 /api/vault/inbox/capture；远端暂不可达时自动落本地 fallback jsonl 且默认静默返回 0，绝不卡死编辑器。
func runVaultHookCapture(args []string) int {
	fs := flag.NewFlagSet("hook-capture", flag.ContinueOnError)
	var (
		cfgPath       string
		urlOverride   string
		project       string
		agentName     string
		summary       string
		cwdFlag       string
		sessionID     string
		transcript    string
		hookEvent     string
		fallbackJSONL string
		printConfig   bool
		strict        bool
		keepEmpty     bool
	)
	fs.StringVar(&cfgPath, "config", "", "本地 CLI 配置文件路径（默认 ~/.home-vault/cli.json）")
	fs.StringVar(&urlOverride, "url", "", "覆盖 VAULT_MCP_URL（逗号分隔多地址）")
	fs.StringVar(&project, "project", "", "显式指定项目名（默认按 cwd 末级目录推断）")
	fs.StringVar(&agentName, "agent", "", "来源客户端名（默认复用令牌名）")
	fs.StringVar(&summary, "summary", "", "手工摘要（可选，默认从 Hook stdin 提取）")
	fs.StringVar(&cwdFlag, "cwd", "", "工作目录（可选，默认从 Hook stdin 或当前目录获取）")
	fs.StringVar(&sessionID, "session-id", "", "会话 ID（可选）")
	fs.StringVar(&transcript, "transcript", "", "会话记录文件路径（可选）")
	fs.StringVar(&hookEvent, "event", "", "Hook 事件名（默认 FinalStop）")
	fs.StringVar(&fallbackJSONL, "fallback-jsonl", "", "远端不可达时的本地兜底队列文件（默认 ~/.home-vault/inbox-fallback.jsonl）")
	fs.BoolVar(&printConfig, "print-config", false, "打印可直接贴入 WorkBuddy / Claude Code settings.json 的 Hook 配置示例")
	fs.BoolVar(&strict, "strict", false, "上报失败时返回非 0 退出码（默认静默兜底返回 0，避免阻塞 IDE）")
	fs.BoolVar(&keepEmpty, "keep-empty", false, "保留无实质内容的空会话结束事件（默认自动过滤 session ended 等噪声）")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if printConfig {
		exePath, _ := os.Executable()
		if exePath == "" {
			exePath = "server-status"
		}
		snippet := map[string]interface{}{
			"hooks": map[string]interface{}{
				"FinalStop": []map[string]interface{}{
					{
						"hooks": []map[string]interface{}{
							{
								"type":    "command",
								"command": fmt.Sprintf("%q hook-capture", exePath),
								"timeout": 5,
							},
						},
					},
				},
			},
		}
		b, _ := json.MarshalIndent(snippet, "", "  ")
		fmt.Println(string(b))
		return 0
	}

	// 读取 stdin（仅当标准输入为管道/文件时读取，避免交互终端挂起）
	var rawStdin []byte
	if fi, err := os.Stdin.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) == 0 {
		rawStdin, _ = io.ReadAll(io.LimitReader(os.Stdin, 256*1024))
	}

	var hookIn struct {
		SessionID            string `json:"session_id"`
		TranscriptPath       string `json:"transcript_path"`
		CWD                  string `json:"cwd"`
		HookEventName        string `json:"hook_event_name"`
		FinalStopReason      string `json:"final_stop_reason"`
		LastAssistantMessage string `json:"last_assistant_message"`
		Summary              string `json:"summary"`
		Project              string `json:"project"`
	}
	if len(bytes.TrimSpace(rawStdin)) > 0 {
		_ = json.Unmarshal(rawStdin, &hookIn)
	}

	if sessionID == "" {
		sessionID = hookIn.SessionID
	}
	if transcript == "" {
		transcript = hookIn.TranscriptPath
	}
	if cwdFlag == "" {
		cwdFlag = hookIn.CWD
	}
	if cwdFlag == "" {
		cwdFlag, _ = os.Getwd()
	}
	if project == "" {
		project = hookIn.Project
	}
	if hookEvent == "" {
		hookEvent = hookIn.HookEventName
	}
	if hookEvent == "" {
		hookEvent = "FinalStop"
	}
	manualSummary := strings.TrimSpace(summary) != ""
	if summary == "" {
		summary = strings.TrimSpace(hookIn.Summary)
	}
	if summary == "" {
		summary = strings.TrimSpace(hookIn.LastAssistantMessage)
	}
	// 当 Hook 未携带最后回复摘要时，零 LLM 成本从 transcript JSONL 末尾 64KB 提取最近一轮有效对话
	if (summary == "" || isBoilerplateHookSummary(summary)) && strings.TrimSpace(transcript) != "" {
		if extracted := extractVaultTranscriptSummary(transcript); extracted != "" {
			summary = extracted
		}
	}
	if summary == "" && hookIn.FinalStopReason != "" {
		summary = "session ended: " + hookIn.FinalStopReason
	}
	// 默认静默丢弃无实质内容的空结束事件（如纯 "session ended: completed"），防止污染收件箱
	if !keepEmpty && !manualSummary && isBoilerplateHookSummary(summary) {
		return 0
	}

	reqObj := VaultCaptureInboxItem{
		SourceAgent:    agentName,
		Project:        project,
		CWD:            cwdFlag,
		SessionID:      sessionID,
		TranscriptPath: transcript,
		HookEvent:      hookEvent,
		Summary:        summary,
		RawPayload:     strings.TrimSpace(string(rawStdin)),
	}
	bodyBytes, _ := json.Marshal(reqObj)

	appendFallback := func(reason string) {
		fb := strings.TrimSpace(fallbackJSONL)
		if fb == "" {
			if home, err := os.UserHomeDir(); err == nil && home != "" {
				fb = filepath.Join(home, ".home-vault", "inbox-fallback.jsonl")
			}
		}
		if fb == "" {
			return
		}
		_ = os.MkdirAll(filepath.Dir(fb), 0700)
		f, err := os.OpenFile(fb, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return
		}
		defer f.Close()
		line, _ := json.Marshal(map[string]interface{}{
			"captured_at": time.Now().UTC().Format(time.RFC3339),
			"error":       reason,
			"item":        reqObj,
		})
		_, _ = f.Write(append(line, '\n'))
	}

	cfg, err := loadVaultClientConfig(cfgPath, urlOverride)
	if err != nil {
		appendFallback(err.Error())
		if strict {
			fmt.Fprintf(os.Stderr, "hook-capture config error: %v\n", err)
			return 1
		}
		return 0
	}

	client := newVaultFailoverClient(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	respBody, statusCode, perr := client.PostJSONToPath(ctx, "/api/vault/inbox/capture", bodyBytes)
	if perr != nil || statusCode < 200 || statusCode >= 300 {
		reason := ""
		if perr != nil {
			reason = perr.Error()
		} else {
			reason = fmt.Sprintf("HTTP %d: %s", statusCode, strings.TrimSpace(string(respBody)))
		}
		appendFallback(reason)
		if strict {
			fmt.Fprintf(os.Stderr, "hook-capture failed: %s\n", reason)
			return 1
		}
		return 0
	}
	return 0
}

// ==================== Hook 摘要提取与空噪声过滤 ====================

// isBoilerplateHookSummary 判定 Hook 捕获摘要是否为无实质内容的空结束事件（如 "session ended: completed"）。
func isBoilerplateHookSummary(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return true
	}
	if strings.HasPrefix(s, "session ended") || strings.HasPrefix(s, "finalstop") || strings.HasPrefix(s, "stop:") {
		if len([]rune(s)) < 48 {
			return true
		}
	}
	if s == "completed" || s == "stopped" || s == "done" || s == "ok" || s == "idle" {
		return true
	}
	return len([]rune(s)) < 12
}

// extractVaultTranscriptSummary 零 LLM 成本读取会话 transcript JSONL 文件末尾 64KB，
// 提取最近一轮有实质内容的用户指令与 Agent 最终总结，避免收件箱里堆满 "session ended: completed"。
func extractVaultTranscriptSummary(transcriptPath string) string {
	p := strings.TrimSpace(transcriptPath)
	if p == "" {
		return ""
	}
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() || fi.Size() == 0 {
		return ""
	}
	const tailMax = 64 * 1024
	offset := int64(0)
	if fi.Size() > tailMax {
		offset = fi.Size() - tailMax
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(f, tailMax))
	if err != nil || len(data) == 0 {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	if offset > 0 && len(lines) > 1 {
		// 从文件中间 seek 进来时，首行可能是截断的半行 JSON，跳过
		lines = lines[1:]
	}

	extractContentText := func(raw interface{}) string {
		switch v := raw.(type) {
		case string:
			return strings.TrimSpace(v)
		case []interface{}:
			var parts []string
			for _, elem := range v {
				if m, ok := elem.(map[string]interface{}); ok {
					if t, _ := m["type"].(string); t != "" && t != "text" && t != "output_text" && t != "input_text" {
						continue
					}
					if txt, _ := m["text"].(string); strings.TrimSpace(txt) != "" {
						parts = append(parts, strings.TrimSpace(txt))
					}
				}
			}
			return strings.TrimSpace(strings.Join(parts, "\n"))
		}
		return ""
	}

	var lastUser, lastAssistant string
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var obj map[string]interface{}
		if json.Unmarshal([]byte(line), &obj) != nil {
			continue
		}
		role, _ := obj["role"].(string)
		typ, _ := obj["type"].(string)
		text := extractContentText(obj["content"])
		if text == "" {
			if msg, ok := obj["message"].(map[string]interface{}); ok {
				if role == "" {
					role, _ = msg["role"].(string)
				}
				text = extractContentText(msg["content"])
			}
		}
		if text == "" {
			if txt, _ := obj["text"].(string); txt != "" {
				text = strings.TrimSpace(txt)
			}
		}
		if text == "" {
			continue
		}
		// 跳过工具返回块或极短寒暄
		if len([]rune(text)) < 4 {
			continue
		}
		rLower := strings.ToLower(strings.TrimSpace(role))
		if rLower == "" {
			rLower = strings.ToLower(strings.TrimSpace(typ))
		}
		switch rLower {
		case "assistant", "model":
			if lastAssistant == "" {
				lastAssistant = text
			}
		case "user", "human":
			if lastUser == "" {
				lastUser = text
			}
		}
		if lastUser != "" && lastAssistant != "" {
			break
		}
	}
	if lastUser == "" && lastAssistant == "" {
		return ""
	}
	var b strings.Builder
	if lastUser != "" {
		b.WriteString("用户请求：")
		b.WriteString(vaultTruncateRunes(lastUser, 240))
	}
	if lastAssistant != "" {
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString("最终回复：")
		b.WriteString(vaultTruncateRunes(lastAssistant, 600))
	}
	return b.String()
}

// ==================== 本机多端巡检命令（server-status doctor / vault-cli doctor）====================

type vaultDoctorClientCheck struct {
	Client       string   `json:"client"`
	ConfigPath   string   `json:"config_path"`
	Exists       bool     `json:"exists"`
	HasHomeVault bool     `json:"has_home_vault"`
	MissingTools []string `json:"missing_cached_tools,omitempty"`
	Status       string   `json:"status"` // ok / warn / missing
	Note         string   `json:"note,omitempty"`
}

type vaultDoctorReport struct {
	CheckedAt      string                   `json:"checked_at"`
	ConfigPath     string                   `json:"config_path"`
	Endpoints      []string                 `json:"endpoints"`
	ActiveEndpoint string                   `json:"active_endpoint,omitempty"`
	LatencyMS      int64                    `json:"latency_ms,omitempty"`
	RemoteOK       bool                     `json:"remote_ok"`
	ServerVersion  string                   `json:"server_version,omitempty"`
	RemoteTools    []string                 `json:"remote_tools,omitempty"`
	MissingCore    []string                 `json:"missing_core_tools,omitempty"`
	RemoteError    string                   `json:"remote_error,omitempty"`
	Clients        []vaultDoctorClientCheck `json:"clients"`
	RulesFiles     []vaultDoctorClientCheck `json:"rules_files"`
}

// runVaultDoctor 一键巡检本机多 IDE 客户端（Antigravity / WorkBuddy / Trae / Qoder / ZCode / Claude Code）的
// home-vault MCP 配置、规则同步状态、远端连通性及本地缓存工具列表漂移（绝不回显明文 Token）。
func runVaultDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	var (
		cfgPath     string
		urlOverride string
		asJSON      bool
	)
	fs.StringVar(&cfgPath, "config", "", "本地 CLI 配置文件路径（默认 ~/.home-vault/cli.json）")
	fs.StringVar(&urlOverride, "url", "", "覆盖 VAULT_MCP_URL（逗号分隔多地址）")
	fs.BoolVar(&asJSON, "json", false, "以 JSON 格式输出巡检报告")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	resolvedCfgPath := strings.TrimSpace(cfgPath)
	if resolvedCfgPath == "" {
		resolvedCfgPath = defaultVaultClientConfigPath()
	}
	rep := vaultDoctorReport{
		CheckedAt:  time.Now().UTC().Format(time.RFC3339),
		ConfigPath: resolvedCfgPath,
	}

	// 1. 远端 MCP 连通性、版本与最新工具集检查
	cfg, cfgErr := loadVaultClientConfig(cfgPath, urlOverride)
	remoteToolSet := make(map[string]bool)
	if cfgErr != nil {
		rep.RemoteError = cfgErr.Error()
	} else {
		rep.Endpoints = cfg.URLs
		client := newVaultFailoverClient(cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		start := time.Now()
		initReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"vault-doctor","version":"1.0"}}}`)
		status, body, usedURL, perr := client.PostJSON(ctx, initReq)
		rep.LatencyMS = time.Since(start).Milliseconds()
		rep.ActiveEndpoint = usedURL
		if perr != nil {
			rep.RemoteError = perr.Error()
		} else if status < 200 || status >= 300 {
			rep.RemoteError = fmt.Sprintf("HTTP %d: %s", status, vaultTruncateRunes(string(body), 160))
		} else {
			var initResp struct {
				Result struct {
					ServerInfo struct {
						Name    string `json:"name"`
						Version string `json:"version"`
					} `json:"serverInfo"`
				} `json:"result"`
				Error *struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if json.Unmarshal(body, &initResp) == nil && initResp.Error == nil {
				rep.RemoteOK = true
				rep.ServerVersion = initResp.Result.ServerInfo.Version
			} else if initResp.Error != nil {
				rep.RemoteError = initResp.Error.Message
			}
		}

		if rep.RemoteOK {
			listReq := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
			st2, body2, _, err2 := client.PostJSON(ctx, listReq)
			if err2 == nil && st2 >= 200 && st2 < 300 {
				var listResp struct {
					Result struct {
						Tools []struct {
							Name string `json:"name"`
						} `json:"tools"`
					} `json:"result"`
				}
				if json.Unmarshal(body2, &listResp) == nil {
					for _, t := range listResp.Result.Tools {
						rep.RemoteTools = append(rep.RemoteTools, t.Name)
						remoteToolSet[t.Name] = true
					}
					sort.Strings(rep.RemoteTools)
					for _, core := range []string{"vault_search", "session_bootstrap", "get_memory", "audit_memories", "list_inbox"} {
						if !remoteToolSet[core] {
							rep.MissingCore = append(rep.MissingCore, core)
						}
					}
				}
			}
		}
		cancel()
	}

	// 2. 巡检本机多 IDE 客户端 MCP 配置与缓存漂移
	home, _ := os.UserHomeDir()
	checkMCPFile := func(name, path string) vaultDoctorClientCheck {
		chk := vaultDoctorClientCheck{Client: name, ConfigPath: path, Status: "missing"}
		raw, err := os.ReadFile(path)
		if err != nil {
			chk.Note = "未检测到配置文件"
			return chk
		}
		chk.Exists = true
		lower := strings.ToLower(string(raw))
		if strings.Contains(lower, "home-vault") || strings.Contains(lower, "/mcp") {
			chk.HasHomeVault = true
			chk.Status = "ok"
			chk.Note = "已配置 home-vault MCP"
		} else {
			chk.Status = "warn"
			chk.Note = "存在配置但未发现 home-vault 条目"
		}
		return chk
	}

	if home != "" {
		// 特别检查 Antigravity 的 MCP schema 缓存目录（精准捕获 session_bootstrap 等新工具未刷新问题）
		agyCacheDir := filepath.Join(home, ".gemini", "antigravity", "mcp", "home-vault")
		agyChk := vaultDoctorClientCheck{Client: "Antigravity (tool cache)", ConfigPath: agyCacheDir, Status: "missing"}
		if entries, err := os.ReadDir(agyCacheDir); err == nil {
			agyChk.Exists = true
			agyChk.HasHomeVault = true
			cached := make(map[string]bool)
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
					cached[strings.TrimSuffix(e.Name(), ".json")] = true
				}
			}
			compareList := []string{"session_bootstrap", "list_inbox", "resolve_inbox", "vault_search", "get_memory"}
			if len(rep.RemoteTools) > 0 {
				compareList = rep.RemoteTools
			}
			for _, t := range compareList {
				if !cached[t] {
					agyChk.MissingTools = append(agyChk.MissingTools, t)
				}
			}
			sort.Strings(agyChk.MissingTools)
			if len(agyChk.MissingTools) > 0 {
				agyChk.Status = "warn"
				agyChk.Note = fmt.Sprintf("本地工具缓存落后，缺少 %d 个远端工具（建议在客户端刷新/重连 home-vault MCP）", len(agyChk.MissingTools))
			} else {
				agyChk.Status = "ok"
				agyChk.Note = fmt.Sprintf("已缓存 %d 个工具且与远端同步", len(cached))
			}
		} else {
			agyChk.Note = "未发现缓存目录"
		}
		rep.Clients = append(rep.Clients, agyChk)

		candidates := []struct{ name, rel string }{
			{"Antigravity (mcp_config)", filepath.Join(".gemini", "antigravity", "mcp_config.json")},
			{"WorkBuddy", filepath.Join(".workbuddy", "mcp.json")},
			{"Agents (shared)", filepath.Join(".agents", "mcp.json")},
			{"Claude Code", ".claude.json"},
			{"Trae", filepath.Join(".trae", "mcp.json")},
			{"Qoder", filepath.Join(".qoder", "mcp.json")},
			{"ZCode", filepath.Join(".zcode", "mcp.json")},
		}
		for _, c := range candidates {
			rep.Clients = append(rep.Clients, checkMCPFile(c.name, filepath.Join(home, c.rel)))
		}
	}

	// 3. 当前工作目录规则文件巡检
	for _, rf := range []string{"AGENTS.md", filepath.Join(".claude", "rules", "home-vault.md")} {
		chk := vaultDoctorClientCheck{Client: rf, ConfigPath: rf, Status: "missing"}
		if raw, err := os.ReadFile(rf); err == nil {
			chk.Exists = true
			chk.HasHomeVault = strings.Contains(string(raw), "home-vault") || strings.Contains(string(raw), "session_bootstrap")
			if chk.HasHomeVault {
				chk.Status = "ok"
				chk.Note = fmt.Sprintf("已同步规则（%d 字节）", len(raw))
			} else {
				chk.Status = "warn"
				chk.Note = "文件存在但未含 home-vault / session_bootstrap 规则，可运行 vault-cli sync-rules"
			}
		} else {
			chk.Note = "当前目录未找到"
		}
		rep.RulesFiles = append(rep.RulesFiles, chk)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		if !rep.RemoteOK {
			return 1
		}
		return 0
	}

	fmt.Println("=== Home-Vault Doctor 多端健康巡检 ===")
	fmt.Printf("配置文件: %s\n", rep.ConfigPath)
	if rep.RemoteOK {
		fmt.Printf("[OK]   远端 MCP 连通: %s (version=%s, %dms, 工具=%d 个)\n", rep.ActiveEndpoint, rep.ServerVersion, rep.LatencyMS, len(rep.RemoteTools))
		if len(rep.MissingCore) > 0 {
			fmt.Printf("[WARN] 当前令牌未暴露部分核心工具: %s（请检查 Token Scope 或服务端版本）\n", strings.Join(rep.MissingCore, ", "))
		}
	} else {
		fmt.Printf("[FAIL] 远端 MCP 不可达: %s\n", rep.RemoteError)
	}
	fmt.Println("\n-- 本机客户端接入状态 --")
	for _, c := range rep.Clients {
		if !c.Exists {
			continue
		}
		tag := strings.ToUpper(c.Status)
		fmt.Printf("[%s] %-24s %s\n", tag, c.Client, c.Note)
		if len(c.MissingTools) > 0 {
			fmt.Printf("       缺失工具: %s\n", strings.Join(c.MissingTools, ", "))
		}
	}
	fmt.Println("\n-- 当前目录规则文件 --")
	for _, r := range rep.RulesFiles {
		tag := strings.ToUpper(r.Status)
		fmt.Printf("[%s] %-24s %s\n", tag, r.Client, r.Note)
	}
	if !rep.RemoteOK {
		return 1
	}
	return 0
}
