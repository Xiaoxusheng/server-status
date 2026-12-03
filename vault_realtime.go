package main

// vault_realtime.go -- Agent 知识库全量实时事件推送（GET /ws/vault-events）
//
// 背景：此前仅 /ws/vault-audit 推送访问审计流水，且前端仅在主驾驶舱和审计页订阅；
// 记忆、任务交接、待提炼收件箱、服务器资产、Prompt 模板、加密密钥、令牌、备份等变更
// 都需要用户手动刷新才能看到。
//
// 链路：VaultStore 写操作落库成功 → vaultEventsHub.publishChange / broadcastAudit
// → 各订阅连接 64 帧缓冲 → 独立 writer goroutine 写出（30s ping 保活）。
//
// 设计取舍：
//   - 保留 /ws/vault-audit 向后兼容，新增统一通道 /ws/vault-events；
//   - 资源变更仅推轻量事件信封（不推送密钥明文或大段正文），前端按资源域 250ms 防抖静默回查，
//     既零明文泄露风险，又能保持搜索/筛选条件与服务端 FTS5 一致；
//   - 审计流水直接随帧下发完整 VaultAccessLog，前端直接插表 + 驱动驾驶舱脉冲动画；
//   - 每个事件带单调递增 seq，握手成功即下发 hello 帧，断线重连或切回前台时若 seq 变化自动补拉；
//   - 广播严格非阻塞（select + default），慢客户端丢帧绝不阻塞 MCP 或存储写入；
//   - 鉴权与 /ws/vault-audit 完全一致（Cookie 会话 + RBAC vault:view/vault:manage + CSWSH Origin 校验）。

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	vaultEventsStreamBuffer  = 64
	vaultEventsWriteTimeout  = 5 * time.Second
	vaultEventsPingInterval  = 30 * time.Second
	vaultEventsReadLimit     = 4096
	vaultEventsMaxClients    = 50
	vaultEventsReadTimeoutLn = 2 // ReadDeadline = ping 周期的该倍数
)

// VaultPreviewMatch 实时操作浮窗中的命中/关联条目精简预览（严禁包含密钥明文）
type VaultPreviewMatch struct {
	Type   string `json:"type,omitempty"`   // memory / server / handoff / prompt / secret
	Key    string `json:"key,omitempty"`    // slug / alias / project / name
	Title  string `json:"title,omitempty"`  // 人类可读标题
	Reason string `json:"reason,omitempty"` // 匹配方式或简短说明
}

// VaultPreviewDiff 实时操作浮窗中的单行变更摘要（+ 新增 / - 删除 / 空格 上下文）
type VaultPreviewDiff struct {
	Op   string `json:"op"`
	Text string `json:"text"`
}

// VaultLivePreview 随 /ws/vault-events 审计帧附带的瞬时可视化预览（不落库，不膨胀审计表，严禁放密钥明文）
type VaultLivePreview struct {
	Verb       string              `json:"verb,omitempty"`        // 中文操作动词，如「检索知识库」「修改共享记忆」
	Title      string              `json:"title,omitempty"`       // 目标标题或主题
	Subtitle   string              `json:"subtitle,omitempty"`    // 辅助信息（slug / 分支 / 分类 / 环境）
	Query      string              `json:"query,omitempty"`       // 检索关键词（mcp.search）
	HitsCount  *int                `json:"hits_count,omitempty"`  // 检索命中数（指针区分 0 命中与未设置）
	Matches    []VaultPreviewMatch `json:"matches,omitempty"`     // Top 3 命中或加载条目
	Snippet      string              `json:"snippet,omitempty"`       // 变更原因 / 摘要 / 吹哨证据预览（截断 <= 240 字）
	ContentLines []string            `json:"content_lines,omitempty"` // 最多 7 行真实正文/大纲切片（供前端逐行阅读动画，严禁包含密钥明文）
	DiffLines    []VaultPreviewDiff  `json:"diff_lines,omitempty"`    // 最多 6 行真实修改片段
	DiffStats  string              `json:"diff_stats,omitempty"`  // 如 "+8 行 / -2 行" 或 "追加 +320 字"
	Badges     []string            `json:"badges,omitempty"`      // 精炼标签（最多 3 个）
	TargetID   string              `json:"target_id,omitempty"`   // 目标资源 ID（供前端直达详情/版本对比）
	DurationMs int64               `json:"duration_ms,omitempty"` // MCP 工具执行耗时（毫秒）
}

// VaultRealtimeEvent 知识库全量实时推送统一帧结构
type VaultRealtimeEvent struct {
	Seq       uint64              `json:"seq"`
	Type      string              `json:"type"`                 // "hello" | "change" | "audit" | "collision"
	Resource  string              `json:"resource,omitempty"`   // memory / flag / handoff / inbox / server / prompt / secret / token / backup / digest / distill / audit
	Action    string              `json:"action,omitempty"`     // create / update / delete / lock / status / toggle / revoke / resolve / promote / dismiss / archive / run / config / log / collision
	ID        string              `json:"id,omitempty"`         // 受影响资源 ID（flag 事件时为 memory_id，便于联动刷新记忆详情）
	Slug      string              `json:"slug,omitempty"`       // 可选 slug / project / name 标识
	ActorType string              `json:"actor_type,omitempty"` // web_user / agent_token / system
	ActorName string              `json:"actor_name,omitempty"`
	Timestamp string              `json:"timestamp"`
	Audit     *VaultAccessLog     `json:"audit,omitempty"`     // type == "audit" 时携带完整审计行
	Preview   *VaultLivePreview   `json:"preview,omitempty"`   // 可选：随审计帧附带的实时动画预览（零密钥明文）
	Collision *VaultCollisionInfo `json:"collision,omitempty"` // type == "collision" 时携带多 Agent 并发碰撞提醒
}

type vaultEventsClient struct {
	conn *websocket.Conn
	send chan []byte
	done chan struct{}
	once sync.Once
}

func (c *vaultEventsClient) close() {
	c.once.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

func (c *vaultEventsClient) writeLoop() {
	ping := time.NewTicker(vaultEventsPingInterval)
	defer ping.Stop()
	for {
		select {
		case <-c.done:
			return
		case msg := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(vaultEventsWriteTimeout))
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				c.close()
				return
			}
		case <-ping.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(vaultEventsWriteTimeout))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				c.close()
				return
			}
		}
	}
}

type vaultEventsStreamHub struct {
	mu      sync.Mutex
	clients map[*vaultEventsClient]struct{}
	seq     atomic.Uint64
}

var vaultEventsHub = &vaultEventsStreamHub{
	clients: make(map[*vaultEventsClient]struct{}),
}

func (h *vaultEventsStreamHub) currentSeq() uint64 {
	return h.seq.Load()
}

func (h *vaultEventsStreamHub) add(c *vaultEventsClient) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.clients) >= vaultEventsMaxClients {
		return false
	}
	h.clients[c] = struct{}{}
	return true
}

func (h *vaultEventsStreamHub) remove(c *vaultEventsClient) {
	h.mu.Lock()
	delete(h.clients, c)
	h.mu.Unlock()
}

// CloseAll 关闭全部订阅连接（服务优雅退出时调用），并清空注册表。
func (h *vaultEventsStreamHub) CloseAll() {
	h.mu.Lock()
	clients := make([]*vaultEventsClient, 0, len(h.clients))
	for c := range h.clients {
		clients = append(clients, c)
	}
	h.clients = make(map[*vaultEventsClient]struct{})
	h.mu.Unlock()
	for _, c := range clients {
		c.close()
	}
}

func (h *vaultEventsStreamHub) broadcast(ev VaultRealtimeEvent) {
	// 无论当前是否有在线订阅者都递增 seq，确保客户端断线重连后能凭 hello.seq 判定是否需要补拉
	ev.Seq = h.seq.Add(1)
	if ev.Timestamp == "" {
		ev.Timestamp = vaultNowUTC()
	}

	h.mu.Lock()
	if len(h.clients) == 0 {
		h.mu.Unlock()
		return
	}
	clients := make([]*vaultEventsClient, 0, len(h.clients))
	for c := range h.clients {
		clients = append(clients, c)
	}
	h.mu.Unlock()

	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	for _, c := range clients {
		select {
		case c.send <- data:
		default:
		}
	}
}

// publishChange 广播知识库资源变更事件（非阻塞）
func (h *vaultEventsStreamHub) publishChange(resource, action, id, slug, actorType, actorName string) {
	if h == nil {
		return
	}
	h.broadcast(VaultRealtimeEvent{
		Type:      "change",
		Resource:  resource,
		Action:    action,
		ID:        id,
		Slug:      slug,
		ActorType: actorType,
		ActorName: actorName,
		Timestamp: vaultNowUTC(),
	})
}

// broadcastAudit 广播单条访问审计日志（非阻塞）
func (h *vaultEventsStreamHub) broadcastAudit(entry VaultAccessLog) {
	h.broadcastAuditWithPreview(entry, nil)
}

// broadcastAuditWithPreview 广播访问审计日志并附带可选瞬时预览（非阻塞）
func (h *vaultEventsStreamHub) broadcastAuditWithPreview(entry VaultAccessLog, preview *VaultLivePreview) {
	if h == nil {
		return
	}
	cp := entry
	h.broadcast(VaultRealtimeEvent{
		Type:      "audit",
		Resource:  "audit",
		Action:    "log",
		ID:        entry.ID,
		Slug:      entry.TargetName,
		ActorType: entry.ActorType,
		ActorName: entry.ActorName,
		Timestamp: entry.CreatedAt,
		Audit:     &cp,
		Preview:   preview,
	})
}

// publishCollision 广播多 Agent 并发读写同一记忆的软碰撞预警（非阻塞）
func (h *vaultEventsStreamHub) publishCollision(col *VaultCollisionInfo) {
	if h == nil || col == nil {
		return
	}
	cp := *col
	if cp.At == "" {
		cp.At = vaultNowUTC()
	}
	h.broadcast(VaultRealtimeEvent{
		Type:      "collision",
		Resource:  "memory",
		Action:    "collision",
		ID:        cp.MemoryID,
		Slug:      cp.Slug,
		ActorType: "agent_token",
		ActorName: cp.CurrentAgent,
		Timestamp: cp.At,
		Collision: &cp,
	})
}

// vaultPreviewSnippet 清理换行并截断文本用于实时浮窗展示（永不泄露私钥）
func vaultPreviewSnippet(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if s == "" || maxRunes <= 0 {
		return ""
	}
	if vaultContainsPrivateKey(s) {
		return "[敏感私钥内容已脱敏]"
	}
	// 压缩连续空白便于浮窗紧凑展示
	fields := strings.Fields(s)
	clean := strings.Join(fields, " ")
	runes := []rune(clean)
	if len(runes) <= maxRunes {
		return clean
	}
	return string(runes[:maxRunes]) + "…"
}

func vaultTrimDiffLine(s string, maxRunes int) string {
	s = strings.TrimRight(s, "\r")
	if vaultContainsPrivateKey(s) {
		return "[已脱敏]"
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "…"
}

// vaultBuildContentLinesPreview 从正文提取最多 maxLines 行非空内容用于「逐行阅读」舞台动画（严禁含私钥）
func vaultBuildContentLinesPreview(text string, maxLines int) []string {
	if maxLines <= 0 || strings.TrimSpace(text) == "" {
		return nil
	}
	rawLines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := make([]string, 0, maxLines)
	for _, ln := range rawLines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" || trimmed == "---" || trimmed == "```" {
			continue
		}
		out = append(out, vaultTrimDiffLine(trimmed, 88))
		if len(out) >= maxLines {
			break
		}
	}
	return out
}

// vaultBuildAddedLinesPreview 从新增/追加文本提取最多 maxLines 行非空变更预览
func vaultBuildAddedLinesPreview(text string, maxLines int) []VaultPreviewDiff {
	if maxLines <= 0 || strings.TrimSpace(text) == "" {
		return nil
	}
	rawLines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := make([]VaultPreviewDiff, 0, maxLines)
	for _, ln := range rawLines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" {
			continue
		}
		out = append(out, VaultPreviewDiff{
			Op:   "+",
			Text: vaultTrimDiffLine(trimmed, 100),
		})
		if len(out) >= maxLines {
			break
		}
	}
	return out
}

// vaultBuildCompactDiff 计算两段 Markdown 文本的轻量行级差异摘要（用于实时浮窗预览，O(N+M) 且耗时 <1ms）
func vaultBuildCompactDiff(oldText, newText string, maxLines int) ([]VaultPreviewDiff, string) {
	if maxLines <= 0 {
		maxLines = 6
	}
	splitLines := func(s string) []string {
		s = strings.ReplaceAll(strings.TrimSpace(s), "\r\n", "\n")
		if s == "" {
			return nil
		}
		return strings.Split(s, "\n")
	}
	oldLines := splitLines(oldText)
	newLines := splitLines(newText)

	// 裁剪共同前后缀，快速定位改动区间
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	oldEnd := len(oldLines)
	newEnd := len(newLines)
	for oldEnd > prefix && newEnd > prefix && oldLines[oldEnd-1] == newLines[newEnd-1] {
		oldEnd--
		newEnd--
	}

	oldMid := oldLines[prefix:oldEnd]
	newMid := newLines[prefix:newEnd]

	// 频次计数快速过滤仅位移未变化的行，准确统计增删行数并挑出代表性 diff 行
	oldCount := make(map[string]int, len(oldMid))
	for _, l := range oldMid {
		if t := strings.TrimSpace(l); t != "" {
			oldCount[t]++
		}
	}
	newCount := make(map[string]int, len(newMid))
	for _, l := range newMid {
		if t := strings.TrimSpace(l); t != "" {
			newCount[t]++
		}
	}

	removed := make([]string, 0)
	remRem := make(map[string]int, len(newCount))
	for k, v := range newCount {
		remRem[k] = v
	}
	for _, l := range oldMid {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if remRem[t] > 0 {
			remRem[t]--
			continue
		}
		removed = append(removed, t)
	}

	added := make([]string, 0)
	addRem := make(map[string]int, len(oldCount))
	for k, v := range oldCount {
		addRem[k] = v
	}
	for _, l := range newMid {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if addRem[t] > 0 {
			addRem[t]--
			continue
		}
		added = append(added, t)
	}

	if len(added) == 0 && len(removed) == 0 {
		return nil, "元信息或格式微调"
	}

	var stats string
	switch {
	case len(added) > 0 && len(removed) > 0:
		stats = fmt.Sprintf("+%d 行 / -%d 行", len(added), len(removed))
	case len(added) > 0:
		stats = fmt.Sprintf("新增 +%d 行", len(added))
	default:
		stats = fmt.Sprintf("删减 -%d 行", len(removed))
	}

	// 均衡展示删除行与新增行（优先各取一半，剩余名额补给另一侧）
	maxDel := maxLines / 2
	if len(added) < maxLines-maxDel {
		maxDel = maxLines - len(added)
	}
	if maxDel > len(removed) {
		maxDel = len(removed)
	}
	maxAdd := maxLines - maxDel
	if maxAdd > len(added) {
		maxAdd = len(added)
	}

	out := make([]VaultPreviewDiff, 0, maxDel+maxAdd)
	for i := 0; i < maxDel; i++ {
		out = append(out, VaultPreviewDiff{Op: "-", Text: vaultTrimDiffLine(removed[i], 100)})
	}
	for i := 0; i < maxAdd; i++ {
		out = append(out, VaultPreviewDiff{Op: "+", Text: vaultTrimDiffLine(added[i], 100)})
	}
	return out, stats
}

// vaultEventsWSHandler GET /ws/vault-events：知识库全量实时事件流
func vaultEventsWSHandler(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("VAULT events ws upgrade failed: %v", err)
		return
	}
	c := &vaultEventsClient{
		conn: conn,
		send: make(chan []byte, vaultEventsStreamBuffer),
		done: make(chan struct{}),
	}
	if !vaultEventsHub.add(c) {
		_ = conn.Close()
		return
	}

	// 握手成功后立刻下发 hello 帧，携带服务端当前 seq，供前端检测断线期间是否漏事件
	if hello, err := json.Marshal(VaultRealtimeEvent{
		Type:      "hello",
		Seq:       vaultEventsHub.currentSeq(),
		Timestamp: vaultNowUTC(),
	}); err == nil {
		select {
		case c.send <- hello:
		default:
		}
	}

	conn.SetReadLimit(vaultEventsReadLimit)
	_ = conn.SetReadDeadline(time.Now().Add(vaultEventsPingInterval * time.Duration(vaultEventsReadTimeoutLn)))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(vaultEventsPingInterval * time.Duration(vaultEventsReadTimeoutLn)))
	})
	go c.writeLoop()
	defer func() {
		vaultEventsHub.remove(c)
		c.close()
	}()

	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
	}
}
