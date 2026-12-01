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
	"log"
	"net/http"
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

// VaultRealtimeEvent 知识库全量实时推送统一帧结构
type VaultRealtimeEvent struct {
	Seq       uint64          `json:"seq"`
	Type      string          `json:"type"`                 // "hello" | "change" | "audit"
	Resource  string          `json:"resource,omitempty"`   // memory / flag / handoff / inbox / server / prompt / secret / token / backup / digest / audit
	Action    string          `json:"action,omitempty"`     // create / update / delete / lock / status / toggle / revoke / resolve / promote / dismiss / archive / run / config / log
	ID        string          `json:"id,omitempty"`         // 受影响资源 ID（flag 事件时为 memory_id，便于联动刷新记忆详情）
	Slug      string          `json:"slug,omitempty"`       // 可选 slug / project / name 标识
	ActorType string          `json:"actor_type,omitempty"` // web_user / agent_token / system
	ActorName string          `json:"actor_name,omitempty"`
	Timestamp string          `json:"timestamp"`
	Audit     *VaultAccessLog `json:"audit,omitempty"` // type == "audit" 时携带完整审计行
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
	})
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
