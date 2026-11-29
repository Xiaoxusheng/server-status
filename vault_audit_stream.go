package main

// vault_audit_stream.go -- Agent 访问审计流水实时推送（GET /ws/vault-audit）
//
// 背景：面板「访问审计流水」原来只能手点「刷新流水」去拉 GET /api/vault/audit，
// Agent 调完 MCP 之后用户要自己刷新才看得到，排查越权/误拦时体验很差。
//
// 链路：RecordAccessLog 落库成功 → vaultAuditHub.broadcast → 各订阅连接 32 帧缓冲
// → 独立 writer goroutine 写出（30s ping 保活）。
//
// 设计取舍：
//   - 广播用非阻塞 select，慢客户端丢帧而不是拖住 MCP 主请求（审计写入绝不能被面板拖慢）；
//   - 鉴权与 /api/vault/audit 完全一致（vault:view / vault:manage + Cookie 会话）；
//   - 推送字段与列表接口一致，前端可直接插行，不必回查数据库。

import (
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	vaultAuditStreamBuffer = 32
	vaultAuditWriteTimeout = 5 * time.Second
	vaultAuditPingInterval = 30 * time.Second
)

type vaultAuditClient struct {
	conn *websocket.Conn
	send chan []byte
	done chan struct{}
	once sync.Once
}

func (c *vaultAuditClient) close() {
	c.once.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

// writeLoop 单连接写协程：串行写 + 超时，避免并发写同一连接导致 gorilla 报错。
func (c *vaultAuditClient) writeLoop() {
	ping := time.NewTicker(vaultAuditPingInterval)
	defer ping.Stop()
	for {
		select {
		case <-c.done:
			return
		case msg := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(vaultAuditWriteTimeout))
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				c.close()
				return
			}
		case <-ping.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(vaultAuditWriteTimeout))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				c.close()
				return
			}
		}
	}
}

type vaultAuditStreamHub struct {
	mu      sync.Mutex
	clients map[*vaultAuditClient]struct{}
}

var vaultAuditHub = &vaultAuditStreamHub{clients: make(map[*vaultAuditClient]struct{})}

func (h *vaultAuditStreamHub) add(c *vaultAuditClient) {
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()
}

func (h *vaultAuditStreamHub) remove(c *vaultAuditClient) {
	h.mu.Lock()
	delete(h.clients, c)
	h.mu.Unlock()
}

// broadcast 尽力而为地推给所有订阅者；队列满说明该客户端已经落后，直接丢这一帧。
func (h *vaultAuditStreamHub) broadcast(entry VaultAccessLog) {
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		select {
		case c.send <- data:
		default:
		}
	}
}

// vaultAuditWSHandler GET /ws/vault-audit：把新产生的审计记录实时推给面板。
func vaultAuditWSHandler(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		// Upgrade 失败已由上层写出 HTTP 错误，这里不再重复响应
		log.Printf("VAULT audit ws upgrade failed: %v", err)
		return
	}
	c := &vaultAuditClient{
		conn: conn,
		send: make(chan []byte, vaultAuditStreamBuffer),
		done: make(chan struct{}),
	}
	vaultAuditHub.add(c)
	go c.writeLoop()
	defer func() {
		vaultAuditHub.remove(c)
		c.close()
	}()

	// 只读循环：靠对端关闭/出错退出；Pong 由 gorilla 默认处理器消费。
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
	}
}
