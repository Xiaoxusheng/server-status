package main

// ==================== MCP 异常访问安全邮件告警 ====================
//
// 复用 server-status 现有的告警中心 / 容器守护 SMTP 配置与 alert_email.go 排版，
// 当 /mcp 出现以下异常行为时，按 (事件类型 + 关键主体) 冷却窗口去重后异步发送安全提醒：
//   1. 未知/异常 IP 连续认证失败触发 429 爆破锁定（mcp.auth_lockout）
//   2. 已认证 Agent 越权尝试读取未授权环境/标签或关闭态密钥被拦截（mcp.secret_denied）
//   3. 收到非白名单 Origin 的跨站 / DNS Rebinding 探测（mcp.origin_block）
//
// 安全原则：绝不将任何 Bearer Token、密钥明文写入邮件正文或日志；邮件通道有并发上限与冷却窗口，避免告警轰炸或阻塞 /mcp。

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

const (
	vaultAlertDefaultCooldown = 15 * time.Minute
	vaultAlertMapLimit        = 1024
	vaultAlertMaxConcurrent   = 4
	vaultAlertMaxPerHour      = 20
)

type vaultSecurityNotifier struct {
	mu           sync.Mutex
	cooldown     time.Duration
	lastSent     map[string]time.Time
	sentHourly   []time.Time
	sem          chan struct{}
	mailResolver func() *alertEmailConfig
	sender       func(mail *alertEmailConfig, subject, htmlBody string) error
	nowFunc      func() time.Time
}

var vaultSecNotifier = newVaultSecurityNotifier()

func newVaultSecurityNotifier() *vaultSecurityNotifier {
	return &vaultSecurityNotifier{
		cooldown:     vaultAlertDefaultCooldown,
		lastSent:     make(map[string]time.Time),
		sem:          make(chan struct{}, vaultAlertMaxConcurrent),
		mailResolver: resolveVaultAlertEmail,
		sender:       sendAlertEmail,
		nowFunc:      time.Now,
	}
}

// resolveVaultAlertEmail 依次从告警中心配置、容器守护配置中解析可用的 SMTP 邮件通道
func resolveVaultAlertEmail() *alertEmailConfig {
	if opsStore != nil {
		cfg := opsStore.GetAlertsConfig()
		if cfg.Email != nil && strings.TrimSpace(cfg.Email.Host) != "" && len(cfg.Email.To) > 0 {
			return cfg.Email
		}
	}
	if g := loadDockerGuardConfig(); g.AlertEmail != nil && strings.TrimSpace(g.AlertEmail.Host) != "" && len(g.AlertEmail.To) > 0 {
		return g.AlertEmail
	}
	return nil
}

// vaultSecurityAlertEmailConfigured 检查当前服务端是否已配好可用的安全邮件告警通道
func vaultSecurityAlertEmailConfigured() bool {
	return resolveVaultAlertEmail() != nil
}

// renderVaultSecurityEmail 使用与全站告警中心一致的 alert_email.go 样式渲染安全通知邮件
func renderVaultSecurityEmail(eventType, severity, actor, clientIP, target, reason, detail string, at time.Time) (string, string) {
	host := emailHostName()
	if actor == "" {
		actor = "unknown"
	}
	if clientIP == "" {
		clientIP = "-"
	}
	if target == "" {
		target = "/mcp"
	}

	var statusWord, title, summary, subject string
	switch eventType {
	case "mcp.auth_lockout":
		statusWord = "安全告警"
		title = "MCP 防爆破锁定触发"
		subject = fmt.Sprintf("[安全告警] MCP 来源 IP %s 触发防爆破锁定", clientIP)
		summary = "检测到该来源 IP 在短时间内连续多次 /mcp 认证失败，已触发 429 临时锁定（5 分钟）。请核查是否为异常探测或失效客户端令牌。"
	case "mcp.origin_block":
		statusWord = "安全提醒"
		title = "MCP 非法 Origin 被拦截"
		subject = fmt.Sprintf("[安全提醒] MCP 拦截非白名单 Origin 请求（%s）", clientIP)
		summary = "收到携带非白名单 Origin 头的 /mcp 请求，已被服务端拒绝，疑似跨站请求或 DNS Rebinding 探测。"
	case "mcp.secret_denied":
		statusWord = "安全拦截"
		if severity == "critical" {
			statusWord = "高危拦截"
		}
		title = fmt.Sprintf("Agent 越权读取密钥：%s", target)
		subject = fmt.Sprintf("[%s] Agent %s 越权尝试读取密钥 %s", statusWord, actor, target)
		summary = "Agent 令牌尝试读取受限或未开放的加密密钥，已被四重权限闸门拦截，未返回任何明文。"
	default:
		statusWord = "安全提醒"
		title = "MCP 异常访问拦截"
		subject = fmt.Sprintf("[安全提醒] MCP 异常访问（%s）", eventType)
		summary = "Agent 知识密钥库拦截到一条异常访问请求，请登录面板核查审计流水。"
	}

	rows := [][2]string{
		{"事件类型", eventType},
		{"调用方", actor},
		{"来源 IP", clientIP},
		{"访问目标", target},
		{"拦截原因", vaultDenyReasonCN(reason)},
	}
	if strings.TrimSpace(detail) != "" {
		rows = append(rows, [2]string{"补充说明", detail})
	}
	rows = append(rows,
		[2]string{"主机", host},
		[2]string{"时间", at.Format("2006-01-02 15:04:05")},
	)

	htmlBody := renderEmailDocument(emailDoc{
		DocTitle: subject,
		Host:     host,
		Status:   statusWord,
		Theme:    alertEmailTheme(severity, false),
		Title:    title,
		Summary:  summary,
		Rows:     rows,
		LinkHref: panelBaseURL() + "/vault.html#tokens",
		Footer:   "本邮件由 server-status Agent 知识密钥库安全守护自动发送（同类事件默认 15 分钟冷却防轰炸），请勿回复。",
	})
	return subject, htmlBody
}

func vaultDenyReasonCN(reason string) string {
	switch reason {
	case "agent_readable_disabled":
		return "密钥未开启「Agent 可读」开关 (agent_readable_disabled)"
	case "env_not_allowed":
		return "密钥环境不在当前令牌白名单内 (env_not_allowed)"
	case "tag_not_allowed":
		return "密钥标签不在当前令牌白名单内 (tag_not_allowed)"
	case "missing_scope_secret_read":
		return "令牌缺少 secret:read 权限 (missing_scope_secret_read)"
	case "origin_not_allowed":
		return "Origin 不在跨域白名单内 (origin_not_allowed)"
	case "token_not_found":
		return "无效令牌（未命中哈希）"
	case "token_revoked":
		return "已吊销令牌尝试重连"
	case "token_expired":
		return "已过期令牌尝试重连"
	case "token_disabled":
		return "已停用令牌尝试重连"
	case "invalid_token_format":
		return "令牌格式非法"
	default:
		if strings.TrimSpace(reason) == "" {
			return "-"
		}
		return reason
	}
}

func (n *vaultSecurityNotifier) allowAndMark(dedupeKey string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.lastSent) >= vaultAlertMapLimit {
		for k, ts := range n.lastSent {
			if now.Sub(ts) >= n.cooldown {
				delete(n.lastSent, k)
			}
		}
		if len(n.lastSent) >= vaultAlertMapLimit {
			// 仍满：淘汰最旧的冷却键。绝不清空整表——清空会抹掉全部冷却状态，
			// 被用于"填满槽位→重发历史告警"的邮件轰炸放大
			oldestKey := ""
			var oldestAt time.Time
			for k, ts := range n.lastSent {
				if oldestKey == "" || ts.Before(oldestAt) {
					oldestKey, oldestAt = k, ts
				}
			}
			if oldestKey != "" {
				delete(n.lastSent, oldestKey)
			}
		}
	}
	if prev, ok := n.lastSent[dedupeKey]; ok && now.Sub(prev) < n.cooldown {
		return false
	}
	// 全局每小时发信上限（滚动窗口）：冷却被冲垮后的最后防线
	kept := n.sentHourly[:0]
	for _, t := range n.sentHourly {
		if now.Sub(t) < time.Hour {
			kept = append(kept, t)
		}
	}
	if len(kept) >= vaultAlertMaxPerHour {
		n.sentHourly = kept
		return false
	}
	n.sentHourly = append(kept, now)
	n.lastSent[dedupeKey] = now
	return true
}

// notifyAsync 按冷却窗口去重并异步发送安全邮件（不阻塞调用方）
func (n *vaultSecurityNotifier) notifyAsync(eventType, severity, dedupeKey, actor, clientIP, target, reason, detail string) bool {
	if n == nil || n.mailResolver == nil || n.sender == nil {
		return false
	}
	mail := n.mailResolver()
	if mail == nil || strings.TrimSpace(mail.Host) == "" || len(mail.To) == 0 {
		return false
	}
	// 先抢并发槽位再写冷却标记：槽位满时不污染冷却表（否则本次事件在冷却窗口内永远不会再发）
	select {
	case n.sem <- struct{}{}:
	default:
		// 并发发送队列满时直接放弃，避免阻塞请求或堆积 goroutine
		return false
	}
	now := n.nowFunc()
	key := eventType + "|" + dedupeKey
	if !n.allowAndMark(key, now) {
		<-n.sem
		return false
	}

	subject, htmlBody := renderVaultSecurityEmail(eventType, severity, actor, clientIP, target, reason, detail, now)
	go func() {
		defer func() {
			<-n.sem
			if r := recover(); r != nil {
				log.Printf("VAULT security alert sender panic (event=%s): %v", eventType, r)
			}
		}()
		if err := n.sender(mail, subject, htmlBody); err != nil {
			log.Printf("VAULT security alert email failed (event=%s): %v", eventType, err)
		}
	}()
	return true
}

func notifyVaultSecurityEvent(eventType, severity, dedupeKey, actor, clientIP, target, reason, detail string) {
	vaultSecNotifier.notifyAsync(eventType, severity, dedupeKey, actor, clientIP, target, reason, detail)
}
