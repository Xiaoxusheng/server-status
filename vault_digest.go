package main

// ==================== 共享记忆静态体检引擎 & 每日 Agent 变更 Diff 日报 ====================
//
// 1. 静态记忆体检（RunMemoryAudit）：零 LLM 成本，实时扫描全库：
//    - 异常控制字符 / 转义污染（0x00~0x1f 非空白字符）
//    - 疑似私钥或明文凭证漏网（绝不回显匹配明文）
//    - 未解决存疑吹哨标记（flag_memory）
//    - 重复标题 / 空正文 / 缺摘要
//    - Append 堆叠膨胀（正文过大或重复日期追加段过多）
//    - 非锁定普通记忆超期未核验
//
// 2. 每日 Agent 写入 Diff 日报（BuildAgentMemoryDigest & vaultDigestScheduler）：
//    - 聚合统计窗口内 Agent 新增/修改的共享记忆，计算行级 Diff 摘要（+N / -M 行 + 精简变更片段）；
//    - 附带未解决存疑吹哨标记与高危体检异常；
//    - 复用 alert_email.go 极简系统邮件风格；无变更且无异常时默认静默，周日附带周度体检与 AI 质检口令。

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// vaultAuditPortScanner 宿主机监听端口扫描钩子（默认调用 scanListeningPorts，单测可替换以确定性验证配置漂移）
var vaultAuditPortScanner = scanListeningPorts

var vaultPortNumberRe = regexp.MustCompile(`\d{2,5}`)

func vaultIsLocalServerHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "" || h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// vaultServerIsLocal 判断服务器档案是否对应当前宿主机（支持 localhost、本机域名/主机名或带 home/local/vault 角色标签）
func vaultServerIsLocal(sv *VaultServer) bool {
	if sv == nil {
		return false
	}
	if vaultIsLocalServerHost(sv.Host) {
		return true
	}
	h := strings.ToLower(strings.TrimSpace(sv.Host))
	if domain := strings.ToLower(strings.TrimSpace(os.Getenv("SERVER_STATUS_DOMAIN"))); domain != "" && h == domain {
		return true
	}
	if hn, err := os.Hostname(); err == nil && strings.TrimSpace(hn) != "" && strings.EqualFold(h, strings.TrimSpace(hn)) {
		return true
	}
	if vaultHasTag(sv.RoleTags, "home") || vaultHasTag(sv.RoleTags, "local") || vaultHasTag(sv.RoleTags, "vault") {
		return true
	}
	return false
}

func vaultParseServicePorts(spec string) []int {
	matches := vaultPortNumberRe.FindAllString(spec, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(matches))
	out := make([]int, 0, len(matches))
	for _, s := range matches {
		p, err := strconv.Atoi(s)
		if err != nil || p < 1 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

const (
	vaultMetaDigestEnabled  = "daily_digest_enabled"
	vaultMetaDigestHour     = "daily_digest_hour"
	vaultMetaDigestLastDate = "daily_digest_last_sent_date"
	vaultMetaDigestLastAt   = "daily_digest_last_sent_at"
	vaultMetaDigestLastMsg  = "daily_digest_last_status"

	vaultDigestDefaultHour    = 9
	vaultDigestMaxDiffLines   = 24
	vaultDigestCheckInterval  = 10 * time.Minute
	vaultAuditBloatBytes      = 12 * 1024
	vaultAuditDateHeaderLimit = 4
)

var (
	vaultAuditSecretPatterns = []struct {
		label string
		re    *regexp.Regexp
	}{
		{"PEM 私钥", vaultPrivateKeyRe},
		{"OpenAI / 通用 API Key", regexp.MustCompile(`\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b`)},
		{"GitHub Token", regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b`)},
		{"AWS Access Key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
		{"Vault Agent Token", regexp.MustCompile(`\bsvt_[A-Za-z0-9_-]{20,}\b`)},
	}
	vaultAuditDateHeadingRe = regexp.MustCompile(`(?m)^#{2,3}\s+20\d{2}-\d{2}-\d{2}\b`)
)

// ==================== 静态记忆质检模型与实现 ====================

// VaultMemoryAuditFinding 单条记忆静态体检发现
type VaultMemoryAuditFinding struct {
	Severity   string `json:"severity"` // high / medium / low
	Check      string `json:"check"`
	MemoryID   string `json:"memory_id"`
	Slug       string `json:"slug"`
	Title      string `json:"title"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion"`
}

// VaultMemoryAuditReport 共享记忆库静态体检报告
type VaultMemoryAuditReport struct {
	GeneratedAt       string                    `json:"generated_at"`
	StaleDays         int                       `json:"stale_days"`
	TotalMemories     int                       `json:"total_memories"`
	LockedCount       int                       `json:"locked_count"`
	FlaggedCount      int                       `json:"flagged_count"`
	AgentUpdatedCount int                       `json:"agent_updated_count"`
	HighCount         int                       `json:"high_count"`
	MediumCount       int                       `json:"medium_count"`
	LowCount          int                       `json:"low_count"`
	Findings          []VaultMemoryAuditFinding `json:"findings"`
	AuditPromptHint   string                    `json:"audit_prompt_hint"`
}

func vaultAuditSeverityOrder(sev string) int {
	switch sev {
	case "high":
		return 0
	case "medium":
		return 1
	default:
		return 2
	}
}

// RunMemoryAudit 对全库共享记忆执行确定性静态质检（零外部调用、不泄露明文）
func (s *VaultStore) RunMemoryAudit(staleDays int) (*VaultMemoryAuditReport, error) {
	if staleDays <= 0 {
		staleDays = 60
	}
	if staleDays < 7 {
		staleDays = 7
	}
	if staleDays > 365 {
		staleDays = 365
	}

	memories, err := s.ListMemories("", "", "", 0)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	staleCutoff := now.Add(-time.Duration(staleDays) * 24 * time.Hour)

	report := &VaultMemoryAuditReport{
		GeneratedAt:     now.Format(time.RFC3339),
		StaleDays:       staleDays,
		TotalMemories:   len(memories),
		Findings:        make([]VaultMemoryAuditFinding, 0, 16),
		AuditPromptHint: `请调用 home-vault 的 get_prompt(name="memory-quality-audit") 执行共享记忆库全量质检与实机交叉对账，并输出修订提案。`,
	}

	addFinding := func(f VaultMemoryAuditFinding) {
		report.Findings = append(report.Findings, f)
		switch f.Severity {
		case "high":
			report.HighCount++
		case "medium":
			report.MediumCount++
		default:
			report.LowCount++
		}
	}

	titleGroups := make(map[string][]VaultMemory, len(memories))

	// 冷记忆体检依赖热度观察期：vault_heat_since 起算满 90 天才产出，避免上线初期全量误报
	heatSinceRaw, _ := s.GetMeta(vaultMetaHeatSince)
	heatReady := false
	if ht, herr := time.Parse(time.RFC3339, strings.TrimSpace(heatSinceRaw)); herr == nil {
		heatReady = now.Sub(ht) >= vaultHeatObserveDays*24*time.Hour
	}

	brokenLinksByID, linkedIDs, _ := s.GetMemoryAuditLinkStats()

	for _, m := range memories {
		if m.Locked {
			report.LockedCount++
		}
		if m.OpenFlagsCount > 0 {
			report.FlaggedCount++
		}
		if m.UpdatedByType == "agent_token" {
			report.AgentUpdatedCount++
		}
		isInactive := m.Status == "archived" || m.Status == "superseded"

		if !isInactive {
			normTitle := strings.ToLower(strings.TrimSpace(m.Title))
			if normTitle != "" {
				titleGroups[normTitle] = append(titleGroups[normTitle], m)
			}
		}

		// 1. 异常控制字符 / 转义污染
		if bad := vaultFindControlChars(m.Title + "\n" + m.Summary + "\n" + m.Content); len(bad) > 0 {
			codes := make([]string, 0, len(bad))
			for _, b := range bad {
				codes = append(codes, fmt.Sprintf("0x%02x", b))
			}
			addFinding(VaultMemoryAuditFinding{
				Severity:   "high",
				Check:      "dirty_control_chars",
				MemoryID:   m.ID,
				Slug:       m.Slug,
				Title:      m.Title,
				Message:    fmt.Sprintf("正文或元数据存在异常控制字符 (%s)，疑似脚本/JSON 反斜杠转义损坏", strings.Join(codes, ", ")),
				Suggestion: "核对原词并清理异常控制字符后保存（系统将自动留存历史快照）",
			})
		}

		// 2. 疑似明文凭证 / 私钥漏网（仅报类别名，绝不回显匹配值；命中多种特征时全部上报，不 break）
		for _, pat := range vaultAuditSecretPatterns {
			if pat.re.MatchString(m.Content) || pat.re.MatchString(m.Summary) {
				addFinding(VaultMemoryAuditFinding{
					Severity:   "high",
					Check:      "possible_secret",
					MemoryID:   m.ID,
					Slug:       m.Slug,
					Title:      m.Title,
					Message:    fmt.Sprintf("疑似包含明文凭证特征（%s），不应存放在普通明文共享记忆中", pat.label),
					Suggestion: "请立即核实并将真实凭证迁移到「加密密钥」Tab，共享记忆仅保留密钥名引用",
				})
			}
		}

		// 3. 存在未处理的存疑吹哨标记
		if m.OpenFlagsCount > 0 {
			reasonPreview := ""
			if flags, ferr := s.listMemoryFlagsByID(m.ID, "open", 1); ferr == nil && len(flags) > 0 {
				reasonPreview = "：" + flags[0].Reason
			}
			addFinding(VaultMemoryAuditFinding{
				Severity:   "high",
				Check:      "open_flags",
				MemoryID:   m.ID,
				Slug:       m.Slug,
				Title:      m.Title,
				Message:    fmt.Sprintf("存在 %d 条未解决的存疑吹哨标记%s", m.OpenFlagsCount, reasonPreview),
				Suggestion: "对照代码或实机状态核实后，在详情抽屉编辑修正并关闭存疑标记",
			})
		}

		// 4. 空正文（已归档/已替代条目跳过后续低优体检，避免噪音）
		if isInactive {
			continue
		}
		if strings.TrimSpace(m.Content) == "" {
			addFinding(VaultMemoryAuditFinding{
				Severity:   "medium",
				Check:      "empty_content",
				MemoryID:   m.ID,
				Slug:       m.Slug,
				Title:      m.Title,
				Message:    "正文内容为空，无法为 Agent 提供有效上下文",
				Suggestion: "补充完整内容或删除无效空条目",
			})
		}

		// 5. Append 堆叠膨胀检测
		dateHeaders := len(vaultAuditDateHeadingRe.FindAllStringIndex(m.Content, -1))
		if len(m.Content) >= vaultAuditBloatBytes || dateHeaders >= vaultAuditDateHeaderLimit {
			addFinding(VaultMemoryAuditFinding{
				Severity:   "medium",
				Check:      "append_bloat",
				MemoryID:   m.ID,
				Slug:       m.Slug,
				Title:      m.Title,
				Message:    fmt.Sprintf("条目体积较大（%.1f KB）或包含 %d 段日期追加记录，存在新旧结论并存冲突风险", float64(len(m.Content))/1024.0, dateHeaders),
				Suggestion: "合并整理为精炼的最新状态，移除已被推翻的旧段落",
			})
		}

		// 6. 缺失一句话摘要
		if strings.TrimSpace(m.Summary) == "" {
			addFinding(VaultMemoryAuditFinding{
				Severity:   "low",
				Check:      "missing_summary",
				MemoryID:   m.ID,
				Slug:       m.Slug,
				Title:      m.Title,
				Message:    "缺少一句话摘要（summary），会降低 list_memories 和 vault_search 命中精度",
				Suggestion: "补充 1 句核心定位摘要",
			})
		}

		// 7a. 显式设置保质期（ttl_days）的记忆到期提醒（优先级高于通用 stale_unverified）
		if m.TTLDays > 0 {
			refStr := strings.TrimSpace(m.VerifiedAt)
			if refStr == "" {
				refStr = m.UpdatedAt
			}
			if ts, terr := time.Parse(time.RFC3339, refStr); terr == nil {
				days := int(now.Sub(ts).Hours() / 24)
				if days >= m.TTLDays {
					addFinding(VaultMemoryAuditFinding{
						Severity:   "medium",
						Check:      "ttl_expired",
						MemoryID:   m.ID,
						Slug:       m.Slug,
						Title:      m.Title,
						Message:    fmt.Sprintf("记忆已超过设定保质期 %d 天（距上次核验 %d 天，核验日期 %s）", m.TTLDays, days, ts.Format("2006-01-02")),
						Suggestion: "核实内容与现网一致后调用 upsert_memory(verified=true) 刷新核验时间，或更新过时配置",
					})
				}
			}
		}

		// 7. 非核心条目长期未核验
		if !m.Locked && !m.Pinned {
			if ts, terr := time.Parse(time.RFC3339, m.UpdatedAt); terr == nil && ts.Before(staleCutoff) {
				days := int(now.Sub(ts).Hours() / 24)
				addFinding(VaultMemoryAuditFinding{
					Severity:   "low",
					Check:      "stale_unverified",
					MemoryID:   m.ID,
					Slug:       m.Slug,
					Title:      m.Title,
					Message:    fmt.Sprintf("已超过 %d 天未更新或核验（上次更新 %s），内容可能已过时", days, m.UpdatedAt[:10]),
					Suggestion: "结合实机/仓库现状确认是否仍然有效；若为已完成一次性上下文可考虑归档删除",
				})
			}
		}
		// 8. 冷记忆：创建满 90 天且长期无 Agent 读取（观察期未满不产出；锁定/置顶条目跳过）
		if heatReady && !m.Locked && !m.Pinned {
			createdDays := vaultAgeDaysRFC3339(m.CreatedAt)
			cold := false
			if createdDays >= vaultHeatObserveDays {
				if lr := strings.TrimSpace(m.LastReadAt); lr == "" {
					cold = m.ReadCount == 0
				} else if lt, lerr := time.Parse(time.RFC3339, lr); lerr == nil {
					cold = now.Sub(lt) >= vaultHeatObserveDays*24*time.Hour
				}
			}
			if cold {
				lastReadPart := "，从未被读取"
				if lr := strings.TrimSpace(m.LastReadAt); lr != "" && len(lr) >= 10 {
					lastReadPart = fmt.Sprintf("，最近读取 %s", lr[:10])
				}
				addFinding(VaultMemoryAuditFinding{
					Severity:   "low",
					Check:      "cold_memory",
					MemoryID:   m.ID,
					Slug:       m.Slug,
					Title:      m.Title,
					Message:    fmt.Sprintf("已创建 %d 天，但近 %d 天无任何 Agent 读取（累计被读 %d 次%s）", createdDays, vaultHeatObserveDays, m.ReadCount, lastReadPart),
					Suggestion: "若仍需保留请更新内容核验时效；确属已完成的一次性上下文建议整理归档或清理",
				})
			}
		}

		// 8b. [[slug]] 死链检测
		if broken := brokenLinksByID[m.ID]; len(broken) > 0 {
			sort.Strings(broken)
			addFinding(VaultMemoryAuditFinding{
				Severity:   "medium",
				Check:      "broken_wikilinks",
				MemoryID:   m.ID,
				Slug:       m.Slug,
				Title:      m.Title,
				Message:    fmt.Sprintf("正文中存在 %d 处指向不存在记忆的 [[slug]] 死链：%s", len(broken), strings.Join(broken, ", ")),
				Suggestion: "修正拼写错误的 [[slug]] 引用，或补建对应记忆条目",
			})
		}

		// 8c. 高频或置顶记忆缺检索别名提醒（有助于提升中英文混合检索命中率）
		if (m.Pinned || m.ReadCount >= 3) && len(m.Aliases) == 0 {
			addFinding(VaultMemoryAuditFinding{
				Severity:   "low",
				Check:      "missing_aliases",
				MemoryID:   m.ID,
				Slug:       m.Slug,
				Title:      m.Title,
				Message:    fmt.Sprintf("核心/高频记忆（被读 %d 次）尚未配置中英文检索别名 aliases，可能降低不同问法下的召回率", m.ReadCount),
				Suggestion: "补充 2~5 个常用中英文简称或别名（也可在洞察面板一键绑定 0 命中词）",
			})
		}

		// 8d. 孤岛记忆提醒（仅当库中已启用 [[slug]] 互链图谱且条目超过 7 天仍无出链无入链时提示）
		if len(linkedIDs) > 0 && !m.Pinned && !linkedIDs[m.ID] && vaultAgeDaysRFC3339(m.CreatedAt) >= 7 {
			addFinding(VaultMemoryAuditFinding{
				Severity:   "low",
				Check:      "orphan_memory",
				MemoryID:   m.ID,
				Slug:       m.Slug,
				Title:      m.Title,
				Message:    "该记忆尚未与任何其他记忆建立 [[slug]] 双向链接，属于孤岛条目",
				Suggestion: "可在相关项目总览或关联记忆中用 [[slug]] 建立互链，提升开工打包与一跳召回",
			})
		}
	}

	// 9. 重复标题检测
	for _, grp := range titleGroups {
		if len(grp) < 2 {
			continue
		}
		slugs := make([]string, 0, len(grp))
		for _, m := range grp {
			slugs = append(slugs, m.Slug)
		}
		sort.Strings(slugs)
		addFinding(VaultMemoryAuditFinding{
			Severity:   "medium",
			Check:      "duplicate_title",
			MemoryID:   grp[0].ID,
			Slug:       grp[0].Slug,
			Title:      grp[0].Title,
			Message:    fmt.Sprintf("存在 %d 条完全相同标题的记忆（%s），容易引起 Agent 检索分歧", len(grp), strings.Join(slugs, ", ")),
			Suggestion: "合并重复条目或明确区分标题与适用范围",
		})
	}

	// 10. 超期未更新的进行中交接棒（默认 14 天无推进即提醒收敛，避免历史接力棒长期堆积干扰新会话）
	if handoffs, herr := s.ListHandoffs("active", "", 100); herr == nil {
		handoffCutoff := now.AddDate(0, 0, -14)
		for _, h := range handoffs {
			if h.Status != "in_progress" && h.Status != "blocked" {
				continue
			}
			if ts, terr := time.Parse(time.RFC3339, h.UpdatedAt); terr == nil && ts.Before(handoffCutoff) {
				days := int(now.Sub(ts).Hours() / 24)
				addFinding(VaultMemoryAuditFinding{
					Severity:   "low",
					Check:      "stale_handoff",
					MemoryID:   h.ID,
					Slug:       h.Project,
					Title:      h.Title,
					Message:    fmt.Sprintf("接力棒（status=%s）已 %d 天未更新（上次更新 %s）", h.Status, days, ts.Format("2006-01-02")),
					Suggestion: "若任务已完成请调用 save_handoff(status=done) 并把长期结论沉淀到共享记忆；若已搁置请标记 archived",
				})
			}
		}
	}

	// 11. 密钥轮换到期提醒（仅对显式配置 rotate_after_days > 0 的密钥生效）
	if secrets, serr := s.ListSecrets("", "", "", "", false); serr == nil {
		for _, sec := range secrets {
			if sec.RotateAfterDays <= 0 {
				continue
			}
			refStr := strings.TrimSpace(sec.UpdatedAt)
			if refStr == "" {
				refStr = sec.CreatedAt
			}
			if ts, terr := time.Parse(time.RFC3339, refStr); terr == nil {
				days := int(now.Sub(ts).Hours() / 24)
				if days >= sec.RotateAfterDays {
					addFinding(VaultMemoryAuditFinding{
						Severity:   "medium",
						Check:      "secret_rotation_due",
						MemoryID:   sec.ID,
						Slug:       sec.Name,
						Title:      sec.Title,
						Message:    fmt.Sprintf("密钥 %s（env=%s）已 %d 天未轮换，达到设定周期 %d 天", sec.Name, sec.Env, days, sec.RotateAfterDays),
						Suggestion: "请轮换凭证并在「加密密钥」中更新密文以重置轮换计时",
					})
				}
			}
		}
	}

	// 12. 本地服务器配置漂移检测：对照 servers 档案登记的本机服务端口与宿主机实际监听端口
	if driftRep, derr := s.ScanLocalPortDrift(false); derr == nil && driftRep != nil {
		for _, item := range driftRep.Drifts {
			addFinding(VaultMemoryAuditFinding{
				Severity:   "medium",
				Check:      "config_drift",
				MemoryID:   item.ServerID,
				Slug:       item.ServerAlias,
				Title:      item.ServerName,
				Message:    item.Message,
				Suggestion: "确认服务是否异常退出，或更新服务器资产档案与关联记忆中已迁移/下线的端口记录",
			})
		}
	}

	sort.Slice(report.Findings, func(i, j int) bool {
		oi, oj := vaultAuditSeverityOrder(report.Findings[i].Severity), vaultAuditSeverityOrder(report.Findings[j].Severity)
		if oi != oj {
			return oi < oj
		}
		if report.Findings[i].Slug != report.Findings[j].Slug {
			return report.Findings[i].Slug < report.Findings[j].Slug
		}
		return report.Findings[i].Check < report.Findings[j].Check
	})

	return report, nil
}

// ==================== 实机端口漂移扫描与自动吹哨 ====================

// VaultDriftItem 单条服务器端口漂移记录
type VaultDriftItem struct {
	ServerID        string   `json:"server_id"`
	ServerAlias     string   `json:"server_alias"`
	ServerName      string   `json:"server_name"`
	ServiceName     string   `json:"service_name"`
	Port            int      `json:"port"`
	Message         string   `json:"message"`
	MatchedMemories []string `json:"matched_memories,omitempty"`
	FlaggedMemories []string `json:"flagged_memories,omitempty"`
}

// VaultDriftScanReport 实机漂移扫描报告
type VaultDriftScanReport struct {
	ScannedAt        string           `json:"scanned_at"`
	LocalServers     int              `json:"local_servers"`
	ActivePortsCount int              `json:"active_ports_count"`
	Drifts           []VaultDriftItem `json:"drifts"`
	AutoFlaggedCount int              `json:"auto_flagged_count"`
}

// ScanLocalPortDrift 扫描登记的本机服务器服务端口与宿主机实际监听端口的漂移情况；
// 当 autoFlag=true 时，自动给匹配到的活跃记忆挂一条去重的 [auto_drift] 存疑吹哨标记，实现知识库自我保鲜。
func (s *VaultStore) ScanLocalPortDrift(autoFlag bool) (*VaultDriftScanReport, error) {
	rep := &VaultDriftScanReport{
		ScannedAt: vaultNowUTC(),
		Drifts:    []VaultDriftItem{},
	}
	if s == nil || s.db == nil || vaultAuditPortScanner == nil {
		return rep, nil
	}
	servers, err := s.ListServers("", "", "")
	if err != nil || len(servers) == 0 {
		return rep, err
	}
	var localServers []VaultServer
	for i := range servers {
		if vaultServerIsLocal(&servers[i]) && len(servers[i].Services) > 0 {
			localServers = append(localServers, servers[i])
		}
	}
	rep.LocalServers = len(localServers)
	if len(localServers) == 0 {
		return rep, nil
	}
	listening, err := vaultAuditPortScanner()
	if err != nil || len(listening) == 0 {
		return rep, nil
	}
	activePorts := make(map[int]bool, len(listening))
	for _, p := range listening {
		activePorts[int(p.Port)] = true
	}
	rep.ActivePortsCount = len(activePorts)

	var activeMems []VaultMemory
	if autoFlag {
		activeMems, _ = s.ListMemoriesByOptions(VaultMemoryListOpts{Status: "active"})
	}

	for _, sv := range localServers {
		for _, svc := range sv.Services {
			for _, port := range vaultParseServicePorts(svc.Port) {
				if activePorts[port] {
					continue
				}
				msg := fmt.Sprintf("服务器档案 %s 登记的本机服务 %s（端口 %d）当前未在宿主机监听", sv.Alias, svc.Name, port)
				item := VaultDriftItem{
					ServerID:    sv.ID,
					ServerAlias: sv.Alias,
					ServerName:  sv.Name,
					ServiceName: svc.Name,
					Port:        port,
					Message:     msg,
				}
				if autoFlag && len(activeMems) > 0 {
					portStr := strconv.Itoa(port)
					svcLower := strings.ToLower(strings.TrimSpace(svc.Name))
					aliasLower := strings.ToLower(strings.TrimSpace(sv.Alias))
					for _, m := range activeMems {
						hay := strings.ToLower(m.Slug + " " + m.Title + " " + m.Summary + " " + m.Content)
						// 必须同时包含端口号且包含服务名或服务器别名，避免泛端口号误伤无关记忆
						if !strings.Contains(hay, portStr) {
							continue
						}
						if (svcLower != "" && strings.Contains(hay, svcLower)) || (aliasLower != "" && strings.Contains(hay, aliasLower)) {
							item.MatchedMemories = append(item.MatchedMemories, m.Slug)
							flagReason := fmt.Sprintf("[auto_drift] 实机未检测到端口 %d（%s / %s）监听", port, sv.Alias, svc.Name)
							evidence := fmt.Sprintf("drift-scanner 于 %s 扫描宿主机监听端口共 %d 个，未发现 %s:%d", rep.ScannedAt, rep.ActivePortsCount, sv.Alias, port)
							fix := fmt.Sprintf("核实 %s 服务是否已停服或更换端口；如已变更请同步更新服务器档案与本记忆，或确认后关闭本存疑标记", svc.Name)
							if _, created, ferr := s.CreateMemoryFlag(m.ID, flagReason, evidence, fix, "system", "drift-scanner"); ferr == nil && created {
								item.FlaggedMemories = append(item.FlaggedMemories, m.Slug)
								rep.AutoFlaggedCount++
							}
						}
					}
				}
				rep.Drifts = append(rep.Drifts, item)
			}
		}
	}
	return rep, nil
}

// ==================== 行级 Diff 计算（纯 Go、有界防大文本 OOM）====================

type vaultDiffLine struct {
	Type string `json:"type"` // add / del / ctx
	Text string `json:"text"`
}

// computeVaultLineDiff 计算 oldText -> newText 的行级增删统计与精简变更片段
func computeVaultLineDiff(oldText, newText string, maxPreview int) (added int, removed int, preview []vaultDiffLine) {
	if maxPreview <= 0 {
		maxPreview = vaultDigestMaxDiffLines
	}
	splitLines := func(s string) []string {
		s = strings.ReplaceAll(s, "\r\n", "\n")
		if s == "" {
			return nil
		}
		return strings.Split(s, "\n")
	}
	a := splitLines(oldText)
	b := splitLines(newText)
	n, m := len(a), len(b)

	// 超大文本回退为集合式逐行对比，避免 DP 内存膨胀
	if n*m > 120000 {
		aSet := make(map[string]int, n)
		for _, ln := range a {
			aSet[ln]++
		}
		bSet := make(map[string]int, m)
		for _, ln := range b {
			bSet[ln]++
		}
		for _, ln := range a {
			if bSet[ln] > 0 {
				bSet[ln]--
			} else {
				removed++
				if len(preview) < maxPreview {
					preview = append(preview, vaultDiffLine{Type: "del", Text: truncateRuneLine(ln, 160)})
				}
			}
		}
		for _, ln := range b {
			if aSet[ln] > 0 {
				aSet[ln]--
			} else {
				added++
				if len(preview) < maxPreview {
					preview = append(preview, vaultDiffLine{Type: "add", Text: truncateRuneLine(ln, 160)})
				}
			}
		}
		return added, removed, preview
	}

	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			removed++
			if len(preview) < maxPreview {
				preview = append(preview, vaultDiffLine{Type: "del", Text: truncateRuneLine(a[i], 160)})
			}
			i++
		} else {
			added++
			if len(preview) < maxPreview {
				preview = append(preview, vaultDiffLine{Type: "add", Text: truncateRuneLine(b[j], 160)})
			}
			j++
		}
	}
	for ; i < n; i++ {
		removed++
		if len(preview) < maxPreview {
			preview = append(preview, vaultDiffLine{Type: "del", Text: truncateRuneLine(a[i], 160)})
		}
	}
	for ; j < m; j++ {
		added++
		if len(preview) < maxPreview {
			preview = append(preview, vaultDiffLine{Type: "add", Text: truncateRuneLine(b[j], 160)})
		}
	}
	return added, removed, preview
}

func truncateRuneLine(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

// ==================== 每日 Agent 写入 Diff 汇总 ====================

// VaultDigestConfig 每日记忆变更日报配置
type VaultDigestConfig struct {
	Enabled      bool   `json:"enabled"`
	Hour         int    `json:"hour"` // 本地小时 0~23，默认 9
	LastSentDate string `json:"last_sent_date,omitempty"`
	LastSentAt   string `json:"last_sent_at,omitempty"`
	LastStatus   string `json:"last_status,omitempty"`
}

// VaultAgentChangeItem 单个记忆在统计周期内被 Agent 写入的 Diff 汇总
type VaultAgentChangeItem struct {
	MemoryID         string          `json:"memory_id"`
	Slug             string          `json:"slug"`
	Title            string          `json:"title"`
	Category         string          `json:"category"`
	Operation        string          `json:"operation"` // create / update
	Locked           bool            `json:"locked"`
	EditCount        int             `json:"edit_count"`
	Actors           []string        `json:"actors"`
	ChangeNotes      []string        `json:"change_notes"`
	LatestRevisionID string          `json:"latest_revision_id,omitempty"`
	LatestVersion    int             `json:"latest_version,omitempty"`
	AddedLines       int             `json:"added_lines"`
	RemovedLines     int             `json:"removed_lines"`
	DiffPreview      []vaultDiffLine `json:"diff_preview"`
	UpdatedAt        string          `json:"updated_at"`
}

// VaultAgentMemoryDigest 周期内 Agent 写入 Diff + 存疑标记 + 高危体检汇总
type VaultAgentMemoryDigest struct {
	GeneratedAt   string                    `json:"generated_at"`
	WindowHours   int                       `json:"window_hours"`
	Since         string                    `json:"since"`
	Changes       []VaultAgentChangeItem    `json:"changes"`
	OpenFlags     []VaultMemoryFlag         `json:"open_flags"`
	NewFlagsCount int                       `json:"new_flags_count"`
	HighFindings  []VaultMemoryAuditFinding `json:"high_findings"`
	TotalMemories int                       `json:"total_memories"`
	LockedCount   int                       `json:"locked_count"`
}

// VaultOpsSummary 近窗口 vault 运营摘要（源自 vault_access_logs 聚合，随日报邮件发送）
type VaultOpsSummary struct {
	Since      string           `json:"since"`
	TotalCalls int              `json:"total_calls"`
	DenyCount  int              `json:"deny_count"`
	TopActions []VaultNameCount `json:"top_actions,omitempty"`
	SecretTops []VaultNameCount `json:"secret_tops,omitempty"`
}

// OpsDigestSummary 聚合 since 起的访问流水：总调用 / 拒绝 / 最活跃动作 / 密钥取用 TOP（各取前 5）
func (s *VaultStore) OpsDigestSummary(since time.Time) (*VaultOpsSummary, error) {
	sinceStr := since.UTC().Format(time.RFC3339)
	ops := &VaultOpsSummary{Since: sinceStr}
	if err := s.db.QueryRow(`
		SELECT COUNT(*), COALESCE(SUM(CASE WHEN decision = 'deny' THEN 1 ELSE 0 END), 0)
		FROM vault_access_logs WHERE created_at >= ?`, sinceStr).Scan(&ops.TotalCalls, &ops.DenyCount); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`
		SELECT action, COUNT(*) FROM vault_access_logs
		WHERE created_at >= ? GROUP BY action ORDER BY COUNT(*) DESC LIMIT 5`, sinceStr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var nc VaultNameCount
		if err := rows.Scan(&nc.Name, &nc.Count); err != nil {
			return nil, err
		}
		ops.TopActions = append(ops.TopActions, nc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	secRows, err := s.db.Query(`
		SELECT target_name, COUNT(*) FROM vault_access_logs
		WHERE created_at >= ? AND action = 'mcp.get_secret' AND decision = 'allow' AND target_name != ''
		GROUP BY target_name ORDER BY COUNT(*) DESC LIMIT 5`, sinceStr)
	if err != nil {
		return nil, err
	}
	defer secRows.Close()
	for secRows.Next() {
		var nc VaultNameCount
		if err := secRows.Scan(&nc.Name, &nc.Count); err != nil {
			return nil, err
		}
		ops.SecretTops = append(ops.SecretTops, nc)
	}
	return ops, secRows.Err()
}

// GetDigestConfig 读取每日日报配置（默认启用、每天 09:00）
func (s *VaultStore) GetDigestConfig() VaultDigestConfig {
	cfg := VaultDigestConfig{
		Enabled: true,
		Hour:    vaultDigestDefaultHour,
	}
	if s == nil {
		return cfg
	}
	if v, err := s.GetMeta(vaultMetaDigestEnabled); err == nil && v != "" {
		cfg.Enabled = v == "1" || strings.EqualFold(v, "true")
	}
	if v, err := s.GetMeta(vaultMetaDigestHour); err == nil && v != "" {
		if h, herr := strconv.Atoi(v); herr == nil && h >= 0 && h <= 23 {
			cfg.Hour = h
		}
	}
	cfg.LastSentDate, _ = s.GetMeta(vaultMetaDigestLastDate)
	cfg.LastSentAt, _ = s.GetMeta(vaultMetaDigestLastAt)
	cfg.LastStatus, _ = s.GetMeta(vaultMetaDigestLastMsg)
	return cfg
}

// SaveDigestConfig 保存每日日报开关与发送小时
func (s *VaultStore) SaveDigestConfig(enabled bool, hour int) (VaultDigestConfig, error) {
	if hour < 0 || hour > 23 {
		return VaultDigestConfig{}, fmt.Errorf("%w: 发送小时需在 0~23 之间", vaultErrInvalidArg)
	}
	enVal := "0"
	if enabled {
		enVal = "1"
	}
	if err := s.SetMeta(vaultMetaDigestEnabled, enVal); err != nil {
		return VaultDigestConfig{}, err
	}
	if err := s.SetMeta(vaultMetaDigestHour, strconv.Itoa(hour)); err != nil {
		return VaultDigestConfig{}, err
	}
	cfgOut := s.GetDigestConfig()
	vaultEventsHub.publishChange("digest", "config", "", "", "", "")
	return cfgOut, nil
}

// BuildAgentMemoryDigest 构造指定时间窗口内 Agent 记忆写入 Diff、未处理存疑及高危静态体检摘要
func (s *VaultStore) BuildAgentMemoryDigest(hours int) (*VaultAgentMemoryDigest, error) {
	if hours <= 0 {
		hours = 24
	}
	if hours > 168 {
		hours = 168
	}
	now := time.Now().UTC()
	since := now.Add(-time.Duration(hours) * time.Hour).Format(time.RFC3339)

	digest := &VaultAgentMemoryDigest{
		GeneratedAt:  now.Format(time.RFC3339),
		WindowHours:  hours,
		Since:        since,
		Changes:      make([]VaultAgentChangeItem, 0, 8),
		OpenFlags:    make([]VaultMemoryFlag, 0, 8),
		HighFindings: make([]VaultMemoryAuditFinding, 0, 8),
	}

	// 1. 查询统计窗口内所有由 Agent 触发的历史修订快照（按 memory_id 聚合计算窗口前后 Diff）
	rows, err := s.db.Query(`
		SELECT r.id, r.memory_id, r.slug, r.version, r.content, r.actor_name, r.change_note, r.created_at
		FROM vault_memory_revisions r
		WHERE r.actor_type = 'agent_token' AND r.created_at >= ?
		ORDER BY r.memory_id ASC, r.version ASC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type revAgg struct {
		memoryID         string
		slug             string
		earliestContent  string
		latestRevisionID string
		latestVersion    int
		latestAt         string
		editCount        int
		actors           map[string]struct{}
		notes            []string
	}
	aggByMem := make(map[string]*revAgg)
	for rows.Next() {
		var id, mid, slug, content, actor, note, createdAt string
		var ver int
		if err := rows.Scan(&id, &mid, &slug, &ver, &content, &actor, &note, &createdAt); err != nil {
			return nil, err
		}
		g, ok := aggByMem[mid]
		if !ok {
			g = &revAgg{
				memoryID:        mid,
				slug:            slug,
				earliestContent: content,
				actors:          make(map[string]struct{}),
			}
			aggByMem[mid] = g
		}
		g.editCount++
		g.latestRevisionID = id
		g.latestVersion = ver
		g.latestAt = createdAt
		if actor != "" {
			g.actors[actor] = struct{}{}
		}
		if strings.TrimSpace(note) != "" && len(g.notes) < 5 {
			g.notes = append(g.notes, strings.TrimSpace(note))
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	coveredMem := make(map[string]bool, len(aggByMem))
	for mid, g := range aggByMem {
		mem, merr := s.GetMemoryBySlugOrID(mid)
		if merr != nil {
			continue
		}
		coveredMem[mem.ID] = true
		actors := make([]string, 0, len(g.actors))
		for a := range g.actors {
			actors = append(actors, a)
		}
		sort.Strings(actors)
		added, removed, preview := computeVaultLineDiff(g.earliestContent, mem.Content, vaultDigestMaxDiffLines)
		digest.Changes = append(digest.Changes, VaultAgentChangeItem{
			MemoryID:         mem.ID,
			Slug:             mem.Slug,
			Title:            mem.Title,
			Category:         mem.Category,
			Operation:        "update",
			Locked:           mem.Locked,
			EditCount:        g.editCount,
			Actors:           actors,
			ChangeNotes:      g.notes,
			LatestRevisionID: g.latestRevisionID,
			LatestVersion:    g.latestVersion,
			AddedLines:       added,
			RemovedLines:     removed,
			DiffPreview:      preview,
			UpdatedAt:        mem.UpdatedAt,
		})
	}

	// 2. 补充窗口内由 Agent 新建（尚未产生 revision）的记忆
	allMemories, err := s.ListMemories("", "", "", 0)
	if err != nil {
		return nil, err
	}
	digest.TotalMemories = len(allMemories)
	for _, m := range allMemories {
		if m.Locked {
			digest.LockedCount++
		}
		if coveredMem[m.ID] {
			continue
		}
		if m.UpdatedByType == "agent_token" && m.CreatedAt >= since {
			added, removed, preview := computeVaultLineDiff("", m.Content, 12)
			actors := []string{}
			if m.UpdatedBy != "" {
				actors = append(actors, m.UpdatedBy)
			}
			digest.Changes = append(digest.Changes, VaultAgentChangeItem{
				MemoryID:     m.ID,
				Slug:         m.Slug,
				Title:        m.Title,
				Category:     m.Category,
				Operation:    "create",
				Locked:       m.Locked,
				EditCount:    1,
				Actors:       actors,
				ChangeNotes:  []string{"agent.create"},
				AddedLines:   added,
				RemovedLines: removed,
				DiffPreview:  preview,
				UpdatedAt:    m.UpdatedAt,
			})
		}
	}

	sort.Slice(digest.Changes, func(i, j int) bool {
		return digest.Changes[i].UpdatedAt > digest.Changes[j].UpdatedAt
	})

	// 3. 查询所有未解决的存疑吹哨标记
	openFlags, err := s.ListMemoryFlags("", "open", 50)
	if err != nil {
		return nil, err
	}
	digest.OpenFlags = openFlags
	for _, f := range openFlags {
		if f.CreatedAt >= since {
			digest.NewFlagsCount++
		}
	}

	// 4. 静态体检高危项（如异常控制字符 / 疑似密钥）
	if auditRep, aerr := s.RunMemoryAudit(60); aerr == nil && auditRep != nil {
		for _, f := range auditRep.Findings {
			if f.Severity == "high" && f.Check != "open_flags" {
				digest.HighFindings = append(digest.HighFindings, f)
			}
		}
	}

	return digest, nil
}

// renderVaultDigestEmail 使用与 alert_email.go 一致的极简系统邮件美学渲染每日 Agent 记忆变更 Diff 汇总
func renderVaultDigestEmail(digest *VaultAgentMemoryDigest, weeklyAudit *VaultMemoryAuditReport, ops *VaultOpsSummary, at time.Time) (string, string) {
	esc := html.EscapeString
	host := emailHostName()

	sev := "info"
	statusWord := "每日变更汇总"
	if len(digest.HighFindings) > 0 || len(digest.OpenFlags) > 0 {
		sev = "warning"
		statusWord = "需关注复核"
	}
	theme := alertEmailTheme(sev, false)

	title := fmt.Sprintf("Agent 记忆变更日报（近 %dh）", digest.WindowHours)
	subject := fmt.Sprintf("[home-vault] Agent 记忆变更日报：%d 处改动 / %d 条存疑", len(digest.Changes), len(digest.OpenFlags))
	if weeklyAudit != nil {
		title = "Agent 记忆变更日报 + 周度记忆体检"
		subject = fmt.Sprintf("[home-vault] 记忆变更与周度体检：%d 处改动 / %d 条存疑 / %d 项体检提示", len(digest.Changes), len(digest.OpenFlags), len(weeklyAudit.Findings))
	}

	summary := fmt.Sprintf("统计周期内共检测到 %d 条记忆被 Agent 新增或修改，当前共有 %d 条未处理存疑标记、%d 项高危静态异常。",
		len(digest.Changes), len(digest.OpenFlags), len(digest.HighFindings))

	var sections strings.Builder

	// 概览键值行
	fmt.Fprintf(&sections, `
      <tr><td style="padding:14px 0 0;">
        <table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" style="border-top:1px solid %s;">
          <tr>
            <td width="96" style="width:96px;padding:7px 12px 0 0;font-family:%s;font-size:13px;line-height:21px;color:%s;">记忆库规模</td>
            <td style="padding:7px 0 0;font-family:%s;font-size:13px;line-height:21px;color:%s;">共 %d 条（已锁定保护 %d 条）</td>
          </tr>
          <tr>
            <td width="96" style="width:96px;padding:7px 12px 0 0;font-family:%s;font-size:13px;line-height:21px;color:%s;">Agent 变更</td>
            <td style="padding:7px 0 0;font-family:%s;font-size:13px;line-height:21px;color:%s;">%d 条记忆发生变更 · %d 条待核存疑（近 %dh 新增 %d 条）</td>
          </tr>
          <tr>
            <td width="96" style="width:96px;padding:7px 12px 0 0;font-family:%s;font-size:13px;line-height:21px;color:%s;">主机 / 时间</td>
            <td style="padding:7px 0 0;font-family:%s;font-size:13px;line-height:21px;color:%s;">%s · %s</td>
          </tr>
        </table>
      </td></tr>`,
		emailRule,
		emailFont, emailMuted, emailFont, emailInk, digest.TotalMemories, digest.LockedCount,
		emailFont, emailMuted, emailFont, emailInk, len(digest.Changes), len(digest.OpenFlags), digest.WindowHours, digest.NewFlagsCount,
		emailFont, emailMuted, emailFont, emailInk, esc(host), at.Format("2006-01-02 15:04:05"),
	)

	// 1. Agent 变更 Diff 区块
	if len(digest.Changes) > 0 {
		fmt.Fprintf(&sections, `<tr><td style="padding:18px 0 6px;border-top:1px solid %s;font-family:%s;font-size:14px;font-weight:600;color:%s;">Agent 写入变更 Diff（%d）</td></tr>`,
			emailRule, emailFont, emailInk, len(digest.Changes))
		for _, ch := range digest.Changes {
			opLabel := "更新"
			if ch.Operation == "create" {
				opLabel = "新建"
			}
			actorText := strings.Join(ch.Actors, ", ")
			if actorText == "" {
				actorText = "agent"
			}
			noteText := strings.Join(ch.ChangeNotes, "；")
			fmt.Fprintf(&sections, `<tr><td style="padding:8px 0 4px;font-family:%s;font-size:13px;line-height:20px;color:%s;">
        <strong>%s</strong> <span style="font-family:monospace;font-size:12px;color:%s;">[%s]</span> · %s %d 次 · 来源：%s · <span style="color:#1f7a55;">+%d</span> / <span style="color:#a92e24;">-%d</span> 行`,
				emailFont, emailInk, esc(ch.Title), emailMuted, esc(ch.Slug), opLabel, ch.EditCount, esc(actorText), ch.AddedLines, ch.RemovedLines)
			if noteText != "" {
				fmt.Fprintf(&sections, `<div style="font-size:12px;color:%s;margin-top:2px;">依据/备注：%s</div>`, emailMuted, esc(noteText))
			}
			if len(ch.DiffPreview) > 0 {
				sections.WriteString(`<div style="margin-top:6px;padding:8px 10px;background:#f8f9fa;border:1px solid #e8eaed;font-family:Consolas,Menlo,monospace;font-size:12px;line-height:18px;">`)
				for _, dl := range ch.DiffPreview {
					bg, fg, sign := "transparent", emailBody, " "
					if dl.Type == "add" {
						bg, fg, sign = "#e6ffec", "#1a6332", "+"
					} else if dl.Type == "del" {
						bg, fg, sign = "#ffebe9", "#9e2320", "-"
					}
					fmt.Fprintf(&sections, `<div style="background:%s;color:%s;white-space:pre-wrap;word-break:break-all;padding:0 4px;">%s %s</div>`, bg, fg, sign, esc(dl.Text))
				}
				sections.WriteString(`</div>`)
			}
			sections.WriteString(`</td></tr>`)
		}
	}

	// 2. 未解决存疑吹哨标记
	if len(digest.OpenFlags) > 0 {
		fmt.Fprintf(&sections, `<tr><td style="padding:18px 0 6px;border-top:1px solid %s;font-family:%s;font-size:14px;font-weight:600;color:%s;">待核实存疑吹哨（%d）</td></tr>`,
			emailRule, emailFont, "#9a6512", len(digest.OpenFlags))
		for _, fl := range digest.OpenFlags {
			fmt.Fprintf(&sections, `<tr><td style="padding:6px 0;font-family:%s;font-size:13px;line-height:20px;color:%s;">
        <span style="font-family:monospace;font-size:12px;color:%s;">[%s]</span> <strong>%s</strong>（吹哨：%s）
        <div style="color:%s;margin-top:2px;">原因：%s</div>`,
				emailFont, emailInk, emailMuted, esc(fl.Slug), esc(fl.MemoryTitle), esc(fl.ReporterName), emailBody, esc(fl.Reason))
			if fl.Evidence != "" {
				fmt.Fprintf(&sections, `<div style="font-size:12px;color:%s;margin-top:2px;">依据：%s</div>`, emailMuted, esc(truncateRuneLine(fl.Evidence, 220)))
			}
			sections.WriteString(`</td></tr>`)
		}
	}

	// 3. 高危静态体检异常或周度体检摘要
	findings := digest.HighFindings
	auditHeading := fmt.Sprintf("静态体检高危项（%d）", len(findings))
	if weeklyAudit != nil {
		findings = weeklyAudit.Findings
		if len(findings) > 15 {
			findings = findings[:15]
		}
		auditHeading = fmt.Sprintf("周度记忆静态体检（高危 %d / 中危 %d / 提示 %d）", weeklyAudit.HighCount, weeklyAudit.MediumCount, weeklyAudit.LowCount)
	}
	if len(findings) > 0 {
		fmt.Fprintf(&sections, `<tr><td style="padding:18px 0 6px;border-top:1px solid %s;font-family:%s;font-size:14px;font-weight:600;color:%s;">%s</td></tr>`,
			emailRule, emailFont, emailInk, esc(auditHeading))
		for _, f := range findings {
			fmt.Fprintf(&sections, `<tr><td style="padding:4px 0;font-family:%s;font-size:12px;line-height:19px;color:%s;">
        <span style="font-family:monospace;color:%s;">[%s/%s]</span> %s — %s
      </td></tr>`, emailFont, emailBody, emailMuted, esc(f.Severity), esc(f.Slug), esc(f.Message), esc(f.Suggestion))
		}
	}

	// AI 深度交叉质检口令
	fmt.Fprintf(&sections, `<tr><td style="padding:16px 0 0;border-top:1px solid %s;font-family:%s;font-size:12px;line-height:20px;color:%s;">
      需要 AI 深度交叉对账本机代码与线上实态？复制给任意 Agent：<br/>
      <span style="font-family:Consolas,Menlo,monospace;color:%s;">请调用 home-vault 的 get_prompt(name="memory-quality-audit") 执行全量记忆质检并输出修订提案</span>
    </td></tr>`, emailRule, emailFont, emailMuted, emailInk)

	// 近 24h 运营摘要：让日报同时呈现知识库的"体温"（调用/拒绝/最活跃动作/密钥取用 TOP）
	if ops != nil && ops.TotalCalls > 0 {
		fmt.Fprintf(&sections, `<tr><td style="padding:16px 0 0;border-top:1px solid %s;font-family:%s;font-size:14px;font-weight:600;color:%s;">近 24h 运营摘要</td></tr>`,
			emailRule, emailFont, emailInk)
		summaryLine := fmt.Sprintf("vault 调用 %d 次（拒绝 %d）", ops.TotalCalls, ops.DenyCount)
		if len(ops.TopActions) > 0 {
			parts := make([]string, 0, len(ops.TopActions))
			for _, nc := range ops.TopActions {
				parts = append(parts, fmt.Sprintf("%s×%d", esc(nc.Name), nc.Count))
			}
			summaryLine += " ｜ 最活跃：" + strings.Join(parts, "、")
		}
		if len(ops.SecretTops) > 0 {
			parts := make([]string, 0, len(ops.SecretTops))
			for _, nc := range ops.SecretTops {
				parts = append(parts, fmt.Sprintf("%s×%d", esc(nc.Name), nc.Count))
			}
			summaryLine += " ｜ 密钥取用：" + strings.Join(parts, "、")
		}
		fmt.Fprintf(&sections, `<tr><td style="padding:4px 0;font-family:%s;font-size:12px;line-height:19px;color:%s;">%s</td></tr>`,
			emailFont, emailBody, summaryLine)
	}

	linkHref := panelBaseURL() + "/vault.html#memories"
	var doc strings.Builder
	fmt.Fprintf(&doc, `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light only">
<title>%s</title>
</head>
<body style="margin:0;padding:0;background:#ffffff;-webkit-text-size-adjust:100%%;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;">%s</div>
<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" style="background:#ffffff;">
  <tr><td align="center" style="padding:24px 16px 36px;">
    <table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:600px;max-width:600px;">
      <tr><td style="padding:0;">
        <table role="presentation" cellpadding="0" cellspacing="0" border="0">
          <tr><td height="3" width="40" style="height:3px;width:40px;background:%s;font-size:0;line-height:0;">&nbsp;</td></tr>
        </table>
      </td></tr>
      <tr><td style="padding:16px 0 0;font-family:%s;font-size:12px;line-height:18px;color:%s;">server-status · home-vault</td></tr>
      <tr><td style="padding:6px 0 0;font-family:%s;font-size:18px;line-height:27px;font-weight:600;color:%s;">
        <span style="color:%s;">%s</span> · %s
      </td></tr>
      <tr><td style="padding:8px 0 0;font-family:%s;font-size:14px;line-height:23px;color:%s;">%s</td></tr>
      %s
      <tr><td style="padding:16px 0 0;border-top:1px solid %s;font-family:%s;font-size:13px;line-height:21px;color:%s;">
        面板审阅与一键回滚：<a href="%s" style="color:%s;text-decoration:none;">%s</a>
      </td></tr>
      <tr><td style="padding:14px 0 0;font-family:%s;font-size:12px;line-height:19px;color:%s;">
        本邮件由 server-status Agent 知识密钥库自动发送（无变更且无存疑时自动静默，周日附带全库静态体检），可在 /vault.html 调整发送时间或关闭。
      </td></tr>
    </table>
  </td></tr>
</table>
</body>
</html>`,
		esc(subject), esc(summary),
		theme.Line,
		emailFont, emailMuted,
		emailFont, emailInk, theme.Word, esc(statusWord), esc(title),
		emailFont, emailBody, esc(summary),
		sections.String(),
		emailRule, emailFont, emailBody, esc(linkHref), emailLink, esc(linkHref),
		emailFont, emailMuted,
	)

	return subject, doc.String()
}

// ==================== 后台定时调度与手动触发器 ====================

// VaultDigestSendResult 发送日报的结果摘要
type VaultDigestSendResult struct {
	Sent           bool   `json:"sent"`
	Skipped        bool   `json:"skipped"`
	Message        string `json:"message"`
	ChangesCount   int    `json:"changes_count"`
	OpenFlagsCount int    `json:"open_flags_count"`
	HighCount      int    `json:"high_findings_count"`
	SentAt         string `json:"sent_at,omitempty"`
}

type vaultDigestScheduler struct {
	mu           sync.Mutex
	sendMu       sync.Mutex // 串行化实际发送：手动触发与定时 tick 并发时不得重复发信
	cancel       context.CancelFunc
	done         chan struct{} // 循环退出信号：Stop 时等待在途检查结束，避免与 vaultStore.Close 竞态
	mailResolver func() *alertEmailConfig
	sender       func(mail *alertEmailConfig, subject, htmlBody string) error
	nowFunc      func() time.Time
}

var vaultDigestRunner = newVaultDigestScheduler()

func newVaultDigestScheduler() *vaultDigestScheduler {
	return &vaultDigestScheduler{
		mailResolver: resolveVaultAlertEmail,
		sender:       sendAlertEmail,
		nowFunc:      time.Now,
	}
}

// StartVaultDigestLoop 启动每日记忆变更 Diff 日报后台协程（带 context 生命周期，支持优雅退出）
func StartVaultDigestLoop(parent context.Context) {
	if parent == nil {
		parent = context.Background()
	}
	vaultDigestRunner.mu.Lock()
	if vaultDigestRunner.cancel != nil {
		vaultDigestRunner.cancel()
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	vaultDigestRunner.cancel = cancel
	vaultDigestRunner.done = done
	vaultDigestRunner.mu.Unlock()

	go func() {
		defer close(done)
		ticker := time.NewTicker(vaultDigestCheckInterval)
		defer ticker.Stop()
		// 启动后延迟 30s 首次检查，避免与启动初期初始化竞争
		timer := time.NewTimer(30 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				vaultDigestRunner.CheckAndSendScheduled(vaultStore)
			case <-ticker.C:
				vaultDigestRunner.CheckAndSendScheduled(vaultStore)
			}
		}
	}()
}

// StopVaultDigestLoop 停止每日记忆变更日报后台协程（等待在途检查结束，最多 15 秒兜底）
func StopVaultDigestLoop() {
	vaultDigestRunner.mu.Lock()
	cancel := vaultDigestRunner.cancel
	done := vaultDigestRunner.done
	vaultDigestRunner.cancel = nil
	vaultDigestRunner.done = nil
	vaultDigestRunner.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			log.Printf("VAULT daily digest loop stop timeout")
		}
	}
}

// CheckAndSendScheduled 按本地日期与配置发送小时决定是否触发今日自动日报（重启不重发）
func (d *vaultDigestScheduler) CheckAndSendScheduled(st *VaultStore) *VaultDigestSendResult {
	if d == nil || st == nil {
		return nil
	}
	cfg := st.GetDigestConfig()
	now := d.nowFunc()
	today := now.Format("2006-01-02")
	// 每日定时自动蒸馏钩子：到点后独立按日期幂等触发，不依赖邮件通道是否启用
	if now.Hour() >= cfg.Hour {
		st.RunScheduledDistillationIfDue(today)
	}
	if !cfg.Enabled {
		return nil
	}
	if cfg.LastSentDate == today {
		return nil
	}
	if now.Hour() < cfg.Hour {
		return nil
	}
	if d.mailResolver == nil || d.mailResolver() == nil {
		return nil
	}

	isSunday := now.Weekday() == time.Sunday
	res, err := d.sendInternal(st, 24, false, isSunday, today, true)
	if err != nil {
		log.Printf("VAULT daily digest email failed: %v", err)
		return nil
	}
	return res
}

// SendNow 管理员手动触发发送变更日报邮件（force=true 时即使无变更也强制发送测试邮件）
func (d *vaultDigestScheduler) SendNow(st *VaultStore, hours int, force bool) (*VaultDigestSendResult, error) {
	if st == nil {
		return nil, errors.New("知识密钥库未初始化")
	}
	if d.mailResolver == nil || d.mailResolver() == nil {
		return nil, errors.New("未配置可用 SMTP 邮件通道，请先在「告警中心 → 邮件设置」完成配置")
	}
	now := d.nowFunc()
	// isScheduled=false：手动触发不写 LastSentDate——手动测试邮件不应抑制当天的定时日报
	return d.sendInternal(st, hours, force, now.Weekday() == time.Sunday, now.Format("2006-01-02"), false)
}

func (d *vaultDigestScheduler) sendInternal(st *VaultStore, hours int, force, includeWeeklyAudit bool, today string, isScheduled bool) (*VaultDigestSendResult, error) {
	d.sendMu.Lock()
	defer d.sendMu.Unlock()
	if isScheduled {
		// 定时日报前自动执行一次实机端口漂移巡检，将新发现的漂移自动吹哨并纳入今日日报
		if _, derr := st.ScanLocalPortDrift(true); derr != nil {
			log.Printf("VAULT 定时实机漂移巡检失败: %v", derr)
		}
	}
	digest, err := st.BuildAgentMemoryDigest(hours)
	if err != nil {
		return nil, err
	}
	var weekly *VaultMemoryAuditReport
	if includeWeeklyAudit {
		weekly, _ = st.RunMemoryAudit(60)
	}
	now := d.nowFunc()
	ops, oerr := st.OpsDigestSummary(now.Add(-24 * time.Hour))
	if oerr != nil {
		ops = nil // 运营摘要聚合失败不阻断日报主流程
	}

	hasContent := len(digest.Changes) > 0 || len(digest.OpenFlags) > 0 || len(digest.HighFindings) > 0 ||
		(weekly != nil && len(weekly.Findings) > 0) ||
		(ops != nil && ops.TotalCalls > 0)
	if !force && !hasContent {
		if isScheduled {
			_ = st.SetMeta(vaultMetaDigestLastDate, today)
		}
		_ = st.SetMeta(vaultMetaDigestLastMsg, "无 Agent 变更与异常，已静默跳过")
		return &VaultDigestSendResult{
			Sent:           false,
			Skipped:        true,
			Message:        fmt.Sprintf("近 %d 小时内无 Agent 写入变更、无未处理存疑、无高危异常且无 vault 活动记录，已静默跳过（勾选强制发送可仍发测试邮件）", digest.WindowHours),
			ChangesCount:   0,
			OpenFlagsCount: 0,
			HighCount:      0,
		}, nil
	}

	mail := d.mailResolver()
	if mail == nil {
		return nil, errors.New("未配置可用 SMTP 邮件通道")
	}
	subject, htmlBody := renderVaultDigestEmail(digest, weekly, ops, now)
	if err := d.sender(mail, subject, htmlBody); err != nil {
		return nil, fmt.Errorf("发送日报邮件失败: %w", err)
	}

	sentAt := now.UTC().Format(time.RFC3339)
	statusText := fmt.Sprintf("已发送：%d 处改动 / %d 条存疑 / %d 项高危", len(digest.Changes), len(digest.OpenFlags), len(digest.HighFindings))
	if isScheduled {
		// 只有定时路径才推进"当日已发"标记，手动测试邮件不得抑制当天定时日报
		_ = st.SetMeta(vaultMetaDigestLastDate, today)
	}
	_ = st.SetMeta(vaultMetaDigestLastAt, sentAt)
	_ = st.SetMeta(vaultMetaDigestLastMsg, statusText)

	return &VaultDigestSendResult{
		Sent:           true,
		Skipped:        false,
		Message:        "每日 Agent 记忆变更日报已发送至 " + strings.Join(mail.To, ", "),
		ChangesCount:   len(digest.Changes),
		OpenFlagsCount: len(digest.OpenFlags),
		HighCount:      len(digest.HighFindings),
		SentAt:         sentAt,
	}, nil
}
