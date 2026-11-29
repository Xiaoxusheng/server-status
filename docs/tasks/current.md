# 当前任务：Agent Vault 安全审查修复（v2.15.0 P0 + v2.16.0 P1）

> 状态文件（唯一），按 agent-dev-workflow / long-task-execution 维护；中断后从此恢复，禁止重新设计。

## 背景与决策（2026-11-29，用户已批准）

- WorkBuddy 五条 vault 改进想法中「整库备份」已随 v2.9.1 上线。剩余四条经批准分三次实施：
  - **v2.10.0 密钥使用台账 + 记忆热度（cold_memory 体检）**
  - **v2.11.0 记忆归档（vault_memory_archives + 体检抽屉「归档旧段落」）**
  - **v2.12.0 FTS5 全文检索（trigram + bm25 加权 + snippet 高亮）**
- 用户明确：两条 append_bloat 记忆（project-server-status ≈13KB、server-jp-tokyo-proxy ≈8.1KB）**本轮不压缩**，待 v2.11.0 归档功能上线后在 Web 端手动操作。
- 红线：不动 `~/.agents/mcp.json` / `~/.workbuddy/mcp.json`（09:30 决策）；不实现 verify_status（11:24 暂缓）；提交前脱敏（公开仓库）；审计/记忆/密钥代码不落明文密钥。

## 设计要点（实机勘察结论，勿推翻）

- 记忆热度用 `vault_memories.read_count/last_read_at` 持久化列（vault_access_logs 只有 5000 行滚动，聚合不可靠）；只记 MCP `get_memory` 口径，Web 查看不计。
- 密钥台账用 `vault_secrets.access_count/last_accessed_by` 持久化列（last_accessed_at 已存在）。
- cold_memory 体检带 90 天观察期保护：migrate 时写 `vault_meta` 键 `vault_heat_since`，观察期不足不产出 finding。
- FTS5：external-content 虚表（content='vault_memories', content_rowid='id', tokenize='trigram'）+ 三触发器 + 启动 rebuild；rune<3 查询回退现有包含匹配；FTS 报错兜底回退。
- vault.html 是 Babel 单文件 React 页：**只能用 682-688 行已解构的 antd 组件**（无 Typography），图标走 UIIcon；改后必须跑 tools/babel.min.js 校验。

## Phase 状态

| Phase | 状态 | 提交/Tag |
|---|---|---|
| 1 密钥台账+记忆热度（后端/前端/测试/部署/推送） | done | v2.10.0（261d1c2）已上线并推送 |
| 2 归档后端（表/切分/预览/归档/查询 + MCP include_archive） | done（TestVaultMemoryArchive 通过） | commit 3 |
| 2 前端（体检抽屉归档按钮+归档记录抽屉） | done（Babel 校验通过） | commit 4 |
| 2 部署验证 | done（d357150 上线，归档表落库，MCP include_archive 测试覆盖） | tag v2.11.0 已推送 |
| 3 FTS5 后端（虚表/触发器/加权检索/snippet/混合回退） | done（TestVaultFTSSearch 通过） | commit 5 |
| 3 前端 Ctrl+K 高亮 | done（Babel 校验通过） | commit 6 |
| 3 部署验证 | done（b05e71f 上线；MCP vault_search 实测 snippet【】高亮 + 2 字回退均正常） | tag v2.12.0 |
| 收尾同步（handoff+memory） | done | |

## 二期（2026-11-29 下午批准：④FTS 全库化 ⑤审计归档 ⑥日报运营摘要 ⑦CLI 巡检）

| Phase | 状态 | 提交/Tag |
|---|---|---|
| 4 handoffs/prompts FTS 虚表+触发器+混合检索+Ctrl+K 全类型 snippet | done（TestVaultFTSHandoffsPrompts 通过） | commit 1/2 |
| 4 部署验证 | done（50784cb 上线；MCP 实测 handoff 命中 + prompt template【】高亮） | tag v2.13.0 已推送 |
| 5 审计归档表 + RecordAccessLog 事务化裁剪 + 365 天保留 | done（TestVaultAuditArchive 通过；保留子查询补 rowid DESC 决断同秒并列） | commit 3 |
| 6 OpsDigestSummary + 日报运营摘要 + hasContent 纳入 | done（TestVaultOpsDigestSummary/TestVaultDigestOpsSummaryHasContent 通过） | commit 3 |
| 7 vault-cli secret-unused/memory-cold/audit-archive-stats | done（TestVaultCLIOpsInspect 通过） | commit 3 |
| 二期部署验证 | done（b2e12c3 上线；vault-cli 三命令实跑正常） | tag v2.14.0 已推送 |

## 三期：安全审查修复（2026-11-29 傍晚，用户提交 40 项审查清单，核验 21 CONFIRMED/2 PARTIAL，批准 P0+P1 全量）

| 批次 | 状态 | Tag |
|---|---|---|
| P0-① RBAC 子路径绕过（rbacTemplatePages 名单，子路径/尾斜杠 404） | done（TestStaticPageRBACTemplateSubpathBlocked） | commit 1 |
| P0-② FTS：schema v2（slug 列）+ 触发器 UPDATE OF 限定列 + 多词 AND + tag 下推 json_each + snippet rune 安全化 | done（TestVaultFTSSearch 扩展） | commit 1 |
| P0-③ 限位器 FIFO 淘汰（防槽位填满清空封禁）+ 告警全局 20 封/小时上限 | done | commit 1 |
| P0-④ docker_status 流式 2MB 上限 + 先截尾再脱敏 + PEM/裸令牌/JWT/rediss 正则补全 | done | commit 1 |
| P0-⑤ vaultDecodeJSON 尾随数据校验 + digest send 空 body 显式处理 | done | commit 1 |
| P0-⑥ 日报 sendMu 互斥 + isScheduled 区分 LastSentDate | done | commit 1 |
| P0-⑦ 备份：解压 1GB 上限+原子替换、加密失败清明文、remote_dir 防穿越、失败不标当日、下载 no-store | done | commit 1 |
| P0-⑧ flag_memory Token 级 5 条/分钟频控 + get_memory 不可信输入告示 | done | commit 1 |
| P0-⑨ Oracle 收敛：认证统一 unauthorized、get_secret deny 统一消息（细节只进审计） | done（测试断言同步更新） | commit 1 |
| P0-⑩ save_handoff 署名强制 tok.Name + 私钥扫描扩全字段 | done | commit 1 |
| P0-⑪ vaultMCPPublicURL 去 X-Forwarded-Proto 降级 | done | commit 1 |
| P0-⑫ CLI：脱敏 8KB 滑窗、gitignore 向上查、dotenv $/反引号转义+键名清洗、CreateTemp、http 仅回环、禁重定向、POST 不按状态码切端点 | done（TestVaultFailoverClientSwitchAndProbeBack 改网络错误语义） | commit 1 |
| P0-⑬ 审计 WS：ReadLimit/ReadDeadline/Pong 续期、hub 上限 50、CloseAll、广播零订阅跳过序列化 | done | commit 1 |
| P0-⑭ 优雅关闭：srv.Shutdown → CloseAll → Stop 等待 done(15s) → Close；Server 补 ReadHeaderTimeout/IdleTimeout | done | commit 1 |
| P0-⑮ 前端审计 WS：auth.ok 守卫 + document.hidden 暂停/恢复 | done | commit 1 |
| P0 部署验证 | done（3f2f9c0 上线） | tag v2.15.0 已推送 |
| P1a 低风险子集：DSN _pragma/UpdateToken 吊销守卫/rune 截断/LIKE ESCAPE 转义/UpsertHandoff 冲突映射/slug 改名同步子表+归档查询先规范 id/bm25 计分放大 | done | commit 2 |
| P1b TOCTOU 收口：UpdateMemoryWithActor 拆 wrapper+locked 助手、UpsertMemoryByAgent 全临界区、UpsertHandoff 锁内先查后写、CreateMemoryFlag 锁内去重 | done（全量回归通过） | commit 2 |
| P1c MCP 协议：parseMCPArgs 统一 15 处参数解析（畸形→错误）、严格 jsonrpc=="2.0"、Content-Type 校验；SMTP 60s deadline、告警先抢槽再写冷却+sender recover | done | commit 2 |
| P1 部署验证 | done（4409362 上线） | tag v2.16.0 已推送 |
| P1 遗留批次：MCP ctx 透传（17 签名）/每 Token 令牌桶（120/分）/docker 白名单+untrusted notice/前端 9 处 reqId 防乱序/归档围栏/OpenList 禁重定向/同秒双后缀/体检不 break/matchFilter reason/deleteServer 关详情/cli.json 权限告警/备份 API+WS 守卫测试 | done（新增 TestVaultBackupAPIAndAuditWSGuards） | tag v2.17.0 |
| P1 仍遗留：List 接口 SQL 下推（评估推迟——35 条规模收益≈0，200+ 条再做）/digest 单次加载/Diff 锚定 Agent 修订/备份上传流式/测试盲区 WS 慢客户端丢帧/P2 vaultAgeDays 返回值+store 拆文件（不做） | deferred | — |
| 收尾同步 | pending | |

### 设计决策记录（三期）
- 不拆读写连接池：单连接+mu 是 vault_store.go 文件头文档化设计；只采纳 DSN `_pragma`（P1）。
- 归档两事务维持：快照保底设计（vault_archive.go 注释），不合并事务。

## Phase 3 部署实录（2026-11-29）

- FTS5 虚表在 migrate 中创建成功且无告警；**核验教训：CentOS 7 自带 sqlite3 CLI 是 3.7.17，读不了含 FTS5 影子表的库（报 malformed schema/no such table），线上核验一律走服务进程（healthz / MCP 工具），不要再用服务器 sqlite3 CLI 查 agent_vault.db。**
- 实测坑（已固化进代码注释与测试）：external-content 虚表 FTS 列名必须与源表完全一致（tags_json）；JOIN 必须用 m.rowid（TEXT 主键不是 rowid 别名）；触发器方案 content_rowid='rowid' + new.rowid/old.rowid 在 modernc 3.53 实证可用。

## Phase 1 部署实录（2026-11-29）

- v2.10.0 三笔提交（064b86c/97ab764 + 4248452/261d1c2 两个 fix）已部署 xyx.homes 并推送 GitHub（本地 socks5://127.0.0.1:10808 代理可用，直连/7897 不通）。
- 线上 schema 验证：vault_memories.read_count/last_read_at、vault_secrets.access_count/last_accessed_by、vault_meta.vault_heat_since=2026-11-29T05:19:43Z 全部落位。
- MCP 冒烟：list_memories 带 read_count；get_memory 计数实时递增（read_count=2, last_read_at 更新）。
- 部署形态备忘：服务二进制在 /home/os/server-status（systemd WorkingDirectory=/home/os），/opt/server-status 是陈旧副本勿用；本地 CGO_ENABLED=0 交叉编译 → scp 替换 → systemctl restart；备份 server-status.bak.TS / templates/vault.html.bak.TS。
- 教训：`server-status.exe` 被本会话 mcp-bridge 占用，本地验证编译要 `-o $TMP/ss-verify.exe`。

## 每阶段固定流程

1. 门禁：`gofmt -w` → `go vet ./...` → `go test -count=1 ./...` → 改模板后 `node tools/babel.min.js` 校验 vault.html
2. 提交：Conventional Commits 中文 subject（docs/commit-and-versioning.md，feat→MINOR）
3. 部署前 SSH 触发 `vault-cli backup`（SERVER_STATUS_HOME=/home/os）；二进制备份后替换 /opt/server-status/server-status 并 systemctl restart；模板备份后 scp /home/os/templates/vault.html
4. 验证：/healthz、/api/version、未登录 401、MCP 冒烟、UI 核验；push 前逐 diff 脱敏检查
5. 每阶段完成更新本文件 + save_handoff

## 关键代码锚点（2026-11-29 勘察，行号会随改动漂移）

- migrate()/ensureColumn：vault_store.go:381-562 / :619-643
- RevealSecret：vault_store.go:2626-2669；ListSecrets 两处 SELECT：约 :2547/:2615
- execMCPGetMemory：vault_mcp.go:887-904；execMCPListSecrets：:1366；buildMCPToolsForToken：:463-690
- RunMemoryAudit：vault_digest.go:99-296（append_bloat :221-232，stale_unverified 模板 :248-261，日期段正则 :57）
- Search/SearchAllForWeb：vault_store.go:3158-3365
- vault.html：解构 682-688；memoryColumns 2468-2546；secretColumns 2676-2747；体检抽屉 4024-4101；Ctrl+K 3702-3755
- 测试基建 setupVaultTestEnv：vault_test.go:22-62（t.TempDir 真实文件库）

## 追加修复：Web 端接力棒时间线（v2.23.1，2026-11-29 晚）

| 项 | 内容 |
|---|---|
| 问题 | Web 端编辑（UpdateHandoffByID）与状态流转（UpdateHandoffStatus）不追加 recent_timeline，只有 MCP UpsertHandoff 路径记录 |
| 修复 | 733f287：内联逻辑提取 buildNextHandoffTimeline 三处复用；两函数补齐 timeline_json 持久化 + 锁内先查后写（沿用 TOCTOU 模式） |
| 验证 | 全量 go test 绿（新增 Web 路径时间线断言）；-race 因 CGO_ENABLED=0 环境不可用；部署后 healthz v2.23.1/733f287 全绿 |
| 部署 | vault-cli backup + 二进制备份 bak.20261129224253 → scp md5 双端一致（e45d04c9）→ restart；tag v2.23.1 已推送触发 CI |
| 备注 | 端口备忘：主服务监听 [::]:9000（HTTPS），/healthz 需走 https://xyx.homes:9000/healthz（HTTP 探测得 400 属协议错配非故障）；server-status.exe 被本机 mcp-bridge 占用，本地验证编译输出到 $TMP |
