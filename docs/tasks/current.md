# 当前任务：Agent Vault 运营增强（v2.10.0 → v2.12.0）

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
| 1A 密钥台账后端 | done（TestVaultSecretUsageLedger 通过） | commit 1 |
| 1B 记忆热度+cold_memory 后端 | done（TestVaultMemoryHeatAndColdAudit 通过） | commit 1 |
| 1 前端（台账列+被读列） | done（Babel JSX 校验通过） | commit 2 |
| 1 部署验证 | pending | tag v2.10.0 |
| 2 记忆归档 | pending | tag v2.11.0 |
| 3 FTS5 | pending | tag v2.12.0 |
| 收尾同步（handoff+memory） | pending | |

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
