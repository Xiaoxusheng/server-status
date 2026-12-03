        const {
            Button, Input, Select, Tag, Space, message, Modal, Drawer, Form, Switch, Tabs, Popconfirm,
            ConfigProvider, theme, Badge, Alert, Tooltip, Checkbox, Descriptions, Empty,
            Table, Divider, Spin, InputNumber, Segmented
        } = window.antd;
        const { useState, useEffect, useCallback, useMemo, useRef } = React;
        const { darkAlgorithm } = theme;
        const IconSet = window.icons || {};
        const baseUrl = window.location.origin;

        const UIIcon = ({ name, ...props }) => {
            const C = IconSet[name];
            return C ? <C {...props} /> : null;
        };

        function useIsMobile() {
            const [m, setM] = useState(() => typeof window !== 'undefined' && window.matchMedia('(max-width: 768px)').matches);
            useEffect(() => {
                const q = window.matchMedia('(max-width: 768px)');
                const h = e => setM(e.matches);
                if (q.addEventListener) q.addEventListener('change', h);
                else q.addListener(h);
                return () => {
                    if (q.removeEventListener) q.removeEventListener('change', h);
                    else q.removeListener(h);
                };
            }, []);
            return m;
        }

        function useDebouncedValue(value, delayMs) {
            const [debounced, setDebounced] = useState(value);
            useEffect(() => {
                const t = setTimeout(() => setDebounced(value), delayMs || 300);
                return () => clearTimeout(t);
            }, [value, delayMs]);
            return debounced;
        }

        function getCsrfToken() {
            const m = document.cookie.match(/(?:^|; )csrf_token=([^;]*)/);
            return m ? decodeURIComponent(m[1]) : '';
        }

        function secureFetch(url, options = {}) {
            const method = options.method || 'GET';
            const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
            if (/^(POST|PUT|PATCH|DELETE)$/i.test(method)) {
                const tok = getCsrfToken();
                if (tok) headers['X-CSRF-Token'] = tok;
            }
            return fetch(url, { method, headers, credentials: 'include', body: options.body });
        }

        async function api(path, method, body) {
            const r = await secureFetch(baseUrl + path, {
                method: method || 'GET',
                body: body !== undefined ? JSON.stringify(body) : undefined
            });
            let d = null;
            try { d = await r.json(); } catch (e) { }
            if (!r.ok || !d || d.code !== 200) {
                throw new Error((d && d.message) || ('请求失败 (' + r.status + ')'));
            }
            return d.data;
        }

        async function copyText(text, label) {
            try {
                if (navigator.clipboard && window.isSecureContext) {
                    await navigator.clipboard.writeText(text);
                } else {
                    const ta = document.createElement('textarea');
                    ta.value = text;
                    ta.style.position = 'fixed';
                    ta.style.opacity = '0';
                    document.body.appendChild(ta);
                    ta.select();
                    document.execCommand('copy');
                    document.body.removeChild(ta);
                }
                message.success((label || '内容') + '已复制');
            } catch (e) {
                message.error('复制失败，请手动选中复制');
            }
        }

        const fmtTime = (s) => s ? new Date(s).toLocaleString('zh-CN', { hour12: false }) : '-';
        const fmtShortTime = (s) => {
            if (!s) return '-';
            const d = new Date(s);
            if (isNaN(d.getTime())) return '-';
            const p = (n) => String(n).padStart(2, '0');
            return `${p(d.getMonth() + 1)}/${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
        };
        const fmtClockTime = (s) => {
            if (!s) return '-';
            const d = new Date(s);
            if (isNaN(d.getTime())) return '-';
            const p = (n) => String(n).padStart(2, '0');
            return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
        };

        // 实时操作浮窗：过滤高频握手机制噪声，仅弹出有实质观测价值的 Agent 操作与全部拦截事件
        const LIVE_SILENT_ACTIONS = new Set([
            'mcp.initialize', 'mcp.prompts_list'
        ]);

        const shouldAutoPopLiveEvent = (entry) => {
            if (!entry) return false;
            if (entry.decision === 'deny') return true;
            if (entry.actor_type !== 'agent_token') return false;
            if (LIVE_SILENT_ACTIONS.has(entry.action || '')) return false;
            return true;
        };

        const parseReasonKV = (reason) => {
            const out = {};
            if (!reason) return out;
            const mPurpose = reason.match(/purpose=(.+)$/);
            if (mPurpose) out.purpose = mPurpose[1].trim();
            const head = mPurpose ? reason.slice(0, mPurpose.index) : reason;
            head.split(/\s+/).forEach(part => {
                const idx = part.indexOf('=');
                if (idx > 0) out[part.slice(0, idx)] = part.slice(idx + 1);
            });
            return out;
        };

        const buildFallbackLivePreview = (entry) => {
            const act = (entry && entry.action) || '';
            const target = (entry && entry.target_name) || '';
            const reason = (entry && entry.reason) || '';
            const deny = entry && entry.decision === 'deny';
            const kv = parseReasonKV(reason);

            if (deny) {
                return {
                    verb: act === 'mcp.get_secret' ? '拦截密钥取用' : (act === 'mcp.auth' ? '鉴权拦截' : '安全闸门拦截'),
                    title: target || act,
                    subtitle: act,
                    snippet: reason || '请求被安全策略拒绝',
                    badges: ['已拦截']
                };
            }
            if (act === 'mcp.search') {
                const hits = kv.hits !== undefined ? Number(kv.hits) : undefined;
                const badges = [];
                if (kv.type && kv.type !== 'all') badges.push(kv.type);
                if (hits === 0) badges.push('0 命中盲区');
                return {
                    verb: '检索知识库',
                    query: target,
                    hits_count: Number.isFinite(hits) ? hits : undefined,
                    badges
                };
            }
            if (act === 'mcp.get_memory') {
                const badges = [];
                if (reason === 'outline_only') badges.push('目录大纲');
                else if (reason.startsWith('section=')) badges.push('按节: ' + reason.slice(8));
                else if (reason === 'auto_guard') badges.push('超长护栏');
                else badges.push('全文读取');
                return { verb: '读取共享记忆', title: target, subtitle: '共享记忆', badges };
            }
            if (act === 'mcp.upsert_memory') {
                const isCreate = kv.op === 'create';
                const bytes = Number(kv.bytes) || 0;
                return {
                    verb: isCreate ? '新建共享记忆' : '修改共享记忆',
                    title: target,
                    subtitle: '共享记忆',
                    snippet: kv.purpose || '',
                    diff_stats: bytes > 0 ? (bytes >= 1024 ? (bytes / 1024).toFixed(1) + ' KB' : bytes + ' B') : '',
                    badges: [isCreate ? '新建条目' : '已留快照']
                };
            }
            if (act === 'mcp.save_handoff' || act === 'mcp.get_handoff') {
                return {
                    verb: act === 'mcp.save_handoff' ? '更新任务接力棒' : '读取任务接力棒',
                    title: target,
                    subtitle: '项目任务接力棒',
                    badges: kv.status ? [kv.status] : []
                };
            }
            if (act === 'mcp.flag_memory') {
                return {
                    verb: '吹哨标记存疑',
                    title: target,
                    subtitle: '存疑待复核',
                    snippet: reason.replace(/^(new|deduped):\s*/i, ''),
                    badges: [reason.startsWith('deduped') ? '去重复用' : '新增存疑']
                };
            }
            if (act === 'mcp.session_bootstrap') {
                const badges = [];
                if (kv.scene) badges.push(kv.scene);
                if (kv.stds) badges.push(kv.stds + ' 条规范');
                return { verb: '开工加载上下文', title: target === '*' ? '全局协作规范' : target, subtitle: '一键开工打包', badges };
            }
            if (act === 'mcp.get_secret') {
                return {
                    verb: '读取加密密钥',
                    title: target,
                    subtitle: kv.env ? ('环境 ' + kv.env) : '加密密钥库',
                    snippet: kv.purpose || '',
                    badges: [kv.env || 'secret', '零明文脱敏']
                };
            }
            if (act === 'mcp.get_server' || act === 'mcp.list_servers') {
                return { verb: act === 'mcp.get_server' ? '读取服务器资产' : '浏览服务器列表', title: target === '*' ? '全部服务器资产' : target, subtitle: reason };
            }
            if (act === 'mcp.prompts_get' || act === 'mcp.get_prompt') {
                return { verb: '调用 Prompt 模板', title: target, subtitle: '共享模板' };
            }
            if (act === 'mcp.list_memories' || act === 'mcp.list_handoffs' || act === 'mcp.list_inbox' || act === 'mcp.list_prompts' || act === 'mcp.list_secrets') {
                return { verb: '浏览知识库列表', title: act.replace('mcp.', ''), subtitle: reason ? ('返回 ' + reason) : target };
            }
            if (act === 'mcp.resolve_inbox') {
                return { verb: '处理收件箱', title: target, badges: kv.status ? [kv.status] : [] };
            }
            if (act === 'mcp.server_health' || act === 'mcp.docker_status' || act === 'mcp.ports_and_services' || act === 'mcp.recent_alerts') {
                const map = {
                    'mcp.server_health': '巡检主机健康',
                    'mcp.docker_status': '查看容器状态',
                    'mcp.ports_and_services': '排查监听端口',
                    'mcp.recent_alerts': '拉取近期告警'
                };
                return { verb: map[act] || '运维副驾驶巡检', title: target || '本机实态', subtitle: reason };
            }
            return {
                verb: act ? act.replace(/^mcp\./, '') : '知识库操作',
                title: target || '-',
                snippet: reason
            };
        };

        const resolveLiveCardMeta = (entry, preview) => {
            const p = preview || buildFallbackLivePreview(entry);
            const act = (entry && entry.action) || '';
            const deny = entry && entry.decision === 'deny';
            let tone = 'read';
            let icon = 'FileTextOutlined';
            if (deny) {
                tone = 'deny';
                icon = 'SafetyCertificateOutlined';
            } else if (act === 'mcp.flag_memory') {
                tone = 'warn';
                icon = 'FlagOutlined';
            } else if (act === 'mcp.search') {
                tone = p.hits_count === 0 ? 'warn' : 'search';
                icon = 'SearchOutlined';
            } else if (act === 'mcp.upsert_memory') {
                tone = 'write';
                icon = 'EditOutlined';
            } else if (act === 'mcp.save_handoff' || act === 'mcp.resolve_inbox') {
                tone = 'write';
                icon = 'SwapOutlined';
            } else if (act === 'mcp.get_secret') {
                tone = 'warn';
                icon = 'KeyOutlined';
            } else if (act === 'mcp.session_bootstrap') {
                tone = 'search';
                icon = 'RocketOutlined';
            } else if (act === 'mcp.get_server' || act === 'mcp.list_servers') {
                tone = 'read';
                icon = 'CloudServerOutlined';
            } else if (act.startsWith('mcp.server_') || act.startsWith('mcp.docker_') || act.startsWith('mcp.ports_') || act.startsWith('mcp.recent_')) {
                tone = 'read';
                icon = 'DashboardOutlined';
            }
            const ttlMs = (deny || tone === 'write' || act === 'mcp.search' || act === 'mcp.flag_memory') ? 9500 : 6800;
            return { preview: p, tone, icon, ttlMs };
        };

        const STAGE_POOL_NAMES = {
            memory: '共享记忆库',
            handoff: '任务接力棒',
            secret: '加密密钥库',
            asset_prompt: '服务器资产 & Prompt',
            ops_backup: '日报 · 体检 · 加密备份'
        };

        const extractCleanLines = (text, maxLines) => {
            if (!text) return [];
            const raw = String(text).replace(/\r\n/g, '\n').split('\n');
            const out = [];
            for (let i = 0; i < raw.length; i++) {
                const t = raw[i].trim();
                if (!t || t === '---' || t.startsWith('```')) continue;
                out.push(t.length > 88 ? t.slice(0, 88) + '…' : t);
                if (out.length >= (maxLines || 7)) break;
            }
            return out;
        };

        const computeQuickLineDiff = (oldText, newText, maxLines) => {
            const limit = maxLines || 6;
            const split = (s) => String(s || '').replace(/\r\n/g, '\n').split('\n').map(x => x.trim()).filter(Boolean);
            const a = split(oldText);
            const b = split(newText);
            const bCounts = {};
            b.forEach(l => { bCounts[l] = (bCounts[l] || 0) + 1; });
            const aCounts = {};
            a.forEach(l => { aCounts[l] = (aCounts[l] || 0) + 1; });
            const removed = [];
            const remB = { ...bCounts };
            a.forEach(l => {
                if (remB[l] > 0) remB[l]--;
                else removed.push(l);
            });
            const added = [];
            const remA = { ...aCounts };
            b.forEach(l => {
                if (remA[l] > 0) remA[l]--;
                else added.push(l);
            });
            const maxDel = Math.min(removed.length, Math.max(1, Math.floor(limit / 2)));
            const maxAdd = Math.min(added.length, limit - maxDel);
            const lines = [];
            for (let i = 0; i < maxDel; i++) lines.push({ op: '-', text: removed[i].slice(0, 88) });
            for (let i = 0; i < maxAdd; i++) lines.push({ op: '+', text: added[i].slice(0, 88) });
            let stats = '';
            if (added.length > 0 && removed.length > 0) stats = `+${added.length} 行 / -${removed.length} 行`;
            else if (added.length > 0) stats = `新增 +${added.length} 行`;
            else if (removed.length > 0) stats = `删减 -${removed.length} 行`;
            return { lines, stats };
        };

        const resolveStageMode = (entry) => {
            const act = (entry && entry.action) || '';
            if (entry && entry.decision === 'deny') return 'gate';
            if (act === 'mcp.get_secret') return 'gate';
            if (act === 'mcp.upsert_memory' || act === 'mcp.save_handoff' || act === 'mcp.resolve_inbox') return 'edit';
            if (act === 'mcp.search' || act === 'mcp.session_bootstrap') return 'search';
            if (act === 'mcp.flag_memory') return 'flag';
            return 'read';
        };

        const VALID_TABS = ['servers', 'memories', 'inbox', 'handoffs', 'prompts', 'secrets', 'tokens'];
        const readTabFromHash = () => {
            const h = (window.location.hash || '').replace(/^#/, '').trim();
            return VALID_TABS.includes(h) ? h : 'servers';
        };

        const PROMPT_CATEGORY_OPTIONS = [
            { value: 'review', label: '代码/安全审查', color: 'red' },
            { value: 'debug', label: '排障诊断', color: 'orange' },
            { value: 'release', label: '发版发布', color: 'green' },
            { value: 'frontend', label: '前端走查', color: 'cyan' },
            { value: 'backend', label: '后端架构', color: 'blue' },
            { value: 'ops', label: '运维巡检', color: 'purple' },
            { value: 'general', label: '通用流程', color: 'default' }
        ];
        const promptCatMeta = (cat) => PROMPT_CATEGORY_OPTIONS.find(x => x.value === cat) || { label: cat || '通用', color: 'default' };
        const renderPromptPreview = (tpl, argsObj) => {
            return String(tpl || '').replace(/\{\{\s*([a-zA-Z_][a-zA-Z0-9_-]*)\s*\}\}/g, (_, k) => {
                const v = argsObj && argsObj[k];
                return (v !== undefined && String(v).trim() !== '') ? String(v) : `{{${k}}}`;
            });
        };

        const HANDOFF_STATUS_OPTIONS = [
            { value: 'in_progress', label: '进行中', color: 'processing' },
            { value: 'blocked', label: '阻塞中', color: 'error' },
            { value: 'ready_for_review', label: '待验收', color: 'warning' },
            { value: 'done', label: '已完成', color: 'success' },
            { value: 'archived', label: '已归档', color: 'default' }
        ];
        const handoffMeta = (st) => HANDOFF_STATUS_OPTIONS.find(x => x.value === st) || { label: st || '-', color: 'default' };
        const buildHandoffPrompt = (project) => `请调用 home-vault 的 get_handoff(project="${project}") 接手当前进度继续推进`;
        const parseLines = (text) => String(text || '').split('\n').map(x => x.trim()).filter(Boolean);
        const formatLines = (arr) => Array.isArray(arr) ? arr.join('\n') : '';

        const CATEGORY_OPTIONS = [
            { value: 'server', label: '服务器运维', color: 'blue' },
            { value: 'project', label: '项目架构', color: 'geekblue' },
            { value: 'network', label: '域名与网络', color: 'cyan' },
            { value: 'account', label: '账号说明', color: 'purple' },
            { value: 'command', label: '常用命令', color: 'green' },
            { value: 'preference', label: '个人偏好', color: 'gold' },
            { value: 'note', label: '通用备忘', color: 'default' }
        ];

        const SECRET_TYPE_OPTIONS = [
            { value: 'api_key', label: 'API Key' },
            { value: 'token', label: 'Token' },
            { value: 'db_dsn', label: '数据库连接串' },
            { value: 'password', label: '密码' },
            { value: 'env_bundle', label: '.env 配置段' },
            { value: 'cert', label: '证书 / 私钥' },
            { value: 'other', label: '其他' }
        ];

        const ENV_OPTIONS = [
            { value: 'dev', label: 'dev (开发)', color: 'blue' },
            { value: 'test', label: 'test (测试)', color: 'cyan' },
            { value: 'staging', label: 'staging (预发)', color: 'orange' },
            { value: 'prod', label: 'prod (生产)', color: 'red' },
            { value: 'personal', label: 'personal (个人)', color: 'purple' }
        ];

        const SCOPE_OPTIONS = [
            { value: 'server:read', label: '读取服务器资产 (server:read)' },
            { value: 'memory:read', label: '读取共享记忆与接力棒 (memory:read)' },
            { value: 'memory:write', label: '写入/追加记忆与任务接力棒 (memory:write，禁删、不碰密钥库)' },
            { value: 'secret:read', label: '按需读取授权密钥 (secret:read)' },
            { value: 'ops:read', label: '只读运维副驾驶 (ops:read：资源/Docker/端口/告警，不暴露密钥)' }
        ];

        const BLOCK_REASON_LABELS = {
            agent_readable_disabled: '条目未开「Agent 可读」',
            env_not_allowed: '环境不在令牌白名单',
            tag_not_allowed: '标签不在令牌白名单',
            missing_scope_secret_read: '令牌缺少 secret:read 权限'
        };

        const MEMORY_TEMPLATES = {
            project: {
                category: 'project',
                tags: ['project'],
                content: '## 项目定位\n- 本地路径：\n- 远程部署：\n- 仓库地址：\n\n## 技术栈\n- 后端：\n- 前端：\n\n## 常用命令\n```bash\n# 构建与测试\n```\n\n## 关键约定与注意事项\n- '
            },
            standard: {
                category: 'project',
                tags: ['standard'],
                content: '## 1. 核心原则\n- \n\n## 2. 必守约束\n- \n\n## 3. 提交前验证清单\n```bash\n# 校验命令\n```'
            },
            ops: {
                category: 'server',
                tags: ['ops', 'deploy'],
                content: '## 服务概况\n- 运行节点：\n- 端口与目录：\n\n## 部署与重启\n```bash\nsystemctl restart <service>\n```\n\n## 常见排障\n- '
            }
        };

        const envMeta = (env) => ENV_OPTIONS.find(x => x.value === env) || { label: env, color: 'default' };
        const catMeta = (cat) => CATEGORY_OPTIONS.find(x => x.value === cat) || { label: cat, color: 'default' };
        const inboxMeta = (st) => (
            st === 'promoted' ? { label: '已转正', color: 'green' }
                : st === 'dismissed' ? { label: '已忽略', color: 'default' }
                    : { label: '待提炼', color: 'gold' }
        );
        const secTypeLabel = (t) => (SECRET_TYPE_OPTIONS.find(x => x.value === t) || { label: t }).label;

        const isSecretExpiringSoon = (sec) => {
            if (!sec || !sec.expires_at) return false;
            if (sec.expired) return true;
            const ts = Date.parse(sec.expires_at);
            if (Number.isNaN(ts)) return false;
            return ts - Date.now() <= 14 * 24 * 3600 * 1000;
        };

        const buildSSHCommand = (sv) => {
            if (!sv) return '';
            if (sv.alias && !sv.proxy_jump && sv.port === 22) return `ssh ${sv.alias}`;
            let cmd = 'ssh';
            if (sv.proxy_jump) cmd += ` -J ${sv.proxy_jump}`;
            if (sv.port && sv.port !== 22) cmd += ` -p ${sv.port}`;
            cmd += ` ${sv.ssh_user || 'root'}@${sv.host}`;
            return cmd;
        };

        const toEnvKey = (name) => String(name || 'SECRET').replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_+|_+$/g, '').toUpperCase() || 'SECRET';

        const buildEnvSnippet = (record, value) => {
            const lines = [];
            const key = toEnvKey(record && record.name);
            if (String(value || '').includes('\n')) {
                lines.push(`# ${record.name}`);
                lines.push(value);
            } else {
                lines.push(`${key}=${value}`);
            }
            const meta = (record && record.meta) || {};
            Object.entries(meta).forEach(([k, v]) => {
                lines.push(`${toEnvKey(k)}=${v}`);
            });
            return lines.join('\n');
        };

        const parseMetaLines = (text) => {
            const out = {};
            (text || '').split('\n').forEach(line => {
                const idx = line.indexOf('=');
                if (idx > 0) {
                    const k = line.slice(0, idx).trim();
                    const v = line.slice(idx + 1).trim();
                    if (k) out[k] = v;
                }
            });
            return out;
        };

        const formatMetaLines = (meta) => {
            if (!meta || typeof meta !== 'object') return '';
            return Object.entries(meta).map(([k, v]) => `${k}=${v}`).join('\n');
        };

        const AGENT_GLOBAL_RULE_TEXT = `遇到跨项目背景、开发/测试/部署规范、服务器拓扑或需要已授权的开发/测试凭证时，优先调用 home-vault MCP 工具（vault_search / list_servers / list_memories / get_memory / list_secrets / get_secret），不要让我重复输入；【代码/实机高于记忆 + 冲突必报】共享记忆仅作背景线索而非绝对真理，凡涉及源码、路径、端口、配置或线上实态一律以当前代码与实机为准，若发现记忆有误、过时或已锁定条目与现状冲突，必须第一时间指出并调用 flag_memory 吹哨标记附实测证据；跨 Agent 接力或阶段暂停时，使用 list_handoffs / get_handoff / save_handoff 交接任务上下文；执行安全审查、视觉走查、并发排查、发版日志或记忆质检时，调用 prompts/list & prompts/get（或 list_prompts / get_prompt，如 memory-quality-audit）与 audit_memories；跑单测或同步 .env.local 需用到测试密钥时，优先使用 server-status env-run / env-sync 零明文注入；开发前优先查阅 dev-standard-index 与个人偏好；沉淀已实测结论或我要求记住信息时调用 upsert_memory（已有条目优先 append=true 并在 reason 注明验证依据，已锁定条目不可覆写请改用 flag_memory，严禁写入密钥/私钥）；排查家里服务器健康、Docker 容器或监听端口冲突时，可调用 server_health / docker_status / ports_and_services / recent_alerts（只读）。`;

        const buildClientSnippets = (mcpUrl, plainToken) => {
            const tok = plainToken || 'svt_你的专属令牌';
            const url = mcpUrl || (window.location.origin + '/mcp');
            return {
                antigravity: JSON.stringify({
                    mcpServers: {
                        'home-vault': {
                            command: '/path/to/server-status',
                            args: ['mcp-bridge'],
                            env: {
                                VAULT_MCP_URL: url,
                                VAULT_MCP_TOKEN: tok
                            }
                        }
                    }
                }, null, 2),
                codex: `[mcp_servers.home_vault]\ncommand = '/path/to/server-status'\nargs = ["mcp-bridge"]\n\n[mcp_servers.home_vault.env]\nVAULT_MCP_URL = "${url}"\nVAULT_MCP_TOKEN = "${tok}"`,
                http: JSON.stringify({
                    mcpServers: {
                        'home-vault': {
                            url: url,
                            headers: {
                                Authorization: 'Bearer ' + tok
                            }
                        }
                    }
                }, null, 2),
                // Trae（字节 AI IDE）：走 Streamable HTTP，配置文件同样用 mcp.json 的 mcpServers 结构
                trae: JSON.stringify({
                    mcpServers: {
                        'home-vault': {
                            url: url,
                            headers: {
                                Authorization: 'Bearer ' + tok
                            }
                        }
                    }
                }, null, 2),
                traePath: 'Trae CN：%APPDATA%\\Trae CN\\User\\mcp.json ｜ 国际版 Trae：%APPDATA%\\Trae\\User\\mcp.json ｜ macOS：~/Library/Application Support/Trae CN/User/mcp.json；也可在「设置 → MCP → 添加」里直接粘贴下面的 JSON。',
                zeroPlain: `# 1. 多地址自动故障转移（逗号分隔：局域网直连 -> 公网IPv6 -> IPv4备用反代）\n#    连局域网 IP 时会自动借用同列表域名作 TLS SNI，无需跳过证书校验\nVAULT_MCP_URL="https://192.168.x.x:9000/mcp,${url},https://ipv4-fallback.example.com/mcp"\n\n# 2. 零明文进大模型：直接向子进程注入测试环境变量（且自动脱敏子进程输出）\nserver-status env-run --secrets db_dev,openai_dev -- go test ./...\n\n# 3. 安全同步 .env.local（0600 原子落盘 + .gitignore 检查，终端不打印任何明文）\nserver-status env-sync --tag my-project --env dev --out .env.local\n\n# 4. 可选：在 ~/.home-vault/cli.json 预存 urls 与 token，终端免配环境变量直接执行 env-run / env-sync`,
                rule: AGENT_GLOBAL_RULE_TEXT
            };
        };

        // 零 XSS 纯 React Markdown 渲染器（绝不使用 dangerouslySetInnerHTML）
        function renderInlineMd(text, keyPrefix) {
            const nodes = [];
            const re = /(`[^`]+`|\*\*[^*]+\*\*|\[[^\]]+\]\((https?:\/\/[^\s)]+)\))/g;
            let last = 0;
            let m;
            let idx = 0;
            while ((m = re.exec(text)) !== null) {
                if (m.index > last) nodes.push(text.slice(last, m.index));
                const token = m[0];
                if (token.startsWith('`')) {
                    nodes.push(<code key={`${keyPrefix}_c${idx++}`}>{token.slice(1, -1)}</code>);
                } else if (token.startsWith('**')) {
                    nodes.push(<strong key={`${keyPrefix}_b${idx++}`}>{token.slice(2, -2)}</strong>);
                } else if (token.startsWith('[')) {
                    const lm = token.match(/^\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)$/);
                    if (lm) {
                        nodes.push(<a key={`${keyPrefix}_a${idx++}`} href={lm[2]} target="_blank" rel="noopener noreferrer">{lm[1]}</a>);
                    } else {
                        nodes.push(token);
                    }
                }
                last = re.lastIndex;
            }
            if (last < text.length) nodes.push(text.slice(last));
            return nodes;
        }

        function SafeMarkdownView({ content }) {
            const blocks = useMemo(() => {
                const lines = String(content || '').replace(/\r\n/g, '\n').split('\n');
                const out = [];
                let i = 0;
                while (i < lines.length) {
                    const line = lines[i];
                    const trimmed = line.trim();
                    if (!trimmed) { i++; continue; }

                    // Fenced code block
                    if (trimmed.startsWith('```')) {
                        const lang = trimmed.slice(3).trim();
                        const codeLines = [];
                        i++;
                        while (i < lines.length && !lines[i].trim().startsWith('```')) {
                            codeLines.push(lines[i]);
                            i++;
                        }
                        if (i < lines.length) i++;
                        out.push({ type: 'code', lang, text: codeLines.join('\n') });
                        continue;
                    }

                    // Heading
                    const hm = line.match(/^(#{1,3})\s+(.+)$/);
                    if (hm) {
                        out.push({ type: 'heading', level: hm[1].length, text: hm[2].trim() });
                        i++;
                        continue;
                    }

                    // Blockquote
                    if (trimmed.startsWith('>')) {
                        const qLines = [];
                        while (i < lines.length && lines[i].trim().startsWith('>')) {
                            qLines.push(lines[i].trim().replace(/^>\s?/, ''));
                            i++;
                        }
                        out.push({ type: 'quote', text: qLines.join('\n') });
                        continue;
                    }

                    // Markdown Table
                    if (trimmed.startsWith('|') && i + 1 < lines.length && /^\|?[\s:|-]+\|/.test(lines[i + 1].trim())) {
                        const parseRow = (row) => row.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(c => c.trim());
                        const headers = parseRow(lines[i]);
                        i += 2;
                        const rows = [];
                        while (i < lines.length && lines[i].trim().startsWith('|')) {
                            rows.push(parseRow(lines[i]));
                            i++;
                        }
                        out.push({ type: 'table', headers, rows });
                        continue;
                    }

                    // Unordered / ordered list
                    if (/^[-*]\s+/.test(trimmed)) {
                        const items = [];
                        while (i < lines.length && /^[-*]\s+/.test(lines[i].trim())) {
                            items.push(lines[i].trim().replace(/^[-*]\s+/, ''));
                            i++;
                        }
                        out.push({ type: 'ul', items });
                        continue;
                    }
                    if (/^\d+\.\s+/.test(trimmed)) {
                        const items = [];
                        while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
                            items.push(lines[i].trim().replace(/^\d+\.\s+/, ''));
                            i++;
                        }
                        out.push({ type: 'ol', items });
                        continue;
                    }

                    // Paragraph
                    const pLines = [];
                    while (i < lines.length) {
                        const l = lines[i];
                        const t = l.trim();
                        if (!t || t.startsWith('```') || /^#{1,3}\s+/.test(l) || t.startsWith('>') || /^[-*]\s+/.test(t) || /^\d+\.\s+/.test(t) || t.startsWith('|')) {
                            break;
                        }
                        pLines.push(l);
                        i++;
                    }
                    if (pLines.length === 0) { i++; continue; }
                    out.push({ type: 'p', text: pLines.join('\n') });
                }
                return out;
            }, [content]);

            if (!content || !String(content).trim()) {
                return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无正文内容" />;
            }

            return (
                <div className="md-view">
                    {blocks.map((b, idx) => {
                        if (b.type === 'heading') {
                            const TagName = b.level === 1 ? 'h1' : b.level === 2 ? 'h2' : 'h3';
                            return <TagName key={idx}>{renderInlineMd(b.text, `h${idx}`)}</TagName>;
                        }
                        if (b.type === 'code') {
                            return (
                                <div className="md-code-wrap" key={idx}>
                                    <div className="md-code-head">
                                        <span>{b.lang || 'text'}</span>
                                        <Button type="link" size="small" style={{ padding: 0, height: 'auto', fontSize: 12 }} onClick={() => copyText(b.text, '代码块')}>复制</Button>
                                    </div>
                                    <pre className="md-code-pre">{b.text}</pre>
                                </div>
                            );
                        }
                        if (b.type === 'quote') {
                            return <blockquote key={idx}>{renderInlineMd(b.text, `q${idx}`)}</blockquote>;
                        }
                        if (b.type === 'ul') {
                            return <ul key={idx}>{b.items.map((it, j) => <li key={j}>{renderInlineMd(it, `ul${idx}_${j}`)}</li>)}</ul>;
                        }
                        if (b.type === 'ol') {
                            return <ol key={idx}>{b.items.map((it, j) => <li key={j}>{renderInlineMd(it, `ol${idx}_${j}`)}</li>)}</ol>;
                        }
                        if (b.type === 'table') {
                            return (
                                <div className="md-table-wrap" key={idx}>
                                    <table className="md-table">
                                        <thead>
                                            <tr>{b.headers.map((h, j) => <th key={j}>{renderInlineMd(h, `th${idx}_${j}`)}</th>)}</tr>
                                        </thead>
                                        <tbody>
                                            {b.rows.map((row, ri) => (
                                                <tr key={ri}>{b.headers.map((_, ci) => <td key={ci}>{renderInlineMd(row[ci] || '', `td${idx}_${ri}_${ci}`)}</td>)}</tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            );
                        }
                        return <p key={idx}>{renderInlineMd(b.text, `p${idx}`)}</p>;
                    })}
                </div>
            );
        }

        // 纯 React 行级 Diff 视图（对比「当前线上内容」->「目标历史版本」，绿色=回滚后恢复，红色=回滚后移除）
        function computeLineDiff(fromText, toText) {
            const a = String(fromText || '').replace(/\r\n/g, '\n').split('\n');
            const b = String(toText || '').replace(/\r\n/g, '\n').split('\n');
            if (a.length * b.length > 250000) {
                return [
                    ...a.map(line => ({ type: 'del', text: line })),
                    ...b.map(line => ({ type: 'add', text: line }))
                ];
            }
            const n = a.length;
            const m = b.length;
            const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
            for (let i = n - 1; i >= 0; i--) {
                for (let j = m - 1; j >= 0; j--) {
                    if (a[i] === b[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
                    else dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
                }
            }
            const out = [];
            let i = 0, j = 0;
            while (i < n && j < m) {
                if (a[i] === b[j]) {
                    out.push({ type: 'ctx', text: a[i] });
                    i++; j++;
                } else if (dp[i + 1][j] >= dp[i][j + 1]) {
                    out.push({ type: 'del', text: a[i] });
                    i++;
                } else {
                    out.push({ type: 'add', text: b[j] });
                    j++;
                }
            }
            while (i < n) out.push({ type: 'del', text: a[i++] });
            while (j < m) out.push({ type: 'add', text: b[j++] });
            return out;
        }

        function SimpleLineDiff({ currentText, targetText }) {
            const lines = useMemo(() => computeLineDiff(currentText, targetText), [currentText, targetText]);
            const stats = useMemo(() => {
                let added = 0, removed = 0;
                lines.forEach(l => {
                    if (l.type === 'add') added++;
                    else if (l.type === 'del') removed++;
                });
                return { added, removed };
            }, [lines]);

            if (stats.added === 0 && stats.removed === 0) {
                return <Alert type="success" showIcon message="该历史版本与当前线上正文完全一致" />;
            }
            return (
                <div>
                    <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginBottom: 8 }}>
                        回滚变更预览：<Tag color="success">+{stats.added} 行恢复</Tag> <Tag color="error">-{stats.removed} 行移除</Tag>
                    </div>
                    <div className="diff-box">
                        {lines.map((l, idx) => (
                            <div key={idx} className={`diff-line ${l.type === 'add' ? 'diff-add' : l.type === 'del' ? 'diff-del' : ''}`}>
                                <span className="diff-sign">{l.type === 'add' ? '+' : l.type === 'del' ? '-' : ' '}</span>
                                <span style={{ flex: 1 }}>{l.text || ' '}</span>
                            </div>
                        ))}
                    </div>
                </div>
            );
        }

        const KG_CLUSTER_META = [
            { key: 'servers', title: '服务器与网络', color: '#059669', tintLight: 'rgba(5, 150, 105, 0.045)', tintDark: 'rgba(16, 185, 129, 0.07)' },
            { key: 'projects', title: '核心项目与接力棒', color: '#2563eb', tintLight: 'rgba(37, 99, 235, 0.045)', tintDark: 'rgba(59, 130, 246, 0.07)' },
            { key: 'standards', title: '开发规范与偏好', color: '#0f766e', tintLight: 'rgba(15, 118, 110, 0.045)', tintDark: 'rgba(20, 184, 166, 0.07)' },
            { key: 'ops', title: '运维排障与笔记', color: '#475569', tintLight: 'rgba(71, 85, 105, 0.045)', tintDark: 'rgba(148, 163, 184, 0.06)' },
            { key: 'broken', title: '缺失死链', color: '#dc2626', tintLight: 'rgba(220, 38, 38, 0.05)', tintDark: 'rgba(239, 68, 68, 0.08)' }
        ];

        function kgClassifyCluster(n) {
            if (n && n.cluster) return n.cluster;
            if (!n) return 'ops';
            if (n.kind === 'server') return 'servers';
            if (n.kind === 'handoff') return 'projects';
            if (n.kind === 'broken') return 'broken';
            const sl = String(n.slug || '').toLowerCase();
            const cat = String(n.category || '').toLowerCase();
            if (sl.startsWith('dev-standard-') || cat === 'preference') return 'standards';
            if (cat === 'server' || cat === 'network' || sl.startsWith('server-') || sl.startsWith('ssh-')) return 'servers';
            if (cat === 'project' || sl.startsWith('project-')) return 'projects';
            return 'ops';
        }

        function kgTrimTitle(str, maxLen) {
            const s = String(str || '').trim();
            if (!s) return '-';
            return s.length > maxLen ? s.slice(0, maxLen - 1) + '…' : s;
        }

        function kgEdgeColor(kind, isDark) {
            if (kind === 'broken_link') return '#ef4444';
            if (kind === 'superseded') return '#d97706';
            if (kind === 'project_server') return '#059669';
            if (kind === 'project_handoff') return '#4f46e5';
            if (kind === 'hierarchy') return '#0f766e';
            return isDark ? '#60a5fa' : '#2563eb';
        }

        function kgNodeAccent(n) {
            if (n.kind === 'server') return '#059669';
            if (n.kind === 'handoff') return '#4f46e5';
            if (n.kind === 'broken') return '#dc2626';
            if (n.status === 'superseded') return '#d97706';
            if (n.status === 'archived') return '#64748b';
            if (n.is_orphan) return '#94a3b8';
            const cl = kgClassifyCluster(n);
            if (cl === 'standards') return '#0f766e';
            if (cl === 'servers') return '#0d9488';
            return '#2563eb';
        }

        // 双模式知识图谱画布（零外部依赖）：
        // 1) columns：四域分层泳道卡片图（零撞墙、零文字重叠、悬停/点击 1 跳高亮与平滑贝塞尔曲线）
        // 2) ego：局部星系聚焦视图（中心主卡 + 左右对称 1 跳邻接卡与清晰关系标签，点击任意邻居即可漫游跳转）
        function KnowledgeGraphCanvas({ nodes, edges, allNodes, allEdges, topHubs, layoutMode, selectedId, onSelect, isDark, focusNodeId }) {
            const wrapRef = useRef(null);
            const [viewSize, setViewSize] = useState({ w: 860, h: 580 });
            const [transform, setTransform] = useState({ x: 20, y: 18, k: 0.9 });
            const [hoverId, setHoverId] = useState(null);
            const [panning, setPanning] = useState(false);
            const dragRef = useRef(null);

            useEffect(() => {
                const el = wrapRef.current;
                if (!el) return;
                const update = () => {
                    const rect = el.getBoundingClientRect();
                    if (rect.width > 120 && rect.height > 120) {
                        setViewSize({ w: Math.round(rect.width), h: Math.round(rect.height) });
                    }
                };
                update();
                window.addEventListener('resize', update);
                return () => window.removeEventListener('resize', update);
            }, []);

            // 计算当前视图布局（完全无边界强行挤压，随后按视口自动适配缩放）
            const layout = useMemo(() => {
                const CARD_W = 222;
                const CARD_H = 38;
                const pos = {};
                const columns = [];
                let renderNodes = [];
                let renderEdges = [];
                let worldW = 900;
                let worldH = 560;
                let egoCenterId = null;

                if (layoutMode === 'ego') {
                    const poolNodes = (allNodes && allNodes.length > 0) ? allNodes : (nodes || []);
                    const poolEdges = (allEdges && allEdges.length > 0) ? allEdges : (edges || []);
                    const byId = {};
                    poolNodes.forEach(n => { byId[n.id] = n; });

                    egoCenterId = (selectedId && byId[selectedId])
                        ? selectedId
                        : ((topHubs && topHubs.find(id => byId[id])) || (poolNodes[0] && poolNodes[0].id) || null);
                    const centerNode = egoCenterId ? byId[egoCenterId] : null;
                    if (!centerNode) {
                        return { pos, columns, renderNodes, renderEdges, worldW, worldH, egoCenterId };
                    }

                    const directEdges = poolEdges.filter(e => e.source === egoCenterId || e.target === egoCenterId);
                    const inList = [];
                    const outList = [];
                    const seenNeighbor = new Set([egoCenterId]);
                    directEdges.forEach(e => {
                        const otherId = e.source === egoCenterId ? e.target : e.source;
                        if (!byId[otherId] || seenNeighbor.has(otherId)) return;
                        seenNeighbor.add(otherId);
                        if (e.target === egoCenterId) inList.push({ node: byId[otherId], edge: e });
                        else outList.push({ node: byId[otherId], edge: e });
                    });

                    // 若单侧邻居过多且另一侧为空（如服务器有 8 个入链项目、0 出链），自动左右均衡分布，画面更舒展
                    let leftItems = inList;
                    let rightItems = outList;
                    if (inList.length >= 4 && outList.length === 0) {
                        const half = Math.ceil(inList.length / 2);
                        leftItems = inList.slice(0, half);
                        rightItems = inList.slice(half);
                    } else if (outList.length >= 4 && inList.length === 0) {
                        const half = Math.ceil(outList.length / 2);
                        leftItems = outList.slice(0, half);
                        rightItems = outList.slice(half);
                    }

                    const HERO_W = 248;
                    const HERO_H = 58;
                    const ROW_STEP = 50;
                    const maxSide = Math.max(leftItems.length, rightItems.length, 1);
                    const contentH = Math.max(380, maxSide * ROW_STEP + 90);
                    const cx = 480;
                    const cy = contentH / 2;
                    worldW = 960;
                    worldH = contentH;

                    pos[centerNode.id] = { x: cx - HERO_W / 2, y: cy - HERO_H / 2, w: HERO_W, h: HERO_H, colIdx: 1, isHero: true };
                    renderNodes = [centerNode];

                    const placeSide = (items, sideX, colIdx) => {
                        const totalH = (items.length - 1) * ROW_STEP;
                        const startY = cy - totalH / 2 - CARD_H / 2;
                        items.forEach((it, idx) => {
                            pos[it.node.id] = { x: sideX, y: startY + idx * ROW_STEP, w: CARD_W, h: CARD_H, colIdx };
                            renderNodes.push(it.node);
                        });
                    };
                    placeSide(leftItems, cx - 380 - CARD_W / 2 + 24, 0);
                    placeSide(rightItems, cx + 380 - CARD_W / 2 - 24, 2);

                    renderEdges = directEdges.filter(e => pos[e.source] && pos[e.target]);
                    return { pos, columns, renderNodes, renderEdges, worldW, worldH, egoCenterId };
                }

                // 默认模式：分域结构泳道图（columns）
                const groups = {};
                KG_CLUSTER_META.forEach(m => { groups[m.key] = []; });
                (nodes || []).forEach(n => {
                    const ck = kgClassifyCluster(n);
                    if (!groups[ck]) groups[ck] = [];
                    groups[ck].push(n);
                });

                const COL_PAD_X = 14;
                const COL_W = CARD_W + COL_PAD_X * 2;
                const COL_GAP = 84;
                const COL_HEAD_H = 42;
                const ROW_GAP = 10;
                const START_X = 24;
                const START_Y = 20;

                const activeMetas = KG_CLUSTER_META.filter(m => (groups[m.key] || []).length > 0);
                let maxColH = 380;

                activeMetas.forEach((meta, colIdx) => {
                    const items = (groups[meta.key] || []).slice().sort((a, b) => {
                        const rankA = (a.kind === 'server' ? 3 : (a.locked || a.pinned ? 2 : (a.kind === 'handoff' ? 1 : 0)));
                        const rankB = (b.kind === 'server' ? 3 : (b.locked || b.pinned ? 2 : (b.kind === 'handoff' ? 1 : 0)));
                        if (rankA !== rankB) return rankB - rankA;
                        if ((b.degree || 0) !== (a.degree || 0)) return (b.degree || 0) - (a.degree || 0);
                        if ((b.read_count || 0) !== (a.read_count || 0)) return (b.read_count || 0) - (a.read_count || 0);
                        return String(a.slug || '').localeCompare(String(b.slug || ''));
                    });
                    const colX = START_X + colIdx * (COL_W + COL_GAP);
                    const colH = COL_HEAD_H + items.length * (CARD_H + ROW_GAP) + 14;
                    if (colH > maxColH) maxColH = colH;
                    columns.push({
                        ...meta,
                        colIdx,
                        x: colX,
                        y: START_Y,
                        w: COL_W,
                        h: colH,
                        count: items.length
                    });
                    items.forEach((n, rowIdx) => {
                        pos[n.id] = {
                            x: colX + COL_PAD_X,
                            y: START_Y + COL_HEAD_H + rowIdx * (CARD_H + ROW_GAP),
                            w: CARD_W,
                            h: CARD_H,
                            colIdx
                        };
                        renderNodes.push(n);
                    });
                });

                worldW = Math.max(400, START_X * 2 + activeMetas.length * COL_W + Math.max(0, activeMetas.length - 1) * COL_GAP);
                worldH = maxColH + START_Y * 2;
                renderEdges = (edges || []).filter(e => pos[e.source] && pos[e.target]);
                return { pos, columns, renderNodes, renderEdges, worldW, worldH, egoCenterId };
            }, [nodes, edges, allNodes, allEdges, topHubs, layoutMode, selectedId]);

            // 自动适配视口：完整展示所有分域列且字号清晰可读，不压缩成芝麻点
            const fitToViewport = useCallback(() => {
                const padX = 24;
                const padY = 20;
                if (layoutMode === 'ego') {
                    const kx = (viewSize.w - padX * 2) / Math.max(300, layout.worldW);
                    const ky = (viewSize.h - padY * 2) / Math.max(300, layout.worldH);
                    const k = Math.max(0.58, Math.min(1.02, Math.min(kx, ky)));
                    setTransform({
                        k,
                        x: (viewSize.w - layout.worldW * k) / 2,
                        y: (viewSize.h - layout.worldH * k) / 2
                    });
                } else {
                    const kx = (viewSize.w - padX * 2) / Math.max(300, layout.worldW);
                    const k = Math.max(0.62, Math.min(0.96, kx));
                    setTransform({
                        k,
                        x: Math.max(16, (viewSize.w - layout.worldW * k) / 2),
                        y: 12
                    });
                }
            }, [viewSize.w, viewSize.h, layout.worldW, layout.worldH, layoutMode]);

            const layoutSig = layoutMode + '|' + (layout.renderNodes.length) + '|' + (layout.egoCenterId || '') + '|' + layout.worldW;
            useEffect(() => {
                fitToViewport();
            }, [layoutSig, viewSize.w, viewSize.h]);

            // 搜索定位居中到指定卡片
            useEffect(() => {
                if (!focusNodeId || !layout.pos[focusNodeId]) return;
                const b = layout.pos[focusNodeId];
                const cx = b.x + b.w / 2;
                const cy = b.y + b.h / 2;
                setTransform(prev => {
                    const k = Math.max(0.92, prev.k);
                    return { k, x: viewSize.w / 2 - cx * k, y: viewSize.h / 2 - cy * k };
                });
            }, [focusNodeId]);

            const activeFocusId = hoverId || (layoutMode === 'ego' ? null : selectedId);
            const neighborSet = useMemo(() => {
                if (!activeFocusId) return null;
                const s = new Set([activeFocusId]);
                layout.renderEdges.forEach(e => {
                    if (e.source === activeFocusId) s.add(e.target);
                    if (e.target === activeFocusId) s.add(e.source);
                });
                return s;
            }, [activeFocusId, layout.renderEdges]);

            const onWheel = (e) => {
                e.preventDefault();
                // Shift+滚轮或触控板缩放，普通滚轮支持平滑缩放（也支持拖拽平移）
                const rect = wrapRef.current ? wrapRef.current.getBoundingClientRect() : null;
                if (!rect) return;
                if (e.ctrlKey || Math.abs(e.deltaX) === 0 && layoutMode === 'ego') {
                    const mx = e.clientX - rect.left;
                    const my = e.clientY - rect.top;
                    const factor = e.deltaY < 0 ? 1.12 : 0.89;
                    setTransform(prev => {
                        const nextK = Math.max(0.38, Math.min(2.2, prev.k * factor));
                        const ratio = nextK / prev.k;
                        return { k: nextK, x: mx - (mx - prev.x) * ratio, y: my - (my - prev.y) * ratio };
                    });
                } else {
                    // 分域图模式下普通滚轮自然上下滚动浏览所有卡片，按住 Ctrl 滚轮缩放
                    setTransform(prev => ({
                        ...prev,
                        x: prev.x - e.deltaX * 0.85,
                        y: prev.y - e.deltaY * 0.85
                    }));
                }
            };

            const onPointerDownBg = (e) => {
                if (e.button !== 0) return;
                setPanning(true);
                dragRef.current = { startX: e.clientX, startY: e.clientY, origX: transform.x, origY: transform.y, moved: false };
            };

            const onPointerMove = (e) => {
                const d = dragRef.current;
                if (!d) return;
                const dx = e.clientX - d.startX;
                const dy = e.clientY - d.startY;
                if (Math.abs(dx) > 3 || Math.abs(dy) > 3) d.moved = true;
                setTransform(prev => ({ ...prev, x: d.origX + dx, y: d.origY + dy }));
            };

            const onPointerUp = () => {
                const d = dragRef.current;
                dragRef.current = null;
                setPanning(false);
                if (d && !d.moved && layoutMode === 'columns' && selectedId) {
                    onSelect && onSelect(null);
                }
            };

            const buildEdgePath = (e) => {
                const a = layout.pos[e.source];
                const b = layout.pos[e.target];
                if (!a || !b) return null;
                const ay = a.y + a.h / 2;
                const by = b.y + b.h / 2;
                if (a.colIdx === b.colIdx) {
                    // 同列内部关系走列右侧弧线，绝不穿透卡片文字
                    const rx = a.x + a.w;
                    const arc = Math.min(68, 24 + Math.abs(by - ay) * 0.14);
                    const d = `M ${rx} ${ay} C ${rx + arc} ${ay}, ${rx + arc} ${by}, ${rx} ${by}`;
                    return { d, mx: rx + arc * 0.72, my: (ay + by) / 2 };
                }
                const leftToRight = a.x < b.x;
                const x1 = leftToRight ? (a.x + a.w) : a.x;
                const x2 = leftToRight ? b.x : (b.x + b.w);
                const dx = Math.max(42, Math.abs(x2 - x1) * 0.46);
                const c1x = leftToRight ? (x1 + dx) : (x1 - dx);
                const c2x = leftToRight ? (x2 - dx) : (x2 + dx);
                const d = `M ${x1} ${ay} C ${c1x} ${ay}, ${c2x} ${by}, ${x2} ${by}`;
                return { d, mx: (x1 + x2) / 2, my: (ay + by) / 2 };
            };

            const cardBg = isDark ? '#131d31' : '#ffffff';
            const cardBorder = isDark ? '#283652' : '#e2e8f0';
            const textPrimary = isDark ? '#f1f5f9' : '#0f172a';
            const textMuted = isDark ? '#94a3b8' : '#64748b';

            return (
                <div
                    ref={wrapRef}
                    className={'kg-canvas-wrap' + (panning ? ' is-panning' : '')}
                    onWheel={onWheel}
                    onPointerDown={onPointerDownBg}
                    onPointerMove={onPointerMove}
                    onPointerUp={onPointerUp}
                    onPointerLeave={onPointerUp}
                >
                    <svg width="100%" height="100%" style={{ display: 'block' }}>
                        <defs>
                            <marker id="kg-arr-blue" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                                <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill={isDark ? '#60a5fa' : '#2563eb'} />
                            </marker>
                            <marker id="kg-arr-green" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                                <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#059669" />
                            </marker>
                            <marker id="kg-arr-teal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                                <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#0f766e" />
                            </marker>
                            <marker id="kg-arr-indigo" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                                <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#4f46e5" />
                            </marker>
                            <marker id="kg-arr-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                                <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#ef4444" />
                            </marker>
                            <marker id="kg-arr-amber" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                                <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#d97706" />
                            </marker>
                        </defs>

                        <g transform={`translate(${transform.x},${transform.y}) scale(${transform.k})`}>
                            {/* 分域列背景泳道 */}
                            {layout.columns.map(col => (
                                <g key={col.key}>
                                    <rect
                                        x={col.x}
                                        y={col.y}
                                        width={col.w}
                                        height={col.h}
                                        rx={12}
                                        fill={isDark ? col.tintDark : col.tintLight}
                                        stroke={isDark ? 'rgba(148,163,184,0.16)' : 'rgba(148,163,184,0.28)'}
                                        strokeWidth={1}
                                    />
                                    <circle cx={col.x + 18} cy={col.y + 22} r={4.5} fill={col.color} />
                                    <text x={col.x + 30} y={col.y + 26} fontSize={12.5} fontWeight={600} fill={textPrimary}>
                                        {col.title}
                                    </text>
                                    <text x={col.x + col.w - 14} y={col.y + 26} textAnchor="end" fontSize={11.5} fill={textMuted}>
                                        {col.count}
                                    </text>
                                </g>
                            ))}

                            {/* 关系连线（默认克制柔和，悬停或聚焦时高亮并显示关系语义标签） */}
                            {layout.renderEdges.map(e => {
                                const geom = buildEdgePath(e);
                                if (!geom) return null;
                                const isDirect = layoutMode === 'ego'
                                    ? (!hoverId || e.source === hoverId || e.target === hoverId)
                                    : (!activeFocusId || e.source === activeFocusId || e.target === activeFocusId);
                                const isHighlighted = layoutMode === 'ego'
                                    ? (!hoverId || e.source === hoverId || e.target === hoverId)
                                    : (!!activeFocusId && (e.source === activeFocusId || e.target === activeFocusId));
                                const stroke = kgEdgeColor(e.kind, isDark);
                                const dash = e.kind === 'broken_link' ? '5 4' : (e.kind === 'superseded' ? '4 3' : undefined);
                                const markerId = e.kind === 'broken_link' ? 'url(#kg-arr-red)'
                                    : e.kind === 'superseded' ? 'url(#kg-arr-amber)'
                                        : e.kind === 'project_server' ? 'url(#kg-arr-green)'
                                            : e.kind === 'project_handoff' ? 'url(#kg-arr-indigo)'
                                                : e.kind === 'hierarchy' ? 'url(#kg-arr-teal)'
                                                    : 'url(#kg-arr-blue)';
                                const opacity = layoutMode === 'ego'
                                    ? (isDirect ? 0.85 : 0.14)
                                    : (activeFocusId ? (isHighlighted ? 0.92 : 0.04) : 0.22);
                                const showTag = (layoutMode === 'ego' && isDirect && e.label) || (isHighlighted && e.label);

                                return (
                                    <g key={e.id} style={{ pointerEvents: 'none' }}>
                                        <path
                                            d={geom.d}
                                            fill="none"
                                            stroke={stroke}
                                            strokeWidth={isHighlighted ? 2.1 : (layoutMode === 'ego' ? 1.7 : 1.15)}
                                            strokeDasharray={dash}
                                            opacity={opacity}
                                            markerEnd={isHighlighted || layoutMode === 'ego' ? markerId : undefined}
                                        />
                                        {showTag && (
                                            <g transform={`translate(${geom.mx},${geom.my})`}>
                                                <rect
                                                    x={-34}
                                                    y={-10}
                                                    width={68}
                                                    height={18}
                                                    rx={9}
                                                    fill={isDark ? '#0f172a' : '#ffffff'}
                                                    stroke={stroke}
                                                    strokeWidth={1}
                                                    opacity={0.96}
                                                />
                                                <text
                                                    y={3}
                                                    textAnchor="middle"
                                                    fontSize={10}
                                                    fontWeight={500}
                                                    fill={stroke}
                                                >
                                                    {kgTrimTitle(e.label, 8)}
                                                </text>
                                            </g>
                                        )}
                                    </g>
                                );
                            })}

                            {/* 可读卡片节点（每张卡展示完整中文标题、语义色条、度数徽标，彻底告别密密麻麻无名圆点） */}
                            {layout.renderNodes.map(n => {
                                const b = layout.pos[n.id];
                                if (!b) return null;
                                const accent = kgNodeAccent(n);
                                const isSel = n.id === selectedId || (layoutMode === 'ego' && n.id === layout.egoCenterId);
                                const isHover = n.id === hoverId;
                                const isDimmed = layoutMode === 'columns' && neighborSet && !neighborSet.has(n.id);
                                const titleText = kgTrimTitle(n.label || n.slug, b.isHero ? 16 : 13);

                                return (
                                    <g
                                        key={n.id}
                                        transform={`translate(${b.x},${b.y})`}
                                        style={{ cursor: 'pointer', transition: 'opacity 140ms ease' }}
                                        opacity={isDimmed ? 0.16 : 1}
                                        onPointerDown={(ev) => ev.stopPropagation()}
                                        onClick={(ev) => {
                                            ev.stopPropagation();
                                            onSelect && onSelect(n.id);
                                        }}
                                        onMouseEnter={() => setHoverId(n.id)}
                                        onMouseLeave={() => setHoverId(prev => (prev === n.id ? null : prev))}
                                    >
                                        {/* 卡片底板 */}
                                        <rect
                                            width={b.w}
                                            height={b.h}
                                            rx={b.isHero ? 10 : 8}
                                            fill={cardBg}
                                            stroke={isSel || isHover ? accent : (n.kind === 'broken' ? '#ef4444' : cardBorder)}
                                            strokeWidth={isSel ? 2.2 : (isHover ? 1.8 : 1)}
                                            strokeDasharray={n.kind === 'broken' ? '4 2' : undefined}
                                        />
                                        {/* 左侧语义色条 */}
                                        <rect
                                            x={1}
                                            y={1}
                                            width={4.5}
                                            height={b.h - 2}
                                            rx={3}
                                            fill={accent}
                                        />
                                        {/* 标题 */}
                                        <text
                                            x={14}
                                            y={b.isHero ? 24 : 23}
                                            fontSize={b.isHero ? 13 : 12}
                                            fontWeight={isSel || b.isHero || n.kind === 'server' ? 600 : 500}
                                            fill={textPrimary}
                                            style={{ pointerEvents: 'none' }}
                                        >
                                            {titleText}
                                        </text>
                                        {/* 中心主卡副标题显示 slug */}
                                        {b.isHero && (
                                            <text
                                                x={14}
                                                y={44}
                                                fontSize={10.5}
                                                fill={textMuted}
                                                style={{ pointerEvents: 'none' }}
                                            >
                                                {kgTrimTitle(n.slug, 28)} · {n.degree || 0} 条关联
                                            </text>
                                        )}
                                        {/* 右侧状态点与度数胶囊 */}
                                        {!b.isHero && (
                                            <g transform={`translate(${b.w - 10}, ${b.h / 2})`}>
                                                {n.open_flags > 0 && (
                                                    <circle cx={-34} cy={0} r={3.5} fill="#f59e0b" />
                                                )}
                                                {n.locked && (
                                                    <circle cx={n.open_flags > 0 ? -44 : -34} cy={0} r={3} fill="#0f766e" />
                                                )}
                                                {(n.degree || 0) > 0 && (
                                                    <>
                                                        <rect
                                                            x={-24}
                                                            y={-9}
                                                            width={22}
                                                            height={18}
                                                            rx={9}
                                                            fill={isDark ? 'rgba(148,163,184,0.16)' : '#f1f5f9'}
                                                        />
                                                        <text
                                                            x={-13}
                                                            y={3.5}
                                                            textAnchor="middle"
                                                            fontSize={10.5}
                                                            fontWeight={600}
                                                            fill={textMuted}
                                                            style={{ pointerEvents: 'none' }}
                                                        >
                                                            {n.degree}
                                                        </text>
                                                    </>
                                                )}
                                            </g>
                                        )}
                                    </g>
                                );
                            })}
                        </g>
                    </svg>

                    <div className="kg-legend">
                        <span className="kg-legend-item"><span className="kg-legend-dot" style={{ background: '#059669' }} />服务器/托管</span>
                        <span className="kg-legend-item"><span className="kg-legend-dot" style={{ background: '#2563eb' }} />项目/互链</span>
                        <span className="kg-legend-item"><span className="kg-legend-dot" style={{ background: '#0f766e' }} />规范/层级</span>
                        <span className="kg-legend-item"><span className="kg-legend-dot" style={{ background: '#4f46e5' }} />任务接力</span>
                        <span className="kg-legend-item"><span className="kg-legend-dot" style={{ border: '1.5px dashed #dc2626', background: 'transparent' }} />死链</span>
                        <span style={{ opacity: 0.7 }}>· 悬停高亮 1 跳 · 滚轮上下浏览 · Ctrl+滚轮缩放</span>
                    </div>

                    <div className="kg-zoom-controls">
                        <Button size="small" onClick={() => setTransform(p => ({ ...p, k: Math.min(2.2, p.k * 1.18) }))}>+</Button>
                        <Button size="small" onClick={() => setTransform(p => ({ ...p, k: Math.max(0.38, p.k * 0.84) }))}>−</Button>
                        <Button size="small" onClick={fitToViewport}>适应画布</Button>
                    </div>
                </div>
            );
        }

        // 轻量数字平滑滚变组件（纯 RAF 380ms 缓出，支持小数位、静音直出与无障碍降级）
        function AnimatedNumber({ value, decimals = 0, suffix = '', enabled = true }) {
            const num = (value === null || value === undefined || value === '' || Number.isNaN(Number(value))) ? null : Number(value);
            const [display, setDisplay] = useState(num);
            const prevRef = useRef(num);
            const rafRef = useRef(null);

            useEffect(() => {
                if (rafRef.current) {
                    cancelAnimationFrame(rafRef.current);
                    rafRef.current = null;
                }
                if (num === null) {
                    prevRef.current = null;
                    setDisplay(null);
                    return;
                }
                const from = prevRef.current;
                prevRef.current = num;
                const reduced = typeof window !== 'undefined' && window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
                if (!enabled || reduced || from === null || from === num) {
                    setDisplay(num);
                    return;
                }
                const start = performance.now();
                const duration = 380;
                const tick = (now) => {
                    const p = Math.min(1, (now - start) / duration);
                    const eased = 1 - Math.pow(1 - p, 3);
                    const cur = from + (num - from) * eased;
                    setDisplay(cur);
                    if (p < 1) {
                        rafRef.current = requestAnimationFrame(tick);
                    } else {
                        setDisplay(num);
                        rafRef.current = null;
                    }
                };
                rafRef.current = requestAnimationFrame(tick);
                return () => {
                    if (rafRef.current) cancelAnimationFrame(rafRef.current);
                };
            }, [num, enabled]);

            if (display === null) return '-';
            return (decimals > 0 ? display.toFixed(decimals) : String(Math.round(display))) + suffix;
        }

        // 顶部 KPI 1 实时心电脉冲条（纯 SVG 16 槽 × 2 秒 = 近 32 秒 WebSocket 实时节拍）
        function LivePulseSparkline({ buckets, live, enabled }) {
            const list = Array.isArray(buckets) && buckets.length > 0 ? buckets : [];
            const maxVal = Math.max(2, ...list.map(b => (b && b.total) || 0));
            const sum30s = list.reduce((acc, b) => acc + ((b && b.total) || 0), 0);
            const barW = 5;
            const gap = 3;
            const totalW = list.length * (barW + gap) - gap;
            return (
                <div className="ck-spark-wrap" title="近 32 秒 WebSocket 实时事件节拍（每格 2 秒）">
                    <svg className="ck-spark-svg" viewBox={`0 0 ${Math.max(60, totalW)} 18`} preserveAspectRatio="none">
                        {list.map((b, i) => {
                            const cnt = (b && b.total) || 0;
                            const hasDeny = (b && b.deny) > 0;
                            const isLatest = i === list.length - 1;
                            const h = cnt > 0 ? Math.max(4, Math.min(17, Math.round((cnt / maxVal) * 16) + 2)) : (live && enabled && isLatest ? 3 : 2);
                            const y = 18 - h;
                            const fill = hasDeny
                                ? '#ef4444'
                                : (cnt > 0
                                    ? (isLatest ? '#22c55e' : 'var(--color-primary)')
                                    : (live && isLatest ? 'rgba(34, 197, 94, 0.45)' : 'var(--color-border-strong)'));
                            const opacity = cnt > 0 ? (isLatest ? 1 : 0.78) : (live ? 0.5 : 0.25);
                            return (
                                <rect
                                    key={i}
                                    className="ck-spark-bar"
                                    x={i * (barW + gap)}
                                    y={y}
                                    width={barW}
                                    height={h}
                                    rx={1.5}
                                    fill={fill}
                                    opacity={opacity}
                                />
                            );
                        })}
                    </svg>
                    <span className="ck-spark-rate">
                        {!live ? '离线' : (sum30s > 0 ? `30s ${sum30s}帧` : '待机监听')}
                    </span>
                </div>
            );
        }

        function App() {
            const [auth, setAuth] = useState({ loading: true, ok: false, user: null });
            const [isDark, setIsDark] = useState(() => localStorage.getItem('theme') === 'dark');
            const [tab, setTab] = useState(readTabFromHash);
            const [viewMode, setViewMode] = useState(() => {
                try { return localStorage.getItem('vault_view_mode') === 'cockpit' ? 'cockpit' : 'manage'; }
                catch (e) { return 'manage'; }
            });
            const [cockpitInsights, setCockpitInsights] = useState(null);
            const [cockpitFeedFilter, setCockpitFeedFilter] = useState('all');
            const [liveFlowPulse, setLiveFlowPulse] = useState(null);
            const [cockpitEventModal, setCockpitEventModal] = useState(null);
            const cockpitRefreshTimerRef = useRef(null);
            const pulseClearTimerRef = useRef(null);

            // 全驾驶舱实时联动状态（心电脉冲条 / 网关四步流水灯 / 事件流滑入 NEW 标 / 热点+1 跃动 / KPI 增量）
            const [sparkBuckets, setSparkBuckets] = useState(() => Array.from({ length: 16 }, () => ({ total: 0, deny: 0 })));
            const [wsBeatSeq, setWsBeatSeq] = useState(0);
            const [freshFeedMap, setFreshFeedMap] = useState({});
            const [hoverFeedPreview, setHoverFeedPreview] = useState(null);
            const [gatewayStage, setGatewayStage] = useState({ step: 0, deny: false, uid: 0 });
            const [nodeBumpMap, setNodeBumpMap] = useState({});
            const [hotReadHits, setHotReadHits] = useState({});
            const [freshZeroQueries, setFreshZeroQueries] = useState({});
            const [kpiFlash, setKpiFlash] = useState({});
            const [liveAgentPresence, setLiveAgentPresence] = useState({});
            const [presenceTick, setPresenceTick] = useState(0);
            const [collisionAlerts, setCollisionAlerts] = useState([]);
            const [quickGuideTab, setQuickGuideTab] = useState('ios');
            const gwTimersRef = useRef([]);
            const prevKpiRef = useRef({ init: false, memories: null, searches: null, hitRate: null, todo: null });
            const prevInsightsSnapRef = useRef({ init: false, topCounts: {}, zeroCounts: {} });

            // 实时 Agent 操作动画浮窗（右下角纵深堆叠遥测面板，全视图生效，悬停自动暂停）
            const [liveToastsEnabled, setLiveToastsEnabled] = useState(() => {
                try { return localStorage.getItem('vault_live_toast') !== '0'; }
                catch (e) { return true; }
            });
            const [liveToasts, setLiveToasts] = useState([]);
            const [liveDockHovered, setLiveDockHovered] = useState(false);
            const [liveOverflowCount, setLiveOverflowCount] = useState(0);
            const liveToastExitTimersRef = useRef({});
            const livePreviewCacheRef = useRef({});
            const liveCatalogRef = useRef({ memories: [], handoffs: [] });

            // 主驾驶舱：从右侧「03 · 存储池与出口」对应卡片原地弹出、分场景演出（逐行阅读 / Diff 删改打字 / 检索扫描 / 闸门校验）、完成后缩回存储池
            const topologyRef = useRef(null);
            const poolNodeRefs = useRef({});
            const stageQueueRef = useRef([]);
            const stageReplayIdxRef = useRef(0);
            const stageAbsorbTimerRef = useRef(null);
            const [vaultStage, setVaultStage] = useState(null);
            const [stageStep, setStageStep] = useState(0);
            const [stageHovered, setStageHovered] = useState(false);
            const [stagePinned, setStagePinned] = useState(false);
            const [absorbedPool, setAbsorbedPool] = useState('');

            const measurePoolAnchor = useCallback((poolKey) => {
                const topo = topologyRef.current;
                const node = poolNodeRefs.current && poolNodeRefs.current[poolKey];
                if (!topo || !node) {
                    return { flyX: 260, flyY: -40, compact: true };
                }
                const topoRect = topo.getBoundingClientRect();
                const nodeRect = node.getBoundingClientRect();
                const compact = topoRect.width < 760;
                if (compact) {
                    return { flyX: 0, flyY: 40, compact: true };
                }
                const topoCenterX = topoRect.width / 2;
                const topoCenterY = topoRect.height / 2;
                const nodeCenterX = (nodeRect.left - topoRect.left) + nodeRect.width / 2;
                const nodeCenterY = (nodeRect.top - topoRect.top) + nodeRect.height / 2;
                return {
                    flyX: Math.round(nodeCenterX - topoCenterX),
                    flyY: Math.round(nodeCenterY - topoCenterY),
                    compact: false
                };
            }, []);

            const buildStagePayload = useCallback((entry, preview, opts) => {
                const cached = (entry.id && livePreviewCacheRef.current[entry.id]) || null;
                const finalPreview = preview || cached || null;
                if (entry.id && preview) {
                    livePreviewCacheRef.current[entry.id] = preview;
                }
                const meta = resolveLiveCardMeta(entry, finalPreview);
                let pv = { ...(meta.preview || {}) };
                if (!finalPreview && entry.decision !== 'deny') {
                    const cat = liveCatalogRef.current || {};
                    if (entry.target_type === 'memory' && Array.isArray(cat.memories)) {
                        const hitMem = cat.memories.find(m => m.slug === entry.target_name || m.id === entry.target_name);
                        if (hitMem) {
                            pv = {
                                ...pv,
                                title: hitMem.title || pv.title,
                                subtitle: hitMem.slug + (hitMem.category ? ' · ' + hitMem.category : ''),
                                snippet: pv.snippet || hitMem.summary || '',
                                target_id: hitMem.id
                            };
                        }
                    } else if (entry.target_type === 'handoff' && Array.isArray(cat.handoffs)) {
                        const hitH = cat.handoffs.find(h => h.project === entry.target_name || h.id === entry.target_name);
                        if (hitH) {
                            const hLines = [];
                            if (hitH.summary) hLines.push('摘要: ' + hitH.summary.slice(0, 84));
                            (hitH.done || []).slice(0, 3).forEach(x => hLines.push('✓ ' + String(x).slice(0, 84)));
                            (hitH.next_steps || []).slice(0, 2).forEach(x => hLines.push('→ ' + String(x).slice(0, 84)));
                            const hDiff = [];
                            (hitH.done || []).slice(0, 3).forEach(x => hDiff.push({ op: '+', text: String(x).slice(0, 88) }));
                            (hitH.blockers || []).slice(0, 2).forEach(x => hDiff.push({ op: '-', text: '阻塞: ' + String(x).slice(0, 82) }));
                            pv = {
                                ...pv,
                                title: hitH.title || pv.title,
                                subtitle: hitH.project + (hitH.branch ? ' · ' + hitH.branch : ''),
                                snippet: pv.snippet || hitH.summary || '',
                                content_lines: (pv.content_lines && pv.content_lines.length > 0) ? pv.content_lines : hLines,
                                diff_lines: (pv.diff_lines && pv.diff_lines.length > 0) ? pv.diff_lines : hDiff,
                                diff_stats: pv.diff_stats || `完成 ${(hitH.done || []).length} · 待办 ${(hitH.next_steps || []).length}`,
                                target_id: hitH.id
                            };
                        }
                    } else if (entry.target_type === 'server' && Array.isArray(cat.servers)) {
                        const hitS = cat.servers.find(s => s.alias === entry.target_name || s.id === entry.target_name);
                        if (hitS) {
                            const sLines = [`SSH: ${hitS.ssh_user || 'root'}@${hitS.host}:${hitS.port || 22}`];
                            if (hitS.proxy_jump) sLines.push('跳板链路: ' + hitS.proxy_jump);
                            if (hitS.role_tags && hitS.role_tags.length) sLines.push('角色标签: ' + hitS.role_tags.join(' · '));
                            (hitS.services || []).slice(0, 3).forEach(svc => sLines.push(`服务: ${svc.name}${svc.port ? ' (' + svc.port + ')' : ''}`));
                            pv = {
                                ...pv,
                                title: hitS.name || pv.title,
                                subtitle: hitS.alias + (hitS.region ? ' · ' + hitS.region : ''),
                                snippet: pv.snippet || hitS.notes || '',
                                content_lines: (pv.content_lines && pv.content_lines.length > 0) ? pv.content_lines : sLines,
                                target_id: hitS.id
                            };
                        }
                    } else if (entry.target_type === 'prompt' && Array.isArray(cat.prompts)) {
                        const hitP = cat.prompts.find(p => p.name === entry.target_name || p.id === entry.target_name);
                        if (hitP) {
                            pv = {
                                ...pv,
                                title: hitP.title || pv.title,
                                subtitle: hitP.name + (hitP.category ? ' · ' + hitP.category : ''),
                                snippet: pv.snippet || hitP.description || '',
                                content_lines: (pv.content_lines && pv.content_lines.length > 0) ? pv.content_lines : extractCleanLines(hitP.template || hitP.description || '', 6),
                                target_id: hitP.id
                            };
                        }
                    }
                }
                const mode = resolveStageMode(entry);
                const pool = mapAuditTargetPool(entry) || 'memory';
                const uid = (entry.id || 'stage') + '-' + Date.now() + '-' + Math.random().toString(36).slice(2, 6);
                let needsHydrate = '';
                if (!finalPreview && entry.decision !== 'deny') {
                    if (entry.target_type === 'memory' && entry.target_name && entry.target_name !== '*') {
                        needsHydrate = 'memory';
                    } else if (entry.action === 'mcp.search' && pv.hits_count !== 0 && (!pv.matches || pv.matches.length === 0) && (pv.query || entry.target_name)) {
                        needsHydrate = 'search';
                    }
                }
                return {
                    uid,
                    entry,
                    preview: pv,
                    tone: meta.tone,
                    icon: meta.icon,
                    mode,
                    pool,
                    phase: 'opening',
                    isReplay: !!(opts && opts.isReplay),
                    anchor: measurePoolAnchor(pool),
                    needsHydrate
                };
            }, [measurePoolAnchor]);

            const hydrateStageMemoryIfNeeded = useCallback((item) => {
                if (!item || !item.needsHydrate) return;
                if (item.needsHydrate === 'search') {
                    const q = String(item.preview.query || item.entry.target_name || '').trim();
                    if (!q) return;
                    const modeLabelMap = {
                        fts_and: '精确命中',
                        fts_or: '多词扩展',
                        token_fallback: '同义词/拆词',
                        semantic_rrf: '语义向量',
                        like_fallback: '模糊兜底'
                    };
                    api('/api/vault/search?q=' + encodeURIComponent(q) + '&limit=3').then((list) => {
                        if (!Array.isArray(list) || list.length === 0) return;
                        const matches = list.slice(0, 3).map(h => ({
                            type: h.type || 'memory',
                            key: h.key || h.id,
                            title: h.title || h.key,
                            reason: modeLabelMap[h.match_mode] || ''
                        }));
                        setVaultStage(prev => {
                            if (!prev || prev.uid !== item.uid) return prev;
                            return {
                                ...prev,
                                needsHydrate: '',
                                preview: {
                                    ...prev.preview,
                                    matches
                                }
                            };
                        });
                    }).catch(() => {});
                    return;
                }
                const slugOrId = item.preview.target_id || item.entry.target_name;
                if (!slugOrId) return;
                api('/api/vault/memories/' + encodeURIComponent(slugOrId)).then(async (full) => {
                    if (!full || !full.id) return;
                    const lines = extractCleanLines(full.content || full.summary || '', 7);
                    let diffLines = item.preview.diff_lines;
                    let diffStats = item.preview.diff_stats;
                    if (item.mode === 'edit' && (!diffLines || diffLines.length === 0)) {
                        try {
                            const revs = await api('/api/vault/memories/' + encodeURIComponent(full.id) + '/revisions?limit=2');
                            if (Array.isArray(revs) && revs.length > 0 && revs[0].content) {
                                const d = computeQuickLineDiff(revs[0].content, full.content || '', 6);
                                if (d.lines.length > 0) {
                                    diffLines = d.lines;
                                    diffStats = d.stats || diffStats;
                                }
                            }
                        } catch (e) {}
                        if (!diffLines || diffLines.length === 0) {
                            diffLines = lines.slice(0, 5).map(t => ({ op: '+', text: t }));
                        }
                    }
                    setVaultStage(prev => {
                        if (!prev || prev.uid !== item.uid) return prev;
                        return {
                            ...prev,
                            needsHydrate: '',
                            preview: {
                                ...prev.preview,
                                title: full.title || prev.preview.title,
                                subtitle: full.slug + (full.category ? ' · ' + full.category : ''),
                                snippet: prev.preview.snippet || full.summary || '',
                                content_lines: (prev.preview.content_lines && prev.preview.content_lines.length > 0) ? prev.preview.content_lines : lines,
                                diff_lines: (prev.preview.diff_lines && prev.preview.diff_lines.length > 0) ? prev.preview.diff_lines : diffLines,
                                diff_stats: diffStats || prev.preview.diff_stats,
                                target_id: full.id
                            }
                        };
                    });
                }).catch(() => {});
            }, []);

            const startStageItem = useCallback((item) => {
                if (!item) return;
                const freshAnchor = measurePoolAnchor(item.pool);
                const next = { ...item, anchor: freshAnchor, phase: 'opening' };
                setStageStep(0);
                setStagePinned(false);
                setVaultStage(next);
                triggerFlowPulse(item.entry, 12000);
                hydrateStageMemoryIfNeeded(next);
            }, [measurePoolAnchor, hydrateStageMemoryIfNeeded]);

            const enqueueVaultStage = useCallback((entry, preview, opts) => {
                if (!entry) return;
                const force = !!(opts && opts.force);
                const immediate = !!(opts && opts.immediate);
                if (!force && !shouldAutoPopLiveEvent(entry)) return;
                const item = buildStagePayload(entry, preview, opts);
                if (immediate) {
                    stageQueueRef.current = [];
                    startStageItem(item);
                    return;
                }
                setVaultStage(cur => {
                    if (!cur) {
                        // 当前空闲：直接从对应存储池弹出
                        setTimeout(() => startStageItem(item), 0);
                        return null;
                    }
                    // 正在演出：按顺序排队（最多保留 5 条，避免突发调用积压过长）
                    stageQueueRef.current = [...stageQueueRef.current.slice(-4), item];
                    return cur;
                });
            }, [buildStagePayload, startStageItem]);

            const closeVaultStage = useCallback(() => {
                setStagePinned(false);
                setVaultStage(prev => (prev && prev.phase !== 'closing' ? { ...prev, phase: 'closing' } : prev));
            }, []);

            // 舞台生命周期与逐行阅读 / Diff 删改打字 / 检索扫描 / 闸门校验步进引擎
            useEffect(() => {
                if (!vaultStage) return;

                if (vaultStage.phase === 'opening') {
                    const t = setTimeout(() => {
                        setVaultStage(prev => (prev && prev.uid === vaultStage.uid && prev.phase === 'opening' ? { ...prev, phase: 'active' } : prev));
                    }, 420);
                    return () => clearTimeout(t);
                }

                if (vaultStage.phase === 'closing') {
                    const closedPool = vaultStage.pool;
                    const t = setTimeout(() => {
                        setVaultStage(null);
                        setStageStep(0);
                        setStageHovered(false);
                        setStagePinned(false);
                        setAbsorbedPool(closedPool);
                        if (stageAbsorbTimerRef.current) clearTimeout(stageAbsorbTimerRef.current);
                        stageAbsorbTimerRef.current = setTimeout(() => setAbsorbedPool(''), 560);
                        if (stageQueueRef.current.length > 0) {
                            const nextItem = stageQueueRef.current.shift();
                            setTimeout(() => startStageItem(nextItem), 180);
                        } else {
                            setLiveFlowPulse(null);
                        }
                    }, 380);
                    return () => clearTimeout(t);
                }

                if (stageHovered || stagePinned) return;

                if (vaultStage.phase === 'done') {
                    const holdMs = stageQueueRef.current.length > 0 ? 520 : 1050;
                    const t = setTimeout(() => {
                        setVaultStage(prev => (prev && prev.uid === vaultStage.uid && prev.phase === 'done' ? { ...prev, phase: 'closing' } : prev));
                    }, holdMs);
                    return () => clearTimeout(t);
                }

                // phase === 'active'
                const pv = vaultStage.preview || {};
                const mode = vaultStage.mode;
                const fast = stageQueueRef.current.length > 0;
                let totalSteps = 4;
                let stepMs = fast ? 360 : 540;
                if (mode === 'read') {
                    const cnt = (pv.content_lines && pv.content_lines.length) || 4;
                    totalSteps = Math.max(3, Math.min(7, cnt));
                    stepMs = fast ? 360 : 560;
                } else if (mode === 'edit') {
                    const cnt = (pv.diff_lines && pv.diff_lines.length) || 3;
                    totalSteps = Math.max(3, Math.min(6, cnt));
                    stepMs = fast ? 380 : 560;
                } else if (mode === 'search') {
                    const cnt = (pv.matches && pv.matches.length) || 1;
                    totalSteps = 1 + Math.min(3, cnt);
                    stepMs = stageStep === 0 ? (fast ? 520 : 760) : (fast ? 320 : 440);
                } else if (mode === 'gate') {
                    totalSteps = 4;
                    stepMs = fast ? 260 : 340;
                } else if (mode === 'flag') {
                    totalSteps = 3;
                    stepMs = fast ? 380 : 520;
                }

                const t = setTimeout(() => {
                    if (stageStep + 1 >= totalSteps) {
                        setStageStep(totalSteps);
                        setVaultStage(prev => (prev && prev.uid === vaultStage.uid && prev.phase === 'active' ? { ...prev, phase: 'done' } : prev));
                    } else {
                        setStageStep(s => s + 1);
                    }
                }, stepMs);
                return () => clearTimeout(t);
            }, [vaultStage, stageStep, stageHovered, stagePinned, startStageItem]);

            useEffect(() => () => {
                if (stageAbsorbTimerRef.current) clearTimeout(stageAbsorbTimerRef.current);
            }, []);

            const toggleLiveToasts = useCallback(() => {
                setLiveToastsEnabled(prev => {
                    const next = !prev;
                    try { localStorage.setItem('vault_live_toast', next ? '1' : '0'); } catch (e) {}
                    if (!next) {
                        setLiveToasts([]);
                        setLiveOverflowCount(0);
                        stageQueueRef.current = [];
                        setVaultStage(null);
                    }
                    message.info(next ? '已开启实时存储池弹出动画' : '已静音实时弹出动画（仍可点击列表行或回放查看）');
                    return next;
                });
            }, []);

            const dismissLiveToast = useCallback((uid) => {
                setLiveToasts(prev => prev.map(item => (item.uid === uid ? { ...item, exiting: true } : item)));
                if (liveToastExitTimersRef.current[uid]) clearTimeout(liveToastExitTimersRef.current[uid]);
                liveToastExitTimersRef.current[uid] = setTimeout(() => {
                    delete liveToastExitTimersRef.current[uid];
                    setLiveToasts(prev => prev.filter(item => item.uid !== uid));
                }, 230);
            }, []);

            const togglePinLiveToast = useCallback((uid) => {
                setLiveToasts(prev => prev.map(item => (
                    item.uid === uid ? { ...item, pinned: !item.pinned, remainingMs: item.ttlMs } : item
                )));
            }, []);

            const clearAllLiveToasts = useCallback(() => {
                Object.keys(liveToastExitTimersRef.current).forEach(k => {
                    clearTimeout(liveToastExitTimersRef.current[k]);
                    delete liveToastExitTimersRef.current[k];
                });
                setLiveToasts([]);
                setLiveOverflowCount(0);
            }, []);

            const pushLiveToast = useCallback((entry, preview, opts) => {
                if (!entry) return;
                const force = !!(opts && opts.force);
                const cached = (entry.id && livePreviewCacheRef.current[entry.id]) || null;
                const finalPreview = preview || cached || null;
                if (entry.id && preview) {
                    livePreviewCacheRef.current[entry.id] = preview;
                    const keys = Object.keys(livePreviewCacheRef.current);
                    if (keys.length > 120) {
                        delete livePreviewCacheRef.current[keys[0]];
                    }
                }
                if (!force && !shouldAutoPopLiveEvent(entry)) return;
                const meta = resolveLiveCardMeta(entry, finalPreview);
                // 历史回放无瞬时 preview 时，用前端已加载的 memories/handoffs 补全中文标题与摘要，提升可读性
                if (!finalPreview && entry.decision !== 'deny') {
                    const cat = liveCatalogRef.current || {};
                    if (entry.target_type === 'memory' && Array.isArray(cat.memories)) {
                        const hitMem = cat.memories.find(m => m.slug === entry.target_name || m.id === entry.target_name);
                        if (hitMem) {
                            meta.preview = {
                                ...meta.preview,
                                title: hitMem.title || meta.preview.title,
                                subtitle: hitMem.slug + (hitMem.category ? ' · ' + hitMem.category : ''),
                                snippet: meta.preview.snippet || hitMem.summary || '',
                                target_id: hitMem.id
                            };
                        }
                    } else if (entry.target_type === 'handoff' && Array.isArray(cat.handoffs)) {
                        const hitH = cat.handoffs.find(h => h.project === entry.target_name || h.id === entry.target_name);
                        if (hitH) {
                            meta.preview = {
                                ...meta.preview,
                                title: hitH.title || meta.preview.title,
                                subtitle: hitH.project + (hitH.branch ? ' · ' + hitH.branch : ''),
                                snippet: meta.preview.snippet || hitH.summary || '',
                                target_id: hitH.id
                            };
                        }
                    }
                }
                const uid = (entry.id || 'live') + '-' + Date.now() + '-' + Math.random().toString(36).slice(2, 6);
                const item = {
                    uid,
                    entry,
                    preview: meta.preview,
                    tone: meta.tone,
                    icon: meta.icon,
                    ttlMs: meta.ttlMs,
                    remainingMs: meta.ttlMs,
                    pinned: false,
                    exiting: false,
                    isReplay: !!(opts && opts.isReplay)
                };
                setLiveToasts(prev => {
                    const alive = prev.filter(x => !x.exiting);
                    const next = [...alive, item];
                    const maxVisible = (typeof window !== 'undefined' && window.matchMedia && window.matchMedia('(max-width: 768px)').matches) ? 1 : 3;
                    if (next.length > maxVisible) {
                        // 优先保留已钉住卡片，淘汰最早的非钉住卡片
                        let trimmed = next.slice();
                        let dropped = 0;
                        while (trimmed.length > maxVisible) {
                            const dropIdx = trimmed.findIndex(x => !x.pinned && x.uid !== uid);
                            if (dropIdx >= 0) {
                                trimmed.splice(dropIdx, 1);
                                dropped++;
                            } else {
                                trimmed.shift();
                                dropped++;
                            }
                        }
                        if (dropped > 0) setLiveOverflowCount(c => c + dropped);
                        return trimmed;
                    }
                    return next;
                });
            }, []);

            useEffect(() => {
                if (liveToasts.length === 0) {
                    if (liveOverflowCount > 0) setLiveOverflowCount(0);
                    return;
                }
                if (liveDockHovered) return;
                const timer = setInterval(() => {
                    const expired = [];
                    setLiveToasts(prev => prev.map(item => {
                        if (item.pinned || item.exiting) return item;
                        const nextMs = item.remainingMs - 200;
                        if (nextMs <= 0) {
                            expired.push(item.uid);
                            return { ...item, remainingMs: 0, exiting: true };
                        }
                        return { ...item, remainingMs: nextMs };
                    }));
                    expired.forEach(uid => {
                        if (liveToastExitTimersRef.current[uid]) clearTimeout(liveToastExitTimersRef.current[uid]);
                        liveToastExitTimersRef.current[uid] = setTimeout(() => {
                            delete liveToastExitTimersRef.current[uid];
                            setLiveToasts(curr => curr.filter(x => x.uid !== uid));
                        }, 230);
                    });
                }, 200);
                return () => clearInterval(timer);
            }, [liveToasts.length, liveDockHovered, liveOverflowCount]);

            useEffect(() => () => {
                Object.keys(liveToastExitTimersRef.current).forEach(k => clearTimeout(liveToastExitTimersRef.current[k]));
            }, []);

            const switchViewMode = useCallback((mode) => {
                const next = mode === 'cockpit' ? 'cockpit' : 'manage';
                setViewMode(next);
                try { localStorage.setItem('vault_view_mode', next); } catch (e) {}
            }, []);

            const mapAuditTargetPool = (entry) => {
                if (!entry) return '';
                const tt = (entry.target_type || '').toLowerCase();
                const act = (entry.action || '').toLowerCase();
                if (tt === 'memory' || act.includes('memory') || act.includes('bootstrap')) return 'memory';
                if (tt === 'handoff' || act.includes('handoff')) return 'handoff';
                if (tt === 'secret' || act.includes('secret')) return 'secret';
                if (tt === 'server' || tt === 'prompt' || act.includes('server') || act.includes('prompt')) return 'asset_prompt';
                if (tt === 'ops' || tt === 'backup' || act.includes('backup') || act.includes('digest') || act.includes('docker') || act.includes('alert')) return 'ops_backup';
                return 'memory';
            };

            const clearGatewayTimers = useCallback(() => {
                (gwTimersRef.current || []).forEach(id => clearTimeout(id));
                gwTimersRef.current = [];
            }, []);

            const triggerFlowPulse = useCallback((entry, durationMs) => {
                if (!entry) return;
                const isDeny = entry.decision === 'deny';
                const uid = Date.now() + Math.random();
                setLiveFlowPulse({
                    id: entry.id || String(Date.now()),
                    actorType: entry.actor_type || '',
                    actorName: entry.actor_name || 'unknown',
                    action: entry.action || '',
                    targetType: entry.target_type || '',
                    targetName: entry.target_name || '',
                    pool: mapAuditTargetPool(entry),
                    decision: isDeny ? 'deny' : 'allow',
                    reason: entry.reason || '',
                    at: entry.created_at || ''
                });
                // 网关四步流水灯：01 Token -> 02 RBAC/闸门（拦截则红灯停在02并微震）-> 03 检索/路由 -> 04 审计广播
                clearGatewayTimers();
                setGatewayStage({ step: 1, deny: false, uid });
                gwTimersRef.current.push(setTimeout(() => setGatewayStage({ step: 2, deny: isDeny, uid }), 140));
                if (!isDeny) {
                    gwTimersRef.current.push(setTimeout(() => setGatewayStage({ step: 3, deny: false, uid }), 300));
                    gwTimersRef.current.push(setTimeout(() => setGatewayStage({ step: 4, deny: false, uid }), 470));
                }
                if (pulseClearTimerRef.current) clearTimeout(pulseClearTimerRef.current);
                pulseClearTimerRef.current = setTimeout(() => {
                    setLiveFlowPulse(null);
                    setGatewayStage({ step: 0, deny: false, uid: 0 });
                }, durationMs || 4000);
            }, [clearGatewayTimers]);

            const classifyFeedTone = (entry) => {
                if (!entry) return 'read';
                if (entry.decision === 'deny') return 'deny';
                const act = String(entry.action || '');
                if (act.includes('search')) return 'search';
                if (act.includes('upsert') || act.includes('save') || act.includes('create') || act.includes('update') || act.includes('delete') || act.includes('batch') || act.includes('lock') || act.includes('resolve') || act.includes('archive') || act.includes('flag') || act.includes('reindex') || act.includes('distill')) {
                    return 'write';
                }
                return 'read';
            };

            const isConcreteLiveAction = (action, target) => {
                const t = String(target || '').trim();
                if (!t || t === '*') return false;
                return [
                    'mcp.upsert_memory', 'mcp.get_memory', 'mcp.search',
                    'mcp.save_handoff', 'mcp.get_handoff', 'mcp.session_bootstrap',
                    'mcp.get_server', 'mcp.flag_memory', 'mcp.get_secret',
                    'mcp.prompts_get', 'mcp.get_prompt', 'inbox.capture', 'inbox.quick_ingest'
                ].includes(action);
            };

            const describeAgentLiveSummary = (action, target) => {
                const raw = String(target || '').trim();
                const t = raw === '*' ? '' : (raw.length > 36 ? raw.slice(0, 36) + '…' : raw);
                switch (action) {
                    case 'mcp.upsert_memory': return t ? `正在改 ${t}` : '正在写入共享记忆';
                    case 'mcp.get_memory': return t ? `正在读 ${t}` : '正在读取共享记忆';
                    case 'mcp.search': return t ? `正在搜 ${t}` : '正在检索知识库';
                    case 'mcp.save_handoff': return t ? `正在交接 ${t}` : '正在更新任务接力棒';
                    case 'mcp.get_handoff': return t ? `正在接手 ${t}` : '正在读取任务接力棒';
                    case 'mcp.session_bootstrap': return t ? `正在开工 ${t}` : '正在拉取开工上下文';
                    case 'mcp.get_server': return t ? `正在查服务器 ${t}` : '正在查阅服务器档案';
                    case 'mcp.flag_memory': return t ? `正在标疑 ${t}` : '正在标记存疑记忆';
                    case 'mcp.get_secret': return t ? `正在取密钥 ${t}` : '正在读取授权密钥';
                    case 'mcp.prompts_get':
                    case 'mcp.get_prompt': return t ? `正在用模板 ${t}` : '正在调用 Prompt 模板';
                    case 'inbox.capture':
                    case 'inbox.quick_ingest': return t ? `正在采集 ${t}` : '正在投递收件箱线索';
                    case 'mcp.prompts_list':
                    case 'mcp.list_prompts': return '正在拉取 Prompt 模板';
                    case 'mcp.list_memories': return '正在浏览记忆清单';
                    default: {
                        const short = String(action || '').replace(/^mcp\./, '');
                        return t ? `正在执行 ${short} · ${t}` : `正在执行 ${short || 'MCP'}`;
                    }
                }
            };

            const fmtRelativeAgo = (tsMs, nowMs) => {
                if (!tsMs || !Number.isFinite(tsMs)) return '';
                const sec = Math.max(0, Math.floor((nowMs - tsMs) / 1000));
                if (sec < 5) return '刚刚';
                if (sec < 60) return `${sec}s前`;
                const min = Math.floor(sec / 60);
                if (min < 60) return `${min}m前`;
                return `${Math.floor(min / 60)}h前`;
            };

            const buildAgentHandoffPrompt = (agentObj, liveInfo) => {
                if (!agentObj) return '';
                const name = agentObj.agent_name || '前序 Agent';
                const proj = String(agentObj.last_project || '').trim();
                const recentList = Array.isArray(agentObj.recent_targets) ? agentObj.recent_targets.filter(Boolean) : [];
                const target = String((liveInfo && liveInfo.target) || agentObj.current_target || recentList[0] || agentObj.last_target || '').trim();
                const cleanTarget = target && target !== '*' ? target : '';
                const summary = String((liveInfo && liveInfo.summary) || agentObj.current_summary || '').trim();
                if (proj && cleanTarget && cleanTarget !== proj) {
                    return `请先调用 home-vault 的 session_bootstrap(project="${proj}") 与 get_memory("${cleanTarget}") 接手上下文。刚刚 ${name} ${summary || ('处理了 ' + cleanTarget)}，请核对最新接力棒与记忆改动后无缝继续推进。`;
                }
                if (proj) {
                    return `请先调用 home-vault 的 session_bootstrap(project="${proj}") 与 get_handoff(project="${proj}") 接手上下文。刚刚 ${name} 正在推进项目 ${proj}（${summary || agentObj.last_action || '近期活跃'}），请核对最新状态后无缝继续。`;
                }
                if (cleanTarget) {
                    return `请先调用 home-vault 的 list_handoffs() 与 get_memory("${cleanTarget}") 接手上下文。刚刚 ${name} ${summary || ('操作了 ' + cleanTarget)}，请核对最新记忆与接力棒后无缝继续推进。`;
                }
                return `请先调用 home-vault 的 list_handoffs() 与 list_memories() 接手上下文。刚刚 ${name} 活跃于知识库（最近操作：${agentObj.last_action || 'MCP'}），请确认最新任务接力棒后无缝继续。`;
            };

            const pushCollisionAlert = useCallback((col) => {
                if (!col || !col.slug) return;
                const nowMs = Date.now();
                const uid = `${col.slug}|${col.other_agent}|${col.current_agent}|${nowMs}`;
                setCollisionAlerts(prev => {
                    const deduped = prev.filter(item =>
                        !(item.slug === col.slug && item.other_agent === col.other_agent && item.current_agent === col.current_agent && (nowMs - item.receivedAt) < 8000)
                    );
                    return [{ ...col, uid, receivedAt: nowMs }, ...deduped].slice(0, 3);
                });
                setTimeout(() => {
                    setCollisionAlerts(prev => prev.filter(item => item.uid !== uid));
                }, 35000);
            }, []);

            const recordCockpitLiveActivity = useCallback((entry, isChangeOnly) => {
                const isDeny = !!(entry && entry.decision === 'deny');
                setWsBeatSeq(s => s + 1);
                setSparkBuckets(prev => {
                    const next = prev.length === 16 ? prev.slice() : Array.from({ length: 16 }, () => ({ total: 0, deny: 0 }));
                    const last = next[next.length - 1] || { total: 0, deny: 0 };
                    next[next.length - 1] = {
                        total: last.total + 1,
                        deny: last.deny + (isDeny ? 1 : 0)
                    };
                    return next;
                });
                if (isChangeOnly || !entry) return;

                // 0. 立即刷新左栏「接入端」该 Agent 的实时 5 分钟活跃状态（不用等 4 秒聚合回查）
                if (entry.actor_type === 'agent_token' && entry.actor_name && !isDeny) {
                    const atMs = entry.created_at ? (Date.parse(entry.created_at) || Date.now()) : Date.now();
                    const act = String(entry.action || '');
                    const tgt = String(entry.target_name || '');
                    const concrete = isConcreteLiveAction(act, tgt);
                    setLiveAgentPresence(prev => {
                        const old = prev[entry.actor_name];
                        // 若本次只是列表探活且 5 分钟内已有更具体的读写目标，保留具体摘要只刷新活跃时间戳
                        if (!concrete && old && old.concrete && (atMs - old.atMs) <= 300000) {
                            return { ...prev, [entry.actor_name]: { ...old, atMs } };
                        }
                        return {
                            ...prev,
                            [entry.actor_name]: {
                                action: act,
                                target: tgt,
                                summary: describeAgentLiveSummary(act, tgt),
                                isWrite: act === 'mcp.upsert_memory' || act === 'mcp.save_handoff' || act === 'mcp.flag_memory',
                                concrete,
                                atMs
                            }
                        };
                    });
                }

                const nowSeq = Date.now() + Math.random();
                // 1. 底部事件流新行滑入 + 扫光 + NEW 微标（6 秒后自然退场）
                if (entry.id) {
                    const tone = classifyFeedTone(entry);
                    setFreshFeedMap(prev => ({ ...prev, [entry.id]: { tone, seq: nowSeq } }));
                    setTimeout(() => {
                        setFreshFeedMap(prev => {
                            if (!prev[entry.id] || prev[entry.id].seq !== nowSeq) return prev;
                            const cp = { ...prev };
                            delete cp[entry.id];
                            return cp;
                        });
                    }, 6000);
                }

                // 2. 拓扑左右节点数字轻弹反馈
                const srcKey = entry.actor_type === 'agent_token' ? ('agent:' + (entry.actor_name || '')) : 'web_cli';
                const poolKey = 'pool:' + mapAuditTargetPool(entry);
                setNodeBumpMap(prev => ({ ...prev, [srcKey]: nowSeq, [poolKey]: nowSeq }));
                setTimeout(() => {
                    setNodeBumpMap(prev => {
                        const cp = { ...prev };
                        if (cp[srcKey] === nowSeq) delete cp[srcKey];
                        if (cp[poolKey] === nowSeq) delete cp[poolKey];
                        return cp;
                    });
                }, 460);

                // 3. 热点读取即时 +1 跃动（命中 TOP 5 时不等 4 秒聚合刷新，立刻闪光 + 飘 +1）
                if (entry.action === 'mcp.get_memory' && !isDeny && entry.target_name) {
                    const slugKey = String(entry.target_name).toLowerCase();
                    setHotReadHits(prev => ({ ...prev, [slugKey]: { delta: '+1', seq: nowSeq } }));
                    setTimeout(() => {
                        setHotReadHits(prev => {
                            if (!prev[slugKey] || prev[slugKey].seq !== nowSeq) return prev;
                            const cp = { ...prev };
                            delete cp[slugKey];
                            return cp;
                        });
                    }, 2100);
                }

                // 4. 0 命中搜索词即时弹出脉冲
                if (entry.action === 'mcp.search' && !isDeny && entry.target_name && /(?:^|\s)hits=0(?:\s|$)/.test(entry.reason || '')) {
                    const qKey = String(entry.target_name).trim().toLowerCase();
                    if (qKey) {
                        setFreshZeroQueries(prev => ({ ...prev, [qKey]: nowSeq }));
                        setTimeout(() => {
                            setFreshZeroQueries(prev => {
                                if (prev[qKey] !== nowSeq) return prev;
                                const cp = { ...prev };
                                delete cp[qKey];
                                return cp;
                            });
                        }, 2600);
                    }
                }
            }, []);

            useEffect(() => () => {
                clearGatewayTimers();
            }, [clearGatewayTimers]);
            const isMobile = useIsMobile();

            // 概览
            const [summary, setSummary] = useState(null);
            const [mcpUrl, setMcpUrl] = useState(window.location.origin + '/mcp');
            const [loadError, setLoadError] = useState('');

            // 全局 Ctrl+K 搜索
            const [globalSearchOpen, setGlobalSearchOpen] = useState(false);
            const [globalQuery, setGlobalQuery] = useState('');
            const debouncedGlobalQuery = useDebouncedValue(globalQuery, 220);
            const [globalHits, setGlobalHits] = useState([]);
            const [globalLoading, setGlobalLoading] = useState(false);

            // 四个 Tab 数据与防抖搜索
            const [servers, setServers] = useState([]);
            const [serversLoading, setServersLoading] = useState(false);
            const [serverQuery, setServerQuery] = useState('');
            const debouncedServerQuery = useDebouncedValue(serverQuery, 300);

            const [memories, setMemories] = useState([]);
            const [memoriesLoading, setMemoriesLoading] = useState(false);
            const [memoryQuery, setMemoryQuery] = useState('');
            const debouncedMemoryQuery = useDebouncedValue(memoryQuery, 300);
            const [memoryCategory, setMemoryCategory] = useState(undefined);
            const [memoryTag, setMemoryTag] = useState(undefined);
            const [memoryQuickFilter, setMemoryQuickFilter] = useState('all'); // all / needs_review / flagged / locked / agent
            const [memoryStatusFilter, setMemoryStatusFilter] = useState('active'); // active / superseded / archived / all
            const [selectedMemoryIds, setSelectedMemoryIds] = useState([]);
            const [batchBusy, setBatchBusy] = useState(false);
            const [batchTagModal, setBatchTagModal] = useState({ open: false, tag: '' });
            const [reviewQueue, setReviewQueue] = useState({ open: false, loading: false, items: [], index: 0, busy: false });
            const [mergeModal, setMergeModal] = useState({ open: false, source: null, targetId: undefined, saving: false });
            const [memoryLinks, setMemoryLinks] = useState({ out: [], back: [] });
            const [quickCaptureGuideOpen, setQuickCaptureGuideOpen] = useState(false);

            const [handoffs, setHandoffs] = useState([]);
            const [handoffsLoading, setHandoffsLoading] = useState(false);
            const [handoffStatus, setHandoffStatus] = useState('active');
            const [handoffQuery, setHandoffQuery] = useState('');
            const debouncedHandoffQuery = useDebouncedValue(handoffQuery, 300);

            // 收件箱：会话结束 Hook 上报的待提炼线索，先落候选池，人工确认后才转正为共享记忆
            const [inboxItems, setInboxItems] = useState([]);
            const [inboxLoading, setInboxLoading] = useState(false);
            const [inboxStatus, setInboxStatus] = useState('pending');
            const [inboxQuery, setInboxQuery] = useState('');
            const debouncedInboxQuery = useDebouncedValue(inboxQuery, 300);
            const [inboxPendingCount, setInboxPendingCount] = useState(0);
            const [inboxDetail, setInboxDetail] = useState(null);
            const [promoteItem, setPromoteItem] = useState(null);
            const [promoteSaving, setPromoteSaving] = useState(false);
            const [promoteAppend, setPromoteAppend] = useState(false);
            const [hookGuideOpen, setHookGuideOpen] = useState(false);
            const [promoteForm] = Form.useForm();

            // 知识图谱交互抽屉（v2.30.1：分域结构图 + 局部星系聚焦双模式）
            const [graphDrawer, setGraphDrawer] = useState({
                open: false,
                loading: false,
                data: null,
                includeArchived: false,
                layoutMode: 'columns', // columns | ego
                scope: 'connected',    // connected | all | orphan | broken
                kinds: ['memory', 'server', 'handoff', 'broken'],
                query: '',
                selectedId: null,
                focusId: null
            });

            // AI 自动蒸馏待审队列与配置（v2.30.0）
            const [distillConfig, setDistillConfig] = useState(null);
            const [distillProposals, setDistillProposals] = useState([]);
            const [distillStatus, setDistillStatus] = useState('pending');
            const [distillLoading, setDistillLoading] = useState(false);
            const [distillRunning, setDistillRunning] = useState(false);
            const [distillApprovingId, setDistillApprovingId] = useState('');
            const [distillCfgOpen, setDistillCfgOpen] = useState(false);
            const [distillCfgSaving, setDistillCfgSaving] = useState(false);
            const [distillCfgForm] = Form.useForm();
            const [distillEditProp, setDistillEditProp] = useState(null);
            const [distillEditSaving, setDistillEditSaving] = useState(false);
            const [distillEditForm] = Form.useForm();

            const [prompts, setPrompts] = useState([]);
            const [promptsLoading, setPromptsLoading] = useState(false);
            const [promptCategory, setPromptCategory] = useState(undefined);
            const [promptQuery, setPromptQuery] = useState('');
            const debouncedPromptQuery = useDebouncedValue(promptQuery, 300);

            const [secrets, setSecrets] = useState([]);
            const [secretsLoading, setSecretsLoading] = useState(false);
            const [secretQuery, setSecretQuery] = useState('');
            const debouncedSecretQuery = useDebouncedValue(secretQuery, 300);
            const [secretEnv, setSecretEnv] = useState(undefined);
            const [secretTag, setSecretTag] = useState(undefined);
            const [secretQuickFilter, setSecretQuickFilter] = useState('all'); // all / readable / web_only / expiring

            const [tokens, setTokens] = useState([]);
            const [tokensLoading, setTokensLoading] = useState(false);
            const [auditLogs, setAuditLogs] = useState([]);
            const [auditLoading, setAuditLoading] = useState(false);
            const [auditDecision, setAuditDecision] = useState(undefined);
            const [auditDetail, setAuditDetail] = useState(null);
            const [auditQuery, setAuditQuery] = useState('');
            const [auditLive, setAuditLive] = useState(false);
            const debouncedAuditQuery = useDebouncedValue(auditQuery, 300);
            // 实时推送进来的记录要按当前筛选条件本地匹配，用 ref 避免筛选变化时重连 WebSocket
            const auditFilterRef = useRef({ decision: '', query: '' });
            useEffect(() => {
                auditFilterRef.current = {
                    decision: auditDecision || '',
                    query: (debouncedAuditQuery || '').trim().toLowerCase()
                };
            }, [auditDecision, debouncedAuditQuery]);

            // 弹窗与抽屉状态
            const [serverModal, setServerModal] = useState(null);
            const [serverDetail, setServerDetail] = useState(null);
            const [serverServices, setServerServices] = useState([]);
            const [serverForm] = Form.useForm();

            const [memoryModal, setMemoryModal] = useState(null);
            const [memoryDetail, setMemoryDetail] = useState(null);
            const [memoryViewMode, setMemoryViewMode] = useState('rendered');
            const [memoryForm] = Form.useForm();
            const memoryDraftContent = Form.useWatch('content', memoryForm);

            const [revDrawer, setRevDrawer] = useState({
                open: false, loading: false, memory: null, items: [], selected: null, viewMode: 'diff', rollingBack: false
            });
            const [flagModal, setFlagModal] = useState(null);
            const [flagForm] = Form.useForm();
            const [auditDrawer, setAuditDrawer] = useState({
                open: false, loading: false, staleDays: 60, report: null
            });
            const [archiveModal, setArchiveModal] = useState({
                open: false, loading: false, submitting: false, days: 90,
                memory: null, preview: null, selected: []
            });
            const [archiveDrawer, setArchiveDrawer] = useState({
                open: false, loading: false, memory: null, items: [], viewing: null
            });
            const [digestDrawer, setDigestDrawer] = useState({
                open: false, loading: false, hours: 24, digest: null, config: null,
                emailConfigured: false, enabled: true, hour: 9, forceSend: false,
                savingConfig: false, sending: false
            });
            const [bootstrapDrawer, setBootstrapDrawer] = useState({
                open: false, loading: false, project: '', scene: 'backend_go',
                includeFull: true, data: null
            });
            const [insightsDrawer, setInsightsDrawer] = useState({
                open: false, loading: false, days: 30, data: null, tab: 'overview'
            });
            const [agentActivityBar, setAgentActivityBar] = useState([]);
            const [agentDrawer, setAgentDrawer] = useState({ open: false, agent: null, logs: [], loading: false });
            const [bindAliasModal, setBindAliasModal] = useState({ open: false, query: '', memoryId: undefined, saving: false });
            const [synonyms, setSynonyms] = useState([]);
            const [synonymsLoading, setSynonymsLoading] = useState(false);
            const [synonymForm, setSynonymForm] = useState({ id: '', group_name: '', terms: [], enabled: true, saving: false });
            const [embeddingState, setEmbeddingState] = useState({
                loading: false, saving: false, reindexing: false,
                enabled: false, api_base: '', model: '', api_key: '', clear_api_key: false,
                timeout_ms: 3500, min_score: 0.35, has_api_key: false, indexed_count: 0, total_active: 0,
                last_sync_at: '', last_error: ''
            });
            const [driftState, setDriftState] = useState({ loading: false, report: null });

            const [handoffDetail, setHandoffDetail] = useState(null);
            const [handoffModal, setHandoffModal] = useState(null);
            const [handoffForm] = Form.useForm();

            const [promptDetail, setPromptDetail] = useState(null);
            const [promptPreviewArgs, setPromptPreviewArgs] = useState({});
            const [promptModal, setPromptModal] = useState(null);
            const [promptArgs, setPromptArgs] = useState([]);
            const [promptForm] = Form.useForm();
            const promptDraftTemplate = Form.useWatch('template', promptForm);

            const [secretModal, setSecretModal] = useState(null);
            const [secretMultiline, setSecretMultiline] = useState(false);
            const [secretForm] = Form.useForm();
            const [revealState, setRevealState] = useState(null);
            const revealTimerRef = useRef(null);

            const [tokenModal, setTokenModal] = useState(null);
            const [tokenForm] = Form.useForm();
            const [tokenPreview, setTokenPreview] = useState({ open: false, loading: false, data: null });
            const [issuedWizard, setIssuedWizard] = useState(null);
            const [guideOpen, setGuideOpen] = useState(false);

            const [saving, setSaving] = useState(false);

            const hasPerm = useCallback((p) => {
                return auth.user && (auth.user.permissions || []).some(x => x === '*' || x === p);
            }, [auth.user]);

            const canView = hasPerm('vault:view') || hasPerm('vault:manage');
            const canManage = hasPerm('vault:manage');

            const switchTab = useCallback((nextTab) => {
                if (!VALID_TABS.includes(nextTab)) return;
                setTab(nextTab);
                if (window.location.hash !== '#' + nextTab) {
                    window.history.replaceState(null, '', '#' + nextTab);
                }
            }, []);

            useEffect(() => {
                const onHash = () => setTab(readTabFromHash());
                window.addEventListener('hashchange', onHash);
                return () => window.removeEventListener('hashchange', onHash);
            }, []);

            // 全局快捷键 Ctrl+K / Cmd+K / '/' 打开全局搜索
            useEffect(() => {
                const onKeyDown = (e) => {
                    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
                        e.preventDefault();
                        setGlobalSearchOpen(true);
                        return;
                    }
                    if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey) {
                        const tag = (e.target && e.target.tagName || '').toUpperCase();
                        if (tag !== 'INPUT' && tag !== 'TEXTAREA' && !(e.target && e.target.isContentEditable)) {
                            e.preventDefault();
                            setGlobalSearchOpen(true);
                        }
                    }
                };
                window.addEventListener('keydown', onKeyDown);
                return () => window.removeEventListener('keydown', onKeyDown);
            }, []);

            const toggleTheme = () => {
                const next = !isDark;
                setIsDark(next);
                localStorage.setItem('theme', next ? 'dark' : 'light');
                document.documentElement.classList.toggle('dark', next);
            };

            useEffect(() => {
                secureFetch(baseUrl + '/check-auth')
                    .then(r => r.json())
                    .then(d => {
                        if (d.code === 200) setAuth({ loading: false, ok: true, user: d.user });
                        else window.location.href = '/index.html?next=' + encodeURIComponent('/vault.html' + window.location.hash);
                    })
                    .catch(() => {
                        window.location.href = '/index.html?next=' + encodeURIComponent('/vault.html' + window.location.hash);
                    });
            }, []);

            const closeReveal = useCallback(() => {
                if (revealTimerRef.current) {
                    clearInterval(revealTimerRef.current);
                    revealTimerRef.current = null;
                }
                setRevealState(null);
            }, []);

            useEffect(() => () => {
                if (revealTimerRef.current) clearInterval(revealTimerRef.current);
            }, []);

            // 各列表/详情加载的请求序号守卫：慢请求返回时若已有更新的请求发出，丢弃旧响应防乱序覆盖
            const listSeqRef = useRef({});

            const loadSummary = useCallback(async () => {
                try {
                    const data = await api('/api/vault/summary');
                    setSummary(data.summary);
                    if (data.mcp_url) setMcpUrl(data.mcp_url);
                    setLoadError('');
                } catch (e) {
                    setLoadError(e.message);
                }
            }, []);

            const loadServers = useCallback(async (opts) => {
                const silent = !!(opts && opts.silent);
                const seq = listSeqRef.current.servers = (listSeqRef.current.servers || 0) + 1;
                if (!silent) setServersLoading(true);
                try {
                    const qs = new URLSearchParams();
                    if (debouncedServerQuery.trim()) qs.set('q', debouncedServerQuery.trim());
                    const data = await api('/api/vault/servers' + (qs.toString() ? '?' + qs.toString() : ''));
                    if (listSeqRef.current.servers !== seq) return;
                    setServers(Array.isArray(data) ? data : []);
                } catch (e) {
                    if (listSeqRef.current.servers !== seq) return;
                    if (!silent) message.error(e.message);
                } finally {
                    if (listSeqRef.current.servers === seq) setServersLoading(false);
                }
            }, [debouncedServerQuery]);

            const loadMemories = useCallback(async (opts) => {
                const silent = !!(opts && opts.silent);
                const seq = listSeqRef.current.memories = (listSeqRef.current.memories || 0) + 1;
                if (!silent) setMemoriesLoading(true);
                try {
                    const qs = new URLSearchParams();
                    if (debouncedMemoryQuery.trim()) qs.set('q', debouncedMemoryQuery.trim());
                    if (memoryCategory) qs.set('category', memoryCategory);
                    if (memoryTag) qs.set('tag', memoryTag);
                    if (memoryStatusFilter) qs.set('status', memoryStatusFilter);
                    if (memoryQuickFilter === 'needs_review') qs.set('needs_review', '1');
                    else if (memoryQuickFilter === 'flagged') qs.set('flagged', '1');
                    else if (memoryQuickFilter === 'locked') qs.set('locked', '1');
                    else if (memoryQuickFilter === 'agent') qs.set('updated_by_type', 'agent_token');
                    const data = await api('/api/vault/memories' + (qs.toString() ? '?' + qs.toString() : ''));
                    if (listSeqRef.current.memories !== seq) return;
                    const list = Array.isArray(data) ? data : [];
                    setMemories(list);
                    setSelectedMemoryIds(prev => prev.filter(id => list.some(m => m.id === id)));
                } catch (e) {
                    if (listSeqRef.current.memories !== seq) return;
                    if (!silent) message.error(e.message);
                } finally {
                    if (listSeqRef.current.memories === seq) setMemoriesLoading(false);
                }
            }, [debouncedMemoryQuery, memoryCategory, memoryTag, memoryQuickFilter, memoryStatusFilter]);

            const loadHandoffs = useCallback(async (opts) => {
                const silent = !!(opts && opts.silent);
                const seq = listSeqRef.current.handoffs = (listSeqRef.current.handoffs || 0) + 1;
                if (!silent) setHandoffsLoading(true);
                try {
                    const qs = new URLSearchParams();
                    if (handoffStatus && handoffStatus !== 'all') qs.set('status', handoffStatus);
                    if (debouncedHandoffQuery.trim()) qs.set('q', debouncedHandoffQuery.trim());
                    const data = await api('/api/vault/handoffs' + (qs.toString() ? '?' + qs.toString() : ''));
                    if (listSeqRef.current.handoffs !== seq) return;
                    const list = Array.isArray(data) ? data : [];
                    setHandoffs(list);
                    setHandoffDetail(prev => {
                        if (!prev) return prev;
                        const matched = list.find(x => x.id === prev.id);
                        return matched ? matched : prev;
                    });
                } catch (e) {
                    if (listSeqRef.current.handoffs !== seq) return;
                    if (!silent) message.error(e.message);
                } finally {
                    if (listSeqRef.current.handoffs === seq) setHandoffsLoading(false);
                }
            }, [handoffStatus, debouncedHandoffQuery]);

            const loadPrompts = useCallback(async (opts) => {
                const silent = !!(opts && opts.silent);
                const seq = listSeqRef.current.prompts = (listSeqRef.current.prompts || 0) + 1;
                if (!silent) setPromptsLoading(true);
                try {
                    const qs = new URLSearchParams();
                    if (promptCategory) qs.set('category', promptCategory);
                    if (debouncedPromptQuery.trim()) qs.set('q', debouncedPromptQuery.trim());
                    const data = await api('/api/vault/prompts' + (qs.toString() ? '?' + qs.toString() : ''));
                    if (listSeqRef.current.prompts !== seq) return;
                    setPrompts(Array.isArray(data) ? data : []);
                } catch (e) {
                    if (listSeqRef.current.prompts !== seq) return;
                    if (!silent) message.error(e.message);
                } finally {
                    if (listSeqRef.current.prompts === seq) setPromptsLoading(false);
                }
            }, [promptCategory, debouncedPromptQuery]);

            const loadSecrets = useCallback(async (opts) => {
                const silent = !!(opts && opts.silent);
                const seq = listSeqRef.current.secrets = (listSeqRef.current.secrets || 0) + 1;
                if (!silent) setSecretsLoading(true);
                try {
                    const qs = new URLSearchParams();
                    if (debouncedSecretQuery.trim()) qs.set('q', debouncedSecretQuery.trim());
                    if (secretEnv) qs.set('env', secretEnv);
                    if (secretTag) qs.set('tag', secretTag);
                    const data = await api('/api/vault/secrets' + (qs.toString() ? '?' + qs.toString() : ''));
                    if (listSeqRef.current.secrets !== seq) return;
                    setSecrets(Array.isArray(data) ? data : []);
                } catch (e) {
                    if (listSeqRef.current.secrets !== seq) return;
                    if (!silent) message.error(e.message);
                } finally {
                    if (listSeqRef.current.secrets === seq) setSecretsLoading(false);
                }
            }, [debouncedSecretQuery, secretEnv, secretTag]);

            const loadTokensAndAudit = useCallback(async (opts) => {
                const silent = !!(opts && opts.silent);
                const seq = listSeqRef.current.tokens = (listSeqRef.current.tokens || 0) + 1;
                if (!silent) {
                    setTokensLoading(true);
                    setAuditLoading(true);
                }
                try {
                    const qs = new URLSearchParams({ limit: '100' });
                    if (auditDecision) qs.set('decision', auditDecision);
                    if (debouncedAuditQuery.trim()) qs.set('q', debouncedAuditQuery.trim());
                    const [toks, logs] = await Promise.all([
                        api('/api/vault/tokens'),
                        api('/api/vault/audit?' + qs.toString())
                    ]);
                    if (listSeqRef.current.tokens !== seq) return;
                    setTokens(Array.isArray(toks) ? toks : []);
                    setAuditLogs(Array.isArray(logs) ? logs : []);
                } catch (e) {
                    if (listSeqRef.current.tokens !== seq) return;
                    if (!silent) message.error(e.message);
                } finally {
                    if (listSeqRef.current.tokens === seq) {
                        setTokensLoading(false);
                        setAuditLoading(false);
                    }
                }
            }, [auditDecision, debouncedAuditQuery]);

            const loadInbox = useCallback(async (opts) => {
                const silent = !!(opts && opts.silent);
                const seq = listSeqRef.current.inbox = (listSeqRef.current.inbox || 0) + 1;
                if (!silent) setInboxLoading(true);
                try {
                    const qs = new URLSearchParams({ limit: '100' });
                    if (inboxStatus) qs.set('status', inboxStatus);
                    const data = await api('/api/vault/inbox?' + qs.toString());
                    if (listSeqRef.current.inbox !== seq) return;
                    const items = (data && Array.isArray(data.items)) ? data.items : [];
                    setInboxItems(items);
                    if (inboxStatus === 'pending') setInboxPendingCount(items.length);
                } catch (e) {
                    if (listSeqRef.current.inbox !== seq) return;
                    if (!silent) message.error(e.message);
                } finally {
                    if (listSeqRef.current.inbox === seq) setInboxLoading(false);
                }
            }, [inboxStatus]);

            // 列表只带摘要（避免 100 条 × 16KB 原始载荷拖慢首屏），点详情时再单独拉取一次完整记录
            const openInboxDetail = useCallback(async (item) => {
                if (!item) return;
                setInboxDetail(item);
                try {
                    const full = await api('/api/vault/inbox/' + encodeURIComponent(item.id));
                    if (full && full.id) {
                        setInboxDetail(prev => (prev && prev.id === full.id ? { ...prev, ...full } : prev));
                    }
                } catch (e) { /* 详情拉取失败时保留列表已有的摘要信息 */ }
            }, []);

            const openPromoteInbox = useCallback((item) => {
                if (!item) return;
                // 带上时分且按本地时区：同项目同一天可能有多条线索，只用日期会让第二条覆盖第一条的记忆正文
                const d = new Date(item.created_at || '');
                const pad2 = (n) => String(n).padStart(2, '0');
                const stamp = Number.isNaN(d.getTime())
                    ? String(Date.now()).slice(0, 8)
                    : `${d.getFullYear()}${pad2(d.getMonth() + 1)}${pad2(d.getDate())}-${pad2(d.getHours())}${pad2(d.getMinutes())}`;
                const proj = String(item.project || 'inbox').trim().toLowerCase()
                    .replace(/[^a-z0-9\u4e00-\u9fa5]+/g, '-').replace(/^-+|-+$/g, '') || 'inbox';
                const firstLine = String(item.summary || '').split('\n').map(s => s.trim()).find(Boolean) || '';
                setPromoteItem(item);
                setPromoteAppend(false);
                promoteForm.setFieldsValue({
                    slug: 'capture-' + proj + '-' + stamp,
                    title: firstLine ? firstLine.slice(0, 40) : ((item.project || '会话') + ' 会话线索'),
                    category: 'note',
                    tags: item.project ? [item.project] : [],
                    summary: String(item.summary || '').replace(/\s+/g, ' ').slice(0, 120),
                    content: String(item.summary || '').trim(),
                    note: ''
                });
            }, [promoteForm]);

            const submitPromoteInbox = useCallback(async () => {
                if (!promoteItem) return;
                let values;
                try { values = await promoteForm.validateFields(); } catch (e) { return; }
                setPromoteSaving(true);
                try {
                    await api('/api/vault/inbox/' + encodeURIComponent(promoteItem.id) + '/promote', 'POST', {
                        slug: String(values.slug || '').trim(),
                        title: String(values.title || '').trim(),
                        category: values.category || 'note',
                        tags: values.tags || [],
                        summary: String(values.summary || '').trim(),
                        content: values.content || '',
                        append_mode: !!promoteAppend,
                        note: String(values.note || '').trim()
                    });
                    message.success(promoteAppend ? '已追加进共享记忆并归档该线索' : '已转正为共享记忆');
                    setPromoteItem(null);
                    loadInbox();
                    loadMemories();
                    loadSummary();
                } catch (e) {
                    message.error(e.message);
                } finally {
                    setPromoteSaving(false);
                }
            }, [promoteItem, promoteForm, promoteAppend, loadInbox, loadMemories, loadSummary]);

            const dismissInboxItem = useCallback(async (item) => {
                if (!item) return;
                try {
                    await api('/api/vault/inbox/' + encodeURIComponent(item.id) + '/dismiss', 'POST', { note: '' });
                    message.success('已忽略该线索');
                    if (inboxDetail && inboxDetail.id === item.id) setInboxDetail(null);
                    loadInbox();
                } catch (e) {
                    message.error(e.message);
                }
            }, [inboxDetail, loadInbox]);

            const deleteInboxItem = useCallback(async (item) => {
                if (!item) return;
                try {
                    await api('/api/vault/inbox/' + encodeURIComponent(item.id), 'DELETE');
                    message.success('已删除该线索');
                    if (inboxDetail && inboxDetail.id === item.id) setInboxDetail(null);
                    loadInbox();
                } catch (e) {
                    message.error(e.message);
                }
            }, [inboxDetail, loadInbox]);

            // 整库备份状态（本地快照 + 可选云盘）
            const [backupInfo, setBackupInfo] = useState({ loading: false, files: [], config: null, encrypted: false, dir: '' });
            const [backupRunning, setBackupRunning] = useState(false);
            const [backupSettings, setBackupSettings] = useState({
                open: false, saving: false, enabled: true, hour: 3,
                keepLocal: 14, keepRemote: 7, remoteDir: '/home/备份/AgentVault', remoteReady: false
            });

            // 全量知识库实时推送（/ws/vault-events）：登录后在主驾驶舱与管理视图所有页签全程保持单条长连接，
            // 切换页签或修改筛选词均不重连；收到资源变更帧按资源域 250ms 防抖静默刷新（无 loading 闪烁），
            // 断线重连或切回前台时对比 hello.seq 自动补拉，确保无需手动刷新即可看到最新状态。
            const rtLastSeqRef = useRef(null);
            const rtTimersRef = useRef({});
            const rtStateRef = useRef({});

            useEffect(() => {
                if (!auth.ok || !canView) return;
                let ws = null;
                let retryTimer = null;
                let disposed = false;

                const scheduleDebounced = (key, delayMs, fn) => {
                    if (rtTimersRef.current[key]) clearTimeout(rtTimersRef.current[key]);
                    rtTimersRef.current[key] = setTimeout(() => {
                        delete rtTimersRef.current[key];
                        if (!disposed) fn();
                    }, delayMs);
                };

                const clearAllDebounce = () => {
                    Object.keys(rtTimersRef.current).forEach(k => {
                        clearTimeout(rtTimersRef.current[k]);
                        delete rtTimersRef.current[k];
                    });
                };

                const silentCatchUpAll = () => {
                    const st = rtStateRef.current;
                    st.loadSummary();
                    st.loadServers({ silent: true });
                    st.loadMemories({ silent: true });
                    st.loadHandoffs({ silent: true });
                    st.loadPrompts({ silent: true });
                    st.loadSecrets({ silent: true });
                    st.loadTokensAndAudit({ silent: true });
                    st.loadInbox({ silent: true });
                    if (st.tab === 'tokens') st.loadBackup({ silent: true });
                    if (st.viewMode === 'cockpit') {
                        api('/api/vault/insights?days=30').then(d => {
                            if (d) {
                                setCockpitInsights(d);
                                if (Array.isArray(d.agent_activity)) setAgentActivityBar(d.agent_activity);
                            }
                        }).catch(() => {});
                    }
                };

                const scheduleReconnect = () => {
                    if (disposed) return;
                    if (retryTimer) clearTimeout(retryTimer);
                    retryTimer = setTimeout(connect, 3000);
                };

                const matchAuditFilter = (e) => {
                    const f = auditFilterRef.current;
                    if (f.decision && e.decision !== f.decision) return false;
                    if (!f.query) return true;
                    return [e.actor_name, e.action, e.target_name, e.target_type, e.client_ip, e.reason]
                        .some(v => (v || '').toLowerCase().includes(f.query));
                };

                const handleRealtimeEvent = (ev) => {
                    if (!ev || !ev.type) return;
                    const st = rtStateRef.current;

                    if (ev.type === 'hello') {
                        const serverSeq = Number(ev.seq) || 0;
                        // 断线期间有新变更或服务端重启导致 seq 变化，自动做一次静默补拉
                        if (rtLastSeqRef.current !== null && serverSeq !== rtLastSeqRef.current) {
                            scheduleDebounced('catchup', 200, silentCatchUpAll);
                        }
                        rtLastSeqRef.current = serverSeq;
                        return;
                    }

                    if (typeof ev.seq === 'number' && (rtLastSeqRef.current === null || ev.seq > rtLastSeqRef.current)) {
                        rtLastSeqRef.current = ev.seq;
                    }

                    if (ev.type === 'collision' && ev.collision) {
                        if (st.pushCollisionAlert) st.pushCollisionAlert(ev.collision);
                        if (st.viewMode !== 'cockpit') {
                            message.warning({ content: '并发碰撞提醒：' + ev.collision.message, duration: 6 });
                        }
                        return;
                    }

                    if (ev.type === 'audit' && ev.audit && ev.audit.id) {
                        const entry = ev.audit;
                        if (ev.preview && entry.id) {
                            livePreviewCacheRef.current[entry.id] = ev.preview;
                        }
                        if (st.viewMode === 'cockpit') {
                            if (st.recordCockpitLiveActivity) st.recordCockpitLiveActivity(entry, false);
                            if (st.liveToastsEnabled && shouldAutoPopLiveEvent(entry)) {
                                st.enqueueVaultStage(entry, ev.preview || null);
                            } else {
                                st.triggerFlowPulse(entry);
                            }
                            if (!cockpitRefreshTimerRef.current) {
                                cockpitRefreshTimerRef.current = setTimeout(() => {
                                    cockpitRefreshTimerRef.current = null;
                                    rtStateRef.current.loadSummary();
                                    api('/api/vault/insights?days=30').then(d => {
                                        if (d) {
                                            setCockpitInsights(d);
                                            if (Array.isArray(d.agent_activity)) setAgentActivityBar(d.agent_activity);
                                        }
                                    }).catch(() => {});
                                }, 4000);
                            }
                        } else if (st.liveToastsEnabled) {
                            st.pushLiveToast(entry, ev.preview || null);
                        }
                        if (!matchAuditFilter(entry) && st.viewMode !== 'cockpit') return;
                        setAuditLogs(prev => {
                            if (prev.some(x => x.id === entry.id)) return prev;
                            return [entry, ...prev].slice(0, 100);
                        });
                        return;
                    }

                    if (ev.type !== 'change') return;
                    if (st.viewMode === 'cockpit' && st.recordCockpitLiveActivity) {
                        st.recordCockpitLiveActivity(null, true);
                    }
                    const res = ev.resource;

                    // 概览统计始终轻量防抖更新（徽标计数、待复核数等）
                    scheduleDebounced('summary', 250, () => rtStateRef.current.loadSummary());

                    if (res === 'memory' || res === 'flag') {
                        scheduleDebounced('memory', 250, () => rtStateRef.current.loadMemories({ silent: true }));
                        if (st.memoryDetail && ev.id && (st.memoryDetail.id === ev.id || (ev.slug && st.memoryDetail.slug === ev.slug))) {
                            if (res === 'memory' && ev.action === 'delete') {
                                setMemoryDetail(null);
                            } else {
                                scheduleDebounced('memoryDetail', 250, () => {
                                    const cur = rtStateRef.current.memoryDetail;
                                    if (!cur || !cur.id) return;
                                    api('/api/vault/memories/' + encodeURIComponent(cur.id))
                                        .then(full => {
                                            if (full && full.id) {
                                                setMemoryDetail(prev => (prev && prev.id === full.id ? full : prev));
                                            }
                                        })
                                        .catch(() => {});
                                });
                            }
                        }
                        if (st.revDrawer && st.revDrawer.open && st.revDrawer.memory && ev.id && st.revDrawer.memory.id === ev.id) {
                            if (res === 'memory' && ev.action === 'delete') {
                                setRevDrawer(prev => (prev.open && prev.memory && prev.memory.id === ev.id
                                    ? { ...prev, open: false, memory: null, items: [], selected: null }
                                    : prev));
                            } else {
                                scheduleDebounced('revDrawer', 300, () => {
                                    const cur = rtStateRef.current.revDrawer;
                                    if (!cur || !cur.open || !cur.memory) return;
                                    api('/api/vault/memories/' + encodeURIComponent(cur.memory.id) + '/revisions?limit=30')
                                        .then(items => {
                                            if (Array.isArray(items)) {
                                                setRevDrawer(prev => (prev.open && prev.memory && prev.memory.id === cur.memory.id ? { ...prev, items } : prev));
                                            }
                                        })
                                        .catch(() => {});
                                });
                            }
                        }
                        if (st.viewMode === 'cockpit' || (st.insightsDrawer && st.insightsDrawer.open)) {
                            scheduleDebounced('insights', 1200, () => {
                                const days = (rtStateRef.current.insightsDrawer && rtStateRef.current.insightsDrawer.open)
                                    ? (rtStateRef.current.insightsDrawer.days || 30) : 30;
                                api('/api/vault/insights?days=' + days).then(d => {
                                    if (!d) return;
                                    setCockpitInsights(d);
                                    if (Array.isArray(d.agent_activity)) setAgentActivityBar(d.agent_activity);
                                    setInsightsDrawer(prev => (prev.open ? { ...prev, data: d } : prev));
                                }).catch(() => {});
                            });
                        }
                    } else if (res === 'handoff') {
                        scheduleDebounced('handoff', 250, () => rtStateRef.current.loadHandoffs({ silent: true }));
                        if (st.handoffDetail && ev.id && st.handoffDetail.id === ev.id && ev.action === 'delete') {
                            setHandoffDetail(null);
                        }
                    } else if (res === 'inbox') {
                        scheduleDebounced('inbox', 250, () => rtStateRef.current.loadInbox({ silent: true }));
                        if (st.inboxDetail && ev.id && st.inboxDetail.id === ev.id) {
                            if (ev.action === 'delete') {
                                setInboxDetail(null);
                            } else {
                                scheduleDebounced('inboxDetail', 250, () => {
                                    const cur = rtStateRef.current.inboxDetail;
                                    if (!cur || !cur.id) return;
                                    api('/api/vault/inbox/' + encodeURIComponent(cur.id))
                                        .then(full => {
                                            if (full && full.id) {
                                                setInboxDetail(prev => (prev && prev.id === full.id ? { ...prev, ...full } : prev));
                                            }
                                        })
                                        .catch(() => {});
                                });
                            }
                        }
                    } else if (res === 'server') {
                        scheduleDebounced('server', 250, () => rtStateRef.current.loadServers({ silent: true }));
                    } else if (res === 'prompt') {
                        scheduleDebounced('prompt', 250, () => rtStateRef.current.loadPrompts({ silent: true }));
                    } else if (res === 'secret') {
                        scheduleDebounced('secret', 250, () => rtStateRef.current.loadSecrets({ silent: true }));
                    } else if (res === 'token') {
                        scheduleDebounced('token', 250, () => rtStateRef.current.loadTokensAndAudit({ silent: true }));
                    } else if (res === 'backup') {
                        scheduleDebounced('backup', 250, () => rtStateRef.current.loadBackup({ silent: true }));
                    } else if (res === 'distill') {
                        scheduleDebounced('distill', 250, () => rtStateRef.current.loadDistill({ silent: true }));
                    }
                };

                const connect = () => {
                    if (disposed || document.hidden) return; // 后台标签页暂停订阅，回到前台自动重连并按 seq 补拉
                    if (ws) return; // 已有连接时禁止重复建连（切回前台与 3s 重试可能同时触发，否则会叠出两条 socket）
                    let socket = null;
                    try {
                        const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
                        socket = new WebSocket(proto + '://' + window.location.host + '/ws/vault-events');
                    } catch (e) {
                        scheduleReconnect();
                        return;
                    }
                    ws = socket;
                    socket.onopen = () => {
                        if (ws !== socket) return;
                        setAuditLive(true);
                    };
                    socket.onmessage = msg => {
                        if (ws !== socket) return;
                        let ev = null;
                        try { ev = JSON.parse(msg.data); } catch (e) { return; }
                        handleRealtimeEvent(ev);
                    };
                    socket.onclose = () => {
                        if (ws !== socket) return;
                        ws = null;
                        setAuditLive(false);
                        scheduleReconnect();
                    };
                    socket.onerror = () => {
                        if (ws !== socket) return;
                        try { socket.close(); } catch (e) { }
                    };
                };

                const onVisible = () => {
                    if (document.hidden) {
                        if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
                        if (ws) {
                            const old = ws;
                            ws = null;
                            setAuditLive(false);
                            try { old.close(); } catch (e) { }
                        }
                        return;
                    }
                    if (!ws && !disposed) connect();
                };
                document.addEventListener('visibilitychange', onVisible);
                connect();
                return () => {
                    disposed = true;
                    setAuditLive(false);
                    clearAllDebounce();
                    if (cockpitRefreshTimerRef.current) {
                        clearTimeout(cockpitRefreshTimerRef.current);
                        cockpitRefreshTimerRef.current = null;
                    }
                    document.removeEventListener('visibilitychange', onVisible);
                    if (retryTimer) clearTimeout(retryTimer);
                    if (ws) {
                        const old = ws;
                        ws = null;
                        try { old.close(); } catch (e) { }
                    }
                };
            }, [auth.ok, canView]);

            const loadBackup = useCallback(async (opts) => {
                const silent = !!(opts && opts.silent);
                const seq = listSeqRef.current.backup = (listSeqRef.current.backup || 0) + 1;
                if (!silent) setBackupInfo(prev => ({ ...prev, loading: true }));
                try {
                    const d = await api('/api/vault/backup');
                    if (listSeqRef.current.backup !== seq) return;
                    setBackupInfo({
                        loading: false,
                        files: (d && d.files) || [],
                        config: (d && d.config) || null,
                        encrypted: !!(d && d.encrypted),
                        dir: (d && d.dir) || ''
                    });
                } catch (e) {
                    if (listSeqRef.current.backup !== seq) return;
                    setBackupInfo(prev => ({ ...prev, loading: false }));
                }
            }, []);

            const loadKnowledgeGraph = useCallback(async (includeArchived) => {
                const inc = typeof includeArchived === 'boolean' ? includeArchived : graphDrawer.includeArchived;
                setGraphDrawer(prev => ({ ...prev, loading: true, includeArchived: inc }));
                try {
                    const d = await api('/api/vault/graph?include_archived=' + (inc ? '1' : '0'));
                    setGraphDrawer(prev => ({ ...prev, loading: false, data: d || null }));
                } catch (e) {
                    message.error(e.message);
                    setGraphDrawer(prev => ({ ...prev, loading: false }));
                }
            }, [graphDrawer.includeArchived]);

            const openGraphDrawer = useCallback(() => {
                setGraphDrawer(prev => ({ ...prev, open: true }));
                loadKnowledgeGraph(false);
            }, [loadKnowledgeGraph]);

            const loadDistill = useCallback(async (opts) => {
                const silent = !!(opts && opts.silent);
                const st = (opts && opts.status) ? opts.status : distillStatus;
                if (!silent) setDistillLoading(true);
                try {
                    const d = await api('/api/vault/distill/proposals?status=' + encodeURIComponent(st) + '&limit=40');
                    setDistillProposals(Array.isArray(d && d.proposals) ? d.proposals : []);
                    if (d && d.config) setDistillConfig(d.config);
                } catch (e) {
                    if (!silent) message.error(e.message);
                } finally {
                    if (!silent) setDistillLoading(false);
                }
            }, [distillStatus]);

            const openDistillConfigModal = () => {
                const c = distillConfig || {};
                distillCfgForm.setFieldsValue({
                    enabled: !!c.enabled,
                    api_base: c.api_base || c.embedding_api_base || '',
                    model: c.model || '',
                    api_key: '',
                    clear_api_key: false,
                    auto_daily: !!c.auto_daily,
                    timeout_ms: c.timeout_ms || 30000
                });
                setDistillCfgOpen(true);
            };

            const saveDistillConfig = async () => {
                let vals;
                try { vals = await distillCfgForm.validateFields(); } catch (e) { return; }
                setDistillCfgSaving(true);
                try {
                    const saved = await api('/api/vault/distill/config', 'PUT', vals);
                    setDistillConfig(saved);
                    setDistillCfgOpen(false);
                    message.success('已保存 AI 自动蒸馏配置');
                } catch (e) {
                    message.error(e.message);
                } finally {
                    setDistillCfgSaving(false);
                }
            };

            const runDistillationNow = async (source) => {
                setDistillRunning(true);
                try {
                    const res = await api('/api/vault/distill/run', 'POST', { source: source || 'all' });
                    message.success((res && res.message) || '自动蒸馏完成');
                    loadDistill({ status: 'pending' });
                    if (distillStatus !== 'pending') setDistillStatus('pending');
                } catch (e) {
                    message.error(e.message);
                } finally {
                    setDistillRunning(false);
                }
            };

            const approveDistillProposal = async (prop, overrides) => {
                setDistillApprovingId(prop.id);
                try {
                    const res = await api('/api/vault/distill/proposals/' + encodeURIComponent(prop.id) + '/approve', 'POST', overrides || {});
                    message.success(`已批准并写入正式记忆：${(res && res.memory && res.memory.slug) || prop.target_slug}`);
                    setDistillEditProp(null);
                    loadDistill();
                    loadMemories({ silent: true });
                    loadInbox({ silent: true });
                    loadSummary();
                } catch (e) {
                    message.error(e.message);
                } finally {
                    setDistillApprovingId('');
                }
            };

            const openDistillEditApprove = (prop) => {
                setDistillEditProp(prop);
                distillEditForm.setFieldsValue({
                    target_slug: prop.target_slug,
                    operation: prop.operation || 'create',
                    title: prop.title,
                    category: prop.category || 'note',
                    tags: prop.tags || [],
                    aliases: prop.aliases || [],
                    summary: prop.summary || '',
                    content: prop.content || '',
                    review_note: ''
                });
            };

            const submitDistillEditApprove = async () => {
                if (!distillEditProp) return;
                let vals;
                try { vals = await distillEditForm.validateFields(); } catch (e) { return; }
                setDistillEditSaving(true);
                try {
                    await approveDistillProposal(distillEditProp, vals);
                } finally {
                    setDistillEditSaving(false);
                }
            };

            const rejectDistillProposal = async (prop) => {
                try {
                    await api('/api/vault/distill/proposals/' + encodeURIComponent(prop.id) + '/reject', 'POST', { note: '管理员在面板驳回' });
                    message.success('已驳回待审卡片');
                    loadDistill();
                } catch (e) {
                    message.error(e.message);
                }
            };

            // 事件回调只在异步触发时读取该快照，故必须放在 loadBackup 等 useCallback 声明之后，
            // 否则渲染期解构会命中 const 的暂时性死区（TDZ），导致整页白屏。
            rtStateRef.current = {
                viewMode, tab, memoryDetail, handoffDetail, inboxDetail, revDrawer, insightsDrawer,
                liveToastsEnabled, pushLiveToast, enqueueVaultStage, pushCollisionAlert,
                triggerFlowPulse, recordCockpitLiveActivity, loadSummary, loadServers, loadMemories, loadHandoffs,
                loadPrompts, loadSecrets, loadTokensAndAudit, loadInbox, loadBackup, loadDistill
            };
            liveCatalogRef.current = { memories, handoffs, servers, prompts };

            // 主驾驶舱在线时每 2 秒滚动推进一次心电脉冲条（切到管理视图或离线时自动停表零开销）
            useEffect(() => {
                if (viewMode !== 'cockpit' || !auditLive) return;
                const iv = setInterval(() => {
                    setSparkBuckets(prev => {
                        const next = prev.length === 16 ? prev.slice(1) : Array.from({ length: 15 }, () => ({ total: 0, deny: 0 }));
                        next.push({ total: 0, deny: 0 });
                        return next;
                    });
                }, 2000);
                return () => clearInterval(iv);
            }, [viewMode, auditLive]);

            // 主驾驶舱每 10 秒刷新一次「最近 5 分钟活跃时间（28s前）」相对耗时
            useEffect(() => {
                if (viewMode !== 'cockpit') return;
                const iv = setInterval(() => setPresenceTick(t => t + 1), 10000);
                return () => clearInterval(iv);
            }, [viewMode]);

            // 监听 KPI 数值真实变化（跳过首次加载），触发增量浮标与进度条扫光
            useEffect(() => {
                if (!summary && !cockpitInsights) return;
                const ins = cockpitInsights || {};
                const memCnt = summary ? Number(summary.memories_count) : null;
                const todoCnt = summary ? ((Number(summary.needs_review_memories_count) || 0) + (Number(summary.open_flags_count) || 0) + (Number(summary.recent_deny_count) || 0)) : null;
                const searchCnt = cockpitInsights ? (Number(ins.search_total) || 0) : null;
                const hitRate = (cockpitInsights && ins.search_total > 0) ? (Number(ins.search_hit_rate) || 0) : null;

                const prev = prevKpiRef.current;
                if (!prev.init) {
                    if (summary && cockpitInsights) {
                        prevKpiRef.current = { init: true, memories: memCnt, searches: searchCnt, hitRate, todo: todoCnt };
                    }
                    return;
                }
                const updates = {};
                const seq = Date.now() + Math.random();
                if (memCnt !== null && prev.memories !== null && memCnt !== prev.memories) {
                    const d = memCnt - prev.memories;
                    updates.memories = { text: (d > 0 ? '+' : '') + d, neg: d < 0, seq };
                }
                if (searchCnt !== null && prev.searches !== null && searchCnt !== prev.searches) {
                    const d = searchCnt - prev.searches;
                    updates.searches = { text: (d > 0 ? '+' : '') + d, neg: false, seq };
                }
                if (hitRate !== null && prev.hitRate !== null && Math.abs(hitRate - prev.hitRate) >= 0.05) {
                    const d = hitRate - prev.hitRate;
                    updates.hitRate = { text: (d > 0 ? '+' : '') + d.toFixed(1) + '%', neg: d < 0, seq };
                }
                if (todoCnt !== null && prev.todo !== null && todoCnt !== prev.todo) {
                    const d = todoCnt - prev.todo;
                    updates.todo = { text: (d > 0 ? '+' : '') + d, neg: d > 0, seq };
                }
                prevKpiRef.current = {
                    init: true,
                    memories: memCnt !== null ? memCnt : prev.memories,
                    searches: searchCnt !== null ? searchCnt : prev.searches,
                    hitRate: hitRate !== null ? hitRate : prev.hitRate,
                    todo: todoCnt !== null ? todoCnt : prev.todo
                };
                const keys = Object.keys(updates);
                if (keys.length > 0) {
                    setKpiFlash(p => ({ ...p, ...updates }));
                    setTimeout(() => {
                        setKpiFlash(p => {
                            const cp = { ...p };
                            keys.forEach(k => { if (cp[k] && cp[k].seq === seq) delete cp[k]; });
                            return cp;
                        });
                    }, 2100);
                }
            }, [summary, cockpitInsights]);

            // 监听热点读取 TOP 5 次数上涨与 0 命中盲区新词，触发跃动与弹性入场
            useEffect(() => {
                if (!cockpitInsights) return;
                const tops = Array.isArray(cockpitInsights.top_read_memories) ? cockpitInsights.top_read_memories : [];
                const zeros = Array.isArray(cockpitInsights.zero_hit_queries) ? cockpitInsights.zero_hit_queries : [];
                const nextTops = {};
                tops.forEach(m => { if (m && m.slug) nextTops[String(m.slug).toLowerCase()] = Number(m.read_count) || 0; });
                const nextZeros = {};
                zeros.forEach(z => { if (z && z.query) nextZeros[String(z.query).trim().toLowerCase()] = Number(z.count) || 0; });

                const snap = prevInsightsSnapRef.current;
                if (!snap.init) {
                    prevInsightsSnapRef.current = { init: true, topCounts: nextTops, zeroCounts: nextZeros };
                    return;
                }
                const seq = Date.now() + Math.random();
                const hitUpdates = {};
                Object.keys(nextTops).forEach(sl => {
                    const oldC = snap.topCounts[sl];
                    if (oldC !== undefined && nextTops[sl] > oldC) {
                        hitUpdates[sl] = { delta: '+' + (nextTops[sl] - oldC), seq };
                    }
                });
                const zeroUpdates = {};
                Object.keys(nextZeros).forEach(q => {
                    const oldC = snap.zeroCounts[q];
                    if (oldC === undefined || nextZeros[q] > oldC) {
                        zeroUpdates[q] = seq;
                    }
                });
                prevInsightsSnapRef.current = { init: true, topCounts: nextTops, zeroCounts: nextZeros };

                if (Object.keys(hitUpdates).length > 0) {
                    setHotReadHits(p => ({ ...p, ...hitUpdates }));
                    setTimeout(() => {
                        setHotReadHits(p => {
                            const cp = { ...p };
                            Object.keys(hitUpdates).forEach(k => { if (cp[k] && cp[k].seq === seq) delete cp[k]; });
                            return cp;
                        });
                    }, 2100);
                }
                if (Object.keys(zeroUpdates).length > 0) {
                    setFreshZeroQueries(p => ({ ...p, ...zeroUpdates }));
                    setTimeout(() => {
                        setFreshZeroQueries(p => {
                            const cp = { ...p };
                            Object.keys(zeroUpdates).forEach(k => { if (cp[k] === seq) delete cp[k]; });
                            return cp;
                        });
                    }, 2600);
                }
            }, [cockpitInsights]);

            useEffect(() => {
                if (tab === 'tokens' && canView) loadBackup();
            }, [tab, canView, loadBackup]);

            const runBackupNow = async () => {
                setBackupRunning(true);
                try {
                    const res = await api('/api/vault/backup/run', 'POST', { upload: true });
                    message.success((res && res.message) || '备份完成');
                    loadBackup();
                } catch (e) {
                    message.error(e.message);
                } finally {
                    setBackupRunning(false);
                }
            };

            const openBackupSettings = () => {
                const c = backupInfo.config || {};
                setBackupSettings({
                    open: true,
                    saving: false,
                    enabled: c.enabled !== false,
                    hour: typeof c.hour === 'number' ? c.hour : 3,
                    keepLocal: c.keep_local || 14,
                    keepRemote: c.keep_remote || 7,
                    remoteDir: c.remote_dir || '/home/备份/AgentVault',
                    remoteReady: !!c.remote_ready
                });
            };

            const saveBackupSettings = async () => {
                setBackupSettings(prev => ({ ...prev, saving: true }));
                try {
                    await api('/api/vault/backup/config', 'PUT', {
                        enabled: !!backupSettings.enabled,
                        hour: Number(backupSettings.hour) || 0,
                        keep_local: Number(backupSettings.keepLocal) || 14,
                        keep_remote: Number(backupSettings.keepRemote) || 7,
                        remote_dir: backupSettings.remoteDir
                    });
                    message.success('已保存备份策略');
                    setBackupSettings(prev => ({ ...prev, saving: false, open: false }));
                    loadBackup();
                } catch (e) {
                    message.error(e.message);
                    setBackupSettings(prev => ({ ...prev, saving: false }));
                }
            };

            const downloadBackup = (name) => {
                window.open('/api/vault/backup/download?name=' + encodeURIComponent(name), '_blank');
            };

            const fmtBytes = (n) => {
                if (!n) return '-';
                if (n < 1024) return n + ' B';
                if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
                return (n / 1024 / 1024).toFixed(2) + ' MB';
            };

            const backupColumns = [
                {
                    title: '文件名', dataIndex: 'name', ellipsis: true,
                    render: v => <span className="code-pill" style={{ fontSize: 12 }}>{v}</span>
                },
                { title: '大小', dataIndex: 'size', width: 90, render: v => fmtBytes(v) },
                { title: '时间', dataIndex: 'mod_time', width: 165, render: v => <span style={{ fontSize: 12 }}>{fmtTime(v)}</span> },
                {
                    title: '操作', width: 80,
                    render: (_, r) => <Button size="small" type="link" onClick={() => downloadBackup(r.name)}>下载</Button>
                }
            ];

            const reloadAll = useCallback(() => {
                loadSummary();
                loadServers();
                loadMemories();
                loadHandoffs();
                loadPrompts();
                loadSecrets();
                loadTokensAndAudit();
                loadInbox();
            }, [loadSummary, loadServers, loadMemories, loadHandoffs, loadPrompts, loadSecrets, loadTokensAndAudit, loadInbox]);

            useEffect(() => { if (auth.ok && canView) loadSummary(); }, [auth.ok, canView, loadSummary]);
            useEffect(() => { if (auth.ok && canView) loadServers(); }, [auth.ok, canView, loadServers]);
            useEffect(() => { if (auth.ok && canView) loadMemories(); }, [auth.ok, canView, loadMemories]);
            useEffect(() => { if (auth.ok && canView) loadHandoffs(); }, [auth.ok, canView, loadHandoffs]);
            useEffect(() => { if (auth.ok && canView) loadInbox(); }, [auth.ok, canView, loadInbox]);
            useEffect(() => { if (auth.ok && canView && tab === 'inbox') loadDistill(); }, [auth.ok, canView, tab, loadDistill]);
            useEffect(() => { if (auth.ok && canView) loadPrompts(); }, [auth.ok, canView, loadPrompts]);
            useEffect(() => { if (auth.ok && canView) loadSecrets(); }, [auth.ok, canView, loadSecrets]);
            useEffect(() => { if (auth.ok && canView) loadTokensAndAudit(); }, [auth.ok, canView, loadTokensAndAudit]);

            // 全局搜索请求
            useEffect(() => {
                if (!globalSearchOpen || !auth.ok || !canView) return;
                let cancelled = false;
                setGlobalLoading(true);
                const qs = new URLSearchParams({ limit: '20' });
                if (debouncedGlobalQuery.trim()) qs.set('q', debouncedGlobalQuery.trim());
                api('/api/vault/search?' + qs.toString())
                    .then(data => { if (!cancelled) setGlobalHits(Array.isArray(data) ? data : []); })
                    .catch(e => { if (!cancelled) message.error(e.message); })
                    .finally(() => { if (!cancelled) setGlobalLoading(false); });
                return () => { cancelled = true; };
            }, [globalSearchOpen, debouncedGlobalQuery, auth.ok, canView]);

            const allMemoryTags = useMemo(() => {
                const s = new Set();
                memories.forEach(m => (m.tags || []).forEach(t => s.add(t)));
                return Array.from(s).sort();
            }, [memories]);

            const allSecretTags = useMemo(() => {
                const s = new Set();
                secrets.forEach(sec => (sec.tags || []).forEach(t => s.add(t)));
                return Array.from(s).sort();
            }, [secrets]);

            const inboxFiltered = useMemo(() => {
                const q = debouncedInboxQuery.trim().toLowerCase();
                if (!q) return inboxItems;
                return inboxItems.filter(it => {
                    const hay = [it.summary, it.project, it.source_agent, it.cwd, it.session_id, it.hook_event]
                        .join(' ').toLowerCase();
                    return hay.indexOf(q) >= 0;
                });
            }, [inboxItems, debouncedInboxQuery]);

            const displayedSecrets = useMemo(() => {
                return secrets.filter(sec => {
                    if (secretQuickFilter === 'readable') return !!sec.agent_readable;
                    if (secretQuickFilter === 'web_only') return !sec.agent_readable;
                    if (secretQuickFilter === 'expiring') return isSecretExpiringSoon(sec);
                    return true;
                });
            }, [secrets, secretQuickFilter]);

            const openGlobalHit = async (hit) => {
                setGlobalSearchOpen(false);
                if (hit.type === 'server') {
                    switchTab('servers');
                    const found = servers.find(s => s.id === hit.id);
                    if (found) setServerDetail(found);
                    else setServerQuery(hit.key);
                } else if (hit.type === 'memory') {
                    switchTab('memories');
                    try {
                        const full = await api('/api/vault/memories/' + hit.id);
                        setMemoryViewMode('rendered');
                        setMemoryDetail(full);
                    } catch (e) {
                        setMemoryQuery(hit.key);
                    }
                } else if (hit.type === 'handoff') {
                    switchTab('handoffs');
                    const found = handoffs.find(h => h.id === hit.id || h.project === hit.key);
                    if (found) setHandoffDetail(found);
                    else {
                        setHandoffStatus('all');
                        setHandoffQuery(hit.key);
                    }
                } else if (hit.type === 'prompt') {
                    switchTab('prompts');
                    const found = prompts.find(p => p.id === hit.id || p.name === hit.key);
                    if (found) {
                        setPromptPreviewArgs({});
                        setPromptDetail(found);
                    } else {
                        setPromptCategory(undefined);
                        setPromptQuery(hit.key);
                    }
                } else if (hit.type === 'secret') {
                    switchTab('secrets');
                    setSecretQuickFilter('all');
                    setSecretEnv(undefined);
                    setSecretTag(undefined);
                    setSecretQuery(hit.key);
                }
            };

            const openLiveTarget = async (targetType, keyOrID, opts) => {
                const wantDiff = !!(opts && opts.diff);
                const tt = (targetType || '').toLowerCase();
                if (!keyOrID) return;
                if (tt === 'memory') {
                    try {
                        const full = await api('/api/vault/memories/' + encodeURIComponent(keyOrID));
                        if (full && full.id) {
                            if (wantDiff) {
                                openMemoryRevisions(full);
                            } else {
                                openMemoryDetail(full);
                            }
                            return;
                        }
                    } catch (e) {}
                    jumpManage('memories', () => setMemoryQuery(keyOrID));
                } else if (tt === 'handoff') {
                    const found = handoffs.find(h => h.id === keyOrID || h.project === keyOrID);
                    if (found) {
                        setHandoffDetail(found);
                        return;
                    }
                    try {
                        const list = await api('/api/vault/handoffs?status=all&limit=50');
                        if (Array.isArray(list)) {
                            const hit = list.find(h => h.id === keyOrID || h.project === keyOrID);
                            if (hit) {
                                setHandoffDetail(hit);
                                return;
                            }
                        }
                    } catch (e) {}
                    jumpManage('handoffs', () => { setHandoffStatus('all'); setHandoffQuery(keyOrID); });
                } else if (tt === 'server') {
                    const found = servers.find(s => s.id === keyOrID || s.alias === keyOrID);
                    if (found) {
                        setServerDetail(found);
                        return;
                    }
                    jumpManage('servers', () => setServerQuery(keyOrID));
                } else if (tt === 'prompt') {
                    const found = prompts.find(p => p.id === keyOrID || p.name === keyOrID);
                    if (found) {
                        setPromptPreviewArgs({});
                        setPromptDetail(found);
                        return;
                    }
                    jumpManage('prompts', () => setPromptQuery(keyOrID));
                } else if (tt === 'secret') {
                    jumpManage('secrets', () => { setSecretQuickFilter('all'); setSecretQuery(keyOrID); });
                } else if (tt === 'inbox') {
                    jumpManage('inbox');
                }
            };

            const replayLatestAgentEvent = () => {
                // 连续点击「回放动效」时按 逐行阅读 → Diff修改 → 检索扫描 → 安全闸门 轮播，优先取真实历史流水
                const slots = [
                    {
                        mode: 'read',
                        match: e => e.action === 'mcp.get_memory' && e.decision !== 'deny',
                        demo: {
                            entry: { id: 'demo-read-' + Date.now(), actor_type: 'agent_token', actor_name: 'antigravity-win', action: 'mcp.get_memory', target_type: 'memory', target_name: 'dev-standard-index', decision: 'allow', reason: '', created_at: new Date().toISOString() },
                            preview: {
                                verb: '读取共享记忆', title: '全局开发规范与跨 Agent 协作总纲', subtitle: 'dev-standard-index · standard',
                                content_lines: [
                                    '# 全局开发规范与跨 Agent 协作总纲',
                                    '1. 新会话开工先调 session_bootstrap 拉取接力棒与规范',
                                    '2. 源码与实机事实永远高于记忆，发现冲突立即 flag_memory',
                                    '3. 严禁把明文密码、Token、私钥写入共享记忆或代码仓库',
                                    '4. 阶段完成收尾前调用 save_handoff 保留最近 5 次时间线',
                                    '5. 长记忆先读大纲 outline_only 再按小节 section 精准拉取'
                                ],
                                badges: ['全文读取'], duration_ms: 9
                            }
                        }
                    },
                    {
                        mode: 'edit',
                        match: e => (e.action === 'mcp.upsert_memory' || e.action === 'mcp.save_handoff') && e.decision !== 'deny',
                        demo: {
                            entry: { id: 'demo-edit-' + Date.now(), actor_type: 'agent_token', actor_name: 'workbuddy-win', action: 'mcp.upsert_memory', target_type: 'memory', target_name: 'dev-standard-index', decision: 'allow', reason: 'op=update bytes=2480 purpose=更新部署与实时检索约定', created_at: new Date().toISOString() },
                            preview: {
                                verb: '修改共享记忆', title: '全局开发规范与跨 Agent 协作总纲', subtitle: 'dev-standard-index · standard',
                                snippet: '更新部署与实时检索约定',
                                diff_stats: '+3 行 / -2 行',
                                diff_lines: [
                                    { op: '-', text: '旧配置：检索仅依赖单语 FTS5 精确命中' },
                                    { op: '-', text: '旧流程：变更后需手动刷新页面查看结果' },
                                    { op: '+', text: '新配置：混合中英文分词 + 同义词扩展 + SQLite 向量 RRF' },
                                    { op: '+', text: '新流程：/ws/vault-events 实时推送行级 Diff 与正文切片' },
                                    { op: '+', text: '视觉：从对应存储池原地弹出动画窗口，完成后自动缩回' }
                                ],
                                badges: ['覆写更新', '已留快照'], duration_ms: 16
                            }
                        }
                    },
                    {
                        mode: 'search',
                        match: e => e.action === 'mcp.search' && e.decision !== 'deny',
                        demo: {
                            entry: { id: 'demo-search-' + Date.now(), actor_type: 'agent_token', actor_name: 'trae-cn-win', action: 'mcp.search', target_type: 'vault', target_name: '代理链路 部署规范', decision: 'allow', reason: 'type=all hits=3', created_at: new Date().toISOString() },
                            preview: {
                                verb: '检索知识库', query: '代理链路 部署规范', hits_count: 3,
                                matches: [
                                    { type: 'memory', key: 'dev-standard-index', title: '全局开发规范与跨 Agent 协作总纲', reason: '精确命中' },
                                    { type: 'memory', key: 'proxy-chain-topology', title: '多跳代理链路与节点拓扑说明', reason: '同义词/拆词' },
                                    { type: 'handoff', key: 'server-status', title: 'server-status 阶段交接接力棒', reason: '语义向量' }
                                ],
                                badges: ['精确命中'], duration_ms: 11
                            }
                        }
                    },
                    {
                        mode: 'gate',
                        match: e => e.action === 'mcp.get_secret' || e.decision === 'deny',
                        demo: {
                            entry: { id: 'demo-gate-' + Date.now(), actor_type: 'agent_token', actor_name: 'antigravity-win', action: 'mcp.get_secret', target_type: 'secret', target_name: 'dev_api_token', decision: 'allow', reason: 'env=dev purpose=本地联调测试', created_at: new Date().toISOString() },
                            preview: {
                                verb: '读取加密密钥', title: '开发环境联调令牌', subtitle: 'dev_api_token · api_key',
                                snippet: '本地联调测试（仅演示安全闸门，全程零明文）',
                                badges: ['dev', '零明文脱敏'], duration_ms: 7
                            }
                        }
                    }
                ];
                const slot = slots[stageReplayIdxRef.current % slots.length];
                stageReplayIdxRef.current = (stageReplayIdxRef.current + 1) % slots.length;
                const realHit = auditLogs.find(slot.match);
                if (realHit) {
                    enqueueVaultStage(realHit, null, { force: true, isReplay: true, immediate: true });
                } else {
                    enqueueVaultStage(slot.demo.entry, slot.demo.preview, { force: true, isReplay: true, immediate: true });
                }
            };

            // ==================== CRUD 操作 ====================

            const openServerModal = (mode, record) => {
                setServerModal({ mode, record });
                if (mode === 'edit' && record) {
                    serverForm.setFieldsValue({
                        alias: record.alias,
                        name: record.name,
                        host: record.host,
                        port: record.port || 22,
                        ssh_user: record.ssh_user || 'root',
                        proxy_jump: record.proxy_jump || '',
                        auth_method: record.auth_method || 'key',
                        region: record.region || '',
                        role_tags: record.role_tags || [],
                        notes: record.notes || ''
                    });
                    setServerServices((record.services || []).map(x => ({ ...x })));
                } else {
                    serverForm.resetFields();
                    serverForm.setFieldsValue({ port: 22, ssh_user: 'root', auth_method: 'key', role_tags: [] });
                    setServerServices([]);
                }
            };

            const saveServer = async () => {
                try {
                    const vals = await serverForm.validateFields();
                    setSaving(true);
                    const payload = {
                        ...vals,
                        services: serverServices.filter(s => (s.name || '').trim() !== '')
                    };
                    if (serverModal.mode === 'edit') {
                        await api('/api/vault/servers/' + serverModal.record.id, 'PUT', payload);
                        message.success('服务器资产已更新');
                    } else {
                        await api('/api/vault/servers', 'POST', payload);
                        message.success('服务器资产已创建');
                    }
                    setServerModal(null);
                    loadSummary();
                    loadServers();
                } catch (e) {
                    if (e && e.message) message.error(e.message);
                } finally {
                    setSaving(false);
                }
            };

            const deleteServer = async (id) => {
                try {
                    await api('/api/vault/servers/' + id, 'DELETE');
                    message.success('服务器资产已删除');
                    // 详情抽屉还开着时同步关闭，避免展示已删除资产
                    setServerDetail(prev => (prev && prev.id === id ? null : prev));
                    loadSummary();
                    loadServers();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const openMemoryModal = (mode, record) => {
                setMemoryModal({ mode, record });
                if (mode === 'edit' && record) {
                    memoryForm.setFieldsValue({
                        slug: record.slug,
                        title: record.title,
                        category: record.category || 'note',
                        status: record.status || 'active',
                        superseded_by: record.superseded_by || '',
                        tags: record.tags || [],
                        aliases: record.aliases || [],
                        ttl_days: record.ttl_days || 0,
                        summary: record.summary || '',
                        content: record.content || '',
                        pinned: !!record.pinned
                    });
                } else {
                    memoryForm.resetFields();
                    memoryForm.setFieldsValue({ category: 'project', status: 'active', superseded_by: '', tags: [], aliases: [], ttl_days: 0, pinned: false, content: '' });
                }
            };

            const applyMemoryTemplate = (tplKey) => {
                const tpl = MEMORY_TEMPLATES[tplKey];
                if (!tpl) return;
                memoryForm.setFieldsValue({
                    category: tpl.category,
                    tags: tpl.tags,
                    content: tpl.content
                });
                message.info('已填充模板骨架');
            };

            const saveMemory = async () => {
                try {
                    const vals = await memoryForm.validateFields();
                    const payload = {
                        ...vals,
                        aliases: vals.aliases || [],
                        ttl_days: Number(vals.ttl_days) || 0
                    };
                    setSaving(true);
                    if (memoryModal.mode === 'edit') {
                        const updated = await api('/api/vault/memories/' + memoryModal.record.id, 'PUT', payload);
                        message.success('记忆条目已更新');
                        if (memoryDetail && memoryDetail.id === memoryModal.record.id && updated) {
                            setMemoryDetail(prev => ({ ...prev, ...updated }));
                        }
                    } else {
                        await api('/api/vault/memories', 'POST', payload);
                        message.success('记忆条目已创建');
                    }
                    setMemoryModal(null);
                    loadSummary();
                    loadMemories();
                } catch (e) {
                    if (e && e.message) message.error(e.message);
                } finally {
                    setSaving(false);
                }
            };

            const markMemoryVerified = async (mem) => {
                if (!mem) return;
                try {
                    const updated = await api('/api/vault/memories/' + mem.id, 'PUT', {
                        slug: mem.slug,
                        title: mem.title,
                        category: mem.category || 'note',
                        tags: mem.tags || [],
                        aliases: mem.aliases || [],
                        summary: mem.summary || '',
                        content: mem.content || '',
                        pinned: !!mem.pinned,
                        ttl_days: Number(mem.ttl_days) || 0,
                        verified_at: new Date().toISOString()
                    });
                    message.success('已确认核验并更新核验时间');
                    if (updated) setMemoryDetail(prev => (prev && prev.id === mem.id ? { ...prev, ...updated } : prev));
                    loadSummary();
                    loadMemories();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const deleteMemory = async (id) => {
                try {
                    await api('/api/vault/memories/' + id, 'DELETE');
                    message.success('记忆条目已删除');
                    if (memoryDetail && memoryDetail.id === id) setMemoryDetail(null);
                    loadSummary();
                    loadMemories();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const openMemoryDetail = async (record) => {
                if (!record) return;
                const seq = listSeqRef.current.memDetail = (listSeqRef.current.memDetail || 0) + 1;
                setMemoryViewMode('rendered');
                setMemoryLinks({ out: [], back: [] });
                setMemoryDetail(record);
                try {
                    const idOrSlug = record.id || record.slug;
                    const full = await api('/api/vault/memories/' + encodeURIComponent(idOrSlug));
                    if (listSeqRef.current.memDetail !== seq) return;
                    if (full) {
                        setMemoryDetail(full);
                        api('/api/vault/memories/' + encodeURIComponent(full.id) + '/links').then(lk => {
                            if (listSeqRef.current.memDetail !== seq || !lk) return;
                            setMemoryLinks({
                                out: Array.isArray(lk.links_out) ? lk.links_out : [],
                                back: Array.isArray(lk.backlinks) ? lk.backlinks : []
                            });
                        }).catch(() => {});
                    }
                } catch (e) {
                    // 保留列表项兜底展示
                }
            };

            const toggleMemoryLock = async (record) => {
                if (!record) return;
                try {
                    const nextLocked = !record.locked;
                    const updated = await api('/api/vault/memories/' + record.id + '/lock', 'POST', { locked: nextLocked });
                    message.success(nextLocked ? '已锁定核心记忆，禁止 Agent 覆写' : '已解除锁定');
                    if (memoryDetail && memoryDetail.id === record.id) setMemoryDetail(updated);
                    loadSummary();
                    loadMemories();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const openFlagModal = (record) => {
                setFlagModal(record);
                flagForm.resetFields();
            };

            const submitMemoryFlag = async () => {
                if (!flagModal) return;
                try {
                    const vals = await flagForm.validateFields();
                    setSaving(true);
                    await api('/api/vault/memories/' + flagModal.id + '/flags', 'POST', vals);
                    message.success('已提交存疑吹哨标记');
                    const target = flagModal;
                    setFlagModal(null);
                    loadSummary();
                    loadMemories();
                    if (memoryDetail && memoryDetail.id === target.id) openMemoryDetail(target);
                } catch (e) {
                    if (e && e.message) message.error(e.message);
                } finally {
                    setSaving(false);
                }
            };

            const resolveMemoryFlag = async (flag, status) => {
                if (!flag) return;
                try {
                    await api('/api/vault/memory-flags/' + flag.id + '/resolve', 'POST', { status: status || 'resolved' });
                    message.success(status === 'dismissed' ? '已驳回该存疑标记' : '已标记该存疑已核实解决');
                    loadSummary();
                    loadMemories();
                    if (memoryDetail && memoryDetail.id === flag.memory_id) openMemoryDetail(memoryDetail);
                    if (digestDrawer.open) openDigestDrawer(digestDrawer.hours);
                    if (auditDrawer.open) openAuditDrawer(auditDrawer.staleDays);
                } catch (e) {
                    message.error(e.message);
                }
            };

            const openAuditDrawer = async (staleDays) => {
                const days = staleDays || auditDrawer.staleDays || 60;
                const seq = listSeqRef.current.auditDrawer = (listSeqRef.current.auditDrawer || 0) + 1;
                setAuditDrawer(prev => ({ ...prev, open: true, loading: true, staleDays: days }));
                try {
                    const report = await api('/api/vault/memories/audit?stale_days=' + days);
                    if (listSeqRef.current.auditDrawer !== seq) return;
                    setAuditDrawer(prev => ({ ...prev, open: true, loading: false, staleDays: days, report }));
                } catch (e) {
                    if (listSeqRef.current.auditDrawer !== seq) return;
                    setAuditDrawer(prev => ({ ...prev, loading: false }));
                    message.error(e.message);
                }
            };

            // ==================== 记忆归档 ====================
            const openArchiveModal = async (finding, days) => {
                const useDays = days || 90;
                setArchiveModal(prev => ({
                    ...prev, open: true, loading: true, days: useDays, preview: null, selected: [],
                    memory: { id: finding.memory_id, slug: finding.slug, title: finding.title }
                }));
                try {
                    const preview = await api('/api/vault/memories/' + finding.memory_id + '/archive/preview?days=' + useDays);
                    setArchiveModal(prev => ({
                        ...prev,
                        loading: false,
                        preview,
                        memory: { id: preview.memory_id, slug: preview.slug, title: finding.title },
                        selected: (preview.sections || []).filter(s => s.old_enough).map(s => s.index)
                    }));
                } catch (e) {
                    setArchiveModal(prev => ({ ...prev, open: false, loading: false }));
                    message.error(e.message);
                }
            };

            const toggleArchiveSection = (idx) => {
                setArchiveModal(prev => ({
                    ...prev,
                    selected: prev.selected.includes(idx)
                        ? prev.selected.filter(i => i !== idx)
                        : [...prev.selected, idx].sort((a, b) => a - b)
                }));
            };

            const submitArchive = async () => {
                const { preview, selected, days } = archiveModal;
                if (!preview || selected.length === 0) {
                    message.warning('请至少勾选一个要归档的段落');
                    return;
                }
                setArchiveModal(prev => ({ ...prev, submitting: true }));
                try {
                    const res = await api('/api/vault/memories/' + preview.memory_id + '/archive', 'POST', {
                        days, sections: selected, content_hash: preview.content_hash
                    });
                    message.success((res && res.message) || '归档完成');
                    setArchiveModal(prev => ({ ...prev, open: false, submitting: false }));
                    loadMemories();
                    if (auditDrawer.open) openAuditDrawer(auditDrawer.staleDays);
                    if (memoryDetail && memoryDetail.id === preview.memory_id) openMemoryDetail(memoryDetail);
                } catch (e) {
                    setArchiveModal(prev => ({ ...prev, submitting: false }));
                    message.error(e.message);
                }
            };

            const openArchiveDrawer = async (memory) => {
                setArchiveDrawer(prev => ({ ...prev, open: true, loading: true, memory, items: [], viewing: null }));
                try {
                    const data = await api('/api/vault/memories/' + memory.id + '/archives');
                    setArchiveDrawer(prev => ({ ...prev, loading: false, items: (data && data.archives) || [] }));
                } catch (e) {
                    setArchiveDrawer(prev => ({ ...prev, open: false, loading: false }));
                    message.error(e.message);
                }
            };

            const viewArchiveContent = async (item) => {
                if (!archiveDrawer.memory) return;
                const seq = listSeqRef.current.archiveView = (listSeqRef.current.archiveView || 0) + 1;
                setArchiveDrawer(prev => ({ ...prev, viewing: { id: item.id, title: item.title, loading: true } }));
                try {
                    const full = await api('/api/vault/memories/' + archiveDrawer.memory.id + '/archives/' + item.id);
                    if (listSeqRef.current.archiveView !== seq) return;
                    setArchiveDrawer(prev => ({ ...prev, viewing: full }));
                } catch (e) {
                    if (listSeqRef.current.archiveView !== seq) return;
                    setArchiveDrawer(prev => ({ ...prev, viewing: null }));
                    message.error(e.message);
                }
            };

            const loadBootstrapPreview = async (project, scene, includeFull) => {
                const seq = listSeqRef.current.bootstrap = (listSeqRef.current.bootstrap || 0) + 1;
                setBootstrapDrawer(prev => ({ ...prev, open: true, loading: true, project, scene, includeFull }));
                try {
                    const qs = new URLSearchParams();
                    if ((project || '').trim()) qs.set('project', project.trim());
                    if (scene) qs.set('scene', scene);
                    qs.set('include_full', includeFull ? '1' : '0');
                    const data = await api('/api/vault/bootstrap/preview?' + qs.toString());
                    if (listSeqRef.current.bootstrap !== seq) return;
                    setBootstrapDrawer(prev => ({ ...prev, open: true, loading: false, data }));
                } catch (e) {
                    if (listSeqRef.current.bootstrap !== seq) return;
                    setBootstrapDrawer(prev => ({ ...prev, loading: false }));
                    message.error(e.message);
                }
            };

            const loadInsightsData = async (days) => {
                const d = Number(days) || 30;
                const seq = listSeqRef.current.insights = (listSeqRef.current.insights || 0) + 1;
                setInsightsDrawer(prev => ({ ...prev, open: true, loading: true, days: d }));
                try {
                    const data = await api('/api/vault/insights?days=' + d);
                    if (listSeqRef.current.insights !== seq) return;
                    setInsightsDrawer(prev => ({ ...prev, open: true, loading: false, days: d, data }));
                    if (data && Array.isArray(data.agent_activity)) {
                        setAgentActivityBar(data.agent_activity);
                    }
                } catch (e) {
                    if (listSeqRef.current.insights !== seq) return;
                    setInsightsDrawer(prev => ({ ...prev, loading: false }));
                    message.error(e.message);
                }
            };

            const openInsightsDrawer = (days, tab) => {
                setHandoffDetail(null);
                setMemoryDetail(null);
                const nextTab = tab || 'overview';
                setInsightsDrawer(prev => ({ ...prev, open: true, tab: nextTab }));
                loadInsightsData(days || insightsDrawer.days || 30);
                if (!memories || memories.length === 0) loadMemories({ silent: true });
                if (nextTab === 'synonyms') loadSynonyms();
                if (nextTab === 'embedding') loadEmbeddingConfig();
            };

            const loadSynonyms = async () => {
                setSynonymsLoading(true);
                try {
                    const data = await api('/api/vault/synonyms');
                    setSynonyms(Array.isArray(data) ? data : []);
                } catch (e) {
                    message.error(e.message);
                } finally {
                    setSynonymsLoading(false);
                }
            };

            const saveSynonymGroup = async () => {
                if (!Array.isArray(synonymForm.terms) || synonymForm.terms.length < 2) {
                    message.warning('请至少输入 2 个同义词（回车添加）');
                    return;
                }
                setSynonymForm(prev => ({ ...prev, saving: true }));
                try {
                    const payload = {
                        group_name: synonymForm.group_name,
                        terms: synonymForm.terms,
                        enabled: !!synonymForm.enabled
                    };
                    if (synonymForm.id) {
                        await api('/api/vault/synonyms/' + encodeURIComponent(synonymForm.id), 'PUT', payload);
                        message.success('同义词组已更新');
                    } else {
                        await api('/api/vault/synonyms', 'POST', payload);
                        message.success('同义词组已新增');
                    }
                    setSynonymForm({ id: '', group_name: '', terms: [], enabled: true, saving: false });
                    loadSynonyms();
                    loadSummary();
                    if (insightsDrawer.open) loadInsightsData(insightsDrawer.days);
                } catch (e) {
                    message.error(e.message);
                    setSynonymForm(prev => ({ ...prev, saving: false }));
                }
            };

            const toggleSynonymEnabled = async (g) => {
                try {
                    await api('/api/vault/synonyms/' + encodeURIComponent(g.id), 'PUT', {
                        group_name: g.group_name,
                        terms: g.terms || [],
                        enabled: !g.enabled
                    });
                    loadSynonyms();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const deleteSynonymGroup = async (id) => {
                try {
                    await api('/api/vault/synonyms/' + encodeURIComponent(id), 'DELETE');
                    message.success('已删除同义词组');
                    loadSynonyms();
                    loadSummary();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const submitBindAlias = async () => {
                if (!bindAliasModal.memoryId || !bindAliasModal.query) {
                    message.warning('请选择目标记忆');
                    return;
                }
                setBindAliasModal(prev => ({ ...prev, saving: true }));
                try {
                    await api('/api/vault/insights/bind-alias', 'POST', {
                        memory_id: bindAliasModal.memoryId,
                        alias: bindAliasModal.query
                    });
                    message.success('已绑定到记忆别名，检索即时生效');
                    setBindAliasModal({ open: false, query: '', memoryId: undefined, saving: false });
                    loadInsightsData(insightsDrawer.days);
                    loadMemories({ silent: true });
                } catch (e) {
                    message.error(e.message);
                    setBindAliasModal(prev => ({ ...prev, saving: false }));
                }
            };

            const ignoreZeroHitQuery = async (q) => {
                try {
                    await api('/api/vault/insights/ignore-query', 'POST', { query: q, note: '面板标记忽略' });
                    message.success('已忽略该噪声搜索词');
                    loadInsightsData(insightsDrawer.days);
                } catch (e) {
                    message.error(e.message);
                }
            };

            const unignoreZeroHitQuery = async (q) => {
                try {
                    await api('/api/vault/insights/ignore-query?query=' + encodeURIComponent(q), 'DELETE');
                    message.success('已恢复关注');
                    loadInsightsData(insightsDrawer.days);
                } catch (e) {
                    message.error(e.message);
                }
            };

            const loadEmbeddingConfig = async () => {
                setEmbeddingState(prev => ({ ...prev, loading: true }));
                try {
                    const cfg = await api('/api/vault/embedding/config');
                    setEmbeddingState(prev => ({
                        ...prev,
                        loading: false,
                        enabled: !!cfg.enabled,
                        api_base: cfg.api_base || '',
                        model: cfg.model || '',
                        api_key: '',
                        clear_api_key: false,
                        timeout_ms: cfg.timeout_ms || 3500,
                        min_score: cfg.min_score || 0.35,
                        has_api_key: !!cfg.has_api_key,
                        indexed_count: cfg.indexed_count || 0,
                        total_active: cfg.total_active || 0,
                        last_sync_at: cfg.last_sync_at || '',
                        last_error: cfg.last_error || ''
                    }));
                } catch (e) {
                    setEmbeddingState(prev => ({ ...prev, loading: false }));
                    message.error(e.message);
                }
            };

            const saveEmbeddingConfig = async () => {
                setEmbeddingState(prev => ({ ...prev, saving: true }));
                try {
                    const cfg = await api('/api/vault/embedding/config', 'PUT', {
                        enabled: !!embeddingState.enabled,
                        api_base: embeddingState.api_base,
                        model: embeddingState.model,
                        api_key: embeddingState.api_key,
                        clear_api_key: !!embeddingState.clear_api_key,
                        timeout_ms: Number(embeddingState.timeout_ms) || 3500,
                        min_score: Number(embeddingState.min_score) || 0.35
                    });
                    message.success('语义向量检索配置已保存');
                    setEmbeddingState(prev => ({
                        ...prev,
                        saving: false,
                        api_key: '',
                        clear_api_key: false,
                        has_api_key: !!cfg.has_api_key,
                        indexed_count: cfg.indexed_count || 0,
                        total_active: cfg.total_active || 0,
                        last_sync_at: cfg.last_sync_at || '',
                        last_error: cfg.last_error || ''
                    }));
                    loadSummary();
                } catch (e) {
                    message.error(e.message);
                    setEmbeddingState(prev => ({ ...prev, saving: false }));
                }
            };

            const runEmbeddingReindex = async () => {
                setEmbeddingState(prev => ({ ...prev, reindexing: true }));
                try {
                    const res = await api('/api/vault/embedding/reindex', 'POST', {});
                    message.success(`向量同步完成：新增/更新 ${res.indexed}，跳过 ${res.skipped}，失败 ${res.failed}`);
                    loadEmbeddingConfig();
                    loadSummary();
                } catch (e) {
                    message.error(e.message);
                } finally {
                    setEmbeddingState(prev => ({ ...prev, reindexing: false }));
                }
            };

            const runDriftScan = async (autoFlag) => {
                setDriftState(prev => ({ ...prev, loading: true }));
                try {
                    const rep = await api('/api/vault/drift/scan', 'POST', { auto_flag: !!autoFlag });
                    setDriftState({ loading: false, report: rep });
                    message.success(`巡检完成：发现 ${rep.drifts ? rep.drifts.length : 0} 项端口漂移${autoFlag ? `，自动吹哨 ${rep.auto_flagged_count} 条` : ''}`);
                    if (autoFlag && rep.auto_flagged_count > 0) {
                        loadSummary();
                        loadMemories({ silent: true });
                    }
                } catch (e) {
                    setDriftState(prev => ({ ...prev, loading: false }));
                    message.error(e.message);
                }
            };

            const openAgentDrilldown = async (agentObj) => {
                if (!agentObj || !agentObj.agent_name) return;
                setAgentDrawer({ open: true, agent: agentObj, logs: [], loading: true });
                try {
                    const logs = await api('/api/vault/audit?limit=40&q=' + encodeURIComponent(agentObj.agent_name));
                    const filtered = (Array.isArray(logs) ? logs : []).filter(l => l.actor_name === agentObj.agent_name);
                    setAgentDrawer(prev => (prev.open && prev.agent && prev.agent.agent_name === agentObj.agent_name ? { ...prev, logs: filtered, loading: false } : prev));
                } catch (e) {
                    setAgentDrawer(prev => ({ ...prev, loading: false }));
                }
            };

            const runBatchMemories = async (action, extraTag) => {
                if (!selectedMemoryIds.length) return;
                setBatchBusy(true);
                try {
                    const res = await api('/api/vault/memories/batch', 'POST', {
                        ids: selectedMemoryIds,
                        action,
                        tag: extraTag || ''
                    });
                    message.success(`批量操作完成：成功 ${res.updated} 条`);
                    setSelectedMemoryIds([]);
                    setBatchTagModal({ open: false, tag: '' });
                    loadSummary();
                    loadMemories();
                } catch (e) {
                    message.error(e.message);
                } finally {
                    setBatchBusy(false);
                }
            };

            const openReviewQueue = async () => {
                setReviewQueue({ open: true, loading: true, items: [], index: 0, busy: false });
                try {
                    const data = await api('/api/vault/memories?status=active&needs_review=1');
                    setReviewQueue({ open: true, loading: false, items: Array.isArray(data) ? data : [], index: 0, busy: false });
                } catch (e) {
                    setReviewQueue(prev => ({ ...prev, loading: false }));
                    message.error(e.message);
                }
            };

            const reviewQueueAct = async (mode) => {
                const cur = reviewQueue.items[reviewQueue.index];
                if (!cur || reviewQueue.busy) return;
                if (mode === 'skip') {
                    setReviewQueue(prev => ({ ...prev, index: Math.min(prev.index + 1, prev.items.length) }));
                    return;
                }
                setReviewQueue(prev => ({ ...prev, busy: true }));
                try {
                    await api('/api/vault/memories/batch', 'POST', { ids: [cur.id], action: 'verify' });
                    if (mode === 'verify_lock') {
                        await api('/api/vault/memories/batch', 'POST', { ids: [cur.id], action: 'lock' });
                    }
                    message.success(mode === 'verify_lock' ? `已核验并锁定 ${cur.slug}` : `已确认核验 ${cur.slug}`);
                    setReviewQueue(prev => {
                        const nextItems = prev.items.filter(x => x.id !== cur.id);
                        return { ...prev, busy: false, items: nextItems, index: Math.min(prev.index, Math.max(0, nextItems.length - 1)) };
                    });
                    loadSummary();
                    loadMemories({ silent: true });
                } catch (e) {
                    message.error(e.message);
                    setReviewQueue(prev => ({ ...prev, busy: false }));
                }
            };

            useEffect(() => {
                if (!reviewQueue.open) return;
                const onKey = (e) => {
                    const tag = (e.target && e.target.tagName) || '';
                    if (tag === 'INPUT' || tag === 'TEXTAREA' || (e.target && e.target.isContentEditable)) return;
                    if (e.key === 'v' || e.key === 'V') { e.preventDefault(); reviewQueueAct('verify'); }
                    else if (e.key === 'l' || e.key === 'L') { e.preventDefault(); reviewQueueAct('verify_lock'); }
                    else if (e.key === 'ArrowRight') { e.preventDefault(); reviewQueueAct('skip'); }
                };
                window.addEventListener('keydown', onKey);
                return () => window.removeEventListener('keydown', onKey);
            }, [reviewQueue]);

            const submitMergeMemory = async () => {
                if (!mergeModal.source || !mergeModal.targetId) {
                    message.warning('请选择合并目标记忆');
                    return;
                }
                setMergeModal(prev => ({ ...prev, saving: true }));
                try {
                    const res = await api('/api/vault/memories/merge', 'POST', {
                        source_id: mergeModal.source.id,
                        target_id: mergeModal.targetId
                    });
                    message.success(`已将 ${res.source.slug} 合并至 ${res.target.slug} 并建立自动重定向`);
                    setMergeModal({ open: false, source: null, targetId: undefined, saving: false });
                    if (res.target) openMemoryDetail(res.target);
                    loadSummary();
                    loadMemories();
                } catch (e) {
                    message.error(e.message);
                    setMergeModal(prev => ({ ...prev, saving: false }));
                }
            };

            const copyDynamicAgentRules = async () => {
                try {
                    const d = await api('/api/vault/rules-bundle');
                    copyText((d && d.markdown) || AGENT_GLOBAL_RULE_TEXT, '最新口语化 Agent 规则');
                } catch (e) {
                    copyText(AGENT_GLOBAL_RULE_TEXT, '跨 Agent 全局规则');
                }
            };

            const copyOnboardingBundle = async () => {
                if (!issuedWizard) return;
                let rulesMd = AGENT_GLOBAL_RULE_TEXT;
                try {
                    const d = await api('/api/vault/rules-bundle');
                    if (d && d.markdown) rulesMd = d.markdown;
                } catch (e) { }
                const pack = [
                    '# Home-Vault 新客户端一键接入包',
                    '',
                    '## 1. MCP 配置（mcp.json / Antigravity / Trae / Cursor / Claude Code）',
                    '```json',
                    wizardSnippets.antigravity,
                    '```',
                    '',
                    '## 2. 跨 Agent 口语协作规则（贴入 CLAUDE.md / AGENTS.md / 全局规则）',
                    rulesMd
                ].join('\n');
                copyText(pack, '新客户端一键接入包（配置+口语规则）');
            };

            useEffect(() => {
                if (!auth.ok || !canView) return;
                if (viewMode !== 'cockpit' && tab !== 'handoffs' && tab !== 'tokens') return;
                let cancelled = false;
                api('/api/vault/insights?days=30').then(d => {
                    if (!cancelled && d) {
                        setCockpitInsights(d);
                        if (Array.isArray(d.agent_activity)) setAgentActivityBar(d.agent_activity);
                    }
                }).catch(() => {});
                if (viewMode === 'cockpit') {
                    api('/api/vault/audit?limit=40').then(logs => {
                        if (!cancelled && Array.isArray(logs)) setAuditLogs(logs);
                    }).catch(() => {});
                }
                return () => { cancelled = true; };
            }, [tab, viewMode, auth.ok, canView]);

            const openBootstrapDrawer = (projectInit, sceneInit) => {
                const proj = projectInit !== undefined ? projectInit : (bootstrapDrawer.project || (handoffs[0] && handoffs[0].project) || '');
                const sc = sceneInit !== undefined ? sceneInit : (bootstrapDrawer.scene || 'backend_go');
                setHandoffDetail(null);
                setMemoryDetail(null);
                loadBootstrapPreview(proj, sc, bootstrapDrawer.includeFull);
            };

            const openDigestDrawer = async (hours) => {
                const h = hours || digestDrawer.hours || 24;
                setDigestDrawer(prev => ({ ...prev, open: true, loading: true, hours: h }));
                try {
                    const data = await api('/api/vault/digest/preview?hours=' + h);
                    const cfg = (data && data.config) || { enabled: true, hour: 9 };
                    setDigestDrawer(prev => ({
                        ...prev,
                        open: true,
                        loading: false,
                        hours: h,
                        digest: data ? data.digest : null,
                        config: cfg,
                        emailConfigured: !!(data && data.email_configured),
                        enabled: !!cfg.enabled,
                        hour: typeof cfg.hour === 'number' ? cfg.hour : 9
                    }));
                } catch (e) {
                    setDigestDrawer(prev => ({ ...prev, loading: false }));
                    message.error(e.message);
                }
            };

            const saveDigestConfig = async () => {
                setDigestDrawer(prev => ({ ...prev, savingConfig: true }));
                try {
                    const cfg = await api('/api/vault/digest/config', 'PUT', {
                        enabled: !!digestDrawer.enabled,
                        hour: Number(digestDrawer.hour) || 0
                    });
                    message.success('已保存每日 Diff 日报设置');
                    setDigestDrawer(prev => ({ ...prev, config: cfg, savingConfig: false }));
                    loadSummary();
                } catch (e) {
                    setDigestDrawer(prev => ({ ...prev, savingConfig: false }));
                    message.error(e.message);
                }
            };

            const sendDigestNow = async () => {
                setDigestDrawer(prev => ({ ...prev, sending: true }));
                try {
                    const res = await api('/api/vault/digest/send', 'POST', {
                        hours: digestDrawer.hours,
                        force: !!digestDrawer.forceSend
                    });
                    message.success((res && res.message) || '日报发送完成');
                    loadSummary();
                    openDigestDrawer(digestDrawer.hours);
                } catch (e) {
                    message.error(e.message);
                } finally {
                    setDigestDrawer(prev => ({ ...prev, sending: false }));
                }
            };

            const renderActorTag = (actorType, actorName) => {
                if (actorType === 'agent_token') {
                    return <Tag color="purple" style={{ margin: 0 }}>Agent: {actorName || 'unknown'}</Tag>;
                }
                if (actorType === 'cli_root') {
                    return <Tag color="cyan" style={{ margin: 0 }}>CLI</Tag>;
                }
                if (actorType === 'web_user' || actorName) {
                    return <Tag style={{ margin: 0 }}>Web: {actorName || 'admin'}</Tag>;
                }
                return null;
            };

            // FTS5 snippet 高亮：按【】拆分为纯文本与高亮段，纯 React 节点渲染（禁 innerHTML 防 XSS）
            const renderSnippetHighlight = (text) => {
                if (!text) return null;
                const parts = String(text).split(/【|】/);
                return parts.map((p, i) => i % 2 === 1
                    ? <span key={i} style={{ background: 'rgba(250, 173, 20, 0.28)', borderRadius: 3, padding: '0 1px' }}>{p}</span>
                    : <span key={i}>{p}</span>);
            };

            const openMemoryRevisions = async (mem) => {
                if (!mem) return;
                const seq = listSeqRef.current.revisions = (listSeqRef.current.revisions || 0) + 1;
                setRevDrawer({ open: true, loading: true, memory: mem, items: [], selected: null, viewMode: 'diff', rollingBack: false });
                try {
                    const [latestMem, revs] = await Promise.all([
                        api('/api/vault/memories/' + mem.id),
                        api('/api/vault/memories/' + mem.id + '/revisions')
                    ]);
                    if (listSeqRef.current.revisions !== seq) return;
                    const list = Array.isArray(revs) ? revs : [];
                    setRevDrawer({
                        open: true,
                        loading: false,
                        memory: latestMem || mem,
                        items: list,
                        selected: list.length > 0 ? list[0] : null,
                        viewMode: 'diff',
                        rollingBack: false
                    });
                } catch (e) {
                    if (listSeqRef.current.revisions !== seq) return;
                    setRevDrawer(prev => ({ ...prev, loading: false }));
                    message.error(e.message);
                }
            };

            const rollbackMemoryRevision = async (mem, rev) => {
                if (!mem || !rev) return;
                setRevDrawer(prev => ({ ...prev, rollingBack: true }));
                try {
                    const res = await api(`/api/vault/memories/${mem.id}/revisions/${rev.id}/rollback`, 'POST');
                    const updatedMem = res && res.memory ? res.memory : mem;
                    message.success(`已回滚到历史版本 v${rev.version}（回滚前内容已自动留存快照）`);
                    if (memoryDetail && memoryDetail.id === updatedMem.id) {
                        setMemoryDetail(updatedMem);
                    }
                    loadSummary();
                    loadMemories();
                    loadTokensAndAudit();
                    const revs = await api('/api/vault/memories/' + updatedMem.id + '/revisions');
                    const list = Array.isArray(revs) ? revs : [];
                    setRevDrawer(prev => ({
                        ...prev,
                        memory: updatedMem,
                        items: list,
                        selected: list.length > 0 ? list[0] : null,
                        rollingBack: false
                    }));
                } catch (e) {
                    setRevDrawer(prev => ({ ...prev, rollingBack: false }));
                    message.error(e.message);
                }
            };

            const openHandoffModal = (mode, record) => {
                setHandoffModal({ mode, record });
                if (mode === 'edit' && record) {
                    handoffForm.setFieldsValue({
                        project: record.project,
                        title: record.title,
                        status: record.status || 'in_progress',
                        branch: record.branch || '',
                        source_agent: record.source_agent || '',
                        summary: record.summary || '',
                        done_text: formatLines(record.done),
                        next_steps_text: formatLines(record.next_steps),
                        blockers_text: formatLines(record.blockers),
                        touched_files_text: formatLines(record.touched_files),
                        notes: record.notes || ''
                    });
                } else {
                    handoffForm.resetFields();
                    handoffForm.setFieldsValue({
                        status: 'in_progress',
                        source_agent: auth.user ? ('web:' + auth.user.username) : ''
                    });
                }
            };

            const saveHandoff = async () => {
                try {
                    const vals = await handoffForm.validateFields();
                    setSaving(true);
                    const payload = {
                        project: vals.project,
                        title: vals.title,
                        status: vals.status,
                        branch: vals.branch || '',
                        source_agent: vals.source_agent || '',
                        summary: vals.summary || '',
                        done: parseLines(vals.done_text),
                        next_steps: parseLines(vals.next_steps_text),
                        blockers: parseLines(vals.blockers_text),
                        touched_files: parseLines(vals.touched_files_text),
                        notes: vals.notes || ''
                    };
                    let saved;
                    if (handoffModal.mode === 'edit') {
                        saved = await api('/api/vault/handoffs/' + handoffModal.record.id, 'PUT', payload);
                        message.success('任务接力棒已更新');
                    } else {
                        saved = await api('/api/vault/handoffs', 'POST', payload);
                        message.success('任务接力棒已保存');
                    }
                    setHandoffModal(null);
                    if (handoffDetail && saved && handoffDetail.id === saved.id) setHandoffDetail(saved);
                    loadSummary();
                    loadHandoffs();
                } catch (e) {
                    if (e && e.message) message.error(e.message);
                } finally {
                    setSaving(false);
                }
            };

            const updateHandoffStatus = async (record, nextStatus) => {
                try {
                    const updated = await api(`/api/vault/handoffs/${record.id}/status`, 'POST', { status: nextStatus });
                    message.success(`状态已更新为「${handoffMeta(nextStatus).label}」`);
                    if (handoffDetail && handoffDetail.id === record.id) setHandoffDetail(updated);
                    loadSummary();
                    loadHandoffs();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const deleteHandoff = async (id) => {
                try {
                    await api('/api/vault/handoffs/' + id, 'DELETE');
                    message.success('任务接力棒已删除');
                    if (handoffDetail && handoffDetail.id === id) setHandoffDetail(null);
                    loadSummary();
                    loadHandoffs();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const openPromptModal = (mode, record) => {
                setPromptModal({ mode, record });
                if (mode === 'edit' && record) {
                    promptForm.setFieldsValue({
                        name: record.name,
                        title: record.title,
                        category: record.category || 'general',
                        description: record.description || '',
                        tags: record.tags || [],
                        template: record.template || '',
                        enabled: !!record.enabled
                    });
                    setPromptArgs((record.arguments || []).map(a => ({ ...a })));
                } else {
                    promptForm.resetFields();
                    promptForm.setFieldsValue({ category: 'review', tags: [], enabled: true, template: '' });
                    setPromptArgs([]);
                }
            };

            const savePrompt = async () => {
                try {
                    const vals = await promptForm.validateFields();
                    setSaving(true);
                    const payload = {
                        ...vals,
                        arguments: promptArgs.filter(a => (a.name || '').trim() !== '').map(a => ({
                            name: a.name.trim(),
                            description: (a.description || '').trim(),
                            required: !!a.required
                        }))
                    };
                    let saved;
                    if (promptModal.mode === 'edit') {
                        saved = await api('/api/vault/prompts/' + promptModal.record.id, 'PUT', payload);
                        message.success('Prompt 模板已更新');
                    } else {
                        saved = await api('/api/vault/prompts', 'POST', payload);
                        message.success('Prompt 模板已创建');
                    }
                    setPromptModal(null);
                    if (promptDetail && saved && promptDetail.id === saved.id) setPromptDetail(saved);
                    loadSummary();
                    loadPrompts();
                } catch (e) {
                    if (e && e.message) message.error(e.message);
                } finally {
                    setSaving(false);
                }
            };

            const togglePromptEnabled = async (record, checked) => {
                try {
                    const updated = await api('/api/vault/prompts/' + record.id + '/toggle', 'POST', { enabled: checked });
                    message.success(checked ? `已启用 Prompt：${record.name}` : `已停用 Prompt：${record.name}`);
                    if (promptDetail && promptDetail.id === record.id) setPromptDetail(updated);
                    loadSummary();
                    loadPrompts();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const deletePrompt = async (id) => {
                try {
                    await api('/api/vault/prompts/' + id, 'DELETE');
                    message.success('Prompt 模板已删除');
                    if (promptDetail && promptDetail.id === id) setPromptDetail(null);
                    loadSummary();
                    loadPrompts();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const openSecretModal = (mode, record) => {
                setSecretModal({ mode, record });
                setSecretMultiline(mode === 'edit' && record && (record.secret_type === 'env_bundle' || record.secret_type === 'cert'));
                if (mode === 'edit' && record) {
                    secretForm.setFieldsValue({
                        name: record.name,
                        title: record.title,
                        secret_type: record.secret_type || 'api_key',
                        env: record.env || 'dev',
                        tags: record.tags || [],
                        description: record.description || '',
                        meta_text: formatMetaLines(record.meta),
                        value: '',
                        agent_readable: !!record.agent_readable,
                        expires_at: record.expires_at ? record.expires_at.slice(0, 10) : '',
                        rotate_after_days: record.rotate_after_days || 0
                    });
                } else {
                    secretForm.resetFields();
                    secretForm.setFieldsValue({
                        secret_type: 'api_key',
                        env: 'dev',
                        tags: [],
                        agent_readable: false,
                        rotate_after_days: 0
                    });
                }
            };

            const saveSecret = async () => {
                try {
                    const vals = await secretForm.validateFields();
                    setSaving(true);
                    const payload = {
                        name: vals.name,
                        title: vals.title,
                        secret_type: vals.secret_type,
                        env: vals.env,
                        tags: vals.tags || [],
                        description: vals.description || '',
                        meta: parseMetaLines(vals.meta_text),
                        value: vals.value || '',
                        agent_readable: !!vals.agent_readable,
                        expires_at: vals.expires_at || '',
                        rotate_after_days: Number(vals.rotate_after_days) || 0
                    };
                    if (secretModal.mode === 'edit') {
                        await api('/api/vault/secrets/' + secretModal.record.id, 'PUT', payload);
                        message.success('加密密钥已更新');
                    } else {
                        await api('/api/vault/secrets', 'POST', payload);
                        message.success('加密密钥已创建');
                    }
                    secretForm.resetFields();
                    setSecretModal(null);
                    loadSummary();
                    loadSecrets();
                } catch (e) {
                    if (e && e.message) message.error(e.message);
                } finally {
                    setSaving(false);
                }
            };

            const toggleSecretAgent = async (record, checked) => {
                try {
                    await api('/api/vault/secrets/' + record.id + '/toggle-agent', 'POST', { agent_readable: checked });
                    message.success(checked ? `已开放 Agent 读取：${record.name}` : `已关闭 Agent 读取：${record.name}`);
                    loadSummary();
                    loadSecrets();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const revealSecret = async (record) => {
                try {
                    const data = await api('/api/vault/secrets/' + record.id + '/reveal', 'POST');
                    closeReveal();
                    setRevealState({ record: data, value: data.value, secondsLeft: 30 });
                    revealTimerRef.current = setInterval(() => {
                        setRevealState(prev => {
                            if (!prev || prev.secondsLeft <= 1) {
                                if (revealTimerRef.current) {
                                    clearInterval(revealTimerRef.current);
                                    revealTimerRef.current = null;
                                }
                                return null;
                            }
                            return { ...prev, secondsLeft: prev.secondsLeft - 1 };
                        });
                    }, 1000);
                    loadTokensAndAudit();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const deleteSecret = async (id) => {
                try {
                    await api('/api/vault/secrets/' + id, 'DELETE');
                    message.success('密钥已删除');
                    loadSummary();
                    loadSecrets();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const openTokenModal = (mode, record) => {
                setTokenModal({ mode, record });
                if (mode === 'edit' && record) {
                    tokenForm.setFieldsValue({
                        name: record.name,
                        scopes: record.scopes || [],
                        allowed_envs: record.allowed_envs || [],
                        allowed_tags: record.allowed_tags || [],
                        enabled: !!record.enabled,
                        expires_at: record.expires_at ? record.expires_at.slice(0, 10) : ''
                    });
                } else {
                    tokenForm.resetFields();
                    tokenForm.setFieldsValue({
                        scopes: ['server:read', 'memory:read', 'secret:read'],
                        allowed_envs: ['dev', 'test'],
                        allowed_tags: [],
                        enabled: true
                    });
                }
            };

            const openTokenPreview = async (record) => {
                const seq = listSeqRef.current.tokenPreview = (listSeqRef.current.tokenPreview || 0) + 1;
                setTokenPreview({ open: true, loading: true, data: null });
                try {
                    const data = await api('/api/vault/tokens/' + record.id + '/preview');
                    if (listSeqRef.current.tokenPreview !== seq) return;
                    setTokenPreview({ open: true, loading: false, data });
                } catch (e) {
                    if (listSeqRef.current.tokenPreview !== seq) return;
                    setTokenPreview({ open: false, loading: false, data: null });
                    message.error(e.message);
                }
            };

            const saveToken = async () => {
                try {
                    const vals = await tokenForm.validateFields();
                    setSaving(true);
                    if (tokenModal.mode === 'edit') {
                        await api('/api/vault/tokens/' + tokenModal.record.id, 'PUT', vals);
                        message.success('令牌配置已更新');
                        setTokenModal(null);
                    } else {
                        const res = await api('/api/vault/tokens', 'POST', vals);
                        setTokenModal(null);
                        setIssuedWizard(res);
                    }
                    loadSummary();
                    loadTokensAndAudit();
                } catch (e) {
                    if (e && e.message) message.error(e.message);
                } finally {
                    setSaving(false);
                }
            };

            const revokeToken = async (id) => {
                try {
                    await api('/api/vault/tokens/' + id + '/revoke', 'POST');
                    message.success('令牌已吊销');
                    loadSummary();
                    loadTokensAndAudit();
                } catch (e) {
                    message.error(e.message);
                }
            };

            const deleteToken = async (id) => {
                try {
                    await api('/api/vault/tokens/' + id, 'DELETE');
                    message.success('令牌记录已删除');
                    loadSummary();
                    loadTokensAndAudit();
                } catch (e) {
                    message.error(e.message);
                }
            };

            // ==================== 表格列定义 ====================

            const serverColumns = [
                {
                    title: '别名 / 名称',
                    key: 'alias',
                    render: (_, r) => (
                        <div>
                            <Space size={6} wrap>
                                <span className="code-pill">{r.alias}</span>
                                <strong>{r.name}</strong>
                            </Space>
                            {r.region && <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginTop: 3 }}>{r.region}</div>}
                        </div>
                    )
                },
                {
                    title: '连接信息',
                    key: 'conn',
                    render: (_, r) => (
                        <div className="mono">
                            <div>{r.ssh_user}@{r.host}:{r.port}</div>
                            {r.proxy_jump && <div style={{ color: 'var(--color-text-tertiary)' }}>ProxyJump: {r.proxy_jump}</div>}
                        </div>
                    )
                },
                {
                    title: '标签 / 服务',
                    key: 'tags',
                    render: (_, r) => (
                        <Space size={[4, 4]} wrap>
                            {(r.role_tags || []).map(t => <Tag key={t}>{t}</Tag>)}
                            {(r.services || []).length > 0 && <Tag color="blue">{r.services.length} 个服务</Tag>}
                        </Space>
                    )
                },
                {
                    title: '操作',
                    key: 'act',
                    width: 240,
                    render: (_, r) => (
                        <Space size={4} wrap>
                            <Tooltip title="复制 SSH 命令">
                                <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(buildSSHCommand(r), 'SSH 命令')}>SSH</Button>
                            </Tooltip>
                            <Button size="small" onClick={() => setServerDetail(r)}>详情</Button>
                            {canManage && <Button size="small" icon={<UIIcon name="EditOutlined" />} onClick={() => openServerModal('edit', r)} />}
                            {canManage && (
                                <Popconfirm title="确认删除该服务器资产？" description="删除后所有 Agent 将无法再查到该台服务器档案。" onConfirm={() => deleteServer(r.id)}>
                                    <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                </Popconfirm>
                            )}
                        </Space>
                    )
                }
            ];

            const memoryColumns = [
                {
                    title: '标题 / 标识',
                    key: 'title',
                    render: (_, r) => (
                        <div>
                            <Space size={6} wrap>
                                {r.pinned && <Tag color="gold">置顶</Tag>}
                                {r.locked && <Tag color="red" icon={<UIIcon name="LockOutlined" />}>已锁定</Tag>}
                                {r.open_flags_count > 0 && (
                                    <Tag color="warning" icon={<UIIcon name="FlagOutlined" />} style={{ cursor: 'pointer' }} onClick={() => openMemoryDetail(r)}>
                                        存疑 {r.open_flags_count}
                                    </Tag>
                                )}
                                {r.needs_review && (
                                    <Tag color="orange" style={{ cursor: 'pointer' }} onClick={() => openMemoryDetail(r)}>
                                        待复核
                                    </Tag>
                                )}
                                {r.status === 'archived' && <Tag color="default">已归档</Tag>}
                                {r.status === 'superseded' && <Tag color="volcano">已替代{r.superseded_by ? ` → ${r.superseded_by}` : ''}</Tag>}
                                <Tag color={catMeta(r.category).color}>{catMeta(r.category).label}</Tag>
                                <a onClick={() => openMemoryDetail(r)} style={{ fontWeight: 600 }}>{r.title}</a>
                            </Space>
                            <div style={{ marginTop: 4 }}>
                                <span className="code-pill">{r.slug}</span>
                                {r.summary && <span style={{ marginLeft: 8, fontSize: 12, color: 'var(--color-text-secondary)' }}>{r.summary}</span>}
                            </div>
                        </div>
                    )
                },
                {
                    title: '标签',
                    key: 'tags',
                    width: 185,
                    render: (_, r) => (
                        <Space size={[4, 4]} wrap>
                            {(r.tags || []).map(t => (
                                <Tag key={t} style={{ cursor: 'pointer' }} onClick={() => setMemoryTag(memoryTag === t ? undefined : t)}>{t}</Tag>
                            ))}
                        </Space>
                    )
                },
                {
                    title: '来源 / 更新',
                    key: 'updated_at',
                    width: 185,
                    render: (_, r) => (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                            <div>{renderActorTag(r.updated_by_type, r.updated_by) || <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>-</span>}</div>
                            <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>{fmtTime(r.updated_at)}</span>
                        </div>
                    )
                },
                {
                    title: '被读',
                    key: 'read_count',
                    width: 90,
                    render: (_, r) => (
                        <Tooltip title={r.last_read_at ? `Agent 最近读取：${fmtTime(r.last_read_at)}（累计 ${r.read_count} 次，仅统计 MCP 读取）` : '尚无 Agent 读取记录（仅统计 MCP 读取）'}>
                            <span style={{ fontSize: 12, color: r.read_count > 0 ? 'var(--color-text-secondary)' : 'var(--color-text-tertiary)' }}>
                                {r.read_count > 0 ? `${r.read_count} 次` : '-'}
                            </span>
                        </Tooltip>
                    )
                },
                {
                    title: '操作',
                    key: 'act',
                    width: 245,
                    render: (_, r) => (
                        <Space size={4}>
                            <Button size="small" onClick={() => openMemoryDetail(r)}>查看</Button>
                            <Tooltip title="查看历史快照与一键回滚">
                                <Button size="small" icon={<UIIcon name="HistoryOutlined" />} onClick={() => openMemoryRevisions(r)} />
                            </Tooltip>
                            {canManage && (
                                <Tooltip title={r.locked ? '点击解除锁定（允许 Agent 写入）' : '锁定核心条目（禁止 Agent 直接覆写）'}>
                                    <Button
                                        size="small"
                                        type={r.locked ? 'primary' : 'default'}
                                        danger={r.locked}
                                        ghost={r.locked}
                                        icon={<UIIcon name={r.locked ? 'LockOutlined' : 'UnlockOutlined'} />}
                                        onClick={() => toggleMemoryLock(r)}
                                    />
                                </Tooltip>
                            )}
                            {canManage && <Button size="small" icon={<UIIcon name="EditOutlined" />} onClick={() => openMemoryModal('edit', r)} />}
                            {canManage && (
                                <Popconfirm title="确认删除该条共享记忆？" onConfirm={() => deleteMemory(r.id)}>
                                    <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                </Popconfirm>
                            )}
                        </Space>
                    )
                }
            ];

            const handoffColumns = [
                {
                    title: '项目 / 接力任务',
                    key: 'project',
                    render: (_, r) => (
                        <div>
                            <Space size={6} wrap>
                                <span className="code-pill">{r.project}</span>
                                <Tag color={handoffMeta(r.status).color}>{handoffMeta(r.status).label}</Tag>
                                <a onClick={() => setHandoffDetail(r)} style={{ fontWeight: 600 }}>{r.title}</a>
                            </Space>
                            {r.summary && <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginTop: 4 }}>{r.summary}</div>}
                        </div>
                    )
                },
                {
                    title: '分支 / 来源 Agent',
                    key: 'meta',
                    width: 200,
                    render: (_, r) => (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                            {r.branch ? <span className="mono">{r.branch}</span> : <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>未标分支</span>}
                            {r.source_agent && <Tag color="purple" style={{ width: 'fit-content' }}>{r.source_agent}</Tag>}
                        </div>
                    )
                },
                {
                    title: '清单进度',
                    key: 'progress',
                    width: 195,
                    render: (_, r) => (
                        <Space size={[4, 4]} wrap>
                            <Tag color="green">完成 {(r.done || []).length}</Tag>
                            <Tag color="blue">下一步 {(r.next_steps || []).length}</Tag>
                            {(r.blockers || []).length > 0 && <Tag color="red">阻塞 {r.blockers.length}</Tag>}
                        </Space>
                    )
                },
                {
                    title: '更新时间',
                    dataIndex: 'updated_at',
                    width: 160,
                    render: v => <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>{fmtTime(v)}</span>
                },
                {
                    title: '操作',
                    key: 'act',
                    width: 280,
                    render: (_, r) => (
                        <Space size={4} wrap>
                            <Tooltip title="复制给下一个 Agent 的一句接力口令">
                                <Button size="small" type="primary" ghost icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(buildHandoffPrompt(r.project), '接力口令')}>接力口令</Button>
                            </Tooltip>
                            <Button size="small" onClick={() => setHandoffDetail(r)}>详情</Button>
                            {canManage && r.status !== 'done' && (
                                <Tooltip title="标记为已完成">
                                    <Button size="small" icon={<UIIcon name="CheckOutlined" />} onClick={() => updateHandoffStatus(r, 'done')} />
                                </Tooltip>
                            )}
                            {canManage && <Button size="small" icon={<UIIcon name="EditOutlined" />} onClick={() => openHandoffModal('edit', r)} />}
                            {canManage && (
                                <Popconfirm title="确认删除该条任务接力棒？" onConfirm={() => deleteHandoff(r.id)}>
                                    <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                </Popconfirm>
                            )}
                        </Space>
                    )
                }
            ];

            const inboxColumns = [
                {
                    title: '待提炼线索',
                    key: 'summary',
                    render: (_, r) => (
                        <div>
                            <Space size={6} wrap>
                                <Tag color={inboxMeta(r.status).color}>{inboxMeta(r.status).label}</Tag>
                                {r.project && <span className="code-pill">{r.project}</span>}
                            </Space>
                            <div className="inbox-summary-line">{r.summary || '（无摘要，仅采集到会话路径）'}</div>
                            <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginTop: 2 }}>
                                Hook：{r.hook_event || '-'}
                                {r.promoted_memory_id ? ' · 已转正记忆 ' + r.promoted_memory_id : ''}
                            </div>
                        </div>
                    )
                },
                {
                    title: '来源 Agent',
                    key: 'agent',
                    width: 180,
                    render: (_, r) => (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                            {r.source_agent
                                ? <Tag color="purple" style={{ width: 'fit-content' }}>{r.source_agent}</Tag>
                                : <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>未知来源</span>}
                            {r.cwd && <span className="mono inbox-cwd" title={r.cwd}>{r.cwd}</span>}
                        </div>
                    )
                },
                {
                    title: '采集时间',
                    dataIndex: 'created_at',
                    width: 160,
                    render: v => <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>{fmtTime(v)}</span>
                },
                {
                    title: '操作',
                    key: 'act',
                    width: 235,
                    render: (_, r) => (
                        <Space size={4} wrap>
                            {canManage && r.status === 'pending' && (
                                <Button size="small" type="primary" ghost icon={<UIIcon name="CheckCircleOutlined" />} onClick={() => openPromoteInbox(r)}>转正</Button>
                            )}
                            <Tooltip title="查看完整线索与原始上报载荷">
                                <Button size="small" icon={<UIIcon name="EyeOutlined" />} onClick={() => openInboxDetail(r)} />
                            </Tooltip>
                            {canManage && r.status === 'pending' && (
                                <Popconfirm title="确认忽略这条线索？" onConfirm={() => dismissInboxItem(r)}>
                                    <Button size="small" icon={<UIIcon name="StopOutlined" />} />
                                </Popconfirm>
                            )}
                            {canManage && (
                                <Popconfirm title="确认彻底删除该线索？" onConfirm={() => deleteInboxItem(r)}>
                                    <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                </Popconfirm>
                            )}
                        </Space>
                    )
                }
            ];

            const promptColumns = [
                {
                    title: '模板名称 / 说明',
                    key: 'name',
                    render: (_, r) => (
                        <div>
                            <Space size={6} wrap>
                                <span className="code-pill">{r.name}</span>
                                <Tag color={promptCatMeta(r.category).color}>{promptCatMeta(r.category).label}</Tag>
                                <a onClick={() => { setPromptPreviewArgs({}); setPromptDetail(r); }} style={{ fontWeight: 600 }}>{r.title}</a>
                            </Space>
                            {r.description && <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginTop: 4 }}>{r.description}</div>}
                        </div>
                    )
                },
                {
                    title: '变量参数',
                    key: 'args',
                    width: 220,
                    render: (_, r) => (
                        <Space size={[4, 4]} wrap>
                            {(r.arguments || []).length === 0
                                ? <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>无参数</span>
                                : r.arguments.map(a => <Tag key={a.name} color={a.required ? 'blue' : 'default'}>{`{{${a.name}}}${a.required ? ' *' : ''}`}</Tag>)}
                        </Space>
                    )
                },
                {
                    title: 'MCP 启用',
                    key: 'enabled',
                    width: 95,
                    render: (_, r) => (
                        <Switch
                            size="small"
                            checked={!!r.enabled}
                            disabled={!canManage}
                            onChange={(checked) => togglePromptEnabled(r, checked)}
                        />
                    )
                },
                {
                    title: '操作',
                    key: 'act',
                    width: 215,
                    render: (_, r) => (
                        <Space size={4} wrap>
                            <Button size="small" onClick={() => { setPromptPreviewArgs({}); setPromptDetail(r); }}>预览 / 试跑</Button>
                            {canManage && <Button size="small" icon={<UIIcon name="EditOutlined" />} onClick={() => openPromptModal('edit', r)} />}
                            {canManage && (
                                <Popconfirm title="确认删除该 Prompt 模板？" onConfirm={() => deletePrompt(r.id)}>
                                    <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                </Popconfirm>
                            )}
                        </Space>
                    )
                }
            ];

            const secretColumns = [
                {
                    title: '密钥名称 / 说明',
                    key: 'name',
                    render: (_, r) => (
                        <div>
                            <Space size={6} wrap>
                                <span className="code-pill">{r.name}</span>
                                <strong>{r.title}</strong>
                                <Tag color={envMeta(r.env).color}>{r.env}</Tag>
                                <Tag>{secTypeLabel(r.secret_type)}</Tag>
                                {r.expired && <Tag color="error">已过期</Tag>}
                                {!r.expired && isSecretExpiringSoon(r) && <Tag color="warning">即将过期</Tag>}
                            </Space>
                            {r.description && <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginTop: 3 }}>{r.description}</div>}
                        </div>
                    )
                },
                {
                    title: '脱敏预览 / 标签',
                    key: 'preview',
                    render: (_, r) => (
                        <div>
                            <span className="mono">{r.masked_preview}</span>
                            <div style={{ marginTop: 4 }}>
                                <Space size={[4, 4]} wrap>
                                    {(r.tags || []).map(t => (
                                        <Tag key={t} style={{ cursor: 'pointer' }} onClick={() => setSecretTag(secretTag === t ? undefined : t)}>{t}</Tag>
                                    ))}
                                </Space>
                            </div>
                        </div>
                    )
                },
                {
                    title: 'Agent 可读',
                    key: 'readable',
                    width: 110,
                    render: (_, r) => (
                        <Tooltip title={r.agent_readable ? '已放行（仍受 Token Scope 与环境/标签白名单限制）' : '已关闭：仅可在 Web 面板人工查看，任何 Agent 无法读取'}>
                            <Switch
                                size="small"
                                checked={!!r.agent_readable}
                                disabled={!canManage}
                                onChange={(checked) => toggleSecretAgent(r, checked)}
                            />
                        </Tooltip>
                    )
                },
                {
                    title: '使用台账',
                    key: 'ledger',
                    width: 175,
                    render: (_, r) => (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                            <Space size={4} wrap>
                                <Tag color={r.access_count > 0 ? 'blue' : 'default'} style={{ marginRight: 0 }}>{r.access_count || 0} 次</Tag>
                                {r.suspect_unused && (
                                    <Tooltip title="创建满 90 天且近 90 天无任何成功取用，确认无用后可考虑清理">
                                        <Tag color="orange" style={{ marginRight: 0, cursor: 'default' }}>疑似废弃</Tag>
                                    </Tooltip>
                                )}
                            </Space>
                            <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>
                                {r.last_accessed_at ? fmtTime(r.last_accessed_at) : '从未取用'}{r.last_accessed_by ? ` · ${r.last_accessed_by}` : ''}
                            </span>
                        </div>
                    )
                },
                {
                    title: '操作',
                    key: 'act',
                    width: 205,
                    render: (_, r) => (
                        <Space size={4}>
                            {canManage && <Button size="small" icon={<UIIcon name="EyeOutlined" />} onClick={() => revealSecret(r)}>查看明文</Button>}
                            {canManage && <Button size="small" icon={<UIIcon name="EditOutlined" />} onClick={() => openSecretModal('edit', r)} />}
                            {canManage && (
                                <Popconfirm title="确认永久删除该密钥？" description="删除后密文将不可恢复，且关联 Agent 立即无法读取。" onConfirm={() => deleteSecret(r.id)}>
                                    <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                </Popconfirm>
                            )}
                        </Space>
                    )
                }
            ];

            const tokenColumns = [
                {
                    title: '令牌名称 / 前缀',
                    key: 'name',
                    render: (_, r) => (
                        <div>
                            <Space size={6} wrap>
                                <strong>{r.name}</strong>
                                <span className="code-pill">{r.token_prefix}***</span>
                            </Space>
                            <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginTop: 2 }}>
                                创建于 {fmtTime(r.created_at)}{r.expires_at ? ` · 过期 ${r.expires_at.slice(0, 10)}` : ' · 长期有效'}
                            </div>
                        </div>
                    )
                },
                {
                    title: '状态',
                    key: 'status',
                    width: 85,
                    render: (_, r) => {
                        if (r.revoked_at) return <Badge status="error" text="已吊销" />;
                        if (r.expired) return <Badge status="warning" text="已过期" />;
                        if (!r.enabled) return <Badge status="default" text="已停用" />;
                        return <Badge status="success" text="生效" />;
                    }
                },
                {
                    title: '权限范围 & 密钥白名单',
                    key: 'scopes',
                    render: (_, r) => (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                            <Space size={[4, 4]} wrap>{(r.scopes || []).map(sc => <Tag color="blue" key={sc}>{sc}</Tag>)}</Space>
                            <Space size={[4, 4]} wrap>
                                <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>环境:</span>
                                {(r.allowed_envs || []).length > 0
                                    ? r.allowed_envs.map(e => <Tag color={e === 'prod' || e === '*' ? 'red' : 'green'} key={e}>{e}</Tag>)
                                    : <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>禁读全部密钥</span>}
                                {(r.allowed_tags || []).length > 0 && (
                                    <React.Fragment>
                                        <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>标签:</span>
                                        {r.allowed_tags.map(t => <Tag key={t}>{t}</Tag>)}
                                    </React.Fragment>
                                )}
                            </Space>
                        </div>
                    )
                },
                {
                    title: '最近使用',
                    key: 'used',
                    width: 170,
                    render: (_, r) => (
                        <div style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>
                            <div>{fmtTime(r.last_used_at)}</div>
                            {r.last_used_ip && <div className="mono">{r.last_used_ip}</div>}
                        </div>
                    )
                },
                {
                    title: '操作',
                    key: 'act',
                    width: 300,
                    render: (_, r) => (
                        <Space size={4} wrap={false}>
                            <Button size="small" icon={<UIIcon name="SafetyCertificateOutlined" />} onClick={() => openTokenPreview(r)}>权限预览</Button>
                            {canManage && !r.revoked_at && <Button size="small" icon={<UIIcon name="EditOutlined" />} onClick={() => openTokenModal('edit', r)}>编辑</Button>}
                            {canManage && !r.revoked_at && (
                                <Popconfirm title="确认吊销该 Agent 令牌？" description="吊销后立即生效且不可恢复，该 Agent 将无法再连接 /mcp。" onConfirm={() => revokeToken(r.id)}>
                                    <Button size="small" danger icon={<UIIcon name="StopOutlined" />}>吊销</Button>
                                </Popconfirm>
                            )}
                            {canManage && (
                                <Popconfirm title="确认删除该令牌记录？" onConfirm={() => deleteToken(r.id)}>
                                    <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                </Popconfirm>
                            )}
                        </Space>
                    )
                }
            ];

            const auditColumns = [
                {
                    title: '时间',
                    dataIndex: 'created_at',
                    width: 160,
                    render: v => <span style={{ fontSize: 12 }}>{fmtTime(v)}</span>
                },
                {
                    title: '调用方',
                    key: 'actor',
                    width: 170,
                    render: (_, r) => (
                        <Space size={4}>
                            <Tag color={r.actor_type === 'agent_token' ? 'purple' : 'blue'}>{r.actor_type === 'agent_token' ? 'Agent' : 'Web'}</Tag>
                            <span className="mono">{r.actor_name}</span>
                        </Space>
                    )
                },
                {
                    title: '操作 / 目标',
                    key: 'action',
                    render: (_, r) => (
                        <Space size={6} wrap>
                            <span className="code-pill" title={r.action}>{r.action}</span>
                            <span>{r.target_type}:{r.target_name}</span>
                        </Space>
                    )
                },
                {
                    title: '结果',
                    key: 'decision',
                    width: 85,
                    render: (_, r) => r.decision === 'deny' ? <Tag color="error">拒绝</Tag> : <Tag color="success">放行</Tag>
                },
                {
                    title: '来源 IP / 备注',
                    key: 'detail',
                    // 移动端隐藏：IPv6 在手机窄列本来就显示不下，省出的宽度全给「操作 / 目标」
                    responsive: ['md'],
                    render: (_, r) => (
                        <span style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>
                            <span className="mono">{r.client_ip || '-'}</span>
                            {r.reason ? ` · ${r.reason}` : ''}
                        </span>
                    )
                }
            ];

            const wizardSnippets = useMemo(
                () => buildClientSnippets(issuedWizard?.mcp_url || mcpUrl, issuedWizard?.plain_token),
                [issuedWizard, mcpUrl]
            );
            const guideSnippets = useMemo(() => buildClientSnippets(mcpUrl, 'svt_你的专属令牌'), [mcpUrl]);
            // 窄屏只用短名，避免六个 tab 撑破卡片右边界（数量在统计卡与列表里都有）
            const tabLabel = (long, short, count) => (isMobile ? short : `${long} (${count})`);

            // 记忆详情操作区：桌面放 Drawer header 的 extra；移动端挪到内容顶部
            const memoryDrawerActions = memoryDetail ? (
                <Space size={6} wrap>
                    <Segmented
                        size="small"
                        value={memoryViewMode}
                        onChange={setMemoryViewMode}
                        options={[
                            { value: 'rendered', label: '渲染' },
                            { value: 'raw', label: '原文' }
                        ]}
                    />
                    {canManage && (
                        <Button
                            size="small"
                            danger={memoryDetail.locked}
                            icon={<UIIcon name={memoryDetail.locked ? 'LockOutlined' : 'UnlockOutlined'} />}
                            onClick={() => toggleMemoryLock(memoryDetail)}
                        >
                            {memoryDetail.locked ? '已锁定' : '锁定'}
                        </Button>
                    )}
                    {canManage && (
                        <Button size="small" icon={<UIIcon name="FlagOutlined" />} onClick={() => openFlagModal(memoryDetail)}>
                            标记存疑
                        </Button>
                    )}
                    <Button size="small" icon={<UIIcon name="HistoryOutlined" />} onClick={() => openMemoryRevisions(memoryDetail)}>历史版本</Button>
                    <Button size="small" icon={<UIIcon name="FileDoneOutlined" />} onClick={() => openArchiveDrawer(memoryDetail)}>归档记录</Button>
                    {canManage && (
                        <Button size="small" icon={<UIIcon name="MergeCellsOutlined" />} onClick={() => setMergeModal({ open: true, source: memoryDetail, targetId: undefined, saving: false })}>
                            合并
                        </Button>
                    )}
                    <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(memoryDetail.content, '记忆正文')}>复制</Button>
                    {canManage && <Button size="small" type="primary" onClick={() => { const r = memoryDetail; setMemoryDetail(null); openMemoryModal('edit', r); }}>编辑</Button>}
                </Space>
            ) : null;

            // 接力详情操作区：桌面放 Drawer header 的 extra；移动端挪到内容顶部，
            // 否则三个控件挤占 header，标题会被压成一列一个字
            const handoffDrawerActions = handoffDetail ? (
                <Space size={6} wrap>
                    <Button size="small" type="primary" ghost icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(buildHandoffPrompt(handoffDetail.project), '接力口令')}>
                        复制接力口令
                    </Button>
                    {canManage && (
                        <Select
                            size="small"
                            style={{ width: 100 }}
                            value={handoffDetail.status}
                            onChange={v => updateHandoffStatus(handoffDetail, v)}
                            options={HANDOFF_STATUS_OPTIONS.map(s => ({ value: s.value, label: s.label }))}
                        />
                    )}
                    {canManage && <Button size="small" type="primary" onClick={() => { const r = handoffDetail; openHandoffModal('edit', r); }}>编辑</Button>}
                </Space>
            ) : null;

            if (auth.loading) {
                return (
                    <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '100vh' }}>
                        <Spin size="large" tip="校验会话中..." />
                    </div>
                );
            }

            return (
                <ConfigProvider
                    theme={{
                        algorithm: isDark ? darkAlgorithm : undefined,
                        token: {
                            colorBgLayout: isDark ? '#141414' : '#f5f5f5',
                            colorBgContainer: isDark ? '#1f1f1f' : '#ffffff'
                        }
                    }}
                >
                    <div className="topbar">
                        <div className="brand">
                            <div className="logo"><UIIcon name="KeyOutlined" /></div>
                            <span className="tb-page">Agent 知识密钥库</span>
                            <span className="tb-sub">跨 Agent 共享服务器资产 · 记忆 · 分级加密密钥</span>
                        </div>
                        <Space size={6} wrap>
                            {canView && !isMobile && (
                                <Segmented
                                    size="small"
                                    value={viewMode}
                                    options={[
                                        { value: 'cockpit', label: '主驾驶舱' },
                                        { value: 'manage', label: '管理视图' }
                                    ]}
                                    onChange={switchViewMode}
                                />
                            )}
                            <Button icon={<UIIcon name="SearchOutlined" />} onClick={() => setGlobalSearchOpen(true)} title="全局检索 (Ctrl+K)">
                                <span className="tb-text">全局搜索</span>
                                <span className="kbd-hint">Ctrl K</span>
                            </Button>
                            <Button icon={<UIIcon name="ApiOutlined" />} onClick={() => setGuideOpen(true)}>
                                <span className="tb-text">接入指南</span>
                            </Button>
                            <Button icon={<UIIcon name="ReloadOutlined" />} onClick={reloadAll} title="刷新全部数据" />
                            <Button icon={<UIIcon name={isDark ? 'SunOutlined' : 'MoonOutlined'} />} onClick={toggleTheme} title="切换浅色/暗色主题" />
                            <Button icon={<UIIcon name="ArrowLeftOutlined" />} onClick={() => window.location.href = '/index.html'}>
                                <span className="tb-text">首页</span>
                            </Button>
                        </Space>
                        {canView && isMobile && (
                            <div className="tb-mobile-switch">
                                <Segmented
                                    block
                                    size="small"
                                    value={viewMode}
                                    options={[
                                        { value: 'cockpit', label: '主驾驶舱' },
                                        { value: 'manage', label: '管理视图' }
                                    ]}
                                    onChange={switchViewMode}
                                />
                            </div>
                        )}
                    </div>

                    <div className="page-wrap">
                        {!canView ? (
                            <Alert type="error" showIcon message="无权访问" description="当前账号缺少 vault:view 权限，请联系超级管理员在权限管理中分配。" />
                        ) : (
                            <React.Fragment>
                                {summary && !summary.encrypt_key_configured && (
                                    <Alert
                                        type="error"
                                        showIcon
                                        style={{ marginBottom: 14 }}
                                        message="未检测到自定义加密密钥 SERVER_STATUS_ENCRYPT_KEY"
                                        description="当前服务正回退使用内置默认加密密钥，请先在服务端环境配置文件中设置强随机 SERVER_STATUS_ENCRYPT_KEY 后再录入真实凭证。"
                                    />
                                )}
                                {loadError && (
                                    <Alert
                                        type="warning"
                                        showIcon
                                        style={{ marginBottom: 14 }}
                                        message="概览加载失败"
                                        description={loadError}
                                        action={<Button size="small" onClick={reloadAll}>重试</Button>}
                                    />
                                )}

                                {viewMode === 'cockpit' ? (() => {
                                    const ins = cockpitInsights || {};
                                    const agents = Array.isArray(ins.agent_activity) ? ins.agent_activity : agentActivityBar;
                                    const zeros = Array.isArray(ins.zero_hit_queries) ? ins.zero_hit_queries : [];
                                    const tops = Array.isArray(ins.top_read_memories) ? ins.top_read_memories : [];
                                    const hitRateNum = ins.search_total > 0 ? Math.min(100, Math.max(0, Number(ins.search_hit_rate) || 0)) : 0;
                                    const hitRateStr = ins.search_total > 0 ? hitRateNum.toFixed(1) + '%' : '-';
                                    const pulse = liveFlowPulse;
                                    const previewPulse = (!pulse && hoverFeedPreview) ? {
                                        actorType: hoverFeedPreview.actor_type || '',
                                        actorName: hoverFeedPreview.actor_name || 'unknown',
                                        action: hoverFeedPreview.action || '',
                                        pool: mapAuditTargetPool(hoverFeedPreview),
                                        decision: hoverFeedPreview.decision === 'deny' ? 'deny' : 'allow',
                                        isPreview: true
                                    } : null;
                                    const isDeny = !!(pulse && pulse.decision === 'deny');
                                    const pulseStateCls = pulse ? (isDeny ? 'is-deny' : 'is-allow') : '';
                                    const pathActiveCls = pulse ? (isDeny ? 'ck-path-active-deny' : 'ck-path-active-allow') : '';
                                    const particleColor = isDeny ? '#ef4444' : '#22c55e';
                                    const motionOn = !!liveToastsEnabled;
                                    const ambientOn = motionOn && !!auditLive;
                                    const gwStepCls = (stepIdx) => {
                                        if (!pulse || !gatewayStage || !gatewayStage.step) return '';
                                        if (gatewayStage.deny && stepIdx === 2) return ' is-step-deny';
                                        if (gatewayStage.deny && stepIdx > 2) return '';
                                        if (gatewayStage.step === stepIdx) return ' is-step-active';
                                        if (gatewayStage.step > stepIdx) return ' is-step-pass';
                                        return '';
                                    };

                                    const jumpManage = (targetTab, extraFn) => {
                                        switchViewMode('manage');
                                        switchTab(targetTab);
                                        if (extraFn) extraFn();
                                    };

                                    // 左栏最多展示 4 个活跃 Agent + 1 个 Web/CLI 固定节点（共最多 5 个槽位，与 SVG 曲线精准对齐）
                                    const nowMs = Date.now() + (presenceTick * 0);
                                    const srcNodes = [
                                        ...agents.slice(0, 4).map(a => {
                                            const wsRec = liveAgentPresence[a.agent_name];
                                            const backendMs = a.last_at ? (Date.parse(a.last_at) || 0) : 0;
                                            const useWS = !!(wsRec && wsRec.atMs >= backendMs);
                                            const latestMs = useWS ? wsRec.atMs : backendMs;
                                            const idleSec = latestMs > 0 ? Math.max(0, Math.floor((nowMs - latestMs) / 1000)) : 999999;
                                            const isBusyNow = idleSec <= 300;
                                            const liveSummary = useWS
                                                ? wsRec.summary
                                                : (a.current_summary || describeAgentLiveSummary(a.last_action, a.last_target));
                                            const liveIsWrite = useWS
                                                ? wsRec.isWrite
                                                : (a.current_action === 'mcp.upsert_memory' || a.current_action === 'mcp.save_handoff');
                                            return {
                                                key: 'agent:' + a.agent_name,
                                                name: a.agent_name,
                                                isWeb: false,
                                                badge: `${a.calls_count} 次`,
                                                subLeft: a.search_total > 0
                                                    ? `命中 ${(Number(a.search_hit_rate) || 0).toFixed(0)}%${a.auth_fail_count > 0 ? ` · 鉴权拒 ${a.auth_fail_count}` : ''}`
                                                    : (a.last_project ? a.last_project : (a.last_action || 'MCP 客户端')),
                                                subRight: fmtShortTime(useWS ? new Date(wsRec.atMs).toISOString() : a.last_at),
                                                livePresence: isBusyNow ? {
                                                    summary: liveSummary,
                                                    ageText: fmtRelativeAgo(latestMs, nowMs),
                                                    isWrite: liveIsWrite
                                                } : null,
                                                onCopyHandoff: (ev) => {
                                                    ev.stopPropagation();
                                                    copyText(buildAgentHandoffPrompt(a, useWS ? wsRec : null), `${a.agent_name} 交接口令`);
                                                },
                                                onClick: () => openAgentDrilldown(a)
                                            };
                                        }),
                                        {
                                            key: 'web_cli',
                                            name: 'Web 面板 & 本机 CLI',
                                            isWeb: true,
                                            badge: '管理',
                                            subLeft: '人工核验 · env-run · sync-rules',
                                            subRight: '本机',
                                            onClick: () => jumpManage('tokens')
                                        }
                                    ];

                                    const pools = [
                                        {
                                            key: 'memory',
                                            icon: 'BookOutlined',
                                            name: '共享记忆库',
                                            metric: summary ? String(summary.memories_count) : '-',
                                            sub: `锁定 ${summary ? summary.locked_memories_count : 0} · 待复核 ${summary ? (summary.needs_review_memories_count || 0) : 0} · 存疑 ${summary ? summary.open_flags_count : 0}`,
                                            onClick: () => jumpManage('memories')
                                        },
                                        {
                                            key: 'handoff',
                                            icon: 'SwapOutlined',
                                            name: '任务接力棒',
                                            metric: summary ? `${summary.active_handoffs_count} 活跃` : '-',
                                            sub: '跨 Agent 交接 · 自动保留最近 5 次时间线',
                                            onClick: () => jumpManage('handoffs')
                                        },
                                        {
                                            key: 'secret',
                                            icon: 'LockOutlined',
                                            name: '加密密钥库',
                                            metric: summary ? String(summary.secrets_count) : '-',
                                            sub: `Agent 可读 ${summary ? summary.agent_readable_secrets_count : 0} · AES-256-GCM`,
                                            onClick: () => jumpManage('secrets')
                                        },
                                        {
                                            key: 'asset_prompt',
                                            icon: 'CloudServerOutlined',
                                            name: '服务器资产 & Prompt',
                                            metric: summary ? `${summary.servers_count} / ${summary.prompts_count}` : '-',
                                            sub: 'SSH 拓扑 · 端口漂移基准 · 团队模板',
                                            onClick: () => jumpManage('servers')
                                        },
                                        {
                                            key: 'ops_backup',
                                            icon: 'MailOutlined',
                                            name: '日报 · 体检 · 加密备份',
                                            metric: summary && summary.daily_digest_enabled ? '日报开' : '日报关',
                                            sub: '每日 Diff 邮件 · 定时快照 · 宿主机巡检',
                                            onClick: () => openDigestDrawer(24)
                                        }
                                    ];

                                    const isSrcActive = (node) => {
                                        if (!pulse) return false;
                                        if (node.isWeb) return pulse.actorType !== 'agent_token';
                                        return pulse.actorType === 'agent_token' && pulse.actorName === node.name;
                                    };
                                    const isSrcPreview = (node) => {
                                        if (!previewPulse) return false;
                                        if (node.isWeb) return previewPulse.actorType !== 'agent_token';
                                        return previewPulse.actorType === 'agent_token' && previewPulse.actorName === node.name;
                                    };
                                    const yForSlot = (idx, total) => {
                                        if (total <= 1) return 170;
                                        const top = 38;
                                        const bottom = 302;
                                        return Math.round(top + (bottom - top) * (idx / (total - 1)));
                                    };

                                    const filteredFeed = (auditLogs || []).filter(ev => {
                                        if (cockpitFeedFilter === 'agent') return ev.actor_type === 'agent_token';
                                        if (cockpitFeedFilter === 'deny') return ev.decision === 'deny';
                                        return true;
                                    }).slice(0, 28);
                                    const maxRead = tops.length > 0 ? Math.max(1, Number(tops[0].read_count) || 1) : 1;
                                    const todoTotal = summary ? ((summary.needs_review_memories_count || 0) + (summary.open_flags_count || 0) + (summary.recent_deny_count || 0)) : 0;

                                    return (
                                        <div className={'ck-wrap' + (motionOn ? ' ck-motion-on' : '')}>
                                            {/* 顶层 4 联精炼态势 KPI 卡 */}
                                            <div className="ck-kpi-grid">
                                                <div className="ck-kpi">
                                                    <div className="ck-kpi-label">
                                                        <span>全量实时通道</span>
                                                        <span className="mono ck-hide-m">/ws/vault-events</span>
                                                    </div>
                                                    <div className="ck-kpi-val" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                                        <span className={'ck-dot ' + (auditLive ? 'live' : 'warn')} />
                                                        <span>{auditLive ? '实时在线' : '重连中'}</span>
                                                    </div>
                                                    <LivePulseSparkline buckets={sparkBuckets} live={auditLive} enabled={motionOn} />
                                                    <div className="ck-kpi-sub">
                                                        <span>令牌 {summary ? summary.active_tokens_count : '-'}</span>
                                                        <span>Agent {agents.length}</span>
                                                    </div>
                                                </div>

                                                <div className={'ck-kpi' + ((kpiFlash.hitRate || kpiFlash.searches) ? ' is-updated' : '')} style={{ cursor: 'pointer' }} onClick={() => openInsightsDrawer(30, 'overview')}>
                                                    <div className="ck-kpi-label">
                                                        <span>{isMobile ? '30天命中率' : '近 30 天检索命中率'}</span>
                                                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                                                            <AnimatedNumber value={ins.search_total || 0} enabled={motionOn} /> 次
                                                            {kpiFlash.searches && (
                                                                <span key={kpiFlash.searches.seq} className="ck-delta-pill">{kpiFlash.searches.text}</span>
                                                            )}
                                                        </span>
                                                    </div>
                                                    <div className="ck-kpi-val" style={{ display: 'flex', alignItems: 'baseline', gap: '2px 8px', flexWrap: 'wrap' }}>
                                                        <span>
                                                            {ins.search_total > 0 ? <AnimatedNumber value={hitRateNum} decimals={1} suffix="%" enabled={motionOn} /> : '-'}
                                                        </span>
                                                        {kpiFlash.hitRate && (
                                                            <span key={kpiFlash.hitRate.seq} className={'ck-delta-pill' + (kpiFlash.hitRate.neg ? ' is-neg' : '')}>
                                                                {kpiFlash.hitRate.text}
                                                            </span>
                                                        )}
                                                        {ins.search_total_7d > 0 && (
                                                            <span style={{ fontSize: 11.5, fontWeight: 400, color: 'var(--color-text-tertiary)', whiteSpace: 'nowrap' }}>
                                                                7天 {(Number(ins.search_hit_rate_7d) || 0).toFixed(1)}%
                                                            </span>
                                                        )}
                                                    </div>
                                                    <div className="ck-bar-track">
                                                        <div className={'ck-bar-fill' + ((kpiFlash.hitRate || kpiFlash.searches) ? ' is-shimmer' : '')} style={{ width: hitRateNum + '%' }} />
                                                    </div>
                                                    <div className="ck-kpi-sub">
                                                        <span>有效 {ins.search_total > 0 ? (Number(ins.effective_hit_rate) || 0).toFixed(0) + '%' : '-'}</span>
                                                        <span>采用 {ins.search_total > 0 ? (Number(ins.search_adoption_rate) || 0).toFixed(0) + '%' : '-'}</span>
                                                        <span>同义词 {summary ? (summary.synonyms_count || 0) : '-'}</span>
                                                    </div>
                                                </div>

                                                <div className={'ck-kpi' + (kpiFlash.memories ? ' is-updated' : '')} style={{ cursor: 'pointer' }} onClick={() => jumpManage('memories')}>
                                                    <div className="ck-kpi-label">
                                                        <span>知识库资产规模</span>
                                                        <span className="ck-hide-m">SQLite · FTS5 v3</span>
                                                    </div>
                                                    <div className="ck-kpi-val" style={{ display: 'flex', alignItems: 'baseline', gap: 6, flexWrap: 'wrap' }}>
                                                        <span><AnimatedNumber value={summary ? summary.memories_count : null} enabled={motionOn} /></span>
                                                        <span style={{ fontSize: 13, fontWeight: 400, color: 'var(--color-text-tertiary)' }}>条记忆</span>
                                                        {kpiFlash.memories && (
                                                            <span key={kpiFlash.memories.seq} className={'ck-delta-pill' + (kpiFlash.memories.neg ? ' is-neg' : '')}>
                                                                {kpiFlash.memories.text}
                                                            </span>
                                                        )}
                                                    </div>
                                                    <div className="ck-kpi-sub">
                                                        <span>服务器 {summary ? summary.servers_count : '-'}</span>
                                                        <span>模板 {summary ? summary.prompts_count : '-'}</span>
                                                        <span>密钥 {summary ? summary.secrets_count : '-'}</span>
                                                    </div>
                                                </div>

                                                <div className={'ck-kpi' + (kpiFlash.todo ? ' is-updated' : '')}>
                                                    <div className="ck-kpi-label">
                                                        <span>治理与安全待办</span>
                                                        <span className="ck-hide-m">{todoTotal === 0 ? '状态健康' : `${todoTotal} 项待关注`}</span>
                                                    </div>
                                                    <div className="ck-kpi-val" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                                        <span className={'ck-dot ' + (todoTotal === 0 ? '' : (summary && summary.recent_deny_count > 0 ? 'err' : 'warn'))} />
                                                        <span>
                                                            {todoTotal === 0 ? '全部清零' : <><AnimatedNumber value={todoTotal} enabled={motionOn} /> 项</>}
                                                        </span>
                                                        {kpiFlash.todo && (
                                                            <span key={kpiFlash.todo.seq} className={'ck-delta-pill' + (kpiFlash.todo.neg ? ' is-neg' : '')}>
                                                                {kpiFlash.todo.text}
                                                            </span>
                                                        )}
                                                    </div>
                                                    <div className="ck-kpi-sub">
                                                        <a onClick={() => canManage ? openReviewQueue() : jumpManage('memories', () => setMemoryQuickFilter('needs_review'))}>待复核 {summary ? (summary.needs_review_memories_count || 0) : 0}</a>
                                                        <a onClick={() => jumpManage('memories', () => setMemoryQuickFilter('flagged'))}>存疑 {summary ? summary.open_flags_count : 0}</a>
                                                        <a onClick={() => jumpManage('tokens')}>拦截 {summary ? summary.recent_deny_count : 0}</a>
                                                    </div>
                                                </div>
                                            </div>

                                            {/* 核心：精密点阵画布 + 贝塞尔 SVG 实时数据流拓扑 */}
                                            <div className="ck-canvas">
                                                <div className="ck-canvas-hd">
                                                    <div className="ck-canvas-title">
                                                        <span className="ck-canvas-heading">
                                                            <UIIcon name="DeploymentUnitOutlined" />
                                                            <span>实时数据流向拓扑</span>
                                                        </span>
                                                        <span style={{ fontSize: 12, fontWeight: 400, color: 'var(--color-text-tertiary)' }}>
                                                            接入端 → 安全闸门与 MCP 路由 → 知识库存储池
                                                        </span>
                                                    </div>
                                                    <Space size={6} wrap>
                                                        <Tooltip title={liveToastsEnabled ? 'Agent 操作时从对应存储池弹出动画窗口（点击静音）' : '实时弹出动画已静音（点击重新开启）'}>
                                                            <Button
                                                                size="small"
                                                                className={'live-toggle-btn' + (liveToastsEnabled ? ' is-on' : '')}
                                                                onClick={toggleLiveToasts}
                                                            >
                                                                <span className={'live-toggle-dot' + (liveToastsEnabled ? ' is-on' : '')} />
                                                                <span>{liveToastsEnabled ? '实况动效' : '动效静音'}</span>
                                                            </Button>
                                                        </Tooltip>
                                                        <Tooltip title="连续点击轮播演示：逐行阅读 → Diff 修改 → 检索扫描 → 安全闸门">
                                                            <Button size="small" icon={<UIIcon name="ThunderboltOutlined" />} onClick={replayLatestAgentEvent}>
                                                                回放动效
                                                            </Button>
                                                        </Tooltip>
                                                        <Button size="small" icon={<UIIcon name="RocketOutlined" />} onClick={() => openBootstrapDrawer()}>开工预览</Button>
                                                        <Button size="small" icon={<UIIcon name="DeploymentUnitOutlined" />} onClick={openGraphDrawer}>知识图谱</Button>
                                                        <Button size="small" icon={<UIIcon name="BarChartOutlined" />} onClick={() => openInsightsDrawer(30)}>知识洞察</Button>
                                                        <Button size="small" onClick={() => switchViewMode('manage')}>切到管理视图</Button>
                                                    </Space>
                                                </div>

                                                {/* 多 Agent 3 分钟并发碰撞软提醒横幅 */}
                                                {collisionAlerts.length > 0 && (
                                                    <div className="ck-collision-stack" role="status" aria-live="polite">
                                                        {collisionAlerts.map(col => (
                                                            <div key={col.uid} className="ck-collision-card">
                                                                <div className="ck-collision-main">
                                                                    <span className="ck-collision-dot" />
                                                                    <span className="ck-collision-tag">并发碰撞提醒</span>
                                                                    <span className="mono" style={{ fontSize: 11.5, fontWeight: 600 }}>
                                                                        {col.other_agent} ↔ {col.current_agent}
                                                                    </span>
                                                                    <span className="code-pill">{col.slug}</span>
                                                                    <span className="ck-collision-msg">{col.message}</span>
                                                                </div>
                                                                <Space size={4} style={{ flexShrink: 0 }}>
                                                                    <Button
                                                                        size="small"
                                                                        onClick={() => openMemoryDetail({ id: col.memory_id, slug: col.slug, title: col.title || col.slug })}
                                                                    >
                                                                        查看记忆
                                                                    </Button>
                                                                    {col.memory_id && (
                                                                        <Button
                                                                            size="small"
                                                                            icon={<UIIcon name="HistoryOutlined" />}
                                                                            onClick={() => openMemoryRevisions({ id: col.memory_id, slug: col.slug, title: col.title || col.slug })}
                                                                        >
                                                                            版本对比
                                                                        </Button>
                                                                    )}
                                                                    <Button
                                                                        size="small"
                                                                        type="text"
                                                                        onClick={() => setCollisionAlerts(prev => prev.filter(x => x.uid !== col.uid))}
                                                                    >
                                                                        忽略
                                                                    </Button>
                                                                </Space>
                                                            </div>
                                                        ))}
                                                    </div>
                                                )}

                                                <div className="ck-topology" ref={topologyRef}>
                                                    {/* 左栏：接入端节点 */}
                                                    <div className="ck-col-stack">
                                                        <div className="ck-col-tag">
                                                            <span>01 · 接入端</span>
                                                            <span>{agents.length} Agent</span>
                                                        </div>
                                                        {srcNodes.map(node => {
                                                            const bumped = !!nodeBumpMap[node.key];
                                                            return (
                                                                <div
                                                                    key={node.key}
                                                                    className={
                                                                        'ck-node' +
                                                                        (isSrcActive(node) ? ' ' + pulseStateCls : '') +
                                                                        (isSrcPreview(node) ? ' is-preview' : '') +
                                                                        (node.livePresence ? ' is-busy-now' : '')
                                                                    }
                                                                    onClick={node.onClick}
                                                                >
                                                                    <div className="ck-node-head">
                                                                        <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{node.name}</span>
                                                                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, flexShrink: 0 }}>
                                                                            {!node.isWeb && node.onCopyHandoff && (
                                                                                <Tooltip title="一键复制跨 Agent 交接口令（直接贴进另一 AI 客户端无缝续做）">
                                                                                    <button
                                                                                        type="button"
                                                                                        className="ck-handoff-btn"
                                                                                        onClick={node.onCopyHandoff}
                                                                                        aria-label={`复制 ${node.name} 交接口令`}
                                                                                    >
                                                                                        <UIIcon name="SwapOutlined" style={{ fontSize: 10 }} />
                                                                                        <span>交接</span>
                                                                                    </button>
                                                                                </Tooltip>
                                                                            )}
                                                                            <span className={'ck-num-pill' + (bumped ? ' is-bump' : '')}>{node.badge}</span>
                                                                        </span>
                                                                    </div>
                                                                    <div className="ck-node-meta">
                                                                        <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{node.subLeft}</span>
                                                                        <span style={{ flexShrink: 0 }}>{node.subRight}</span>
                                                                    </div>
                                                                    {node.livePresence && (
                                                                        <div className={'ck-node-presence' + (node.livePresence.isWrite ? ' is-write' : '')} title={`${node.livePresence.summary} · ${node.livePresence.ageText}`}>
                                                                            <span className="ck-presence-dot" />
                                                                            <span className="ck-presence-text">{node.livePresence.summary}</span>
                                                                            <span className="ck-presence-age">{node.livePresence.ageText}</span>
                                                                        </div>
                                                                    )}
                                                                </div>
                                                            );
                                                        })}
                                                    </div>

                                                    {/* 左贝塞尔 SVG 流向桥（待机微流 / 悬停预览 / 活跃双粒子拖尾） */}
                                                    <svg className="ck-svg-bridge" viewBox="0 0 72 340" preserveAspectRatio="none">
                                                        {srcNodes.map((node, idx) => {
                                                            const y1 = yForSlot(idx, srcNodes.length);
                                                            const d = `M 0 ${y1} C 36 ${y1}, 36 170, 72 170`;
                                                            const active = isSrcActive(node);
                                                            const preview = isSrcPreview(node);
                                                            return (
                                                                <g key={node.key}>
                                                                    <path
                                                                        d={d}
                                                                        className={active ? pathActiveCls : (preview ? 'ck-path-preview' : (ambientOn ? 'ck-path-ambient' : 'ck-path-base'))}
                                                                    />
                                                                    {active && motionOn && (
                                                                        <>
                                                                            <path d={d} className="ck-path-flow-overlay" stroke={particleColor} />
                                                                            <circle r="3.6" fill={particleColor}>
                                                                                <animateMotion dur="1.05s" repeatCount="indefinite" path={d} />
                                                                            </circle>
                                                                            <circle r="2.2" fill={particleColor} opacity="0.48">
                                                                                <animateMotion dur="1.05s" begin="0.14s" repeatCount="indefinite" path={d} />
                                                                            </circle>
                                                                        </>
                                                                    )}
                                                                </g>
                                                            );
                                                        })}
                                                    </svg>

                                                    {/* 中央：Vault Gateway 治理与路由中枢（四步流水灯顺序点亮） */}
                                                    <div className={'ck-hub' + (pulse ? ' ' + pulseStateCls : '')}>
                                                        <div className="ck-hub-title">
                                                            <div>
                                                                <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--color-text)' }}>02 · Vault Gateway 中枢</div>
                                                                <div className="mono" style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>POST /mcp · /api/vault/*</div>
                                                            </div>
                                                            <span className="ck-num-pill">{auditLive ? 'LIVE' : 'IDLE'}</span>
                                                        </div>

                                                        <div className={'ck-hub-step' + gwStepCls(1)}>
                                                            <span><span className="ck-hub-step-idx">01</span>Token SHA-256 鉴权 & 滑窗限流</span>
                                                            <span className="ck-num-pill">120/m</span>
                                                        </div>
                                                        <div className={'ck-hub-step' + gwStepCls(2)}>
                                                            <span><span className="ck-hub-step-idx">02</span>Scope RBAC & 密钥四重闸门</span>
                                                            <span className="ck-num-pill">{summary ? summary.recent_deny_count : 0} 拒</span>
                                                        </div>
                                                        <div className={'ck-hub-step' + gwStepCls(3)}>
                                                            <span><span className="ck-hub-step-idx">03</span>FTS5 v3 别名检索 & 按节读取</span>
                                                            <span className="ck-num-pill">{hitRateStr}</span>
                                                        </div>
                                                        <div className={'ck-hub-step' + gwStepCls(4)}>
                                                            <span><span className="ck-hub-step-idx">04</span>一键开工打包 & 审计广播</span>
                                                            <span className="ck-num-pill">WS</span>
                                                        </div>

                                                        <div className={'ck-hub-live' + (pulse ? (isDeny ? ' is-live-deny' : ' is-live-pulse') : '')}>
                                                            <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)', marginBottom: 4, display: 'flex', justifyContent: 'space-between' }}>
                                                                <span>{previewPulse ? '悬停链路预览' : '当前追踪链路'}</span>
                                                                {pulse && <span className="mono">{fmtClockTime(pulse.at)}</span>}
                                                            </div>
                                                            {(pulse || previewPulse) ? (() => {
                                                                const curP = pulse || previewPulse;
                                                                const curDeny = curP.decision === 'deny';
                                                                return (
                                                                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6, flexWrap: 'wrap' }}>
                                                                        <span style={{ fontSize: 12, color: 'var(--color-text)' }}>
                                                                            <strong>{curP.actorName}</strong> → <span className="mono">{curP.action}</span>
                                                                        </span>
                                                                        <span className={'ck-pill ' + (curDeny ? 'deny' : 'allow')}>
                                                                            {curDeny ? '拦截' : '放行'}
                                                                        </span>
                                                                    </div>
                                                                );
                                                            })() : (
                                                                <div style={{ color: 'var(--color-text-tertiary)' }}>实时监听中 · 悬停或点击下方事件追踪路径</div>
                                                            )}
                                                        </div>
                                                    </div>

                                                    {/* 右贝塞尔 SVG 流向桥（拦截时阻断在网关 02 步，不向右侧存储池发射粒子） */}
                                                    <svg className="ck-svg-bridge" viewBox="0 0 72 340" preserveAspectRatio="none">
                                                        {pools.map((pool, idx) => {
                                                            const y2 = yForSlot(idx, pools.length);
                                                            const d = `M 0 170 C 36 170, 36 ${y2}, 72 ${y2}`;
                                                            const active = !!(pulse && !isDeny && pulse.pool === pool.key);
                                                            const preview = !!(previewPulse && previewPulse.decision !== 'deny' && previewPulse.pool === pool.key);
                                                            return (
                                                                <g key={pool.key}>
                                                                    <path
                                                                        d={d}
                                                                        className={active ? pathActiveCls : (preview ? 'ck-path-preview' : (ambientOn ? 'ck-path-ambient' : 'ck-path-base'))}
                                                                    />
                                                                    {active && motionOn && (
                                                                        <>
                                                                            <path d={d} className="ck-path-flow-overlay" stroke={particleColor} />
                                                                            <circle r="3.6" fill={particleColor}>
                                                                                <animateMotion dur="1.05s" repeatCount="indefinite" path={d} />
                                                                            </circle>
                                                                            <circle r="2.2" fill={particleColor} opacity="0.48">
                                                                                <animateMotion dur="1.05s" begin="0.14s" repeatCount="indefinite" path={d} />
                                                                            </circle>
                                                                        </>
                                                                    )}
                                                                </g>
                                                            );
                                                        })}
                                                    </svg>

                                                    {/* 右栏：五大知识库存储池 */}
                                                    <div className="ck-col-stack">
                                                        <div className="ck-col-tag">
                                                            <span>03 · 存储池与出口</span>
                                                            <span>点击直达</span>
                                                        </div>
                                                        {pools.map(pool => {
                                                            const isStageSource = !!(vaultStage && vaultStage.pool === pool.key && vaultStage.phase !== 'closing');
                                                            const isAbsorbed = absorbedPool === pool.key;
                                                            const isPoolPreview = !!(previewPulse && previewPulse.decision !== 'deny' && previewPulse.pool === pool.key);
                                                            const poolBumped = !!nodeBumpMap['pool:' + pool.key];
                                                            return (
                                                                <div
                                                                    key={pool.key}
                                                                    ref={el => { poolNodeRefs.current[pool.key] = el; }}
                                                                    className={
                                                                        'ck-node' +
                                                                        (pulse && !isDeny && pulse.pool === pool.key ? ' ' + pulseStateCls : '') +
                                                                        (isPoolPreview ? ' is-preview' : '') +
                                                                        (isStageSource ? ' is-stage-open' : '') +
                                                                        (isAbsorbed ? ' is-absorbed' : '')
                                                                    }
                                                                    onClick={pool.onClick}
                                                                >
                                                                    <div className="ck-node-head">
                                                                        <span><UIIcon name={pool.icon} style={{ marginRight: 6, color: 'var(--color-text-secondary)' }} />{pool.name}</span>
                                                                        <span className={'ck-num-pill' + (poolBumped ? ' is-bump' : '')}>{isStageSource ? '展开中' : pool.metric}</span>
                                                                    </div>
                                                                    <div className="ck-node-meta">
                                                                        <span>{pool.sub}</span>
                                                                    </div>
                                                                </div>
                                                            );
                                                        })}
                                                    </div>

                                                    {/* 从对应存储池原地弹出、分场景演出、完成后缩回的实时舞台窗口 */}
                                                    {vaultStage && (() => {
                                                        const stg = vaultStage;
                                                        const ev = stg.entry || {};
                                                        const pv = stg.preview || {};
                                                        const anc = stg.anchor || { flyX: 260, flyY: -40, compact: false };
                                                        const act = ev.action || '';
                                                        const isDeny = ev.decision === 'deny';
                                                        const mode = stg.mode;
                                                        const isDone = stg.phase === 'done' || stg.phase === 'closing';
                                                        const targetRef = pv.target_id || ev.target_name;
                                                        const isMemoryOp = act === 'mcp.get_memory' || act === 'mcp.upsert_memory' || act === 'mcp.flag_memory';
                                                        const isHandoffOp = act === 'mcp.save_handoff' || act === 'mcp.get_handoff';
                                                        const isServerOp = act === 'mcp.get_server';
                                                        const isPromptOp = act === 'mcp.prompts_get' || act === 'mcp.get_prompt';
                                                        const queueLen = stageQueueRef.current.length;

                                                        // 读取模式的真实正文行（兜底拆解 snippet，确保逐行阅读始终流畅丰满）
                                                        let readLines = Array.isArray(pv.content_lines) && pv.content_lines.length > 0 ? pv.content_lines.slice(0, 7) : [];
                                                        if (mode === 'read' && readLines.length === 0) {
                                                            const fallbackText = pv.snippet || pv.subtitle || ev.target_name || '正在读取记忆条目内容...';
                                                            const segs = String(fallbackText).split(/[。；;\n]+/).map(x => x.trim()).filter(Boolean);
                                                            readLines = segs.length >= 2 ? segs.slice(0, 6) : [
                                                                `标题：${pv.title || ev.target_name || '-'}`,
                                                                `路径：${pv.subtitle || ev.target_type || 'vault'}`,
                                                                fallbackText
                                                            ];
                                                        }

                                                        // 修改/追加模式的真实行级 Diff（兜底拆解 snippet）
                                                        let diffLines = Array.isArray(pv.diff_lines) && pv.diff_lines.length > 0 ? pv.diff_lines.slice(0, 6) : [];
                                                        if (mode === 'edit' && diffLines.length === 0) {
                                                            diffLines = [
                                                                { op: '+', text: pv.title || ev.target_name || '更新共享记忆内容' },
                                                                ...(pv.snippet ? [{ op: '+', text: pv.snippet }] : []),
                                                                { op: '+', text: '已生成版本快照并同步至全量检索索引' }
                                                            ];
                                                        }

                                                        const matches = Array.isArray(pv.matches) ? pv.matches.slice(0, 3) : [];
                                                        const badges = Array.isArray(pv.badges) ? pv.badges.slice(0, 3) : [];
                                                        const gateSteps = isDeny
                                                            ? ['Token 鉴权校验', 'Scope 权限核验', '环境/白名单闸门', '触发安全拦截']
                                                            : ['Token 鉴权通过', 'Scope 权限放行', '环境白名单校验', '零明文加密脱敏'];

                                                        let statusLabel = '处理中';
                                                        if (stg.phase === 'opening') {
                                                            statusLabel = `从「${STAGE_POOL_NAMES[stg.pool] || '存储池'}」打开...`;
                                                        } else if (stg.phase === 'closing') {
                                                            statusLabel = '正在收合归档...';
                                                        } else if (isDone) {
                                                            statusLabel = isDeny ? '安全闸门已拦截' : (mode === 'read' ? '✓ 阅读完成' : (mode === 'edit' ? '✓ 写入并留存快照' : (mode === 'search' ? (pv.hits_count === 0 ? '检索完毕 · 0 命中' : `✓ 锁定 ${pv.hits_count || matches.length} 条命中`) : '✓ 校验完成')));
                                                        } else if (mode === 'read') {
                                                            statusLabel = `正在逐行阅读 · ${Math.min(stageStep + 1, readLines.length)}/${readLines.length} 行`;
                                                        } else if (mode === 'edit') {
                                                            const curLine = diffLines[Math.min(stageStep, diffLines.length - 1)];
                                                            statusLabel = curLine && curLine.op === '-' ? `正在划除旧行 · ${stageStep + 1}/${diffLines.length}` : `正在写入变更 · ${Math.min(stageStep + 1, diffLines.length)}/${diffLines.length}`;
                                                        } else if (mode === 'search') {
                                                            statusLabel = stageStep === 0 ? '正在扫描 FTS5 · 同义词 · 向量索引...' : `已锁定第 ${Math.min(stageStep, Math.max(1, matches.length))} 条匹配`;
                                                        } else if (mode === 'gate') {
                                                            statusLabel = gateSteps[Math.min(stageStep, gateSteps.length - 1)];
                                                        } else if (mode === 'flag') {
                                                            statusLabel = stageStep === 0 ? '定位目标记忆...' : (stageStep === 1 ? '加盖存疑吹哨标记...' : '记录核实证据...');
                                                        }

                                                        const stageStyle = {
                                                            '--vs-fly-x': (anc.flyX || 0) + 'px',
                                                            '--vs-fly-y': (anc.flyY || 0) + 'px'
                                                        };

                                                        return (
                                                            <div
                                                                key={stg.uid}
                                                                className={'vs-backdrop phase-' + stg.phase + (anc.compact ? ' is-compact' : '')}
                                                                onClick={(e) => { if (e.target === e.currentTarget) closeVaultStage(); }}
                                                            >
                                                                <div
                                                                    className={
                                                                        'vault-stage tone-' + stg.tone +
                                                                        ' phase-' + stg.phase +
                                                                        ' mode-' + mode +
                                                                        (anc.compact ? ' is-compact' : '') +
                                                                        (stagePinned ? ' is-pinned' : '') +
                                                                        (isDeny && stg.phase === 'active' && stageStep >= 3 ? ' is-shake' : '')
                                                                    }
                                                                    style={stageStyle}
                                                                    onMouseEnter={() => setStageHovered(true)}
                                                                    onMouseLeave={() => setStageHovered(false)}
                                                                >
                                                                <div className="vs-accent"><div className="vs-accent-sheen" /></div>

                                                                {/* 窗口顶栏：Agent + 动作 + 实时阶段状态 + 钉住/收起 */}
                                                                <div className="vs-hd">
                                                                    <div className="vs-hd-left">
                                                                        <span className="live-sonar-wrap">
                                                                            <span className="live-sonar-ring" />
                                                                            <span className="live-sonar-dot" />
                                                                        </span>
                                                                        <span className="live-actor-pill" title={ev.actor_name}>{ev.actor_name || 'Agent'}</span>
                                                                        <span className="vs-verb">
                                                                            <UIIcon name={stg.icon} style={{ fontSize: 12, opacity: 0.85 }} />
                                                                            <span>{pv.verb || act}</span>
                                                                        </span>
                                                                    </div>
                                                                    <div className="vs-hd-right">
                                                                        {typeof pv.duration_ms === 'number' && pv.duration_ms >= 0 && !isDeny && (
                                                                            <span className="live-meta-chip mono">{pv.duration_ms}ms</span>
                                                                        )}
                                                                        {queueLen > 0 && (
                                                                            <span className="live-meta-chip">队列 +{queueLen}</span>
                                                                        )}
                                                                        <Tooltip title={stagePinned ? '取消钉住（恢复自动缩回）' : '钉住窗口（不自动缩回）'}>
                                                                            <button
                                                                                type="button"
                                                                                className={'live-icon-btn' + (stagePinned ? ' is-active' : '')}
                                                                                onClick={() => setStagePinned(p => !p)}
                                                                            >
                                                                                <UIIcon name="PushpinOutlined" />
                                                                            </button>
                                                                        </Tooltip>
                                                                        <Tooltip title="立刻缩回存储池">
                                                                            <button type="button" className="live-icon-btn" onClick={closeVaultStage}>
                                                                                <UIIcon name="CloseOutlined" />
                                                                            </button>
                                                                        </Tooltip>
                                                                    </div>
                                                                </div>

                                                                {/* 文档元信息条 + 实时动作进度胶囊（检索模式直接复用下方搜索栏，避免关键词重复两行） */}
                                                                <div className="vs-subbar">
                                                                    {mode !== 'search' && (
                                                                        <div className="vs-doc-meta">
                                                                            <span className="vs-doc-title" title={pv.title || ev.target_name}>
                                                                                {pv.title || ev.target_name || '-'}
                                                                            </span>
                                                                            {pv.diff_stats && <span className="live-diff-stat">{pv.diff_stats}</span>}
                                                                        </div>
                                                                    )}
                                                                    <div className="vs-status-row">
                                                                        <span className={'vs-status-pill' + (isDone ? (isDeny ? ' is-deny' : ' is-done') : '')}>
                                                                            {statusLabel}
                                                                        </span>
                                                                        {badges.map((b, bi) => <span key={bi} className="live-badge">{b}</span>)}
                                                                    </div>
                                                                </div>

                                                                {/* 核心动态内容舞台：5 种操作各自专属适配动效 */}
                                                                <div className="vs-body">
                                                                    {mode === 'read' && (
                                                                        <div className="vs-reader" role="region" aria-label="逐行阅读视图">
                                                                            {readLines.map((ln, li) => {
                                                                                const isCurrent = stg.phase === 'active' && li === stageStep;
                                                                                const isRead = isDone || (stg.phase === 'active' && li < stageStep);
                                                                                return (
                                                                                    <div
                                                                                        key={li}
                                                                                        className={'vs-read-line' + (isCurrent ? ' is-reading' : (isRead ? ' is-read' : ' is-pending'))}
                                                                                    >
                                                                                        <span className="vs-line-no mono">{String(li + 1).padStart(2, '0')}</span>
                                                                                        <span className="vs-read-text">
                                                                                            {ln}
                                                                                            {isCurrent && <span className="vs-read-caret" />}
                                                                                        </span>
                                                                                        {isCurrent && <span className="vs-read-sweep" aria-hidden="true" />}
                                                                                        {isRead && !isCurrent && <span className="vs-read-check">✓</span>}
                                                                                    </div>
                                                                                );
                                                                            })}
                                                                        </div>
                                                                    )}

                                                                    {mode === 'edit' && (
                                                                        <div className="vs-editor" role="region" aria-label="实时变更视图">
                                                                            {pv.snippet && (
                                                                                <div className="vs-edit-reason">变更说明：{pv.snippet}</div>
                                                                            )}
                                                                            <div className="vs-diff-stream">
                                                                                {diffLines.map((dl, di) => {
                                                                                    const isDel = dl.op === '-';
                                                                                    const reached = isDone || (stg.phase === 'active' && di <= stageStep);
                                                                                    const isCurrent = stg.phase === 'active' && di === stageStep;
                                                                                    const visible = isDel ? true : reached;
                                                                                    return (
                                                                                        <div
                                                                                            key={di}
                                                                                            className={
                                                                                                'vs-diff-row ' +
                                                                                                (isDel ? 'is-del' : 'is-add') +
                                                                                                (reached ? ' is-applied' : ' is-waiting') +
                                                                                                (isCurrent ? ' is-typing' : '') +
                                                                                                (!visible ? ' is-hidden' : '')
                                                                                            }
                                                                                        >
                                                                                            <span className="vs-diff-gutter mono">{dl.op || '+'}</span>
                                                                                            <span className="vs-diff-content">
                                                                                                <span className="vs-diff-inner">{dl.text}</span>
                                                                                                {!isDel && isCurrent && <span className="vs-write-caret" />}
                                                                                            </span>
                                                                                        </div>
                                                                                    );
                                                                                })}
                                                                            </div>
                                                                        </div>
                                                                    )}

                                                                    {mode === 'search' && (
                                                                        <div className="vs-search-stage">
                                                                            <div className="vs-search-bar">
                                                                                <UIIcon name="SearchOutlined" style={{ fontSize: 12, color: 'var(--vs-accent)' }} />
                                                                                <span className="vs-search-typed">{pv.query || ev.target_name || '*'}</span>
                                                                                {stg.phase === 'active' && stageStep === 0 && <span className="vs-read-caret" />}
                                                                                {typeof pv.hits_count === 'number' && (isDone || stageStep >= 1) && (
                                                                                    <span className={'live-hits-pill' + (pv.hits_count === 0 ? ' is-zero' : '')}>
                                                                                        {pv.hits_count === 0 ? '0 命中' : `命中 ${pv.hits_count} 条`}
                                                                                    </span>
                                                                                )}
                                                                            </div>
                                                                            <div className={'vs-scan-track' + (stg.phase === 'active' && stageStep === 0 ? ' is-scanning' : '')}>
                                                                                <div className="vs-scan-beam" />
                                                                            </div>
                                                                            {matches.length > 0 ? (
                                                                                <div className="vs-search-hits">
                                                                                    {matches.map((m, mi) => {
                                                                                        const locked = isDone || (stg.phase === 'active' && stageStep >= mi + 1);
                                                                                        return (
                                                                                            <button
                                                                                                key={(m.key || '') + '-' + mi}
                                                                                                type="button"
                                                                                                className={'vs-hit-item' + (locked ? ' is-locked' : ' is-dim')}
                                                                                                onClick={() => openLiveTarget(m.type || 'memory', m.key)}
                                                                                            >
                                                                                                <span className="live-match-type">{m.type || 'mem'}</span>
                                                                                                <span className="live-match-title">{m.title || m.key}</span>
                                                                                                {m.reason && <span className="live-match-reason">{m.reason}</span>}
                                                                                            </button>
                                                                                        );
                                                                                    })}
                                                                                </div>
                                                                            ) : (
                                                                                <div className="vs-empty-hit">
                                                                                    {stg.phase === 'active' && stageStep === 0
                                                                                        ? '正在比对 FTS5 索引与同义词表...'
                                                                                        : (pv.hits_count === 0 ? '未命中任何记忆条目，可一键补充同义词或绑定别名' : '已完成索引检索')}
                                                                                </div>
                                                                            )}
                                                                        </div>
                                                                    )}

                                                                    {mode === 'gate' && (
                                                                        <div className="vs-gate-stage">
                                                                            <div className="vs-gate-grid">
                                                                                {gateSteps.map((label, gi) => {
                                                                                    const active = isDone || (stg.phase === 'active' && gi <= stageStep);
                                                                                    const failed = isDeny && gi === gateSteps.length - 1 && active;
                                                                                    return (
                                                                                        <div key={gi} className={'vs-gate-step' + (failed ? ' is-fail' : (active ? ' is-pass' : ''))}>
                                                                                            <span className="vs-gate-dot">{failed ? '×' : (active ? '✓' : gi + 1)}</span>
                                                                                            <span>{label}</span>
                                                                                        </div>
                                                                                    );
                                                                                })}
                                                                            </div>
                                                                            <div className={'vs-cipher-box' + (isDeny ? ' is-deny' : '')}>
                                                                                <span className="mono">{isDeny ? `拒绝原因：${pv.snippet || ev.reason || '策略拦截'}` : '••••••••••••••  [零明文安全脱敏]'}</span>
                                                                            </div>
                                                                        </div>
                                                                    )}

                                                                    {mode === 'flag' && (
                                                                        <div className="vs-flag-stage">
                                                                            <div className={'vs-flag-banner' + (isDone || stageStep >= 1 ? ' is-stamped' : '')}>
                                                                                <UIIcon name="FlagOutlined" />
                                                                                <span>{pv.snippet || ev.reason || '标记为存疑待复核'}</span>
                                                                            </div>
                                                                            {diffLines.length > 0 && (
                                                                                <div className="vs-diff-stream">
                                                                                    {diffLines.map((dl, di) => (
                                                                                        <div key={di} className={'vs-diff-row is-applied ' + (dl.op === '-' ? 'is-del' : 'is-add')}>
                                                                                            <span className="vs-diff-gutter mono">{dl.op}</span>
                                                                                            <span className="vs-diff-content"><span className="vs-diff-inner">{dl.text}</span></span>
                                                                                        </div>
                                                                                    ))}
                                                                                </div>
                                                                            )}
                                                                        </div>
                                                                    )}
                                                                </div>

                                                                {/* 底栏：源存储池标识 + 悬停状态 + 一键直达操作 */}
                                                                <div className="vs-ft">
                                                                    <span className="vs-ft-origin mono">
                                                                        {STAGE_POOL_NAMES[stg.pool] || '知识库'} · {fmtClockTime(ev.created_at)}
                                                                        {stagePinned ? ' · 已钉住' : (stageHovered ? ' · 悬停暂停' : '')}
                                                                    </span>
                                                                    <span className="live-ft-actions">
                                                                        {mode === 'search' && pv.hits_count === 0 && (
                                                                            <button type="button" className="live-link-btn is-primary" onClick={() => openInsightsDrawer(30, 'synonyms')}>
                                                                                补同义词 →
                                                                            </button>
                                                                        )}
                                                                        {isMemoryOp && !isDeny && targetRef && (
                                                                            <button type="button" className="live-link-btn is-primary" onClick={() => openLiveTarget('memory', targetRef)}>
                                                                                打开记忆
                                                                            </button>
                                                                        )}
                                                                        {act === 'mcp.upsert_memory' && !isDeny && targetRef && (
                                                                            <button type="button" className="live-link-btn" onClick={() => openLiveTarget('memory', targetRef, { diff: true })}>
                                                                                版本对比
                                                                            </button>
                                                                        )}
                                                                        {isHandoffOp && !isDeny && targetRef && (
                                                                            <button type="button" className="live-link-btn is-primary" onClick={() => openLiveTarget('handoff', targetRef)}>
                                                                                查看接力棒
                                                                            </button>
                                                                        )}
                                                                        {isServerOp && !isDeny && targetRef && (
                                                                            <button type="button" className="live-link-btn is-primary" onClick={() => openLiveTarget('server', targetRef)}>
                                                                                查看资产
                                                                            </button>
                                                                        )}
                                                                        {isPromptOp && !isDeny && targetRef && (
                                                                            <button type="button" className="live-link-btn is-primary" onClick={() => openLiveTarget('prompt', targetRef)}>
                                                                                查看模板
                                                                            </button>
                                                                        )}
                                                                        <button type="button" className="live-link-btn" onClick={() => setCockpitEventModal(ev)}>
                                                                            审计
                                                                        </button>
                                                                    </span>
                                                                </div>
                                                                </div>
                                                            </div>
                                                        );
                                                    })()}
                                                </div>
                                            </div>

                                            {/* 底部两栏：左实时事件流控制台 + 右热点与盲区 */}
                                            <div className="ck-bottom">
                                                <div className="ck-panel">
                                                    <div className="ck-panel-hd">
                                                        <Space size={8} wrap>
                                                            <span style={{ fontSize: 13, fontWeight: 600 }}>实时数据流事件</span>
                                                            <span className={'ck-stream-badge' + (auditLive ? ' is-online' : '')}>
                                                                <span
                                                                    key={wsBeatSeq}
                                                                    className={'ck-dot ck-stream-dot' + (auditLive ? '' : ' warn') + (wsBeatSeq > 0 ? ' is-beat' : '')}
                                                                />
                                                                <span>{auditLive ? '实时流' : '重连中'}</span>
                                                            </span>
                                                            <Segmented
                                                                size="small"
                                                                value={cockpitFeedFilter}
                                                                options={[
                                                                    { value: 'all', label: '全部' },
                                                                    { value: 'agent', label: '仅 Agent' },
                                                                    { value: 'deny', label: '仅拦截' }
                                                                ]}
                                                                onChange={setCockpitFeedFilter}
                                                            />
                                                        </Space>
                                                        <Button size="small" type="link" style={{ padding: 0, height: 'auto' }} onClick={() => jumpManage('tokens')}>完整审计</Button>
                                                    </div>
                                                    {filteredFeed.length === 0 ? (
                                                        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无符合条件的实时记录" />
                                                    ) : (
                                                        <div className="ck-feed-list">
                                                            {filteredFeed.map(ev => {
                                                                const fresh = freshFeedMap[ev.id];
                                                                const isRowDeny = ev.decision === 'deny';
                                                                return (
                                                                    <div
                                                                        key={ev.id}
                                                                        className={
                                                                            'ck-feed-item' +
                                                                            (pulse && pulse.id === ev.id ? ' is-selected' : '') +
                                                                            (fresh ? (' is-fresh tone-' + fresh.tone) : '')
                                                                        }
                                                                        onMouseEnter={() => setHoverFeedPreview(ev)}
                                                                        onMouseLeave={() => setHoverFeedPreview(prev => (prev && prev.id === ev.id ? null : prev))}
                                                                        onClick={() => enqueueVaultStage(ev, null, { force: true, isReplay: true, immediate: true })}
                                                                    >
                                                                        <span className="mono" style={{ color: 'var(--color-text-tertiary)', whiteSpace: 'nowrap' }}>
                                                                            {fmtClockTime(ev.created_at)}
                                                                            {fresh && (
                                                                                <span className={'ck-new-tag' + (isRowDeny ? ' is-deny' : '')}>NEW</span>
                                                                            )}
                                                                        </span>
                                                                        <span className={'ck-pill ' + (ev.actor_type === 'agent_token' ? 'agent' : '')} title={ev.actor_name}>{ev.actor_name || ev.actor_type}</span>
                                                                        <span className="ck-feed-hide-m" style={{ color: 'var(--color-text-tertiary)', textAlign: 'center' }}>→</span>
                                                                        <span className="ck-pill ck-feed-hide-m" title={ev.action}>{ev.action}</span>
                                                                        <span style={{ color: 'var(--color-text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={ev.target_name}>
                                                                            {ev.target_name || '-'}
                                                                        </span>
                                                                        <span className={'ck-pill ' + (isRowDeny ? 'deny' : 'allow')}>
                                                                            {isRowDeny ? '拦截' : '放行'}
                                                                        </span>
                                                                        <Button size="small" type="link" style={{ padding: 0, height: 'auto' }} onClick={(e) => { e.stopPropagation(); setCockpitEventModal(ev); }}>
                                                                            详情
                                                                        </Button>
                                                                    </div>
                                                                );
                                                            })}
                                                        </div>
                                                    )}
                                                </div>

                                                <div className="ck-panel">
                                                    <div className="ck-panel-hd">
                                                        <span style={{ fontSize: 13, fontWeight: 600 }}>热点读取 & 0 命中盲区</span>
                                                        <Button size="small" type="link" style={{ padding: 0, height: 'auto' }} onClick={() => openInsightsDrawer(30)}>全部洞察</Button>
                                                    </div>
                                                    <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--color-text-tertiary)', letterSpacing: '0.04em' }}>高频读取 TOP 5</div>
                                                    {tops.length === 0 ? (
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>暂无读取记录</div>
                                                    ) : tops.slice(0, 5).map(m => {
                                                        const pct = Math.max(8, Math.round(((Number(m.read_count) || 0) / maxRead) * 100));
                                                        const hit = m.slug ? hotReadHits[String(m.slug).toLowerCase()] : null;
                                                        return (
                                                            <div
                                                                key={m.id}
                                                                className={'ck-rank-row' + (hit ? ' is-hit' : '')}
                                                                onClick={() => openMemoryDetail({ id: m.id, slug: m.slug, title: m.title })}
                                                            >
                                                                {hit && motionOn && (
                                                                    <span key={hit.seq} className="ck-hit-float">{hit.delta}</span>
                                                                )}
                                                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                                                                    <span style={{ fontSize: 12, fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{m.title}</span>
                                                                    <span className={'ck-num-pill' + (hit ? ' is-bump' : '')}>
                                                                        <AnimatedNumber value={Number(m.read_count) || 0} enabled={motionOn} /> 次
                                                                    </span>
                                                                </div>
                                                                <div className="ck-bar-track">
                                                                    <div className={'ck-bar-fill' + (hit ? ' is-shimmer' : '')} style={{ width: pct + '%' }} />
                                                                </div>
                                                            </div>
                                                        );
                                                    })}

                                                    <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--color-text-tertiary)', letterSpacing: '0.04em', marginTop: 4 }}>0 命中搜索词（点击复制补别名）</div>
                                                    {zeros.length === 0 ? (
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>近 30 天无 0 命中搜索盲区</div>
                                                    ) : (
                                                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                                                            {zeros.slice(0, 8).map((z, idx) => {
                                                                const qKey = String(z.query || '').trim().toLowerCase();
                                                                const isPop = !!freshZeroQueries[qKey];
                                                                return (
                                                                    <span
                                                                        key={z.query || idx}
                                                                        className={'ck-zero-chip' + (isPop ? ' is-pop' : '')}
                                                                        onClick={() => copyText(z.query, '搜索词（可贴入记忆别名）')}
                                                                    >
                                                                        <span>{z.query}</span>
                                                                        <span className="mono" style={{ fontSize: 11, color: '#d97706' }}>×{z.count}</span>
                                                                    </span>
                                                                );
                                                            })}
                                                        </div>
                                                    )}
                                                </div>
                                            </div>
                                        </div>
                                    );
                                })() : (
                                    <React.Fragment>
                                <div className="summary-strip">
                                    <div className="stat-box" onClick={() => switchTab('servers')}>
                                        <div className="stat-label"><UIIcon name="CloudServerOutlined" />服务器资产</div>
                                        <div className="stat-value">{summary ? summary.servers_count : '-'}</div>
                                        <div className="stat-sub">SSH 拓扑、端口与服务清单</div>
                                    </div>
                                    <div className="stat-box" onClick={() => { switchTab('memories'); setMemoryQuickFilter('all'); }}>
                                        <div className="stat-label"><UIIcon name="BookOutlined" />跨 Agent 共享记忆</div>
                                        <div className="stat-value">{summary ? summary.memories_count : '-'}</div>
                                        <div className="stat-sub">
                                            <span className="stat-link" onClick={(e) => { e.stopPropagation(); switchTab('memories'); setMemoryQuickFilter('locked'); }}>
                                                锁定：{summary ? (summary.locked_memories_count || 0) : '-'}
                                            </span>
                                            <span
                                                className="stat-link"
                                                style={{ color: summary && summary.open_flags_count > 0 ? 'var(--color-warning)' : undefined }}
                                                onClick={(e) => { e.stopPropagation(); switchTab('memories'); setMemoryQuickFilter('flagged'); }}
                                            >
                                                存疑：{summary ? (summary.open_flags_count || 0) : '-'}
                                            </span>
                                            <span className="stat-link" onClick={(e) => { e.stopPropagation(); switchTab('handoffs'); }}>
                                                接力：{summary ? (summary.active_handoffs_count || 0) : '-'}
                                            </span>
                                            <span className="stat-link" onClick={(e) => { e.stopPropagation(); switchTab('prompts'); }}>
                                                Prompt：{summary ? (summary.prompts_count || 0) : '-'}
                                            </span>
                                        </div>
                                    </div>
                                    <div className="stat-box" onClick={() => { switchTab('secrets'); setSecretQuickFilter('all'); }}>
                                        <div className="stat-label"><UIIcon name="LockOutlined" />加密密钥（AES-256-GCM）</div>
                                        <div className="stat-value">{summary ? summary.secrets_count : '-'}</div>
                                        <div className="stat-sub">
                                            <span className="stat-link" onClick={(e) => { e.stopPropagation(); switchTab('secrets'); setSecretQuickFilter('readable'); }}>
                                                Agent 已开放：{summary ? summary.agent_readable_secrets_count : '-'}
                                            </span>
                                            {summary && summary.expiring_secrets_count > 0 && (
                                                <span className="stat-link" style={{ color: 'var(--color-warning)' }} onClick={(e) => { e.stopPropagation(); switchTab('secrets'); setSecretQuickFilter('expiring'); }}>
                                                    将过期：{summary.expiring_secrets_count}
                                                </span>
                                            )}
                                        </div>
                                    </div>
                                    <div className="stat-box" onClick={() => { switchTab('tokens'); setAuditDecision(undefined); }}>
                                        <div className="stat-label"><UIIcon name="SafetyCertificateOutlined" />活跃 Agent 令牌</div>
                                        <div className="stat-value">{summary ? summary.active_tokens_count : '-'}</div>
                                        <div className="stat-sub">
                                            <span className="stat-link" onClick={(e) => { e.stopPropagation(); switchTab('tokens'); setAuditDecision('deny'); }}>
                                                近 24h 拦截：{summary ? summary.recent_deny_count : '-'}
                                            </span>
                                            {summary && (
                                                <span
                                                    className="stat-link"
                                                    style={{ color: summary.alert_email_configured ? '#52c41a' : 'var(--color-text-tertiary)' }}
                                                    onClick={(e) => { e.stopPropagation(); window.location.href = '/alerts'; }}
                                                    title="MCP 爆破锁定 / 越权读密钥自动联动全站 SMTP 邮件告警"
                                                >
                                                    {summary.alert_email_configured ? '邮件告警已联动' : '邮件告警未配置'}
                                                </span>
                                            )}
                                        </div>
                                    </div>
                                </div>

                                <div className="mcp-bar">
                                    <div className="mcp-bar-left">
                                        <Tag color="blue">MCP Streamable HTTP</Tag>
                                        <span className="code-pill">{mcpUrl}</span>
                                        <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(mcpUrl, 'MCP 地址')}>复制地址</Button>
                                        <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={copyDynamicAgentRules}>复制最新 Agent 规则</Button>
                                    </div>
                                    <Space size={8}>
                                        {canManage && (
                                            <Button size="small" type="primary" icon={<UIIcon name="PlusOutlined" />} onClick={() => { switchTab('tokens'); openTokenModal('create'); }}>
                                                签发 Agent 令牌
                                            </Button>
                                        )}
                                    </Space>
                                </div>

                                <div className="panel-card">
                                    <Tabs
                                        activeKey={tab}
                                        onChange={switchTab}
                                        tabBarGutter={isMobile ? 12 : undefined}
                                        items={[
                                            {
                                                key: 'servers',
                                                label: tabLabel('服务器资产', '资产', servers.length),
                                                children: (
                                                    <div>
                                                        <div className="toolbar">
                                                            <div className="toolbar-filters">
                                                                <Input
                                                                    allowClear
                                                                    prefix={<UIIcon name="SearchOutlined" />}
                                                                    placeholder="搜索别名、IP/域名、区域、服务名..."
                                                                    style={{ width: isMobile ? '100%' : 300 }}
                                                                    value={serverQuery}
                                                                    onChange={e => setServerQuery(e.target.value)}
                                                                />
                                                            </div>
                                                            {canManage && (
                                                                <Button type="primary" icon={<UIIcon name="PlusOutlined" />} onClick={() => openServerModal('create')}>
                                                                    新增服务器
                                                                </Button>
                                                            )}
                                                        </div>
                                                        {isMobile ? (
                                                            serversLoading ? <div style={{ textAlign: 'center', padding: 24 }}><Spin /></div> :
                                                            servers.length === 0 ? <Empty description="暂无服务器资产" /> : (
                                                                <div className="m-card-list">
                                                                    {servers.map(r => (
                                                                        <div className="m-card" key={r.id}>
                                                                            <div>
                                                                                <Space size={6} wrap>
                                                                                    <span className="code-pill">{r.alias}</span>
                                                                                    <strong>{r.name}</strong>
                                                                                    {r.region && <Tag>{r.region}</Tag>}
                                                                                </Space>
                                                                            </div>
                                                                            <div className="mono">{r.ssh_user}@{r.host}:{r.port}{r.proxy_jump ? ` (via ${r.proxy_jump})` : ''}</div>
                                                                            <Space size={[4, 4]} wrap>
                                                                                {(r.role_tags || []).map(t => <Tag key={t}>{t}</Tag>)}
                                                                                {(r.services || []).length > 0 && <Tag color="blue">{r.services.length} 个服务</Tag>}
                                                                            </Space>
                                                                            <div className="m-card-foot">
                                                                                <Space size={6}>
                                                                                    <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(buildSSHCommand(r), 'SSH 命令')}>SSH</Button>
                                                                                    <Button size="small" onClick={() => setServerDetail(r)}>详情</Button>
                                                                                </Space>
                                                                                {canManage && (
                                                                                    <Space size={6}>
                                                                                        <Button size="small" icon={<UIIcon name="EditOutlined" />} onClick={() => openServerModal('edit', r)} />
                                                                                        <Popconfirm title="确认删除该服务器资产？" onConfirm={() => deleteServer(r.id)}>
                                                                                            <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                                                                        </Popconfirm>
                                                                                    </Space>
                                                                                )}
                                                                            </div>
                                                                        </div>
                                                                    ))}
                                                                </div>
                                                            )
                                                        ) : (
                                                            <Table
                                                                rowKey="id"
                                                                size="middle"
                                                                loading={serversLoading}
                                                                dataSource={servers}
                                                                columns={serverColumns}
                                                                scroll={{ x: 760 }}
                                                                pagination={{ defaultPageSize: 12, hideOnSinglePage: true }}
                                                                locale={{ emptyText: <Empty description="暂无服务器资产，录入后所有 Agent 可随时检索" /> }}
                                                            />
                                                        )}
                                                    </div>
                                                )
                                            },
                                            {
                                                key: 'memories',
                                                label: tabLabel('共享记忆', '记忆', memories.length),
                                                children: (
                                                    <div>
                                                        <div className="toolbar">
                                                            <div className="toolbar-filters">
                                                                <Segmented
                                                                    size="small"
                                                                    value={memoryQuickFilter}
                                                                    onChange={setMemoryQuickFilter}
                                                                    options={[
                                                                        { value: 'all', label: '全部' },
                                                                        { value: 'needs_review', label: summary && summary.needs_review_memories_count > 0 ? `待复核 (${summary.needs_review_memories_count})` : '待复核' },
                                                                        { value: 'flagged', label: summary && summary.open_flags_count > 0 ? `存疑 (${summary.open_flags_count})` : '存疑' },
                                                                        { value: 'locked', label: '已锁定' },
                                                                        { value: 'agent', label: 'Agent 写入' }
                                                                    ]}
                                                                />
                                                                <Select
                                                                    size="middle"
                                                                    style={{ width: isMobile ? '48%' : 108 }}
                                                                    value={memoryStatusFilter}
                                                                    onChange={setMemoryStatusFilter}
                                                                    options={[
                                                                        { value: 'active', label: '活跃记忆' },
                                                                        { value: 'superseded', label: '已替代' },
                                                                        { value: 'archived', label: '已归档' },
                                                                        { value: 'all', label: '全部状态' }
                                                                    ]}
                                                                />
                                                                <Input
                                                                    allowClear
                                                                    prefix={<UIIcon name="SearchOutlined" />}
                                                                    placeholder="搜索标识、标题、摘要或正文..."
                                                                    style={{ width: isMobile ? '100%' : 210 }}
                                                                    value={memoryQuery}
                                                                    onChange={e => setMemoryQuery(e.target.value)}
                                                                />
                                                                <Select
                                                                    allowClear
                                                                    placeholder="分类"
                                                                    style={{ width: isMobile ? '48%' : 120 }}
                                                                    value={memoryCategory}
                                                                    onChange={setMemoryCategory}
                                                                    options={CATEGORY_OPTIONS.map(c => ({ value: c.value, label: c.label }))}
                                                                />
                                                                <Select
                                                                    allowClear
                                                                    showSearch
                                                                    placeholder="标签"
                                                                    style={{ width: isMobile ? '48%' : 120 }}
                                                                    value={memoryTag}
                                                                    onChange={setMemoryTag}
                                                                    options={allMemoryTags.map(t => ({ value: t, label: t }))}
                                                                />
                                                            </div>
                                                            <Space size={6} wrap>
                                                                {canManage && summary && summary.needs_review_memories_count > 0 && (
                                                                    <Button type="default" icon={<UIIcon name="CheckCircleOutlined" />} onClick={openReviewQueue}>
                                                                        快速复核 ({summary.needs_review_memories_count})
                                                                    </Button>
                                                                )}
                                                                <Button icon={<UIIcon name="RocketOutlined" />} onClick={() => openBootstrapDrawer()}>
                                                                    开工预览
                                                                </Button>
                                                                <Button icon={<UIIcon name="DeploymentUnitOutlined" />} onClick={openGraphDrawer}>
                                                                    知识图谱
                                                                </Button>
                                                                <Button icon={<UIIcon name="BarChartOutlined" />} onClick={() => openInsightsDrawer(30, 'overview')}>
                                                                    知识洞察
                                                                </Button>
                                                                <Button icon={<UIIcon name="SafetyCertificateOutlined" />} onClick={() => openAuditDrawer(60)}>
                                                                    记忆体检
                                                                </Button>
                                                                <Button icon={<UIIcon name="MailOutlined" />} onClick={() => openDigestDrawer(24)}>
                                                                    每日 Diff 日报
                                                                </Button>
                                                                {canManage && (
                                                                    <Button type="primary" icon={<UIIcon name="PlusOutlined" />} onClick={() => openMemoryModal('create')}>
                                                                        新增记忆
                                                                    </Button>
                                                                )}
                                                            </Space>
                                                        </div>
                                                        {canManage && selectedMemoryIds.length > 0 && (
                                                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', padding: '8px 12px', marginBottom: 10, background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                                                <span style={{ fontSize: 13 }}>已选中 <strong>{selectedMemoryIds.length}</strong> 条记忆</span>
                                                                <Space size={6} wrap>
                                                                    <Button size="small" type="primary" ghost loading={batchBusy} onClick={() => runBatchMemories('verify')}>批量核验</Button>
                                                                    <Button size="small" loading={batchBusy} onClick={() => runBatchMemories('lock')}>批量锁定</Button>
                                                                    <Button size="small" loading={batchBusy} onClick={() => runBatchMemories('unlock')}>批量解锁</Button>
                                                                    <Button size="small" loading={batchBusy} onClick={() => setBatchTagModal({ open: true, tag: '' })}>批量加标签</Button>
                                                                    <Popconfirm title={`确认归档所选 ${selectedMemoryIds.length} 条记忆？（归档后默认不参与日常检索，可随时恢复活跃）`} onConfirm={() => runBatchMemories('archive')}>
                                                                        <Button size="small" loading={batchBusy}>批量归档</Button>
                                                                    </Popconfirm>
                                                                    <Button size="small" loading={batchBusy} onClick={() => runBatchMemories('activate')}>恢复活跃</Button>
                                                                    <Button size="small" type="link" onClick={() => setSelectedMemoryIds([])}>取消选中</Button>
                                                                </Space>
                                                            </div>
                                                        )}
                                                        {isMobile ? (
                                                            memoriesLoading ? <div style={{ textAlign: 'center', padding: 24 }}><Spin /></div> :
                                                            memories.length === 0 ? <Empty description="暂无匹配记忆" /> : (
                                                                <div className="m-card-list">
                                                                    {memories.map(r => (
                                                                        <div className="m-card" key={r.id}>
                                                                            <Space size={6} wrap>
                                                                                {r.pinned && <Tag color="gold">置顶</Tag>}
                                                                                {r.locked && <Tag color="red" icon={<UIIcon name="LockOutlined" />}>已锁定</Tag>}
                                                                                {r.open_flags_count > 0 && <Tag color="warning" icon={<UIIcon name="FlagOutlined" />}>存疑 {r.open_flags_count}</Tag>}
                                                                                {r.status === 'archived' && <Tag color="default">已归档</Tag>}
                                {r.status === 'superseded' && <Tag color="volcano">已替代{r.superseded_by ? ` → ${r.superseded_by}` : ''}</Tag>}
                                <Tag color={catMeta(r.category).color}>{catMeta(r.category).label}</Tag>
                                                                                <strong onClick={() => openMemoryDetail(r)}>{r.title}</strong>
                                                                            </Space>
                                                                            <Space size={6} wrap>
                                                                                <span className="code-pill">{r.slug}</span>
                                                                                {renderActorTag(r.updated_by_type, r.updated_by)}
                                                                                <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>被读 {r.read_count || 0} 次</span>
                                                                            </Space>
                                                                            {r.summary && <div style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>{r.summary}</div>}
                                                                            <Space size={[4, 4]} wrap>{(r.tags || []).map(t => <Tag key={t}>{t}</Tag>)}</Space>
                                                                            <div className="m-card-foot">
                                                                                <Space size={6}>
                                                                                    <Button size="small" onClick={() => openMemoryDetail(r)}>阅读</Button>
                                                                                    <Button size="small" icon={<UIIcon name="HistoryOutlined" />} onClick={() => openMemoryRevisions(r)}>历史</Button>
                                                                                </Space>
                                                                                {canManage && (
                                                                                    <Space size={6}>
                                                                                        <Button size="small" danger={r.locked} icon={<UIIcon name={r.locked ? 'LockOutlined' : 'UnlockOutlined'} />} onClick={() => toggleMemoryLock(r)} />
                                                                                        <Button size="small" icon={<UIIcon name="EditOutlined" />} onClick={() => openMemoryModal('edit', r)} />
                                                                                        <Popconfirm title="确认删除该条共享记忆？" onConfirm={() => deleteMemory(r.id)}>
                                                                                            <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                                                                        </Popconfirm>
                                                                                    </Space>
                                                                                )}
                                                                            </div>
                                                                        </div>
                                                                    ))}
                                                                </div>
                                                            )
                                                        ) : (
                                                            <Table
                                                                rowKey="id"
                                                                size="middle"
                                                                loading={memoriesLoading}
                                                                dataSource={memories}
                                                                columns={memoryColumns}
                                                                rowSelection={canManage ? {
                                                                    selectedRowKeys: selectedMemoryIds,
                                                                    onChange: (keys) => setSelectedMemoryIds(keys)
                                                                } : undefined}
                                                                scroll={{ x: 850 }}
                                                                pagination={{ defaultPageSize: 15, hideOnSinglePage: true }}
                                                                locale={{ emptyText: <Empty description="暂无共享记忆，适合沉淀项目档案、开发规范与个人偏好" /> }}
                                                            />
                                                        )}
                                                    </div>
                                                )
                                            },
                                            {
                                                key: 'inbox',
                                                label: tabLabel('待提炼收件箱', '收件', inboxPendingCount),
                                                children: (
                                                    <div>
                                                        <div className="toolbar">
                                                            <div className="toolbar-filters">
                                                                <Segmented
                                                                    size="small"
                                                                    value={inboxStatus}
                                                                    onChange={setInboxStatus}
                                                                    options={[
                                                                        { value: 'pending', label: '待提炼' },
                                                                        { value: 'promoted', label: '已转正' },
                                                                        { value: 'dismissed', label: '已忽略' },
                                                                        { value: 'all', label: '全部' }
                                                                    ]}
                                                                />
                                                                <Input
                                                                    allowClear
                                                                    prefix={<UIIcon name="SearchOutlined" />}
                                                                    placeholder="搜索摘要、项目、来源 Agent 或路径..."
                                                                    style={{ width: isMobile ? '100%' : 260 }}
                                                                    value={inboxQuery}
                                                                    onChange={e => setInboxQuery(e.target.value)}
                                                                />
                                                            </div>
                                                            <Space size={6} wrap>
                                                                <Button
                                                                    type="primary"
                                                                    ghost
                                                                    icon={<UIIcon name="CopyOutlined" />}
                                                                    onClick={() => copyText('请调用 home-vault 的 get_prompt(name="inbox-daily-distill") 批量提炼待处理收件箱线索，过滤空噪声并将有价值结论合并入记忆库。', 'AI 批量提炼口令')}
                                                                >
                                                                    AI 批量提炼口令
                                                                </Button>
                                                                <Button icon={<UIIcon name="LinkOutlined" />} onClick={() => setQuickCaptureGuideOpen(true)}>随手记 / 快捷指令</Button>
                                                                <Button icon={<UIIcon name="ReloadOutlined" />} onClick={loadInbox}>刷新</Button>
                                                                <Button icon={<UIIcon name="SettingOutlined" />} onClick={() => setHookGuideOpen(true)}>Hook 接入</Button>
                                                            </Space>
                                                        </div>
                                                        <div className="distill-panel">
                                                            <div className="distill-hd">
                                                                <div className="distill-title-row">
                                                                    <UIIcon name="ThunderboltOutlined" style={{ color: 'var(--color-primary)' }} />
                                                                    <span>AI 自动蒸馏待审队列</span>
                                                                    <Tag color={(distillConfig && distillConfig.pending_count > 0) ? 'blue' : 'default'}>
                                                                        待审 {(distillConfig && distillConfig.pending_count) || 0}
                                                                    </Tag>
                                                                    {distillConfig && distillConfig.enabled ? (
                                                                        <Tag color="green">
                                                                            {distillConfig.model || 'LLM 已启用'}{distillConfig.auto_daily ? ' · 每日自动' : ''}
                                                                        </Tag>
                                                                    ) : (
                                                                        <Tag>未配置 LLM 端点</Tag>
                                                                    )}
                                                                </div>
                                                                <Space size={6} wrap>
                                                                    <Segmented
                                                                        size="small"
                                                                        value={distillStatus}
                                                                        onChange={(v) => { setDistillStatus(v); loadDistill({ status: v }); }}
                                                                        options={[
                                                                            { value: 'pending', label: '待审' },
                                                                            { value: 'approved', label: '已批准' },
                                                                            { value: 'rejected', label: '已驳回' },
                                                                            { value: 'all', label: '全部' }
                                                                        ]}
                                                                    />
                                                                    {canManage && (
                                                                        <Button
                                                                            size="small"
                                                                            type="primary"
                                                                            loading={distillRunning}
                                                                            disabled={!distillConfig || !distillConfig.enabled}
                                                                            icon={<UIIcon name="ThunderboltOutlined" />}
                                                                            onClick={() => runDistillationNow('inbox')}
                                                                        >
                                                                            蒸馏收件箱
                                                                        </Button>
                                                                    )}
                                                                    {canManage && (
                                                                        <Button
                                                                            size="small"
                                                                            loading={distillRunning}
                                                                            disabled={!distillConfig || !distillConfig.enabled}
                                                                            onClick={() => runDistillationNow('daily_diff')}
                                                                        >
                                                                            蒸馏 24h 变更
                                                                        </Button>
                                                                    )}
                                                                    {canManage && (
                                                                        <Button size="small" icon={<UIIcon name="SettingOutlined" />} onClick={openDistillConfigModal}>
                                                                            蒸馏配置
                                                                        </Button>
                                                                    )}
                                                                    <Button size="small" icon={<UIIcon name="ReloadOutlined" />} onClick={() => loadDistill()} />
                                                                </Space>
                                                            </div>
                                                            {distillConfig && distillConfig.last_status && (
                                                                <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 6 }}>
                                                                    最近运行：{fmtTime(distillConfig.last_run_at)} · {distillConfig.last_status}
                                                                </div>
                                                            )}
                                                            {distillLoading ? (
                                                                <div style={{ textAlign: 'center', padding: 18 }}><Spin size="small" /></div>
                                                            ) : distillProposals.length === 0 ? (
                                                                <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', padding: '6px 2px' }}>
                                                                    {distillConfig && distillConfig.enabled
                                                                        ? '当前筛选下无蒸馏待审卡片。点击「蒸馏收件箱」或「蒸馏 24h 变更」即可由 LLM 自动整理成待审建议，审核后一键转正入库。'
                                                                        : '配置 OpenAI 兼容 LLM 端点后，可一键或每日定时将收件箱与近 24h 变更自动蒸馏成待审卡片。'}
                                                                </div>
                                                            ) : (
                                                                <div className="distill-grid">
                                                                    {distillProposals.map(p => {
                                                                        const opColor = p.operation === 'create' ? 'blue' : (p.operation === 'append' ? 'green' : 'orange');
                                                                        const opLabel = p.operation === 'create' ? '新建记忆' : (p.operation === 'append' ? '追加补充' : '更新覆写');
                                                                        const stColor = p.status === 'approved' ? 'success' : (p.status === 'rejected' ? 'default' : 'processing');
                                                                        const stLabel = p.status === 'approved' ? '已批准入库' : (p.status === 'rejected' ? '已驳回' : '待审');
                                                                        return (
                                                                            <div className="distill-card" key={p.id}>
                                                                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                                                                                    <Space size={4} wrap>
                                                                                        <Tag color={opColor}>{opLabel}</Tag>
                                                                                        <Tag color={catMeta(p.category).color}>{catMeta(p.category).label}</Tag>
                                                                                        <span className="code-pill" style={{ fontSize: 11 }}>{p.target_slug}</span>
                                                                                    </Space>
                                                                                    <Tag color={stColor}>{stLabel}</Tag>
                                                                                </div>
                                                                                <div style={{ fontWeight: 600, fontSize: 13.5, color: 'var(--color-text-primary)' }}>{p.title}</div>
                                                                                {p.summary && (
                                                                                    <div style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>{p.summary}</div>
                                                                                )}
                                                                                {p.rationale && (
                                                                                    <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>理由：{p.rationale}</div>
                                                                                )}
                                                                                <div className="distill-card-preview">{p.content}</div>
                                                                                {((p.tags && p.tags.length > 0) || (p.aliases && p.aliases.length > 0)) && (
                                                                                    <Space size={4} wrap>
                                                                                        {(p.tags || []).map(t => <Tag key={'t-' + t} style={{ fontSize: 11 }}>{t}</Tag>)}
                                                                                        {(p.aliases || []).map(a => <Tag key={'a-' + a} color="cyan" style={{ fontSize: 11 }}>别名:{a}</Tag>)}
                                                                                    </Space>
                                                                                )}
                                                                                <div className="distill-card-foot">
                                                                                    <span style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>
                                                                                        {p.source_type === 'daily_diff' ? '来源：24h变更' : (p.source_type === 'inbox' ? '来源：收件箱' : '来源：综合')} · {fmtTime(p.created_at)}
                                                                                    </span>
                                                                                    {canManage && p.status === 'pending' ? (
                                                                                        <Space size={6}>
                                                                                            <Button
                                                                                                size="small"
                                                                                                type="primary"
                                                                                                loading={distillApprovingId === p.id}
                                                                                                icon={<UIIcon name="CheckOutlined" />}
                                                                                                onClick={() => approveDistillProposal(p)}
                                                                                            >
                                                                                                批准入库
                                                                                            </Button>
                                                                                            <Button size="small" onClick={() => openDistillEditApprove(p)}>微调</Button>
                                                                                            <Popconfirm title="确认驳回该待审卡片？" onConfirm={() => rejectDistillProposal(p)}>
                                                                                                <Button size="small" icon={<UIIcon name="CloseOutlined" />} />
                                                                                            </Popconfirm>
                                                                                        </Space>
                                                                                    ) : (
                                                                                        <span style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>
                                                                                            {p.reviewed_by ? `${p.reviewed_by} · ${fmtTime(p.updated_at)}` : ''}
                                                                                        </span>
                                                                                    )}
                                                                                </div>
                                                                            </div>
                                                                        );
                                                                    })}
                                                                </div>
                                                            )}
                                                        </div>
                                                        <Alert
                                                            type="info"
                                                            showIcon
                                                            style={{ marginBottom: 12 }}
                                                            message="零污染沉淀：Agent 会话结束时由 Stop Hook 投递一句线索，先落这里的候选池；人工确认有价值再「转正」成共享记忆，半成品不会直接灌进知识库。"
                                                        />
                                                        {isMobile ? (
                                                            inboxLoading ? <div style={{ textAlign: 'center', padding: 24 }}><Spin /></div> :
                                                            inboxFiltered.length === 0 ? <Empty description="收件箱为空" /> : (
                                                                <div className="m-card-list">
                                                                    {inboxFiltered.map(r => (
                                                                        <div className="m-card" key={r.id}>
                                                                            <Space size={6} wrap>
                                                                                <Tag color={inboxMeta(r.status).color}>{inboxMeta(r.status).label}</Tag>
                                                                                {r.project && <span className="code-pill">{r.project}</span>}
                                                                                {r.source_agent && <Tag color="purple">{r.source_agent}</Tag>}
                                                                            </Space>
                                                                            <div className="inbox-summary-line" onClick={() => openInboxDetail(r)}>{r.summary || '（无摘要）'}</div>
                                                                            <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>{fmtTime(r.created_at)} · {r.hook_event || '-'}</div>
                                                                            <div className="m-card-foot">
                                                                                <Space size={6}>
                                                                                    {canManage && r.status === 'pending' && (
                                                                                        <Button size="small" type="primary" ghost onClick={() => openPromoteInbox(r)}>转正</Button>
                                                                                    )}
                                                                                    <Button size="small" onClick={() => openInboxDetail(r)}>详情</Button>
                                                                                </Space>
                                                                                {canManage && r.status === 'pending' && (
                                                                                    <Popconfirm title="确认忽略这条线索？" onConfirm={() => dismissInboxItem(r)}>
                                                                                        <Button size="small" icon={<UIIcon name="StopOutlined" />} />
                                                                                    </Popconfirm>
                                                                                )}
                                                                            </div>
                                                                        </div>
                                                                    ))}
                                                                </div>
                                                            )
                                                        ) : (
                                                            <Table
                                                                rowKey="id"
                                                                size="middle"
                                                                loading={inboxLoading}
                                                                dataSource={inboxFiltered}
                                                                columns={inboxColumns}
                                                                scroll={{ x: 860 }}
                                                                pagination={{ defaultPageSize: 15, hideOnSinglePage: true }}
                                                                locale={{ emptyText: <Empty description="收件箱为空：Agent 会话结束时通过 Hook 自动投递线索，这里保持干净就说明没有待提炼内容" /> }}
                                                            />
                                                        )}
                                                    </div>
                                                )
                                            },
                                            {
                                                key: 'handoffs',
                                                label: tabLabel('任务接力', '接力', handoffs.length),
                                                children: (
                                                    <div>
                                                        <div className="toolbar">
                                                            <div className="toolbar-filters">
                                                                <Segmented
                                                                    size="small"
                                                                    value={handoffStatus}
                                                                    onChange={setHandoffStatus}
                                                                    options={[
                                                                        { value: 'active', label: '活跃' },
                                                                        { value: 'all', label: '全部' },
                                                                        { value: 'in_progress', label: '进行中' },
                                                                        { value: 'blocked', label: '阻塞' },
                                                                        { value: 'ready_for_review', label: '待验收' },
                                                                        { value: 'done', label: '已完成' }
                                                                    ]}
                                                                />
                                                                <Input
                                                                    allowClear
                                                                    prefix={<UIIcon name="SearchOutlined" />}
                                                                    placeholder="搜索项目名、标题、分支或摘要..."
                                                                    style={{ width: isMobile ? '100%' : 240 }}
                                                                    value={handoffQuery}
                                                                    onChange={e => setHandoffQuery(e.target.value)}
                                                                />
                                                            </div>
                                                            {canManage && (
                                                                <Button type="primary" icon={<UIIcon name="PlusOutlined" />} onClick={() => openHandoffModal('create')}>
                                                                    新建接力棒
                                                                </Button>
                                                            )}
                                                        </div>
                                                        <Alert
                                                            type="info"
                                                            showIcon
                                                            style={{ marginBottom: 10 }}
                                                            message="跨 Agent 无缝接力：一个 Agent 做到一半调用 save_handoff 保存当前进度后，点「接力口令」复制一句话发给另一个 Agent（Antigravity / Codex / WorkBuddy / ZCode / Trae），对方即刻接手继续干。"
                                                        />
                                                        {agentActivityBar.length > 0 && (
                                                            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 12, padding: '8px 10px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                                                <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)', fontWeight: 500 }}>近 30 天活跃 Agent：</span>
                                                                {agentActivityBar.slice(0, 6).map(a => (
                                                                    <Tag
                                                                        key={a.agent_name}
                                                                        color="purple"
                                                                        style={{ cursor: a.last_project ? 'pointer' : 'default', marginRight: 0 }}
                                                                        onClick={() => { if (a.last_project) openBootstrapDrawer(a.last_project, 'backend_go'); }}
                                                                    >
                                                                        {a.agent_name}
                                                                        {a.last_project ? ` · ${a.last_project}` : ''}
                                                                        {` · ${fmtShortTime(a.last_at)} (${a.calls_count}次)`}
                                                                    </Tag>
                                                                ))}
                                                                <Button size="small" type="link" style={{ padding: 0, height: 'auto', marginLeft: 'auto' }} onClick={() => openInsightsDrawer(30)}>
                                                                    查看洞察
                                                                </Button>
                                                            </div>
                                                        )}
                                                        {isMobile ? (
                                                            handoffsLoading ? <div style={{ textAlign: 'center', padding: 24 }}><Spin /></div> :
                                                            handoffs.length === 0 ? <Empty description="暂无匹配的任务接力棒" /> : (
                                                                <div className="m-card-list">
                                                                    {handoffs.map(r => (
                                                                        <div className="m-card" key={r.id}>
                                                                            <Space size={6} wrap>
                                                                                <span className="code-pill">{r.project}</span>
                                                                                <Tag color={handoffMeta(r.status).color}>{handoffMeta(r.status).label}</Tag>
                                                                                {r.source_agent && <Tag color="purple">{r.source_agent}</Tag>}
                                                                            </Space>
                                                                            <strong onClick={() => setHandoffDetail(r)}>{r.title}</strong>
                                                                            {r.branch && <div className="mono">分支：{r.branch}</div>}
                                                                            {r.summary && <div style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>{r.summary}</div>}
                                                                            <Space size={[4, 4]} wrap>
                                                                                <Tag color="green">完成 {(r.done || []).length}</Tag>
                                                                                <Tag color="blue">下一步 {(r.next_steps || []).length}</Tag>
                                                                                {(r.blockers || []).length > 0 && <Tag color="red">阻塞 {r.blockers.length}</Tag>}
                                                                            </Space>
                                                                            <div className="m-card-foot">
                                                                                <Space size={6}>
                                                                                    <Button size="small" type="primary" ghost icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(buildHandoffPrompt(r.project), '接力口令')}>接力口令</Button>
                                                                                    <Button size="small" onClick={() => setHandoffDetail(r)}>详情</Button>
                                                                                </Space>
                                                                                {canManage && (
                                                                                    <Space size={6}>
                                                                                        <Button size="small" icon={<UIIcon name="EditOutlined" />} onClick={() => openHandoffModal('edit', r)} />
                                                                                        <Popconfirm title="确认删除该接力棒？" onConfirm={() => deleteHandoff(r.id)}>
                                                                                            <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                                                                        </Popconfirm>
                                                                                    </Space>
                                                                                )}
                                                                            </div>
                                                                        </div>
                                                                    ))}
                                                                </div>
                                                            )
                                                        ) : (
                                                            <Table
                                                                rowKey="id"
                                                                size="middle"
                                                                loading={handoffsLoading}
                                                                dataSource={handoffs}
                                                                columns={handoffColumns}
                                                                scroll={{ x: 860 }}
                                                                pagination={{ defaultPageSize: 12, hideOnSinglePage: true }}
                                                                locale={{ emptyText: <Empty description="暂无活跃任务接力棒，可由 Agent 调用 save_handoff 自动生成或在此手动新建" /> }}
                                                            />
                                                        )}
                                                    </div>
                                                )
                                            },
                                            {
                                                key: 'prompts',
                                                label: tabLabel('Prompt 模板', 'Prompt', prompts.length),
                                                children: (
                                                    <div>
                                                        <div className="toolbar">
                                                            <div className="toolbar-filters">
                                                                <Input
                                                                    allowClear
                                                                    prefix={<UIIcon name="SearchOutlined" />}
                                                                    placeholder="搜索模板名、标题、描述或内容..."
                                                                    style={{ width: isMobile ? '100%' : 260 }}
                                                                    value={promptQuery}
                                                                    onChange={e => setPromptQuery(e.target.value)}
                                                                />
                                                                <Select
                                                                    allowClear
                                                                    placeholder="按分类筛选"
                                                                    style={{ width: isMobile ? '100%' : 150 }}
                                                                    value={promptCategory}
                                                                    onChange={setPromptCategory}
                                                                    options={PROMPT_CATEGORY_OPTIONS.map(c => ({ value: c.value, label: c.label }))}
                                                                />
                                                            </div>
                                                            {canManage && (
                                                                <Button type="primary" icon={<UIIcon name="PlusOutlined" />} onClick={() => openPromptModal('create')}>
                                                                    新建 Prompt 模板
                                                                </Button>
                                                            )}
                                                        </div>
                                                        <Alert
                                                            type="info"
                                                            showIcon
                                                            style={{ marginBottom: 12 }}
                                                            message="跨 Agent 统一 Prompt 中心：启用的模板同时通过 MCP 原生 prompts/list & prompts/get 与 list_prompts / get_prompt 工具下发，改一处所有客户端同步生效。"
                                                        />
                                                        {isMobile ? (
                                                            promptsLoading ? <div style={{ textAlign: 'center', padding: 24 }}><Spin /></div> :
                                                            prompts.length === 0 ? <Empty description="暂无匹配的 Prompt 模板" /> : (
                                                                <div className="m-card-list">
                                                                    {prompts.map(r => (
                                                                        <div className="m-card" key={r.id}>
                                                                            <Space size={6} wrap>
                                                                                <span className="code-pill">{r.name}</span>
                                                                                <Tag color={promptCatMeta(r.category).color}>{promptCatMeta(r.category).label}</Tag>
                                                                            </Space>
                                                                            <strong onClick={() => { setPromptPreviewArgs({}); setPromptDetail(r); }}>{r.title}</strong>
                                                                            {r.description && <div style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>{r.description}</div>}
                                                                            <Space size={[4, 4]} wrap>
                                                                                {(r.arguments || []).map(a => <Tag key={a.name} color={a.required ? 'blue' : 'default'}>{`{{${a.name}}}`}</Tag>)}
                                                                            </Space>
                                                                            <div className="m-card-foot">
                                                                                <Space size={8}>
                                                                                    <span style={{ fontSize: 12 }}>启用</span>
                                                                                    <Switch size="small" checked={!!r.enabled} disabled={!canManage} onChange={c => togglePromptEnabled(r, c)} />
                                                                                </Space>
                                                                                <Space size={6}>
                                                                                    <Button size="small" onClick={() => { setPromptPreviewArgs({}); setPromptDetail(r); }}>试跑</Button>
                                                                                    {canManage && <Button size="small" icon={<UIIcon name="EditOutlined" />} onClick={() => openPromptModal('edit', r)} />}
                                                                                    {canManage && (
                                                                                        <Popconfirm title="确认删除该 Prompt 模板？" onConfirm={() => deletePrompt(r.id)}>
                                                                                            <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                                                                        </Popconfirm>
                                                                                    )}
                                                                                </Space>
                                                                            </div>
                                                                        </div>
                                                                    ))}
                                                                </div>
                                                            )
                                                        ) : (
                                                            <Table
                                                                rowKey="id"
                                                                size="middle"
                                                                loading={promptsLoading}
                                                                dataSource={prompts}
                                                                columns={promptColumns}
                                                                scroll={{ x: 820 }}
                                                                pagination={{ defaultPageSize: 12, hideOnSinglePage: true }}
                                                                locale={{ emptyText: <Empty description="暂无 Prompt 模板，适合沉淀安全审查、视觉走查、并发排查与发版日志模板" /> }}
                                                            />
                                                        )}
                                                    </div>
                                                )
                                            },
                                            {
                                                key: 'secrets',
                                                label: tabLabel('加密密钥', '密钥', secrets.length),
                                                children: (
                                                    <div>
                                                        <div className="toolbar">
                                                            <div className="toolbar-filters">
                                                                <Segmented
                                                                    size="small"
                                                                    value={secretQuickFilter}
                                                                    onChange={setSecretQuickFilter}
                                                                    options={[
                                                                        { value: 'all', label: '全部' },
                                                                        { value: 'readable', label: 'Agent 已开放' },
                                                                        { value: 'web_only', label: '仅 Web' },
                                                                        { value: 'expiring', label: '将过期' }
                                                                    ]}
                                                                />
                                                                <Input
                                                                    allowClear
                                                                    prefix={<UIIcon name="SearchOutlined" />}
                                                                    placeholder="搜索密钥名、标题、用途..."
                                                                    style={{ width: isMobile ? '100%' : 220 }}
                                                                    value={secretQuery}
                                                                    onChange={e => setSecretQuery(e.target.value)}
                                                                />
                                                                <Select
                                                                    allowClear
                                                                    placeholder="环境"
                                                                    style={{ width: isMobile ? '48%' : 120 }}
                                                                    value={secretEnv}
                                                                    onChange={setSecretEnv}
                                                                    options={ENV_OPTIONS.map(e => ({ value: e.value, label: e.label }))}
                                                                />
                                                                <Select
                                                                    allowClear
                                                                    showSearch
                                                                    placeholder="标签"
                                                                    style={{ width: isMobile ? '48%' : 120 }}
                                                                    value={secretTag}
                                                                    onChange={setSecretTag}
                                                                    options={allSecretTags.map(t => ({ value: t, label: t }))}
                                                                />
                                                            </div>
                                                            {canManage && (
                                                                <Button type="primary" icon={<UIIcon name="PlusOutlined" />} onClick={() => openSecretModal('create')}>
                                                                    新增密钥
                                                                </Button>
                                                            )}
                                                        </div>
                                                        <Alert
                                                            type="info"
                                                            showIcon
                                                            style={{ marginBottom: 12 }}
                                                            message="默认仅 Web 可见：新建密钥的「Agent 可读」开关默认关闭。打开后仍需命中 Token 的 secret:read 权限及环境/标签白名单，Agent 才能按名获取明文。"
                                                        />
                                                        {isMobile ? (
                                                            secretsLoading ? <div style={{ textAlign: 'center', padding: 24 }}><Spin /></div> :
                                                            displayedSecrets.length === 0 ? <Empty description="暂无匹配密钥" /> : (
                                                                <div className="m-card-list">
                                                                    {displayedSecrets.map(r => (
                                                                        <div className="m-card" key={r.id}>
                                                                            <Space size={6} wrap>
                                                                                <span className="code-pill">{r.name}</span>
                                                                                <Tag color={envMeta(r.env).color}>{r.env}</Tag>
                                                                                <Tag>{secTypeLabel(r.secret_type)}</Tag>
                                                                            </Space>
                                                                            <div><strong>{r.title}</strong> · <span className="mono">{r.masked_preview}</span></div>
                                                                            {r.description && <div style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>{r.description}</div>}
                                                                            <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>
                                                                                取用 {r.access_count || 0} 次 · {r.last_accessed_at ? fmtTime(r.last_accessed_at) : '从未取用'}{r.last_accessed_by ? ` · ${r.last_accessed_by}` : ''}
                                                                                {r.suspect_unused && <Tag color="orange" style={{ marginLeft: 6, marginRight: 0 }}>疑似废弃</Tag>}
                                                                            </div>
                                                                            <div className="m-card-foot">
                                                                                <Space size={8}>
                                                                                    <span style={{ fontSize: 12 }}>Agent可读</span>
                                                                                    <Switch size="small" checked={!!r.agent_readable} disabled={!canManage} onChange={(c) => toggleSecretAgent(r, c)} />
                                                                                </Space>
                                                                                {canManage && (
                                                                                    <Space size={6}>
                                                                                        <Button size="small" icon={<UIIcon name="EyeOutlined" />} onClick={() => revealSecret(r)}>明文</Button>
                                                                                        <Button size="small" icon={<UIIcon name="EditOutlined" />} onClick={() => openSecretModal('edit', r)} />
                                                                                        <Popconfirm title="确认永久删除该密钥？" onConfirm={() => deleteSecret(r.id)}>
                                                                                            <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                                                                        </Popconfirm>
                                                                                    </Space>
                                                                                )}
                                                                            </div>
                                                                        </div>
                                                                    ))}
                                                                </div>
                                                            )
                                                        ) : (
                                                            <Table
                                                                rowKey="id"
                                                                size="middle"
                                                                loading={secretsLoading}
                                                                dataSource={displayedSecrets}
                                                                columns={secretColumns}
                                                                scroll={{ x: 880 }}
                                                                pagination={{ defaultPageSize: 12, hideOnSinglePage: true }}
                                                                locale={{ emptyText: <Empty description="暂无匹配加密密钥" /> }}
                                                            />
                                                        )}
                                                    </div>
                                                )
                                            },
                                            {
                                                key: 'tokens',
                                                label: tabLabel('Agent 令牌与审计', '令牌', tokens.length),
                                                children: (
                                                    <div>
                                                        <div className="toolbar">
                                                            <div className="toolbar-filters">
                                                                <strong>已签发的 Agent 令牌</strong>
                                                                <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>点击「权限预览」可实时核验该 Agent 实际可见的工具与密钥范围</span>
                                                            </div>
                                                            {canManage && (
                                                                <Button type="primary" icon={<UIIcon name="PlusOutlined" />} onClick={() => openTokenModal('create')}>
                                                                    签发令牌
                                                                </Button>
                                                            )}
                                                        </div>
                                                        {isMobile ? (
                                                            tokensLoading ? <div style={{ textAlign: 'center', padding: 24 }}><Spin /></div> :
                                                            tokens.length === 0 ? <Empty description="尚未签发 Agent 令牌" /> : (
                                                                <div className="m-card-list">
                                                                    {tokens.map(r => (
                                                                        <div className="m-card" key={r.id}>
                                                                            <Space size={6} wrap>
                                                                                <strong>{r.name}</strong>
                                                                                <span className="code-pill">{r.token_prefix}***</span>
                                                                                {r.revoked_at ? <Badge status="error" text="已吊销" /> : r.expired ? <Badge status="warning" text="已过期" /> : !r.enabled ? <Badge status="default" text="已停用" /> : <Badge status="success" text="生效" />}
                                                                            </Space>
                                                                            <Space size={[4, 4]} wrap>
                                                                                {(r.scopes || []).map(sc => <Tag color="blue" key={sc}>{sc}</Tag>)}
                                                                                {(r.allowed_envs || []).map(e => <Tag color={e === 'prod' || e === '*' ? 'red' : 'green'} key={e}>{e}</Tag>)}
                                                                            </Space>
                                                                            <div className="m-card-foot">
                                                                                <Button size="small" icon={<UIIcon name="SafetyCertificateOutlined" />} onClick={() => openTokenPreview(r)}>权限预览</Button>
                                                                                {canManage && (
                                                                                    <Space size={6}>
                                                                                        {!r.revoked_at && <Button size="small" onClick={() => openTokenModal('edit', r)}>编辑</Button>}
                                                                                        {!r.revoked_at && (
                                                                                            <Popconfirm title="确认吊销该令牌？" onConfirm={() => revokeToken(r.id)}>
                                                                                                <Button size="small" danger>吊销</Button>
                                                                                            </Popconfirm>
                                                                                        )}
                                                                                    </Space>
                                                                                )}
                                                                            </div>
                                                                        </div>
                                                                    ))}
                                                                </div>
                                                            )
                                                        ) : (
                                                            <Table
                                                                rowKey="id"
                                                                size="small"
                                                                loading={tokensLoading}
                                                                dataSource={tokens}
                                                                columns={tokenColumns}
                                                                scroll={{ x: 920 }}
                                                                pagination={{ defaultPageSize: 8, hideOnSinglePage: true }}
                                                                locale={{ emptyText: <Empty description="尚未签发 Agent 令牌" /> }}
                                                            />
                                                        )}

                                                        <Divider orientation="left" style={{ marginTop: 24 }}>访问审计流水（最近 100 条）</Divider>
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 8 }}>
                                                            点击任意一行查看完整详情（含来源 IP 与备注）
                                                        </div>
                                                        <div className="toolbar">
                                                            <div className="toolbar-filters">
                                                                <Input
                                                                    allowClear
                                                                    prefix={<UIIcon name="SearchOutlined" />}
                                                                    placeholder="按调用方、操作、目标或来源 IP 搜索..."
                                                                    style={{ width: isMobile ? '100%' : 280 }}
                                                                    value={auditQuery}
                                                                    onChange={e => setAuditQuery(e.target.value)}
                                                                />
                                                                <Select
                                                                    allowClear
                                                                    placeholder="按结果筛选"
                                                                    style={{ width: 130 }}
                                                                    value={auditDecision}
                                                                    onChange={setAuditDecision}
                                                                    options={[
                                                                        { value: 'allow', label: '仅看放行' },
                                                                        { value: 'deny', label: '仅看拒绝/拦截' }
                                                                    ]}
                                                                />
                                                            </div>
                                                            <Space size={6}>
                                                                <Tooltip title={auditLive ? '已建立 /ws/vault-events 全量实时通道，新的 MCP 调用与知识库变更会实时同步' : '实时通道未连接，可点「刷新流水」手动拉取'}>
                                                                    <Tag color={auditLive ? 'green' : undefined} style={{ marginInlineEnd: 0 }}>
                                                                        {auditLive ? '实时' : '未连接'}
                                                                    </Tag>
                                                                </Tooltip>
                                                                <Button size="small" icon={<UIIcon name="ReloadOutlined" />} onClick={loadTokensAndAudit}>刷新流水</Button>
                                                            </Space>
                                                        </div>
                                                        <Table
                                                            rowKey="id"
                                                            size="small"
                                                            loading={auditLoading}
                                                            dataSource={auditLogs}
                                                            columns={auditColumns}
                                                            scroll={{ x: 760 }}
                                                            onRow={(r) => ({ onClick: () => setAuditDetail(r), style: { cursor: 'pointer' } })}
                                                            pagination={{
                                                                defaultPageSize: 15,
                                                                showSizeChanger: true,
                                                                pageSizeOptions: [15, 20, 50, 100],
                                                                showTotal: t => `共 ${t} 条`
                                                            }}
                                                            locale={{ emptyText: <Empty description="暂无审计记录" /> }}
                                                        />

                                                        <Drawer
                                                            title="审计记录详情"
                                                            open={!!auditDetail}
                                                            onClose={() => setAuditDetail(null)}
                                                            width={isMobile ? '95vw' : 520}
                                                            destroyOnClose
                                                        >
                                                            {auditDetail && (
                                                                <Descriptions bordered size="small" column={1}>
                                                                    <Descriptions.Item label="时间">{fmtTime(auditDetail.created_at)}</Descriptions.Item>
                                                                    <Descriptions.Item label="调用方">{renderActorTag(auditDetail.actor_type, auditDetail.actor_name)}</Descriptions.Item>
                                                                    <Descriptions.Item label="操作"><span className="code-pill" title={auditDetail.action}>{auditDetail.action}</span></Descriptions.Item>
                                                                    <Descriptions.Item label="目标"><span className="mono">{auditDetail.target_type}:{auditDetail.target_name}</span></Descriptions.Item>
                                                                    <Descriptions.Item label="结果">
                                                                        <Space size={6}>
                                                                            {auditDetail.decision === 'deny' ? <Tag color="error">拒绝</Tag> : <Tag color="success">放行</Tag>}
                                                                        </Space>
                                                                    </Descriptions.Item>
                                                                    <Descriptions.Item label="来源 IP">
                                                                        <Space size={6}>
                                                                            <span className="mono">{auditDetail.client_ip || '-'}</span>
                                                                            {auditDetail.client_ip && (
                                                                                <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(auditDetail.client_ip, '来源 IP')}>复制</Button>
                                                                            )}
                                                                        </Space>
                                                                    </Descriptions.Item>
                                                                    <Descriptions.Item label="备注">{auditDetail.reason || '-'}</Descriptions.Item>
                                                                </Descriptions>
                                                            )}
                                                        </Drawer>

                                                        <Divider orientation="left" style={{ marginTop: 24 }}>Agent 知识库备份（整库快照）</Divider>
                                                        <div className="toolbar">
                                                            <div className="toolbar-filters" style={{ flexWrap: 'wrap', gap: 8 }}>
                                                                <Tag color={backupInfo.config && backupInfo.config.enabled ? 'green' : undefined}>
                                                                    {backupInfo.config && backupInfo.config.enabled ? `每天 ${String(backupInfo.config.hour).padStart(2, '0')}:00 自动备份` : '自动备份已关闭'}
                                                                </Tag>
                                                                <Tag color={backupInfo.config && backupInfo.config.remote_ready ? 'blue' : 'default'}>
                                                                    {backupInfo.config && backupInfo.config.remote_ready ? '云盘已配置' : '云盘未配置'}
                                                                </Tag>
                                                                <Tag color={backupInfo.encrypted ? 'purple' : 'default'}>{backupInfo.encrypted ? 'AES-256-GCM 加密' : '未加密'}</Tag>
                                                                <span style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>
                                                                    {backupInfo.config && backupInfo.config.last_at ? `上次：${fmtTime(backupInfo.config.last_at)} · ${backupInfo.config.last_status || '-'}` : '尚未执行过备份'}
                                                                </span>
                                                            </div>
                                                            <Space size={6}>
                                                                <Button size="small" icon={<UIIcon name="SettingOutlined" />} onClick={openBackupSettings}>备份设置</Button>
                                                                <Button size="small" type="primary" icon={<UIIcon name="CloudUploadOutlined" />} loading={backupRunning} onClick={runBackupNow} disabled={!canManage}>立即备份</Button>
                                                            </Space>
                                                        </div>
                                                        <Table
                                                            rowKey="name"
                                                            size="small"
                                                            loading={backupInfo.loading}
                                                            dataSource={backupInfo.files}
                                                            columns={backupColumns}
                                                            scroll={{ x: 560 }}
                                                            pagination={{ defaultPageSize: 5, hideOnSinglePage: true }}
                                                            locale={{ emptyText: <Empty description="还没有备份文件" /> }}
                                                        />
                                                    </div>
                                                )
                                            }
                                        ]}
                                    />
                                </div>
                                    </React.Fragment>
                                )}
                            </React.Fragment>
                        )}
                    </div>

                    {/* 主驾驶舱实时事件详情弹窗 */}
                    <Modal
                        title="实时数据流事件详情"
                        open={!!cockpitEventModal}
                        onCancel={() => setCockpitEventModal(null)}
                        footer={[<Button key="close" onClick={() => setCockpitEventModal(null)}>关闭</Button>]}
                        width={isMobile ? '95vw' : 520}
                    >
                        {cockpitEventModal && (
                            <Descriptions bordered size="small" column={1}>
                                <Descriptions.Item label="时间">{fmtTime(cockpitEventModal.created_at)}</Descriptions.Item>
                                <Descriptions.Item label="调用方">{renderActorTag(cockpitEventModal.actor_type, cockpitEventModal.actor_name)}</Descriptions.Item>
                                <Descriptions.Item label="动作"><span className="code-pill">{cockpitEventModal.action}</span></Descriptions.Item>
                                <Descriptions.Item label="目标"><span className="mono">{cockpitEventModal.target_type}:{cockpitEventModal.target_name}</span></Descriptions.Item>
                                <Descriptions.Item label="结果">
                                    {cockpitEventModal.decision === 'deny' ? <Tag color="error">拒绝</Tag> : <Tag color="success">放行</Tag>}
                                </Descriptions.Item>
                                <Descriptions.Item label="来源 IP"><span className="mono">{cockpitEventModal.client_ip || '-'}</span></Descriptions.Item>
                                <Descriptions.Item label="备注">{cockpitEventModal.reason || '-'}</Descriptions.Item>
                            </Descriptions>
                        )}
                    </Modal>

                    {/* Ctrl+K 全局跨库检索弹窗 */}
                    <Modal
                        title="全局跨库检索（服务器 / 共享记忆 / 任务接力 / Prompt 模板 / 脱敏密钥）"
                        open={globalSearchOpen}
                        onCancel={() => setGlobalSearchOpen(false)}
                        footer={null}
                        width={isMobile ? '95vw' : 680}
                        destroyOnClose
                    >
                        <Input
                            autoFocus
                            allowClear
                            size="large"
                            prefix={<UIIcon name="SearchOutlined" />}
                            placeholder="输入关键词即时检索，例如：Go、规范、安全审查、部署、东京..."
                            value={globalQuery}
                            onChange={e => setGlobalQuery(e.target.value)}
                            style={{ marginBottom: 14 }}
                        />
                        {globalLoading ? (
                            <div style={{ textAlign: 'center', padding: 28 }}><Spin /></div>
                        ) : globalHits.length === 0 ? (
                            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="未找到匹配条目" />
                        ) : (
                            <div style={{ maxHeight: '55vh', overflowY: 'auto' }}>
                                {globalHits.map(hit => (
                                    <div className="search-hit" key={`${hit.type}_${hit.id}`} onClick={() => openGlobalHit(hit)}>
                                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                                            <Space size={6} wrap>
                                                <Tag color={hit.type === 'server' ? 'blue' : hit.type === 'memory' ? 'geekblue' : hit.type === 'handoff' ? 'cyan' : hit.type === 'prompt' ? 'purple' : 'orange'}>
                                                    {hit.type === 'server' ? '服务器' : hit.type === 'memory' ? '记忆' : hit.type === 'handoff' ? '接力' : hit.type === 'prompt' ? 'Prompt' : '密钥'}
                                                </Tag>
                                                <span className="code-pill">{hit.key}</span>
                                                <strong>{hit.title}</strong>
                                                {hit.type === 'handoff' && hit.category && (
                                                    <Tag color={handoffMeta(hit.category).color}>{handoffMeta(hit.category).label}</Tag>
                                                )}
                                                {hit.type === 'prompt' && hit.category && (
                                                    <Tag color={promptCatMeta(hit.category).color}>{promptCatMeta(hit.category).label}</Tag>
                                                )}
                                                {hit.env && <Tag color={envMeta(hit.env).color}>{hit.env}</Tag>}
                                                {hit.section && <Tag color="geekblue">§ {hit.section}</Tag>}
                                                {hit.type === 'secret' && (
                                                    <Tag color={hit.agent_readable ? 'success' : 'default'}>{hit.agent_readable ? 'Agent可读' : '仅Web'}</Tag>
                                                )}
                                            </Space>
                                            {hit.masked_preview && <span className="mono">{hit.masked_preview}</span>}
                                        </div>
                                        {hit.snippet ? (
                                            <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginTop: 4 }}>{renderSnippetHighlight(hit.snippet)}</div>
                                        ) : hit.summary && (
                                            <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginTop: 4 }}>{hit.summary}</div>
                                        )}
                                    </div>
                                ))}
                            </div>
                        )}
                    </Modal>

                    {/* 服务器详情抽屉 */}
                    <Drawer
                        title={serverDetail ? `${serverDetail.name} (${serverDetail.alias})` : '服务器详情'}
                        open={!!serverDetail}
                        onClose={() => setServerDetail(null)}
                        width={isMobile ? '95vw' : 640}
                        extra={serverDetail && (
                            <Space>
                                <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(buildSSHCommand(serverDetail), 'SSH 命令')}>复制 SSH</Button>
                                {canManage && <Button size="small" onClick={() => { const r = serverDetail; setServerDetail(null); openServerModal('edit', r); }}>编辑</Button>}
                            </Space>
                        )}
                    >
                        {serverDetail && (
                            <div>
                                <Descriptions column={1} bordered size="small">
                                    <Descriptions.Item label="别名">{serverDetail.alias}</Descriptions.Item>
                                    <Descriptions.Item label="地址与端口"><span className="mono">{serverDetail.ssh_user}@{serverDetail.host}:{serverDetail.port}</span></Descriptions.Item>
                                    {serverDetail.proxy_jump && <Descriptions.Item label="跳板机">{serverDetail.proxy_jump}</Descriptions.Item>}
                                    <Descriptions.Item label="认证方式">{serverDetail.auth_method}</Descriptions.Item>
                                    <Descriptions.Item label="区域">{serverDetail.region || '-'}</Descriptions.Item>
                                    <Descriptions.Item label="角色标签">
                                        <Space size={[4, 4]} wrap>{(serverDetail.role_tags || []).map(t => <Tag key={t}>{t}</Tag>)}</Space>
                                    </Descriptions.Item>
                                </Descriptions>

                                <Divider orientation="left">运行服务清单</Divider>
                                {(serverDetail.services || []).length === 0 ? (
                                    <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无登记的服务" />
                                ) : (
                                    <Table
                                        rowKey={(r, i) => r.name + '_' + i}
                                        size="small"
                                        pagination={false}
                                        dataSource={serverDetail.services}
                                        columns={[
                                            { title: '服务名', dataIndex: 'name' },
                                            { title: '端口', dataIndex: 'port', width: 95 },
                                            { title: '目录 / 地址', key: 'loc', render: (_, s) => <div className="mono">{s.dir}{s.url ? <div>{s.url}</div> : null}</div> },
                                            { title: '说明', dataIndex: 'note' }
                                        ]}
                                    />
                                )}

                                {serverDetail.notes && (
                                    <React.Fragment>
                                        <Divider orientation="left">运维备注</Divider>
                                        <SafeMarkdownView content={serverDetail.notes} />
                                    </React.Fragment>
                                )}
                            </div>
                        )}
                    </Drawer>

                    {/* 服务器新增/编辑弹窗 */}
                    <Modal
                        title={serverModal?.mode === 'edit' ? '编辑服务器资产' : '新增服务器资产'}
                        open={!!serverModal}
                        onCancel={() => setServerModal(null)}
                        onOk={saveServer}
                        confirmLoading={saving}
                        width={isMobile ? '95vw' : 720}
                        destroyOnClose
                    >
                        <Form form={serverForm} layout="vertical">
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
                                <Form.Item name="alias" label="唯一别名（如 jump-box / home）" rules={[{ required: true, message: '请输入别名' }]}>
                                    <Input placeholder="home-server" />
                                </Form.Item>
                                <Form.Item name="name" label="展示名称" rules={[{ required: true, message: '请输入名称' }]}>
                                    <Input placeholder="家庭主服务器" />
                                </Form.Item>
                            </div>
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '2fr 1fr 1fr', gap: 12 }}>
                                <Form.Item name="host" label="主机 IP / 域名" rules={[{ required: true, message: '请输入主机地址' }]}>
                                    <Input placeholder="example.com 或 10.0.0.10" />
                                </Form.Item>
                                <Form.Item name="port" label="SSH 端口">
                                    <InputNumber min={1} max={65535} style={{ width: '100%' }} />
                                </Form.Item>
                                <Form.Item name="ssh_user" label="SSH 用户">
                                    <Input placeholder="root" />
                                </Form.Item>
                            </div>
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr 1fr', gap: 12 }}>
                                <Form.Item name="proxy_jump" label="跳板机（可选）">
                                    <Input placeholder="如 jump-box" />
                                </Form.Item>
                                <Form.Item name="auth_method" label="认证方式">
                                    <Select options={[
                                        { value: 'key', label: 'SSH 密钥免密' },
                                        { value: 'password', label: '密码（密码另存密钥库）' },
                                        { value: 'ref', label: '跳板/证书引用' },
                                        { value: 'other', label: '其他' }
                                    ]} />
                                </Form.Item>
                                <Form.Item name="region" label="区域 / 位置">
                                    <Input placeholder="家里 / 新加坡 / 东京" />
                                </Form.Item>
                            </div>
                            <Form.Item name="role_tags" label="角色标签（输入后回车）">
                                <Select mode="tags" placeholder="如 home, docker, jump, prod" />
                            </Form.Item>

                            <div style={{ marginBottom: 12 }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                                    <span>运行服务清单（可选）</span>
                                    <Button size="small" icon={<UIIcon name="PlusOutlined" />} onClick={() => setServerServices([...serverServices, { name: '', port: '', dir: '', note: '' }])}>添加服务</Button>
                                </div>
                                {serverServices.map((svc, idx) => (
                                    <div className="svc-row" key={idx}>
                                        <Input size="small" placeholder="服务名" value={svc.name} onChange={e => { const next = [...serverServices]; next[idx].name = e.target.value; setServerServices(next); }} />
                                        <Input size="small" placeholder="端口" value={svc.port} onChange={e => { const next = [...serverServices]; next[idx].port = e.target.value; setServerServices(next); }} />
                                        <Input size="small" placeholder="目录或地址" value={svc.dir} onChange={e => { const next = [...serverServices]; next[idx].dir = e.target.value; setServerServices(next); }} />
                                        <Input size="small" placeholder="备注" value={svc.note} onChange={e => { const next = [...serverServices]; next[idx].note = e.target.value; setServerServices(next); }} />
                                        <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} onClick={() => setServerServices(serverServices.filter((_, i) => i !== idx))} />
                                    </div>
                                ))}
                            </div>

                            <Form.Item name="notes" label="运维备注（支持 Markdown）">
                                <Input.TextArea rows={4} placeholder="记录 IPv6/内网直连说明、证书位置、常见排障命令等（勿直接写明文密码）" />
                            </Form.Item>
                        </Form>
                    </Modal>

                    {/* 记忆详情抽屉（支持渲染视图 / 原文视图切换、锁定保护、修改来源与存疑吹哨核实） */}
                    <Drawer
                        title={memoryDetail ? memoryDetail.title : '记忆详情'}
                        open={!!memoryDetail}
                        onClose={() => setMemoryDetail(null)}
                        width={isMobile ? '95vw' : 780}
                    >
                        {memoryDetail && (
                            <div>
                                {/* 操作按钮统一放正文顶部工具栏行：挤在 header extra 会与长标题互相压缩 */}
                                <div className="drawer-actions-m">{memoryDrawerActions}</div>
                                <Space size={6} wrap style={{ marginBottom: 12 }}>
                                    <span className="code-pill">{memoryDetail.slug}</span>
                                    <Tag color={catMeta(memoryDetail.category).color}>{catMeta(memoryDetail.category).label}</Tag>
                                    {memoryDetail.status === 'archived' && <Tag color="default">已归档</Tag>}
                                    {memoryDetail.status === 'superseded' && (
                                        <Tag color="volcano" style={{ cursor: memoryDetail.superseded_by ? 'pointer' : 'default' }} onClick={() => memoryDetail.superseded_by && openMemoryDetail({ slug: memoryDetail.superseded_by, title: memoryDetail.superseded_by })}>
                                            已替代{memoryDetail.superseded_by ? ` → ${memoryDetail.superseded_by}` : ''}
                                        </Tag>
                                    )}
                                    {memoryDetail.pinned && <Tag color="gold">置顶</Tag>}
                                    {memoryDetail.locked && <Tag color="red" icon={<UIIcon name="LockOutlined" />}>已锁定（禁止 Agent 覆写）</Tag>}
                                    {renderActorTag(memoryDetail.updated_by_type, memoryDetail.updated_by)}
                                    {(memoryDetail.tags || []).map(t => <Tag key={t}>{t}</Tag>)}
                                    {(memoryDetail.aliases || []).map(a => <Tag key={'alias:' + a} color="cyan">别名: {a}</Tag>)}
                                    {memoryDetail.ttl_days > 0 && <Tag color="purple">保质期 {memoryDetail.ttl_days} 天</Tag>}
                                    {memoryDetail.needs_review && <Tag color="orange">AI 改动待复核</Tag>}
                                    {memoryDetail.verified_at && <Tag color="green">已核验 {memoryDetail.verified_at.slice(0, 10)}</Tag>}
                                    {canManage && (
                                        <Button
                                            size="small"
                                            type={memoryDetail.needs_review ? 'primary' : 'link'}
                                            ghost={!!memoryDetail.needs_review}
                                            style={memoryDetail.needs_review ? { height: 22 } : { padding: '0 4px', height: 22 }}
                                            icon={<UIIcon name="CheckCircleOutlined" />}
                                            onClick={() => markMemoryVerified(memoryDetail)}
                                        >
                                            {memoryDetail.needs_review ? '确认核验' : '刷新核验'}
                                        </Button>
                                    )}
                                </Space>
                                {Array.isArray(memoryDetail.open_flags) && memoryDetail.open_flags.length > 0 && (
                                    <div style={{ marginBottom: 14 }}>
                                        <div style={{ fontWeight: 600, marginBottom: 8, color: 'var(--color-warning)' }}>
                                            <UIIcon name="FlagOutlined" style={{ marginRight: 6 }} />
                                            待核实存疑吹哨（{memoryDetail.open_flags.length}）
                                        </div>
                                        {memoryDetail.open_flags.map(fl => (
                                            <div className="flag-card" key={fl.id}>
                                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8, flexWrap: 'wrap' }}>
                                                    <div>
                                                        <strong>{fl.reason}</strong>
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginTop: 2 }}>
                                                            吹哨人：{fl.reporter_name || fl.reporter_type} · {fmtTime(fl.created_at)}
                                                        </div>
                                                    </div>
                                                    {canManage && (
                                                        <Space size={6}>
                                                            <Button size="small" type="primary" ghost icon={<UIIcon name="CheckOutlined" />} onClick={() => resolveMemoryFlag(fl, 'resolved')}>
                                                                核实解决
                                                            </Button>
                                                            <Button size="small" icon={<UIIcon name="CloseOutlined" />} onClick={() => resolveMemoryFlag(fl, 'dismissed')}>
                                                                驳回
                                                            </Button>
                                                        </Space>
                                                    )}
                                                </div>
                                                {fl.evidence && (
                                                    <div style={{ fontSize: 12, marginTop: 6, color: 'var(--color-text-secondary)', whiteSpace: 'pre-wrap' }}>
                                                        <strong>实测依据：</strong>{fl.evidence}
                                                    </div>
                                                )}
                                                {fl.suggested_fix && (
                                                    <div style={{ fontSize: 12, marginTop: 4, color: 'var(--color-text-secondary)', whiteSpace: 'pre-wrap' }}>
                                                        <strong>修订建议：</strong>{fl.suggested_fix}
                                                    </div>
                                                )}
                                            </div>
                                        ))}
                                    </div>
                                )}
                                {memoryDetail.summary && <Alert type="info" message={memoryDetail.summary} style={{ marginBottom: 14 }} />}
                                {memoryViewMode === 'rendered'
                                    ? <SafeMarkdownView content={memoryDetail.content} />
                                    : <div className="mem-raw-box">{memoryDetail.content || '（无正文）'}</div>}
                                {(memoryLinks.out.length > 0 || memoryLinks.back.length > 0) && (
                                    <div style={{ marginTop: 14, padding: '10px 12px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                        <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6 }}>[[slug]] 双向链接图谱（一跳关联）</div>
                                        {memoryLinks.out.length > 0 && (
                                            <div style={{ marginBottom: memoryLinks.back.length > 0 ? 6 : 0 }}>
                                                <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginRight: 6 }}>引用出链：</span>
                                                <Space size={[4, 4]} wrap>
                                                    {memoryLinks.out.map(lk => (
                                                        <Tag
                                                            key={'out:' + lk.slug}
                                                            color={lk.exists ? 'blue' : 'red'}
                                                            style={{ cursor: lk.exists ? 'pointer' : 'default' }}
                                                            onClick={() => lk.exists && openMemoryDetail({ slug: lk.slug, title: lk.title || lk.slug })}
                                                        >
                                                            {lk.slug}{!lk.exists ? ' (死链)' : ''}
                                                        </Tag>
                                                    ))}
                                                </Space>
                                            </div>
                                        )}
                                        {memoryLinks.back.length > 0 && (
                                            <div>
                                                <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginRight: 6 }}>反向入链：</span>
                                                <Space size={[4, 4]} wrap>
                                                    {memoryLinks.back.map(lk => (
                                                        <Tag
                                                            key={'back:' + lk.slug}
                                                            color="green"
                                                            style={{ cursor: 'pointer' }}
                                                            onClick={() => openMemoryDetail({ slug: lk.slug, title: lk.title || lk.slug })}
                                                        >
                                                            {lk.slug}
                                                        </Tag>
                                                    ))}
                                                </Space>
                                            </div>
                                        )}
                                    </div>
                                )}
                                <div style={{ marginTop: 16, fontSize: 12, color: 'var(--color-text-tertiary)' }}>
                                    最后更新：{fmtTime(memoryDetail.updated_at)}
                                    {memoryDetail.updated_by ? ` · 来源：${memoryDetail.updated_by_type === 'agent_token' ? 'Agent ' : ''}${memoryDetail.updated_by}` : ''}
                                </div>
                            </div>
                        )}
                    </Drawer>

                    {/* 手动标记存疑弹窗 */}
                    <Modal
                        title={flagModal ? `标记存疑：${flagModal.title}` : '标记存疑'}
                        open={!!flagModal}
                        onCancel={() => setFlagModal(null)}
                        onOk={submitMemoryFlag}
                        confirmLoading={saving}
                        okText="提交存疑标记"
                        destroyOnClose
                    >
                        <Form form={flagForm} layout="vertical">
                            <Form.Item name="reason" label="存疑/冲突原因" rules={[{ required: true, message: '请简述哪里错误或过时' }]}>
                                <Input maxLength={300} placeholder="例如：线上端口已从 8080 改为 9000，与记忆不符" />
                            </Form.Item>
                            <Form.Item name="evidence" label="实测依据（可选）">
                                <Input.TextArea rows={3} placeholder="文件路径、行号、命令输出或 commit hash（严禁包含密钥）" />
                            </Form.Item>
                            <Form.Item name="suggested_fix" label="建议修订内容（可选）">
                                <Input.TextArea rows={3} placeholder="建议修订为的正确描述" />
                            </Form.Item>
                        </Form>
                    </Modal>

                    {/* 备份策略设置 */}
                    <Modal
                        title="Agent 知识库备份设置"
                        open={backupSettings.open}
                        onCancel={() => setBackupSettings(prev => ({ ...prev, open: false }))}
                        onOk={saveBackupSettings}
                        confirmLoading={backupSettings.saving}
                        okText="保存"
                        destroyOnClose
                    >
                        <div style={{ marginBottom: 12 }}>
                            <Space size={6} wrap>
                                <Tag color={backupSettings.remoteReady ? 'blue' : 'default'}>
                                    {backupSettings.remoteReady ? '云盘凭据已配置' : '云盘凭据未配置（仅本地备份）'}
                                </Tag>
                                <Tag color={backupInfo.encrypted ? 'purple' : 'default'}>
                                    {backupInfo.encrypted ? 'AES-256-GCM 加密' : '未加密'}
                                </Tag>
                            </Space>
                            <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginTop: 6 }}>
                                云盘凭据与加密口令只从服务端环境变量读取（VAULT_BACKUP_REMOTE / USER / PASS / PASSPHRASE），不写入数据库。
                            </div>
                        </div>
                        <Form layout="vertical">
                            <Form.Item label="启用每日自动备份">
                                <Switch checked={backupSettings.enabled} onChange={v => setBackupSettings(prev => ({ ...prev, enabled: v }))} />
                            </Form.Item>
                            <Form.Item label="每天执行时间（0~23 点）">
                                <InputNumber min={0} max={23} value={backupSettings.hour}
                                    onChange={v => setBackupSettings(prev => ({ ...prev, hour: v }))} style={{ width: 120 }} />
                            </Form.Item>
                            <Form.Item label="本地保留份数">
                                <InputNumber min={1} max={365} value={backupSettings.keepLocal}
                                    onChange={v => setBackupSettings(prev => ({ ...prev, keepLocal: v }))} style={{ width: 120 }} />
                            </Form.Item>
                            <Form.Item label="云端保留份数">
                                <InputNumber min={1} max={365} value={backupSettings.keepRemote}
                                    onChange={v => setBackupSettings(prev => ({ ...prev, keepRemote: v }))} style={{ width: 120 }} />
                            </Form.Item>
                            <Form.Item label="云端目录（OpenList 内路径）">
                                <Input value={backupSettings.remoteDir}
                                    onChange={e => setBackupSettings(prev => ({ ...prev, remoteDir: e.target.value }))}
                                    placeholder="/home/备份/AgentVault" />
                            </Form.Item>
                        </Form>
                    </Modal>

                    {/* 共享记忆静态体检抽屉 */}
                    <Drawer
                        title="共享记忆库静态体检"
                        open={auditDrawer.open}
                        onClose={() => setAuditDrawer(prev => ({ ...prev, open: false }))}
                        width={isMobile ? '96vw' : 820}
                        extra={
                            <Space size={6} wrap>
                                <Select
                                    size="small"
                                    style={{ width: 120 }}
                                    value={auditDrawer.staleDays}
                                    onChange={(v) => openAuditDrawer(v)}
                                    options={[
                                        { value: 30, label: '超期 > 30 天' },
                                        { value: 60, label: '超期 > 60 天' },
                                        { value: 90, label: '超期 > 90 天' }
                                    ]}
                                />
                                <Button size="small" icon={<UIIcon name="ReloadOutlined" />} loading={auditDrawer.loading} onClick={() => openAuditDrawer(auditDrawer.staleDays)}>
                                    重新扫描
                                </Button>
                            </Space>
                        }
                    >
                        {auditDrawer.loading ? (
                            <div style={{ textAlign: 'center', padding: 40 }}><Spin tip="正在执行全库静态体检..." /></div>
                        ) : auditDrawer.report ? (
                            <div>
                                <Alert
                                    type={auditDrawer.report.high_count > 0 ? 'warning' : 'success'}
                                    showIcon
                                    style={{ marginBottom: 14 }}
                                    message={`共扫描 ${auditDrawer.report.total_memories} 条记忆（锁定 ${auditDrawer.report.locked_count} · 存疑 ${auditDrawer.report.flagged_count} · Agent 写入 ${auditDrawer.report.agent_updated_count}）`}
                                    description={
                                        <Space size={8} wrap style={{ marginTop: 4 }}>
                                            <Tag color="red">高危 {auditDrawer.report.high_count}</Tag>
                                            <Tag color="orange">中危 {auditDrawer.report.medium_count}</Tag>
                                            <Tag color="blue">提示 {auditDrawer.report.low_count}</Tag>
                                            {auditDrawer.report.audit_prompt_hint && (
                                                <Button
                                                    size="small"
                                                    type="primary"
                                                    ghost
                                                    icon={<UIIcon name="CopyOutlined" />}
                                                    onClick={() => copyText(auditDrawer.report.audit_prompt_hint, 'AI 深度质检口令')}
                                                >
                                                    复制 AI 深度交叉质检口令
                                                </Button>
                                            )}
                                        </Space>
                                    }
                                />
                                {(auditDrawer.report.findings || []).length === 0 ? (
                                    <Empty description="全库静态体检通过，未发现控制字符污染、疑似密钥、未处理存疑或膨胀问题" />
                                ) : (
                                    auditDrawer.report.findings.map((f, idx) => (
                                        <div className="audit-item" key={`${f.memory_id}_${f.check}_${idx}`}>
                                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                                                <Space size={6} wrap>
                                                    <Tag color={f.severity === 'high' ? 'red' : f.severity === 'medium' ? 'orange' : 'blue'}>
                                                        {f.severity === 'high' ? '高危' : f.severity === 'medium' ? '中危' : '提示'}
                                                    </Tag>
                                                    <span className="code-pill">{f.slug}</span>
                                                    <strong>{f.title}</strong>
                                                </Space>
                                                <Space size={4} wrap>
                                                    {f.check === 'append_bloat' && canManage && (
                                                        <Tooltip title="把日期段落机械移入归档记录，正文保留结论，可随时从历史版本回滚">
                                                            <Button size="small" type="primary" ghost onClick={() => openArchiveModal(f)}>归档旧段落</Button>
                                                        </Tooltip>
                                                    )}
                                                    {f.check === 'append_bloat' && (
                                                        <Button
                                                            size="small"
                                                            icon={<UIIcon name="CopyOutlined" />}
                                                            onClick={() => copyText(`请调用 home-vault 的 get_prompt(name="memory-compact-split", arguments={"slug":"${f.slug}"}) 为记忆 ${f.slug} 生成按主题拆篇瘦身方案。`, 'AI 拆篇瘦身口令')}
                                                        >
                                                            AI 拆篇口令
                                                        </Button>
                                                    )}
                                                    <Button size="small" onClick={() => { setAuditDrawer(prev => ({ ...prev, open: false })); openMemoryDetail({ id: f.memory_id, slug: f.slug, title: f.title }); }}>
                                                        查看处理
                                                    </Button>
                                                </Space>
                                            </div>
                                            <div style={{ fontSize: 13, marginTop: 6 }}>{f.message}</div>
                                            {f.suggestion && <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginTop: 3 }}>建议：{f.suggestion}</div>}
                                        </div>
                                    ))
                                )}
                            </div>
                        ) : null}
                    </Drawer>

                    {/* 记忆归档确认弹窗（append_bloat 一键整理） */}
                    <Modal
                        title={archiveModal.memory ? `归档旧段落：${archiveModal.memory.title || archiveModal.memory.slug || ''}` : '归档旧段落'}
                        open={archiveModal.open}
                        onCancel={() => setArchiveModal(prev => ({ ...prev, open: false }))}
                        footer={null}
                        width={isMobile ? '96vw' : 720}
                    >
                        {archiveModal.loading ? (
                            <div style={{ textAlign: 'center', padding: 24 }}><Spin tip="正在分析可归档段落..." /></div>
                        ) : archiveModal.preview ? (
                            <div>
                                <Alert
                                    type="info"
                                    showIcon
                                    style={{ marginBottom: 12 }}
                                    message="归档是机械搬移：所选日期段落原文完整移入「归档记录」，正文原位留一行指引；历史版本可一键回滚恢复。"
                                />
                                <Space size={8} wrap style={{ marginBottom: 12 }}>
                                    <span style={{ fontSize: 13 }}>归档阈值：</span>
                                    <Select
                                        size="small"
                                        style={{ width: 130 }}
                                        value={archiveModal.days}
                                        onChange={(v) => openArchiveModal({
                                            memory_id: archiveModal.preview.memory_id,
                                            slug: archiveModal.memory.slug,
                                            title: archiveModal.memory.title
                                        }, v)}
                                        options={[30, 60, 90, 180, 365].map(d => ({ value: d, label: `≥ ${d} 天` }))}
                                    />
                                    <Button size="small" onClick={() => setArchiveModal(prev => ({ ...prev, selected: (prev.preview.sections || []).filter(s => s.old_enough).map(s => s.index) }))}>
                                        全选超期段落
                                    </Button>
                                    <Button size="small" onClick={() => setArchiveModal(prev => ({ ...prev, selected: [] }))}>清空</Button>
                                    <Tag color="orange">近期段落也可手动勾选归档</Tag>
                                </Space>
                                {(archiveModal.preview.sections || []).length === 0 ? (
                                    <Empty description="没有可归档的日期段落（正文未按日期分节）" />
                                ) : (
                                    <div style={{ maxHeight: 320, overflowY: 'auto' }}>
                                        {archiveModal.preview.sections.map(s => (
                                            <div className="audit-item" key={s.index} style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
                                                <Checkbox checked={archiveModal.selected.includes(s.index)} onChange={() => toggleArchiveSection(s.index)} />
                                                <div style={{ flex: 1, minWidth: 0, fontSize: 13, overflowWrap: 'anywhere' }}>{s.heading}</div>
                                                <Tag style={{ marginRight: 0 }}>{s.char_count} 字</Tag>
                                                {s.old_enough ? <Tag color="orange" style={{ marginRight: 0 }}>超期</Tag> : <Tag style={{ marginRight: 0 }}>近期</Tag>}
                                            </div>
                                        ))}
                                    </div>
                                )}
                                <div style={{ marginTop: 14, display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                                    <Button onClick={() => setArchiveModal(prev => ({ ...prev, open: false }))}>取消</Button>
                                    <Button
                                        type="primary"
                                        loading={archiveModal.submitting}
                                        disabled={archiveModal.selected.length === 0 || (archiveModal.preview.sections || []).length === 0}
                                        onClick={submitArchive}
                                    >
                                        归档所选 {archiveModal.selected.length} 段
                                    </Button>
                                </div>
                            </div>
                        ) : null}
                    </Modal>

                    {/* 归档记录抽屉（查看已移出的历史段落原文） */}
                    <Drawer
                        title={archiveDrawer.memory ? `归档记录：${archiveDrawer.memory.title || archiveDrawer.memory.slug || ''}` : '归档记录'}
                        open={archiveDrawer.open}
                        onClose={() => setArchiveDrawer(prev => ({ ...prev, open: false, viewing: null }))}
                        width={isMobile ? '96vw' : 720}
                    >
                        {archiveDrawer.loading ? (
                            <div style={{ textAlign: 'center', padding: 24 }}><Spin /></div>
                        ) : (archiveDrawer.items || []).length === 0 ? (
                            <Empty description="该记忆还没有归档记录（可在体检抽屉对 append_bloat 条目一键归档）" />
                        ) : (
                            <div>
                                <div style={{ marginBottom: 4 }}>
                                    {archiveDrawer.items.map(item => (
                                        <div
                                            className="audit-item"
                                            key={item.id}
                                            style={{ cursor: 'pointer', background: archiveDrawer.viewing && archiveDrawer.viewing.id === item.id ? 'var(--color-primary-bg, rgba(22,119,255,0.08))' : undefined }}
                                            onClick={() => viewArchiveContent(item)}
                                        >
                                            <Space size={6} wrap>
                                                <Tag color="blue" style={{ marginRight: 0 }}>{item.title}</Tag>
                                                <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>{item.section_count} 段 · {item.char_count} 字 · {fmtTime(item.created_at)}</span>
                                                {renderActorTag(item.actor_type, item.actor_name)}
                                            </Space>
                                        </div>
                                    ))}
                                </div>
                                {archiveDrawer.viewing && (
                                    <div style={{ marginTop: 10 }}>
                                        <Alert
                                            type="info"
                                            showIcon
                                            style={{ marginBottom: 8 }}
                                            message={archiveDrawer.viewing.loading ? '正在加载归档原文...' : (archiveDrawer.viewing.title || '归档原文')}
                                        />
                                        <pre style={{
                                            whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', fontSize: 12,
                                            maxHeight: 420, overflowY: 'auto', padding: 12, borderRadius: 8,
                                            border: '1px solid var(--color-border)', background: 'var(--color-bg, transparent)',
                                            color: 'var(--color-text)', margin: 0
                                        }}>{archiveDrawer.viewing.loading ? '加载中...' : (archiveDrawer.viewing.content || '（空）')}</pre>
                                    </div>
                                )}
                            </div>
                        )}
                    </Drawer>

                    {/* 每日 Agent 写入 Diff 日报与配置抽屉 */}
                    <Drawer
                        title="每日 Agent 记忆写入 Diff 日报"
                        open={digestDrawer.open}
                        onClose={() => setDigestDrawer(prev => ({ ...prev, open: false }))}
                        width={isMobile ? '96vw' : 860}
                        extra={
                            <Space size={6} wrap>
                                <Segmented
                                    size="small"
                                    value={digestDrawer.hours}
                                    onChange={(v) => openDigestDrawer(v)}
                                    options={[
                                        { value: 24, label: '近 24h' },
                                        { value: 72, label: '近 3 天' },
                                        { value: 168, label: '近 7 天' }
                                    ]}
                                />
                                <Button size="small" icon={<UIIcon name="ReloadOutlined" />} loading={digestDrawer.loading} onClick={() => openDigestDrawer(digestDrawer.hours)}>
                                    刷新
                                </Button>
                            </Space>
                        }
                    >
                        <div className="digest-card" style={{ marginBottom: 14 }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                                <Space size={10} wrap>
                                    <span>每日自动发送：</span>
                                    <Switch
                                        size="small"
                                        disabled={!canManage}
                                        checked={digestDrawer.enabled}
                                        onChange={(v) => setDigestDrawer(prev => ({ ...prev, enabled: v }))}
                                    />
                                    <span>发送时间：</span>
                                    <Select
                                        size="small"
                                        disabled={!canManage}
                                        style={{ width: 96 }}
                                        value={digestDrawer.hour}
                                        onChange={(v) => setDigestDrawer(prev => ({ ...prev, hour: v }))}
                                        options={Array.from({ length: 24 }, (_, h) => ({ value: h, label: `${String(h).padStart(2, '0')}:00` }))}
                                    />
                                    {canManage && (
                                        <Button size="small" loading={digestDrawer.savingConfig} onClick={saveDigestConfig}>保存设置</Button>
                                    )}
                                </Space>
                                {canManage && (
                                    <Space size={8} wrap>
                                        <Checkbox
                                            checked={digestDrawer.forceSend}
                                            onChange={(e) => setDigestDrawer(prev => ({ ...prev, forceSend: e.target.checked }))}
                                        >
                                            无变更也强制发送
                                        </Checkbox>
                                        <Button
                                            size="small"
                                            type="primary"
                                            icon={<UIIcon name="MailOutlined" />}
                                            loading={digestDrawer.sending}
                                            disabled={!digestDrawer.emailConfigured}
                                            onClick={sendDigestNow}
                                        >
                                            立即发送日报
                                        </Button>
                                    </Space>
                                )}
                            </div>
                            <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginTop: 8 }}>
                                {!digestDrawer.emailConfigured
                                    ? '尚未配置可用 SMTP 邮件通道（请先在「告警中心 → 邮件设置」配置），当前仅可在线预览。'
                                    : `上次状态：${(digestDrawer.config && digestDrawer.config.last_status) || '尚未发送'}${digestDrawer.config && digestDrawer.config.last_sent_at ? ' · ' + fmtTime(digestDrawer.config.last_sent_at) : ''}（无变更且无存疑时自动静默，周日附带周度全库静态体检）`}
                            </div>
                        </div>

                        {digestDrawer.loading ? (
                            <div style={{ textAlign: 'center', padding: 40 }}><Spin tip="正在聚合计算 Agent 写入 Diff..." /></div>
                        ) : digestDrawer.digest ? (
                            <div>
                                <div style={{ fontWeight: 600, marginBottom: 8 }}>
                                    Agent 写入变更 Diff（{(digestDrawer.digest.changes || []).length}）
                                </div>
                                {(digestDrawer.digest.changes || []).length === 0 ? (
                                    <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={`近 ${digestDrawer.hours} 小时内暂无 Agent 新增或修改记忆`} />
                                ) : (
                                    digestDrawer.digest.changes.map(ch => (
                                        <div className="digest-card" key={ch.memory_id}>
                                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 6 }}>
                                                <Space size={6} wrap>
                                                    <Tag color={ch.operation === 'create' ? 'green' : 'blue'}>{ch.operation === 'create' ? '新建' : `更新 ${ch.edit_count} 次`}</Tag>
                                                    <strong>{ch.title}</strong>
                                                    <span className="code-pill">{ch.slug}</span>
                                                    {(ch.actors || []).map(a => <Tag key={a} color="purple">{a}</Tag>)}
                                                    <Tag color="success">+{ch.added_lines}</Tag>
                                                    <Tag color="error">-{ch.removed_lines}</Tag>
                                                </Space>
                                                <Space size={4}>
                                                    <Button size="small" onClick={() => { setDigestDrawer(prev => ({ ...prev, open: false })); openMemoryDetail({ id: ch.memory_id, slug: ch.slug, title: ch.title }); }}>查看</Button>
                                                    <Button size="small" icon={<UIIcon name="HistoryOutlined" />} onClick={() => openMemoryRevisions({ id: ch.memory_id, slug: ch.slug, title: ch.title })}>回滚</Button>
                                                </Space>
                                            </div>
                                            {(ch.change_notes || []).length > 0 && (
                                                <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginBottom: 6 }}>
                                                    依据/备注：{ch.change_notes.join('；')}
                                                </div>
                                            )}
                                            {(ch.diff_preview || []).length > 0 && (
                                                <div className="diff-box" style={{ maxHeight: 220 }}>
                                                    {ch.diff_preview.map((dl, idx) => (
                                                        <div key={idx} className={`diff-line ${dl.type === 'add' ? 'diff-add' : dl.type === 'del' ? 'diff-del' : ''}`}>
                                                            <span className="diff-sign">{dl.type === 'add' ? '+' : dl.type === 'del' ? '-' : ' '}</span>
                                                            <span style={{ flex: 1 }}>{dl.text || ' '}</span>
                                                        </div>
                                                    ))}
                                                </div>
                                            )}
                                        </div>
                                    ))
                                )}

                                {(digestDrawer.digest.open_flags || []).length > 0 && (
                                    <div style={{ marginTop: 16 }}>
                                        <div style={{ fontWeight: 600, marginBottom: 8, color: 'var(--color-warning)' }}>
                                            待核实存疑吹哨（{digestDrawer.digest.open_flags.length}）
                                        </div>
                                        {digestDrawer.digest.open_flags.map(fl => (
                                            <div className="flag-card" key={fl.id}>
                                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8, flexWrap: 'wrap' }}>
                                                    <div>
                                                        <Space size={6} wrap>
                                                            <span className="code-pill">{fl.slug}</span>
                                                            <strong>{fl.memory_title}</strong>
                                                            <Tag color="purple">{fl.reporter_name || fl.reporter_type}</Tag>
                                                        </Space>
                                                        <div style={{ marginTop: 4 }}>{fl.reason}</div>
                                                        {fl.evidence && <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginTop: 2 }}>依据：{fl.evidence}</div>}
                                                    </div>
                                                    {canManage && (
                                                        <Space size={4}>
                                                            <Button size="small" type="primary" ghost onClick={() => resolveMemoryFlag(fl, 'resolved')}>核实解决</Button>
                                                            <Button size="small" onClick={() => resolveMemoryFlag(fl, 'dismissed')}>驳回</Button>
                                                        </Space>
                                                    )}
                                                </div>
                                            </div>
                                        ))}
                                    </div>
                                )}

                                {(digestDrawer.digest.high_findings || []).length > 0 && (
                                    <div style={{ marginTop: 16 }}>
                                        <div style={{ fontWeight: 600, marginBottom: 8, color: '#ff4d4f' }}>
                                            静态体检高危项（{digestDrawer.digest.high_findings.length}）
                                        </div>
                                        {digestDrawer.digest.high_findings.map((f, idx) => (
                                            <div className="audit-item" key={`${f.memory_id}_${idx}`}>
                                                <Space size={6} wrap>
                                                    <Tag color="red">高危</Tag>
                                                    <span className="code-pill">{f.slug}</span>
                                                    <strong>{f.title}</strong>
                                                </Space>
                                                <div style={{ fontSize: 12, marginTop: 4 }}>{f.message}</div>
                                            </div>
                                        ))}
                                    </div>
                                )}
                            </div>
                        ) : null}
                    </Drawer>

                    {/* 记忆历史版本与一键回滚抽屉 */}
                    <Drawer
                        title={revDrawer.memory ? `历史版本与回滚：${revDrawer.memory.title}` : '历史版本'}
                        open={revDrawer.open}
                        onClose={() => setRevDrawer(prev => ({ ...prev, open: false }))}
                        width={isMobile ? '100vw' : 960}
                        extra={revDrawer.selected && (
                            <Space size={8} wrap>
                                <Segmented
                                    size="small"
                                    value={revDrawer.viewMode}
                                    onChange={v => setRevDrawer(prev => ({ ...prev, viewMode: v }))}
                                    options={[
                                        { value: 'diff', label: '回滚差异' },
                                        { value: 'rendered', label: '历史渲染' },
                                        { value: 'raw', label: '历史原文' }
                                    ]}
                                />
                                {canManage && (
                                    <Popconfirm
                                        title={`确认将记忆回滚到历史版本 v${revDrawer.selected.version}？`}
                                        description="回滚前系统会自动把当前线上内容存为最新快照，随时可以再次切回。"
                                        onConfirm={() => rollbackMemoryRevision(revDrawer.memory, revDrawer.selected)}
                                    >
                                        <Button size="small" type="primary" danger loading={revDrawer.rollingBack} icon={<UIIcon name="RollbackOutlined" />}>
                                            回滚到 v{revDrawer.selected.version}
                                        </Button>
                                    </Popconfirm>
                                )}
                            </Space>
                        )}
                    >
                        {revDrawer.loading ? (
                            <div style={{ textAlign: 'center', padding: 36 }}><Spin tip="加载历史快照中..." /></div>
                        ) : revDrawer.items.length === 0 ? (
                            <Empty description="该条记忆暂无历史修订快照（下次 Web 编辑或 Agent 调用 upsert_memory 更新时会自动留存最近 20 个版本）" />
                        ) : (
                            <div className="rev-grid">
                                <div className="rev-list">
                                    {revDrawer.items.map(rev => (
                                        <div
                                            key={rev.id}
                                            className={`rev-item ${revDrawer.selected && revDrawer.selected.id === rev.id ? 'active' : ''}`}
                                            onClick={() => setRevDrawer(prev => ({ ...prev, selected: rev }))}
                                        >
                                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                                                <Space size={4}>
                                                    <Tag color="blue" style={{ margin: 0 }}>v{rev.version}</Tag>
                                                    <Tag color={rev.actor_type === 'agent_token' ? 'purple' : 'default'} style={{ margin: 0 }}>
                                                        {rev.actor_type === 'agent_token' ? 'Agent' : 'Web'}
                                                    </Tag>
                                                </Space>
                                                <span style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>{fmtShortTime(rev.created_at)}</span>
                                            </div>
                                            {rev.actor_name && <div className="mono" style={{ marginTop: 4, fontSize: 11 }}>{rev.actor_name}</div>}
                                            {rev.change_note && <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginTop: 3 }}>{rev.change_note}</div>}
                                        </div>
                                    ))}
                                </div>
                                <div>
                                    {revDrawer.selected && (
                                        <div>
                                            <Descriptions bordered size="small" column={isMobile ? 1 : 2} style={{ marginBottom: 12 }}>
                                                <Descriptions.Item label="快照版本">v{revDrawer.selected.version}（保存于 {fmtTime(revDrawer.selected.created_at)}）</Descriptions.Item>
                                                <Descriptions.Item label="修改来源">
                                                    {revDrawer.selected.actor_type === 'agent_token' ? 'Agent 写入前快照' : 'Web 修改前快照'}
                                                    {revDrawer.selected.actor_name ? ` · ${revDrawer.selected.actor_name}` : ''}
                                                </Descriptions.Item>
                                                <Descriptions.Item label="历史标题">{revDrawer.selected.title}</Descriptions.Item>
                                                <Descriptions.Item label="变更说明">{revDrawer.selected.change_note || '-'}</Descriptions.Item>
                                            </Descriptions>
                                            {revDrawer.viewMode === 'diff' && (
                                                <SimpleLineDiff
                                                    currentText={revDrawer.memory ? revDrawer.memory.content : ''}
                                                    targetText={revDrawer.selected.content}
                                                />
                                            )}
                                            {revDrawer.viewMode === 'rendered' && <SafeMarkdownView content={revDrawer.selected.content} />}
                                            {revDrawer.viewMode === 'raw' && <div className="mem-raw-box">{revDrawer.selected.content || '（无正文）'}</div>}
                                        </div>
                                    )}
                                </div>
                            </div>
                        )}
                    </Drawer>

                    {/* 任务接力棒详情抽屉 */}
                    <Drawer
                        title={handoffDetail
                            ? `${handoffDetail.title} (${handoffDetail.project})`
                            : '任务接力详情'}
                        open={!!handoffDetail}
                        onClose={() => setHandoffDetail(null)}
                        width={isMobile ? '95vw' : 700}
                    >
                        {handoffDetail && (
                            <div>
                                {/* 操作按钮统一放正文顶部工具栏行（与记忆详情抽屉一致） */}
                                <div className="drawer-actions-m">{handoffDrawerActions}</div>
                                <Descriptions bordered size="small" column={isMobile ? 1 : 2} style={{ marginBottom: 14 }}>
                                    <Descriptions.Item label="项目标识"><span className="code-pill">{handoffDetail.project}</span></Descriptions.Item>
                                    <Descriptions.Item label="当前状态"><Tag color={handoffMeta(handoffDetail.status).color}>{handoffMeta(handoffDetail.status).label}</Tag></Descriptions.Item>
                                    <Descriptions.Item label="Git 分支"><span className="mono">{handoffDetail.branch || '-'}</span></Descriptions.Item>
                                    <Descriptions.Item label="交接来源">{handoffDetail.source_agent || '-'}</Descriptions.Item>
                                    <Descriptions.Item label="最后更新" span={isMobile ? 1 : 2}>{fmtTime(handoffDetail.updated_at)}</Descriptions.Item>
                                </Descriptions>

                                {handoffDetail.summary && <Alert type="info" showIcon message={handoffDetail.summary} style={{ marginBottom: 14 }} />}

                                {(handoffDetail.blockers || []).length > 0 && (
                                    <Alert
                                        type="error"
                                        showIcon
                                        style={{ marginBottom: 14 }}
                                        message="当前阻塞 / 待确认决策"
                                        description={<ul className="handoff-list">{handoffDetail.blockers.map((b, i) => <li key={i}>{b}</li>)}</ul>}
                                    />
                                )}

                                <Divider orientation="left">下一步待办（{(handoffDetail.next_steps || []).length}）</Divider>
                                {(handoffDetail.next_steps || []).length === 0 ? (
                                    <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无下一步待办" />
                                ) : (
                                    <ol className="handoff-list">{handoffDetail.next_steps.map((it, i) => <li key={i}>{it}</li>)}</ol>
                                )}

                                <Divider orientation="left">已完成事项（{(handoffDetail.done || []).length}）</Divider>
                                {(handoffDetail.done || []).length === 0 ? (
                                    <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无已完成记录" />
                                ) : (
                                    <ul className="handoff-list">{handoffDetail.done.map((it, i) => <li key={i}>{it}</li>)}</ul>
                                )}

                                {(handoffDetail.touched_files || []).length > 0 && (
                                    <React.Fragment>
                                        <Divider orientation="left">关键改动文件（{handoffDetail.touched_files.length}）</Divider>
                                        <Space size={[6, 6]} wrap>
                                            {handoffDetail.touched_files.map((f, i) => <span className="code-pill" key={i}>{f}</span>)}
                                        </Space>
                                    </React.Fragment>
                                )}

                                {handoffDetail.notes && (
                                    <React.Fragment>
                                        <Divider orientation="left">补充交接备注</Divider>
                                        <SafeMarkdownView content={handoffDetail.notes} />
                                    </React.Fragment>
                                )}

                                <Divider orientation="left">
                                    最近交接时间线（{(handoffDetail.recent_timeline || []).length}）
                                </Divider>
                                {(handoffDetail.recent_timeline || []).length === 0 ? (
                                    <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', padding: '4px 0 8px' }}>
                                        暂无历史时间线；下次更新接力棒时会自动留存最近 5 次推进简史，防止覆盖写丢掉关键决策。
                                    </div>
                                ) : (
                                    <div style={{ borderLeft: '2px solid var(--color-border)', marginLeft: 6, paddingLeft: 14, display: 'flex', flexDirection: 'column', gap: 10 }}>
                                        {(handoffDetail.recent_timeline || []).map((ev, idx) => (
                                            <div key={idx} style={{ position: 'relative', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px' }}>
                                                <span style={{ position: 'absolute', left: -21, top: 12, width: 10, height: 10, borderRadius: '50%', background: 'var(--color-primary)', border: '2px solid var(--color-bg-container)' }} />
                                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 4 }}>
                                                    <Space size={4} wrap>
                                                        <Tag color={handoffMeta(ev.status).color} style={{ marginRight: 0 }}>{handoffMeta(ev.status).label}</Tag>
                                                        {ev.agent && <Tag style={{ marginRight: 0 }}>{ev.agent}</Tag>}
                                                        {ev.branch && <span className="code-pill">{ev.branch}</span>}
                                                    </Space>
                                                    <span style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>{fmtTime(ev.at)}</span>
                                                </div>
                                                <div style={{ fontSize: 13, color: 'var(--color-text-primary)', lineHeight: 1.5 }}>{ev.summary || '（无摘要）'}</div>
                                            </div>
                                        ))}
                                    </div>
                                )}

                                <div style={{ marginTop: 14, display: 'flex', justifyContent: 'flex-end' }}>
                                    <Button size="small" icon={<UIIcon name="RocketOutlined" />} onClick={() => openBootstrapDrawer(handoffDetail.project, 'backend_go')}>
                                        预览该项目的一键开工上下文
                                    </Button>
                                </div>
                            </div>
                        )}
                    </Drawer>

                    {/* 一键开工上下文可视化预览抽屉（直观展示 session_bootstrap 会喂给 AI 的完整打包内容） */}
                    <Drawer
                        title={
                            <Space size={8}>
                                <UIIcon name="RocketOutlined" />
                                <span>AI 一键开工上下文预览（session_bootstrap）</span>
                            </Space>
                        }
                        open={bootstrapDrawer.open}
                        onClose={() => setBootstrapDrawer(prev => ({ ...prev, open: false }))}
                        width={isMobile ? '100vw' : 780}
                        extra={
                            <Button
                                size="small"
                                icon={<UIIcon name="CopyOutlined" />}
                                onClick={() => {
                                    const cmd = `请先调用 home-vault 的 session_bootstrap(project=${JSON.stringify(bootstrapDrawer.project || '')}, scene=${JSON.stringify(bootstrapDrawer.scene || '')}) 恢复上下文再开工`;
                                    copyText(cmd, '开工口令');
                                }}
                            >
                                复制开工口令
                            </Button>
                        }
                    >
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                                <Input
                                    style={{ width: isMobile ? '100%' : 210 }}
                                    placeholder="项目名（如 server-status）"
                                    value={bootstrapDrawer.project}
                                    onChange={e => setBootstrapDrawer(prev => ({ ...prev, project: e.target.value }))}
                                    onPressEnter={() => loadBootstrapPreview(bootstrapDrawer.project, bootstrapDrawer.scene, bootstrapDrawer.includeFull)}
                                    allowClear
                                />
                                <Segmented
                                    size="small"
                                    value={bootstrapDrawer.scene}
                                    options={[
                                        { value: '', label: '通用' },
                                        { value: 'backend_go', label: 'Go 后端' },
                                        { value: 'frontend', label: '前端 UI' },
                                        { value: 'testing', label: '测试' },
                                        { value: 'ops', label: '运维' },
                                        { value: 'fullstack', label: '全栈' }
                                    ]}
                                    onChange={sc => loadBootstrapPreview(bootstrapDrawer.project, sc, bootstrapDrawer.includeFull)}
                                />
                                <Space size={6}>
                                    <Switch
                                        size="small"
                                        checked={bootstrapDrawer.includeFull}
                                        onChange={v => loadBootstrapPreview(bootstrapDrawer.project, bootstrapDrawer.scene, v)}
                                    />
                                    <span style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>
                                        {bootstrapDrawer.includeFull ? '展开全文' : '仅大纲'}
                                    </span>
                                </Space>
                                <Button
                                    size="small"
                                    type="primary"
                                    loading={bootstrapDrawer.loading}
                                    onClick={() => loadBootstrapPreview(bootstrapDrawer.project, bootstrapDrawer.scene, bootstrapDrawer.includeFull)}
                                >
                                    刷新预览
                                </Button>
                            </div>

                            {handoffs.length > 0 && (
                                <Space size={4} wrap>
                                    <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>快速选项目：</span>
                                    {handoffs.slice(0, 6).map(h => (
                                        <Tag
                                            key={h.id}
                                            color={bootstrapDrawer.project === h.project ? 'blue' : undefined}
                                            style={{ cursor: 'pointer' }}
                                            onClick={() => loadBootstrapPreview(h.project, bootstrapDrawer.scene, bootstrapDrawer.includeFull)}
                                        >
                                            {h.project}
                                        </Tag>
                                    ))}
                                </Space>
                            )}

                            {bootstrapDrawer.loading ? (
                                <div style={{ textAlign: 'center', padding: 36 }}><Spin /></div>
                            ) : bootstrapDrawer.data && (() => {
                                const bd = bootstrapDrawer.data;
                                const stds = Array.isArray(bd.standards) ? bd.standards : [];
                                const otherPinned = Array.isArray(bd.other_pinned) ? bd.other_pinned : [];
                                const projMems = Array.isArray(bd.project_memories) ? bd.project_memories : [];
                                const totalChars = Number(bd.total_chars) || 0;
                                const estTokens = Math.max(1, Math.round(totalChars * 0.7));
                                return (
                                    <React.Fragment>
                                        <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr 1fr' : 'repeat(4, 1fr)', gap: 8 }}>
                                            <div style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px' }}>
                                                <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>项目接力棒</div>
                                                <div style={{ fontSize: 15, fontWeight: 600, marginTop: 2 }}>
                                                    {bd.handoff ? handoffMeta(bd.handoff.status).label : ((bd.active_handoffs || []).length > 0 ? `${bd.active_handoffs.length} 条活跃` : '未命中')}
                                                </div>
                                            </div>
                                            <div style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px' }}>
                                                <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>自动打包规范</div>
                                                <div style={{ fontSize: 15, fontWeight: 600, marginTop: 2 }}>{stds.length} 条（上限 3）</div>
                                            </div>
                                            <div style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px' }}>
                                                <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>项目相关记忆</div>
                                                <div style={{ fontSize: 15, fontWeight: 600, marginTop: 2 }}>{projMems.length} 条</div>
                                            </div>
                                            <div style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px' }}>
                                                <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>预估上下文体量</div>
                                                <div style={{ fontSize: 15, fontWeight: 600, marginTop: 2 }}>{totalChars} 字 / ~{estTokens} tok</div>
                                            </div>
                                        </div>

                                        <div>
                                            <Divider orientation="left" style={{ margin: '8px 0' }}>① 项目接力棒（防前后失忆）</Divider>
                                            {bd.handoff ? (
                                                <div style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '10px 12px' }}>
                                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 6 }}>
                                                        <Space size={6} wrap>
                                                            <span className="code-pill">{bd.handoff.project}</span>
                                                            <strong>{bd.handoff.title}</strong>
                                                            <Tag color={handoffMeta(bd.handoff.status).color}>{handoffMeta(bd.handoff.status).label}</Tag>
                                                            {bd.handoff.status === 'done' && <Tag color="blue">已收尾仍带回防断层</Tag>}
                                                        </Space>
                                                        <Button size="small" type="link" onClick={() => { setBootstrapDrawer(p => ({ ...p, open: false })); setHandoffDetail(bd.handoff); }}>
                                                            查看详情
                                                        </Button>
                                                    </div>
                                                    {bd.handoff.summary && <div style={{ fontSize: 13, marginTop: 6 }}>{bd.handoff.summary}</div>}
                                                    <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginTop: 6 }}>
                                                        历史时间线：{(bd.handoff.recent_timeline || []).length} 条 · 更新于 {fmtTime(bd.handoff.updated_at)}
                                                    </div>
                                                </div>
                                            ) : (
                                                <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>
                                                    {bootstrapDrawer.project ? `未找到项目 ${bootstrapDrawer.project} 的接力棒` : '未指定项目名（将回落返回最多 3 条活跃接力棒）'}
                                                </div>
                                            )}
                                        </div>

                                        <div>
                                            <Divider orientation="left" style={{ margin: '8px 0' }}>② 自动喂给 AI 的规范（总纲 + 场景匹配）</Divider>
                                            {stds.length === 0 ? (
                                                <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>暂无置顶规范记忆</div>
                                            ) : (
                                                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                                                    {stds.map(st => (
                                                        <div key={st.slug} style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 12px' }}>
                                                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                                                                <Space size={6} wrap>
                                                                    <span className="code-pill">{st.slug}</span>
                                                                    <strong>{st.title}</strong>
                                                                    {st.locked && <Tag color="red">已锁定</Tag>}
                                                                    {st.ttl_expired && <Tag color="orange">已过保质期</Tag>}
                                                                    <Tag>{st.chars} 字</Tag>
                                                                </Space>
                                                                <Button size="small" type="link" onClick={() => { setBootstrapDrawer(p => ({ ...p, open: false })); openMemoryDetail({ id: st.id, slug: st.slug, title: st.title }); }}>
                                                                    打开全文
                                                                </Button>
                                                            </div>
                                                            {st.summary && <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginTop: 4 }}>{st.summary}</div>}
                                                            {!bootstrapDrawer.includeFull && Array.isArray(st.sections) && st.sections.length > 0 && (
                                                                <div style={{ marginTop: 6, display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                                                                    {st.sections.map((sec, i) => (
                                                                        <Tag key={i} color="geekblue">§ {sec.heading} ({sec.chars}字)</Tag>
                                                                    ))}
                                                                </div>
                                                            )}
                                                        </div>
                                                    ))}
                                                </div>
                                            )}
                                            {otherPinned.length > 0 && (
                                                <div style={{ marginTop: 8, fontSize: 12, color: 'var(--color-text-tertiary)' }}>
                                                    <span>其他未展开的置顶条目（仅给 AI 标题索引）：</span>
                                                    <Space size={4} wrap style={{ marginTop: 4 }}>
                                                        {otherPinned.map(p => (
                                                            <Tag key={p.slug} style={{ cursor: 'pointer' }} onClick={() => { setBootstrapDrawer(prev => ({ ...prev, open: false })); openMemoryDetail({ id: p.id, slug: p.slug, title: p.title }); }}>
                                                                {p.slug}
                                                            </Tag>
                                                        ))}
                                                    </Space>
                                                </div>
                                            )}
                                        </div>

                                        <div>
                                            <Divider orientation="left" style={{ margin: '8px 0' }}>③ 自动召回的项目相关记忆（{projMems.length}）</Divider>
                                            {projMems.length === 0 ? (
                                                <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>暂无匹配该项目的其他记忆</div>
                                            ) : (
                                                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                                                    {projMems.map(hit => (
                                                        <div
                                                            key={hit.id}
                                                            style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px', cursor: 'pointer' }}
                                                            onClick={() => { setBootstrapDrawer(prev => ({ ...prev, open: false })); openMemoryDetail({ id: hit.id, slug: hit.key, title: hit.title }); }}
                                                        >
                                                            <Space size={6} wrap>
                                                                <span className="code-pill">{hit.key}</span>
                                                                <strong>{hit.title}</strong>
                                                                {hit.section && <Tag color="geekblue">§ {hit.section}</Tag>}
                                                            </Space>
                                                            {(hit.snippet || hit.summary) && (
                                                                <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginTop: 4 }}>
                                                                    {hit.snippet ? renderSnippetHighlight(hit.snippet) : hit.summary}
                                                                </div>
                                                            )}
                                                        </div>
                                                    ))}
                                                </div>
                                            )}
                                        </div>
                                    </React.Fragment>
                                );
                            })()}
                        </div>
                    </Drawer>

                    {/* 知识库洞察、同义词、语义向量与实机漂移巡检抽屉 */}
                    <Drawer
                        title={
                            <Space size={8}>
                                <UIIcon name="BarChartOutlined" />
                                <span>知识库检索洞察与治理引擎</span>
                            </Space>
                        }
                        open={insightsDrawer.open}
                        onClose={() => setInsightsDrawer(prev => ({ ...prev, open: false }))}
                        width={isMobile ? '100vw' : 820}
                        extra={
                            insightsDrawer.tab === 'overview' ? (
                                <Segmented
                                    size="small"
                                    value={insightsDrawer.days}
                                    options={[
                                        { value: 7, label: '近 7 天' },
                                        { value: 30, label: '近 30 天' },
                                        { value: 90, label: '近 90 天' }
                                    ]}
                                    onChange={d => loadInsightsData(d)}
                                />
                            ) : null
                        }
                    >
                        <Tabs
                            activeKey={insightsDrawer.tab || 'overview'}
                            onChange={(k) => {
                                setInsightsDrawer(prev => ({ ...prev, tab: k }));
                                if (k === 'synonyms') loadSynonyms();
                                if (k === 'embedding') loadEmbeddingConfig();
                            }}
                            items={[
                                {
                                    key: 'overview',
                                    label: '检索洞察',
                                    children: insightsDrawer.loading ? (
                                        <div style={{ textAlign: 'center', padding: 40 }}><Spin /></div>
                                    ) : insightsDrawer.data && (() => {
                                        const ins = insightsDrawer.data;
                                        const zeros = Array.isArray(ins.zero_hit_queries) ? ins.zero_hit_queries : [];
                                        const ignored = Array.isArray(ins.ignored_zero_hits) ? ins.ignored_zero_hits : [];
                                        const tops = Array.isArray(ins.top_read_memories) ? ins.top_read_memories : [];
                                        const agents = Array.isArray(ins.agent_activity) ? ins.agent_activity : [];
                                        const hitRateStr = ins.search_total > 0 ? (Number(ins.search_hit_rate) || 0).toFixed(1) + '%' : '-';
                                        const hit7dStr = ins.search_total_7d > 0 ? (Number(ins.search_hit_rate_7d) || 0).toFixed(1) + '%' : '-';
                                        const effStr = ins.search_total > 0 ? (Number(ins.effective_hit_rate) || 0).toFixed(1) + '%' : '-';
                                        const adoptStr = ins.search_total > 0 ? (Number(ins.search_adoption_rate) || 0).toFixed(1) + '%' : '-';
                                        return (
                                            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                                                <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr 1fr' : 'repeat(3, 1fr)', gap: 8 }}>
                                                    <div style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px' }}>
                                                        <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>近 {ins.days} 天原始命中率（{ins.search_total} 次）</div>
                                                        <div style={{ fontSize: 16, fontWeight: 600, marginTop: 2 }}>{hitRateStr}</div>
                                                    </div>
                                                    <div style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px' }}>
                                                        <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>近 7 天命中率（{ins.search_total_7d || 0} 次）</div>
                                                        <div style={{ fontSize: 16, fontWeight: 600, marginTop: 2 }}>{hit7dStr}</div>
                                                    </div>
                                                    <div style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px' }}>
                                                        <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>30s 会话去重有效命中率</div>
                                                        <div style={{ fontSize: 16, fontWeight: 600, marginTop: 2 }}>{effStr}</div>
                                                    </div>
                                                    <div style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px' }}>
                                                        <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>60s 详情点击采用率</div>
                                                        <div style={{ fontSize: 16, fontWeight: 600, marginTop: 2 }}>{adoptStr}</div>
                                                    </div>
                                                    <div style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px' }}>
                                                        <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>待治理 0 命中词</div>
                                                        <div style={{ fontSize: 16, fontWeight: 600, marginTop: 2, color: zeros.length > 0 ? 'var(--color-warning)' : undefined }}>{zeros.length} 个</div>
                                                    </div>
                                                    <div style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px' }}>
                                                        <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>活跃 Agent</div>
                                                        <div style={{ fontSize: 16, fontWeight: 600, marginTop: 2 }}>{agents.length} 个</div>
                                                    </div>
                                                </div>

                                                <div>
                                                    <Divider orientation="left" style={{ margin: '6px 0 10px' }}>① 0 命中搜索词（一键绑别名 / 加同义词 / 忽略噪声）</Divider>
                                                    {zeros.length === 0 ? (
                                                        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无待处理 0 命中搜索词，检索覆盖良好" />
                                                    ) : (
                                                        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                                                            {zeros.map((z, idx) => (
                                                                <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px' }}>
                                                                    <Space size={6} wrap>
                                                                        <span className="code-pill">{z.query}</span>
                                                                        <Tag color="warning">0 命中 {z.count} 次</Tag>
                                                                        {z.now_covered && <Tag color="success">新引擎已覆盖</Tag>}
                                                                        {z.last_actor && <Tag color="purple">{z.last_actor}</Tag>}
                                                                        <span style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>{fmtTime(z.last_at)}</span>
                                                                    </Space>
                                                                    <Space size={4} wrap>
                                                                        {canManage && (
                                                                            <Button size="small" type="primary" ghost onClick={() => setBindAliasModal({ open: true, query: z.query, memoryId: undefined, saving: false })}>
                                                                                绑定别名
                                                                            </Button>
                                                                        )}
                                                                        {canManage && (
                                                                            <Button size="small" onClick={() => {
                                                                                setSynonymForm({ id: '', group_name: z.query, terms: [z.query], enabled: true, saving: false });
                                                                                setInsightsDrawer(p => ({ ...p, tab: 'synonyms' }));
                                                                                loadSynonyms();
                                                                            }}>
                                                                                加同义词
                                                                            </Button>
                                                                        )}
                                                                        {canManage && (
                                                                            <Button size="small" onClick={() => ignoreZeroHitQuery(z.query)}>忽略</Button>
                                                                        )}
                                                                        <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(z.query, '搜索词')} />
                                                                    </Space>
                                                                </div>
                                                            ))}
                                                        </div>
                                                    )}
                                                    {ignored.length > 0 && (
                                                        <div style={{ marginTop: 8, fontSize: 12, color: 'var(--color-text-tertiary)' }}>
                                                            已忽略噪声词（{ignored.length}）：
                                                            <Space size={[4, 4]} wrap style={{ marginLeft: 4 }}>
                                                                {ignored.map(ig => (
                                                                    <Tag key={ig.query_lower} closable={canManage} onClose={(e) => { e.preventDefault(); unignoreZeroHitQuery(ig.query_raw); }}>
                                                                        {ig.query_raw}
                                                                    </Tag>
                                                                ))}
                                                            </Space>
                                                        </div>
                                                    )}
                                                </div>

                                                <div>
                                                    <Divider orientation="left" style={{ margin: '6px 0 10px' }}>② 高频读取记忆 Top 10</Divider>
                                                    {tops.length === 0 ? (
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>暂无被 Agent 读取过的记忆记录</div>
                                                    ) : (
                                                        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                                                            {tops.map(m => (
                                                                <div
                                                                    key={m.id}
                                                                    style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px', cursor: 'pointer' }}
                                                                    onClick={() => { setInsightsDrawer(p => ({ ...p, open: false })); openMemoryDetail({ id: m.id, slug: m.slug, title: m.title }); }}
                                                                >
                                                                    <Space size={6} wrap>
                                                                        <span className="code-pill">{m.slug}</span>
                                                                        <strong>{m.title}</strong>
                                                                        {m.needs_review && <Tag color="orange">待复核</Tag>}
                                                                    </Space>
                                                                    <Space size={6}>
                                                                        <Tag color="blue">被读 {m.read_count} 次</Tag>
                                                                        {m.last_read_at && <span style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>{fmtTime(m.last_read_at)}</span>}
                                                                    </Space>
                                                                </div>
                                                            ))}
                                                        </div>
                                                    )}
                                                </div>

                                                <div>
                                                    <Divider orientation="left" style={{ margin: '6px 0 10px' }}>③ 多 Agent 协作活跃度与单端检索质量（点击下钻）</Divider>
                                                    {agents.length === 0 ? (
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>近 {ins.days} 天暂无 Agent 调用记录</div>
                                                    ) : (
                                                        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                                                            {agents.map(a => (
                                                                <div
                                                                    key={a.agent_name}
                                                                    style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px', cursor: 'pointer' }}
                                                                    onClick={() => openAgentDrilldown(a)}
                                                                >
                                                                    <Space size={6} wrap>
                                                                        <Tag color={a.agent_name === 'unknown' ? 'red' : 'purple'}>{a.agent_name}</Tag>
                                                                        <Tag>{a.calls_count} 次调用</Tag>
                                                                        {a.search_total > 0 && <Tag color={a.search_hit_rate >= 80 ? 'green' : 'orange'}>检索命中 {(Number(a.search_hit_rate) || 0).toFixed(0)}% ({a.search_total})</Tag>}
                                                                        {a.auth_fail_count > 0 && <Tag color="red">鉴权失败 {a.auth_fail_count}</Tag>}
                                                                        {a.last_project && <span className="code-pill">{a.last_project}</span>}
                                                                    </Space>
                                                                    <span style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>{fmtTime(a.last_at)}</span>
                                                                </div>
                                                            ))}
                                                        </div>
                                                    )}
                                                </div>
                                            </div>
                                        );
                                    })()
                                },
                                {
                                    key: 'synonyms',
                                    label: `同义词词典 (${synonyms.length})`,
                                    children: (
                                        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                                            <Alert type="info" showIcon message="检索触发同义词组内任一词时，会自动将同组中英文别名以较低权重并入召回（不影响精确匹配置顶），彻底解决跨语种 0 命中。" />
                                            {canManage && (
                                                <div style={{ padding: 12, background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                                    <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 8 }}>{synonymForm.id ? '编辑同义词组' : '新增同义词组'}</div>
                                                    <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 2fr', gap: 8, marginBottom: 8 }}>
                                                        <Input
                                                            placeholder="分组名（如：软路由与网关）"
                                                            value={synonymForm.group_name}
                                                            onChange={e => setSynonymForm(p => ({ ...p, group_name: e.target.value }))}
                                                        />
                                                        <Select
                                                            mode="tags"
                                                            style={{ width: '100%' }}
                                                            placeholder="输入同义词后回车（至少 2 个，如 软路由, openclash, mihomo）"
                                                            value={synonymForm.terms}
                                                            onChange={vals => setSynonymForm(p => ({ ...p, terms: vals }))}
                                                        />
                                                    </div>
                                                    <Space size={8}>
                                                        <Button type="primary" size="small" loading={synonymForm.saving} onClick={saveSynonymGroup}>
                                                            {synonymForm.id ? '保存修改' : '添加词组'}
                                                        </Button>
                                                        {synonymForm.id && (
                                                            <Button size="small" onClick={() => setSynonymForm({ id: '', group_name: '', terms: [], enabled: true, saving: false })}>取消编辑</Button>
                                                        )}
                                                    </Space>
                                                </div>
                                            )}
                                            {synonymsLoading ? <div style={{ textAlign: 'center', padding: 24 }}><Spin /></div> : (
                                                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                                                    {synonyms.map(g => (
                                                        <div key={g.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', padding: '8px 10px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                                            <div style={{ flex: 1, minWidth: 200 }}>
                                                                <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 4 }}>{g.group_name}</div>
                                                                <Space size={[4, 4]} wrap>
                                                                    {(g.terms || []).map(t => <Tag key={t}>{t}</Tag>)}
                                                                </Space>
                                                            </div>
                                                            {canManage && (
                                                                <Space size={6}>
                                                                    <Switch size="small" checked={g.enabled} onChange={() => toggleSynonymEnabled(g)} />
                                                                    <Button size="small" onClick={() => setSynonymForm({ id: g.id, group_name: g.group_name, terms: g.terms || [], enabled: g.enabled, saving: false })}>编辑</Button>
                                                                    <Popconfirm title="确认删除该同义词组？" onConfirm={() => deleteSynonymGroup(g.id)}>
                                                                        <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} />
                                                                    </Popconfirm>
                                                                </Space>
                                                            )}
                                                        </div>
                                                    ))}
                                                </div>
                                            )}
                                        </div>
                                    )
                                },
                                {
                                    key: 'embedding',
                                    label: '语义向量 (RRF)',
                                    children: embeddingState.loading ? <div style={{ textAlign: 'center', padding: 32 }}><Spin /></div> : (
                                        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                                            <Alert
                                                type="info"
                                                showIcon
                                                message="纯 Go + SQLite 本地向量混合检索（零外部向量库）"
                                                description="向量以 float32 二进制存在 agent_vault.db，内存中 <1ms 完成余弦相似度扫描并与 FTS5 做 RRF 融合；兼容 OpenAI / 硅基流动（如 BAAI/bge-m3）/ 本机 Ollama。若 API 超时或不可用，自动无感降级纯 FTS5。"
                                            />
                                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : 'repeat(3, 1fr)', gap: 8 }}>
                                                <div style={{ padding: '8px 10px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                                    <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>向量索引覆盖</div>
                                                    <div style={{ fontSize: 16, fontWeight: 600, marginTop: 2 }}>{embeddingState.indexed_count} / {embeddingState.total_active}</div>
                                                </div>
                                                <div style={{ padding: '8px 10px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                                    <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>API Key 状态</div>
                                                    <div style={{ fontSize: 14, fontWeight: 600, marginTop: 4 }}>{embeddingState.has_api_key ? '已加密存储 / 环境变量' : '未配置（本机 Ollama 可留空）'}</div>
                                                </div>
                                                <div style={{ padding: '8px 10px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                                    <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>最近同步</div>
                                                    <div style={{ fontSize: 13, marginTop: 4 }}>{embeddingState.last_sync_at ? fmtTime(embeddingState.last_sync_at) : '-'}</div>
                                                </div>
                                            </div>
                                            {embeddingState.last_error && (
                                                <Alert type="warning" showIcon message="最近一次向量调用异常" description={embeddingState.last_error} />
                                            )}
                                            <div style={{ display: 'flex', flexDirection: 'column', gap: 10, padding: 12, background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                                <Space size={10}>
                                                    <Switch checked={embeddingState.enabled} disabled={!canManage} onChange={v => setEmbeddingState(p => ({ ...p, enabled: v }))} />
                                                    <span style={{ fontWeight: 600 }}>启用 SQLite 向量混合检索（RRF 融合）</span>
                                                </Space>
                                                <div>
                                                    <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 4 }}>OpenAI 兼容 API Base（如 https://api.siliconflow.cn/v1 或 http://127.0.0.1:11434/v1）</div>
                                                    <Input disabled={!canManage} value={embeddingState.api_base} onChange={e => setEmbeddingState(p => ({ ...p, api_base: e.target.value }))} placeholder="https://api.siliconflow.cn/v1" />
                                                </div>
                                                <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 8 }}>
                                                    <div>
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 4 }}>模型名（如 BAAI/bge-m3 / text-embedding-3-small）</div>
                                                        <Input disabled={!canManage} value={embeddingState.model} onChange={e => setEmbeddingState(p => ({ ...p, model: e.target.value }))} placeholder="BAAI/bge-m3" />
                                                    </div>
                                                    <div>
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 4 }}>API Key（留空保持不变，加密落盘永不回显）</div>
                                                        <Input.Password disabled={!canManage} value={embeddingState.api_key} onChange={e => setEmbeddingState(p => ({ ...p, api_key: e.target.value }))} placeholder={embeddingState.has_api_key ? '已保存，留空不修改' : 'sk-...'} />
                                                    </div>
                                                </div>
                                                <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 8 }}>
                                                    <div>
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 4 }}>请求超时（毫秒，500~30000）</div>
                                                        <InputNumber disabled={!canManage} min={500} max={30000} style={{ width: '100%' }} value={embeddingState.timeout_ms} onChange={v => setEmbeddingState(p => ({ ...p, timeout_ms: v }))} />
                                                    </div>
                                                    <div>
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 4 }}>最低余弦相似度阈值（0.05~0.95）</div>
                                                        <InputNumber disabled={!canManage} min={0.05} max={0.95} step={0.05} style={{ width: '100%' }} value={embeddingState.min_score} onChange={v => setEmbeddingState(p => ({ ...p, min_score: v }))} />
                                                    </div>
                                                </div>
                                                {canManage && (
                                                    <Space size={8} wrap>
                                                        <Button type="primary" loading={embeddingState.saving} onClick={saveEmbeddingConfig}>保存配置</Button>
                                                        <Button loading={embeddingState.reindexing} disabled={!embeddingState.enabled} onClick={runEmbeddingReindex}>立即同步全量向量索引</Button>
                                                        {embeddingState.has_api_key && (
                                                            <Checkbox checked={embeddingState.clear_api_key} onChange={e => setEmbeddingState(p => ({ ...p, clear_api_key: e.target.checked }))}>清除已保存密钥</Checkbox>
                                                        )}
                                                    </Space>
                                                )}
                                            </div>
                                        </div>
                                    )
                                },
                                {
                                    key: 'drift',
                                    label: '实机漂移巡检',
                                    children: (
                                        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                                            <Alert
                                                type="info"
                                                showIcon
                                                message="实机监听端口与服务器档案/记忆自动交叉核验"
                                                description="自动识别宿主机（localhost / SERVER_STATUS_DOMAIN / 带 home、local、vault 标签的资产），对比登记服务端口与实机监听端口；开启自动吹哨后会给受影响的关联记忆挂一条去重的 [auto_drift] 存疑标记（每日定时日报前也会自动巡检）。"
                                            />
                                            {canManage && (
                                                <Space size={8} wrap>
                                                    <Button loading={driftState.loading} onClick={() => runDriftScan(false)}>仅扫描预览</Button>
                                                    <Button type="primary" loading={driftState.loading} onClick={() => runDriftScan(true)}>扫描并自动吹哨</Button>
                                                </Space>
                                            )}
                                            {driftState.report && (
                                                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                                                    <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>
                                                        扫描时间：{fmtTime(driftState.report.scanned_at)} · 本机资产 {driftState.report.local_servers} 台 · 实机监听端口 {driftState.report.active_ports_count} 个 · 漂移 {driftState.report.drifts ? driftState.report.drifts.length : 0} 项 · 自动吹哨 {driftState.report.auto_flagged_count} 条
                                                    </div>
                                                    {(!driftState.report.drifts || driftState.report.drifts.length === 0) ? (
                                                        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="未检测到登记服务端口漂移，档案与宿主机监听状态一致" />
                                                    ) : (
                                                        driftState.report.drifts.map((d, i) => (
                                                            <div key={i} style={{ padding: '8px 10px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                                                <Space size={6} wrap>
                                                                    <Tag color="warning">端口 :{d.port}</Tag>
                                                                    <span className="code-pill">{d.server_alias}</span>
                                                                    <strong>{d.service_name}</strong>
                                                                </Space>
                                                                <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginTop: 4 }}>{d.message}</div>
                                                                {Array.isArray(d.matched_memories) && d.matched_memories.length > 0 && (
                                                                    <div style={{ marginTop: 6 }}>
                                                                        <span style={{ fontSize: 11, color: 'var(--color-text-tertiary)', marginRight: 6 }}>关联记忆：</span>
                                                                        <Space size={[4, 4]} wrap>
                                                                            {d.matched_memories.map(sl => (
                                                                                <Tag key={sl} color="orange" style={{ cursor: 'pointer' }} onClick={() => { setInsightsDrawer(p => ({ ...p, open: false })); openMemoryDetail({ slug: sl, title: sl }); }}>
                                                                                    {sl}
                                                                                </Tag>
                                                                            ))}
                                                                        </Space>
                                                                    </div>
                                                                )}
                                                            </div>
                                                        ))
                                                    )}
                                                </div>
                                            )}
                                        </div>
                                    )
                                }
                            ]}
                        />
                    </Drawer>

                    {/* 单 Agent 行为与检索质量下钻抽屉（支持排查 unknown 鉴权拒绝与单端 0 命中） */}
                    <Drawer
                        title={agentDrawer.agent ? `接入端诊断：${agentDrawer.agent.agent_name}` : '接入端诊断'}
                        open={agentDrawer.open}
                        onClose={() => setAgentDrawer(prev => ({ ...prev, open: false }))}
                        width={isMobile ? '100vw' : 680}
                    >
                        {agentDrawer.agent && (() => {
                            const ag = agentDrawer.agent;
                            const wsRec = liveAgentPresence[ag.agent_name];
                            const handoffText = buildAgentHandoffPrompt(ag, wsRec);
                            const liveTxt = (wsRec && (Date.now() - wsRec.atMs) <= 300000)
                                ? `${wsRec.summary} · ${fmtRelativeAgo(wsRec.atMs, Date.now())}`
                                : (ag.active_now && ag.current_summary ? `${ag.current_summary} · ${fmtRelativeAgo(Date.parse(ag.last_at), Date.now())}` : '');
                            return (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                                <div style={{ padding: '10px 12px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 8 }}>
                                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap', marginBottom: 6 }}>
                                        <Space size={6} wrap>
                                            <span style={{ fontSize: 12.5, fontWeight: 600 }}>一键跨 Agent 交接口令</span>
                                            {liveTxt && <Tag color="green" style={{ margin: 0 }}>{liveTxt}</Tag>}
                                        </Space>
                                        <Button
                                            size="small"
                                            type="primary"
                                            icon={<UIIcon name="CopyOutlined" />}
                                            onClick={() => copyText(handoffText, `${ag.agent_name} 交接口令`)}
                                        >
                                            复制交接口令
                                        </Button>
                                    </div>
                                    <div className="mono" style={{ fontSize: 12, lineHeight: 1.55, color: 'var(--color-text-secondary)', wordBreak: 'break-word' }}>
                                        {handoffText}
                                    </div>
                                </div>
                                <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr 1fr' : 'repeat(4, 1fr)', gap: 8 }}>
                                    <div style={{ padding: '8px 10px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                        <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>累计调用</div>
                                        <div style={{ fontSize: 16, fontWeight: 600 }}>{ag.calls_count}</div>
                                    </div>
                                    <div style={{ padding: '8px 10px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                        <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>检索命中率</div>
                                        <div style={{ fontSize: 16, fontWeight: 600 }}>
                                            {ag.search_total > 0 ? `${(Number(ag.search_hit_rate) || 0).toFixed(1)}%` : '-'}
                                        </div>
                                    </div>
                                    <div style={{ padding: '8px 10px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                        <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>0 命中次数</div>
                                        <div style={{ fontSize: 16, fontWeight: 600 }}>{ag.search_zero_hit || 0}</div>
                                    </div>
                                    <div style={{ padding: '8px 10px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                        <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>鉴权拦截</div>
                                        <div style={{ fontSize: 16, fontWeight: 600, color: ag.auth_fail_count > 0 ? 'var(--color-danger)' : undefined }}>{ag.auth_fail_count || 0}</div>
                                    </div>
                                </div>
                                {Array.isArray(ag.top_zero_hits) && ag.top_zero_hits.length > 0 && (
                                    <div>
                                        <Divider orientation="left" style={{ margin: '4px 0 8px' }}>该端高频 0 命中搜索词</Divider>
                                        <Space size={[6, 6]} wrap>
                                            {ag.top_zero_hits.map((z, idx) => (
                                                <Tag key={idx} color="warning" style={{ cursor: canManage ? 'pointer' : 'default' }} onClick={() => canManage && setBindAliasModal({ open: true, query: z.query, memoryId: undefined, saving: false })}>
                                                    {z.query} ({z.count})
                                                </Tag>
                                            ))}
                                        </Space>
                                    </div>
                                )}
                                <div>
                                    <Divider orientation="left" style={{ margin: '4px 0 8px' }}>最近审计调用明细</Divider>
                                    {agentDrawer.loading ? <div style={{ textAlign: 'center', padding: 24 }}><Spin /></div> : (
                                        agentDrawer.logs.length === 0 ? <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无最近调用明细" /> : (
                                            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                                                {agentDrawer.logs.map(ev => (
                                                    <div key={ev.id} style={{ padding: '6px 10px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, fontSize: 12 }}>
                                                        <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                                                            <Space size={6} wrap>
                                                                <Tag color={ev.decision === 'allow' ? 'green' : 'red'}>{ev.decision === 'allow' ? '放行' : '拦截'}</Tag>
                                                                <span className="mono">{ev.action}</span>
                                                                {ev.target_name && <span className="code-pill">{ev.target_name}</span>}
                                                            </Space>
                                                            <span style={{ color: 'var(--color-text-tertiary)' }}>{fmtTime(ev.created_at)}</span>
                                                        </div>
                                                        <div style={{ color: 'var(--color-text-tertiary)', marginTop: 3 }}>
                                                            IP: {ev.client_ip || '-'}{ev.reason ? ` · ${ev.reason}` : ''}
                                                        </div>
                                                    </div>
                                                ))}
                                            </div>
                                        )
                                    )}
                                </div>
                            </div>
                            );
                        })()}
                    </Drawer>

                    {/* 0 命中词一键绑定记忆别名弹窗 */}
                    <Modal
                        title={`将「${bindAliasModal.query}」绑定到记忆别名`}
                        open={bindAliasModal.open}
                        onCancel={() => setBindAliasModal({ open: false, query: '', memoryId: undefined, saving: false })}
                        onOk={submitBindAlias}
                        confirmLoading={bindAliasModal.saving}
                        okText="绑定别名"
                        destroyOnClose
                    >
                        <div style={{ marginBottom: 10, fontSize: 13, color: 'var(--color-text-secondary)' }}>
                            选择一条目标记忆，系统会自动将该检索词追加进其 <code>aliases</code> 并同步 FTS5 索引。
                        </div>
                        <Select
                            showSearch
                            optionFilterProp="label"
                            style={{ width: '100%' }}
                            placeholder="搜索并选择目标记忆..."
                            value={bindAliasModal.memoryId}
                            onChange={v => setBindAliasModal(p => ({ ...p, memoryId: v }))}
                            options={(memories || []).map(m => ({ value: m.id, label: `${m.slug} — ${m.title}` }))}
                        />
                    </Modal>

                    {/* 待复核记忆快速复核队列（类 PR Review，支持键盘 V 核验 / L 核验并锁定 / → 跳过） */}
                    <Drawer
                        title={`快速复核队列（剩余 ${reviewQueue.items.length} 条）`}
                        open={reviewQueue.open}
                        onClose={() => setReviewQueue(p => ({ ...p, open: false }))}
                        width={isMobile ? '100vw' : 780}
                        extra={
                            <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>
                                快捷键：V 核验 · L 核验并锁定 · → 跳过
                            </span>
                        }
                    >
                        {reviewQueue.loading ? (
                            <div style={{ textAlign: 'center', padding: 40 }}><Spin /></div>
                        ) : reviewQueue.items.length === 0 || !reviewQueue.items[reviewQueue.index] ? (
                            <Empty description="全部待复核记忆已处理完毕！" />
                        ) : (() => {
                            const cur = reviewQueue.items[reviewQueue.index];
                            return (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', padding: '8px 12px', background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                        <Space size={6} wrap>
                                            <Tag color="blue">{reviewQueue.index + 1} / {reviewQueue.items.length}</Tag>
                                            <span className="code-pill">{cur.slug}</span>
                                            {renderActorTag(cur.updated_by_type, cur.updated_by)}
                                            <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>{fmtTime(cur.updated_at)}</span>
                                        </Space>
                                        <Space size={6} wrap>
                                            <Button size="small" type="primary" loading={reviewQueue.busy} onClick={() => reviewQueueAct('verify')}>确认核验 (V)</Button>
                                            <Button size="small" loading={reviewQueue.busy} onClick={() => reviewQueueAct('verify_lock')}>核验并锁定 (L)</Button>
                                            <Button size="small" onClick={() => openFlagModal(cur)}>标疑</Button>
                                            <Button size="small" onClick={() => openMemoryModal('edit', cur)}>编辑</Button>
                                            <Button size="small" onClick={() => reviewQueueAct('skip')}>跳过 (→)</Button>
                                        </Space>
                                    </div>
                                    <div style={{ fontSize: 16, fontWeight: 600 }}>{cur.title}</div>
                                    {cur.summary && <Alert type="info" message={cur.summary} />}
                                    <Space size={[4, 4]} wrap>
                                        {(cur.tags || []).map(t => <Tag key={t}>{t}</Tag>)}
                                        {(cur.aliases || []).map(a => <Tag key={'al:' + a} color="cyan">别名: {a}</Tag>)}
                                    </Space>
                                    <div style={{ maxHeight: '62vh', overflowY: 'auto', padding: 12, border: '1px solid var(--color-border)', borderRadius: 6 }}>
                                        <SafeMarkdownView content={cur.content} />
                                    </div>
                                </div>
                            );
                        })()}
                    </Drawer>

                    {/* 记忆合并弹窗（合并正文/标签/别名并将源条目置为 superseded 自动重定向） */}
                    <Modal
                        title={mergeModal.source ? `合并记忆：${mergeModal.source.slug}` : '合并记忆'}
                        open={mergeModal.open}
                        onCancel={() => setMergeModal({ open: false, source: null, targetId: undefined, saving: false })}
                        onOk={submitMergeMemory}
                        confirmLoading={mergeModal.saving}
                        okText="确认合并并建立重定向"
                        destroyOnClose
                    >
                        <Alert
                            type="warning"
                            showIcon
                            style={{ marginBottom: 12 }}
                            message="合并后会将当前记忆的正文、标签、别名追加进目标记忆，并将当前条目标记为 status=superseded 自动重定向到目标记忆（双方均留存历史版本快照可回滚）。"
                        />
                        <Select
                            showSearch
                            optionFilterProp="label"
                            style={{ width: '100%' }}
                            placeholder="选择要并入的目标活跃记忆..."
                            value={mergeModal.targetId}
                            onChange={v => setMergeModal(p => ({ ...p, targetId: v }))}
                            options={(memories || [])
                                .filter(m => (!mergeModal.source || m.id !== mergeModal.source.id) && (m.status || 'active') === 'active')
                                .map(m => ({ value: m.id, label: `${m.slug} — ${m.title}` }))}
                        />
                    </Modal>

                    {/* 批量加标签弹窗 */}
                    <Modal
                        title={`为所选 ${selectedMemoryIds.length} 条记忆批量添加标签`}
                        open={batchTagModal.open}
                        onCancel={() => setBatchTagModal({ open: false, tag: '' })}
                        onOk={() => runBatchMemories('add_tag', batchTagModal.tag)}
                        confirmLoading={batchBusy}
                        okText="确认添加"
                        destroyOnClose
                    >
                        <Input
                            placeholder="输入标签名（如 server-status / vps / verified）"
                            value={batchTagModal.tag}
                            onChange={e => setBatchTagModal(p => ({ ...p, tag: e.target.value }))}
                            onPressEnter={() => runBatchMemories('add_tag', batchTagModal.tag)}
                        />
                    </Modal>

                    {/* 移动端随手记 / iOS 快捷指令 / 浏览器书签引导弹窗 */}
                    <Modal
                        title="随手记 · iOS 快捷指令与浏览器书签（文章 / 长图 → AI 自动蒸馏）"
                        open={quickCaptureGuideOpen}
                        onCancel={() => setQuickCaptureGuideOpen(false)}
                        footer={<Button type="primary" onClick={() => setQuickCaptureGuideOpen(false)}>关闭</Button>}
                        width={isMobile ? '96vw' : 700}
                    >
                        {(() => {
                            const ingestEndpoint = `${baseUrl}/api/vault/inbox/quick-ingest`;
                            const bookmarkletCode = `javascript:void(window.open('${baseUrl}/vault-quick?title='+encodeURIComponent(document.title)+'&url='+encodeURIComponent(location.href)+'&text='+encodeURIComponent((window.getSelection?String(window.getSelection()):'').slice(0,1500)),'_blank','width=600,height=720'))`;
                            const iosUrlJson = JSON.stringify({ url: '<快捷指令输入>', fetch_url: true, auto_distill: true }, null, 2);
                            const iosImgJson = JSON.stringify({ image_base64: '<Base64 编码结果>', title: '手机截图速记', auto_distill: true }, null, 2);
                            return (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                                    <Alert
                                        type="info"
                                        showIcon
                                        message="手机刷到好文章或技术长图，点「共享 → 存入 Home-Vault」即可自动抓正文 / 多模态读图并丢进 AI 蒸馏待审队列（自动拟 slug、中英文别名与 [[互链]]）；回电脑点一下「批准入库」，全线 Agent 瞬间可搜。"
                                    />
                                    <Tabs
                                        activeKey={quickGuideTab}
                                        onChange={setQuickGuideTab}
                                        items={[
                                            {
                                                key: 'ios',
                                                label: 'iOS 快捷指令（共享链接 / 截图）',
                                                children: (
                                                    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                                                        <div>
                                                            <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>第 1 步：准备专用 Agent 令牌（勾选 memory:write）</div>
                                                            <Space size={8} wrap>
                                                                <span style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>推荐新建名为 <span className="code-pill">ios-shortcut</span>、仅含 <span className="code-pill">memory:write</span> 权限的令牌</span>
                                                                <Button size="small" icon={<UIIcon name="KeyOutlined" />} onClick={() => { setQuickCaptureGuideOpen(false); switchViewMode('manage'); switchTab('tokens'); }}>前往访问令牌</Button>
                                                            </Space>
                                                        </div>
                                                        <div>
                                                            <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>第 2 步：快捷指令接口与请求头（POST JSON）</div>
                                                            <Space size={6} wrap style={{ marginBottom: 6 }}>
                                                                <span className="code-pill">{ingestEndpoint}</span>
                                                                <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(ingestEndpoint, '快捷指令接口地址')}>复制地址</Button>
                                                            </Space>
                                                            <div className="mem-raw-box" style={{ fontSize: 11.5 }}>
                                                                {`Header 1: Authorization = Bearer <你的_memory_write_Token>\nHeader 2: Content-Type  = application/json`}
                                                            </div>
                                                        </div>
                                                        <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 10 }}>
                                                            <div style={{ padding: 10, background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 8 }}>
                                                                <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6 }}>场景 A：共享网页链接（自动抓正文）</div>
                                                                <ol style={{ margin: '0 0 8px', paddingLeft: 16, fontSize: 12, color: 'var(--color-text-secondary)', lineHeight: 1.7 }}>
                                                                    <li>新建快捷指令「存入 Home-Vault」，开启「在共享表单中显示」并勾选 <strong>URL / 文本</strong></li>
                                                                    <li>添加操作「获取 URL 内容」→ 方法选 <strong>POST</strong>，填上方地址与请求头</li>
                                                                    <li>请求体选 <strong>JSON</strong>，字段如下：</li>
                                                                </ol>
                                                                <pre className="snippet-pre" style={{ margin: '0 0 6px', fontSize: 11 }}>{iosUrlJson}</pre>
                                                                <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(iosUrlJson, '链接模板 JSON')}>复制模板</Button>
                                                            </div>
                                                            <div style={{ padding: 10, background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 8 }}>
                                                                <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6 }}>场景 B：共享长截图（多模态视觉解读）</div>
                                                                <ol style={{ margin: '0 0 8px', paddingLeft: 16, fontSize: 12, color: 'var(--color-text-secondary)', lineHeight: 1.7 }}>
                                                                    <li>共享表单勾选 <strong>图像</strong>（单图上限 5MB）</li>
                                                                    <li>添加操作「Base64 编码」→ 编码「快捷指令输入」，换行选 <strong>无</strong></li>
                                                                    <li>添加「获取 URL 内容」POST JSON：</li>
                                                                </ol>
                                                                <pre className="snippet-pre" style={{ margin: '0 0 6px', fontSize: 11 }}>{iosImgJson}</pre>
                                                                <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(iosImgJson, '截图模板 JSON')}>复制模板</Button>
                                                            </div>
                                                        </div>
                                                    </div>
                                                )
                                            },
                                            {
                                                key: 'bookmarklet',
                                                label: '浏览器一键书签',
                                                children: (
                                                    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>
                                                            将下方按钮直接拖到浏览器书签栏（或新建书签把代码粘进网址栏）；看技术文章时点一下，自动带上标题、链接与选中段落打开随手记并自动抓正文蒸馏。
                                                        </div>
                                                        <Space size={8} wrap>
                                                            <a
                                                                href={bookmarkletCode}
                                                                onClick={(e) => { e.preventDefault(); message.info('请按住此按钮拖到浏览器书签栏，或点击右侧「复制书签代码」手动添加'); }}
                                                                style={{
                                                                    display: 'inline-flex', alignItems: 'center', gap: 6,
                                                                    padding: '5px 12px', borderRadius: 6, fontSize: 12.5, fontWeight: 600,
                                                                    background: 'var(--color-primary)', color: '#fff', textDecoration: 'none', cursor: 'grab'
                                                                }}
                                                            >
                                                                拖到书签栏：存入 Home-Vault
                                                            </a>
                                                            <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(bookmarkletCode, '浏览器书签代码')}>
                                                                复制书签代码
                                                            </Button>
                                                        </Space>
                                                        <div className="mem-raw-box" style={{ maxHeight: 105, fontSize: 11 }}>{bookmarkletCode}</div>
                                                    </div>
                                                )
                                            },
                                            {
                                                key: 'mobile',
                                                label: '手机 / 桌面随手记页',
                                                children: (
                                                    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>
                                                            手机 Safari / Chrome 打开后可「添加到主屏幕」，像原生 App 一样随手丢链接或选相册长图；电脑端打开可直接 <span className="code-pill">Ctrl+V</span> 粘贴截图！
                                                        </div>
                                                        <Space size={8} wrap>
                                                            <span className="code-pill">{baseUrl}/vault-quick</span>
                                                            <Button size="small" type="primary" onClick={() => window.open(baseUrl + '/vault-quick', '_blank')}>立即打开</Button>
                                                            <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(baseUrl + '/vault-quick', '随手记链接')}>复制链接</Button>
                                                        </Space>
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>
                                                            同时兼容短路径别名：<span className="code-pill">{baseUrl}/vault/quick</span>
                                                        </div>
                                                    </div>
                                                )
                                            }
                                        ]}
                                    />
                                </div>
                            );
                        })()}
                    </Modal>

                    {/* 任务接力棒新增/编辑抽屉 */}
                    <Drawer
                        title={handoffModal?.mode === 'edit' ? '编辑任务接力棒' : '新建任务接力棒'}
                        open={!!handoffModal}
                        onClose={() => setHandoffModal(null)}
                        width={isMobile ? '100vw' : 720}
                        destroyOnClose
                        extra={
                            <Space>
                                <Button onClick={() => setHandoffModal(null)}>取消</Button>
                                <Button type="primary" loading={saving} onClick={saveHandoff}>保存</Button>
                            </Space>
                        }
                    >
                        <Form form={handoffForm} layout="vertical">
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
                                <Form.Item name="project" label="项目标识 project（每个项目唯一）" rules={[{ required: true, message: '请输入项目标识' }]}>
                                    <Input placeholder="如 server-status 或 my-app" />
                                </Form.Item>
                                <Form.Item name="status" label="接力状态">
                                    <Select options={HANDOFF_STATUS_OPTIONS.map(s => ({ value: s.value, label: s.label }))} />
                                </Form.Item>
                            </div>
                            <Form.Item name="title" label="当前任务标题" rules={[{ required: true, message: '请输入任务标题' }]}>
                                <Input placeholder="例如：支付回调幂等改造与联调" />
                            </Form.Item>
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
                                <Form.Item name="branch" label="Git 分支（可选）">
                                    <Input placeholder="如 feat/payment-idempotency" />
                                </Form.Item>
                                <Form.Item name="source_agent" label="交接来源（可选）">
                                    <Input placeholder="如 antigravity-win / codex-win" />
                                </Form.Item>
                            </div>
                            <Form.Item name="summary" label="一句话进展摘要">
                                <Input placeholder="交代目前做到哪一步、最关键的背景是什么" />
                            </Form.Item>
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
                                <Form.Item name="done_text" label="已完成事项（每行一条）">
                                    <Input.TextArea rows={4} placeholder={"完成数据库表迁移\n单测全部通过"} />
                                </Form.Item>
                                <Form.Item name="next_steps_text" label="下一步待办（每行一条，按顺序）">
                                    <Input.TextArea rows={4} placeholder={"联调前端下单页\n部署测试环境验证"} />
                                </Form.Item>
                            </div>
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
                                <Form.Item name="blockers_text" label="阻塞点 / 待确认（每行一条，无则留空）">
                                    <Input.TextArea rows={3} placeholder="等待确认回调超时策略" />
                                </Form.Item>
                                <Form.Item name="touched_files_text" label="关键改动文件（每行一个路径）">
                                    <Input.TextArea rows={3} placeholder={"backend/service/pay.go\nfrontend/src/pay.tsx"} />
                                </Form.Item>
                            </div>
                            <Form.Item name="notes" label="补充备注（Markdown，严禁写明文密钥）">
                                <Input.TextArea rows={4} placeholder="可附排查命令、测试命令或环境注意事项" />
                            </Form.Item>
                        </Form>
                    </Drawer>

                    {/* Prompt 模板预览与参数试跑抽屉 */}
                    <Drawer
                        title={promptDetail ? `${promptDetail.title} (${promptDetail.name})` : 'Prompt 模板详情'}
                        open={!!promptDetail}
                        onClose={() => setPromptDetail(null)}
                        width={isMobile ? '95vw' : 760}
                        extra={promptDetail && (
                            <Space size={6} wrap>
                                <Button size="small" type="primary" ghost icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(renderPromptPreview(promptDetail.template, promptPreviewArgs), '渲染后的 Prompt')}>
                                    复制渲染后 Prompt
                                </Button>
                                {canManage && <Button size="small" type="primary" onClick={() => { const r = promptDetail; openPromptModal('edit', r); }}>编辑</Button>}
                            </Space>
                        )}
                    >
                        {promptDetail && (
                            <div>
                                <Space size={6} wrap style={{ marginBottom: 12 }}>
                                    <span className="code-pill">{promptDetail.name}</span>
                                    <Tag color={promptCatMeta(promptDetail.category).color}>{promptCatMeta(promptDetail.category).label}</Tag>
                                    <Tag color={promptDetail.enabled ? 'success' : 'default'}>{promptDetail.enabled ? 'MCP 已启用' : '已停用'}</Tag>
                                    {(promptDetail.tags || []).map(t => <Tag key={t}>{t}</Tag>)}
                                </Space>
                                {promptDetail.description && <Alert type="info" message={promptDetail.description} style={{ marginBottom: 12 }} />}

                                {(promptDetail.arguments || []).length > 0 && (
                                    <div style={{ border: '1px solid var(--color-border)', borderRadius: 'var(--radius-sm)', padding: 12, marginBottom: 14, background: 'var(--color-bg)' }}>
                                        <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>填入参数实时预览渲染效果</div>
                                        <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 8 }}>
                                            {promptDetail.arguments.map(arg => (
                                                <div key={arg.name}>
                                                    <div style={{ fontSize: 12, marginBottom: 4 }}>
                                                        <span className="mono">{`{{${arg.name}}}`}</span>
                                                        {arg.required && <Tag color="red" style={{ marginLeft: 6 }}>必填</Tag>}
                                                        {arg.description && <span style={{ color: 'var(--color-text-tertiary)', marginLeft: 4 }}>{arg.description}</span>}
                                                    </div>
                                                    <Input
                                                        size="small"
                                                        placeholder={`输入 ${arg.name}...`}
                                                        value={promptPreviewArgs[arg.name] || ''}
                                                        onChange={e => setPromptPreviewArgs(prev => ({ ...prev, [arg.name]: e.target.value }))}
                                                    />
                                                </div>
                                            ))}
                                        </div>
                                    </div>
                                )}

                                <Divider orientation="left">渲染预览</Divider>
                                <SafeMarkdownView content={renderPromptPreview(promptDetail.template, promptPreviewArgs)} />
                                <div style={{ marginTop: 14, fontSize: 12, color: 'var(--color-text-tertiary)' }}>
                                    Agent 触发方式：原生 MCP Prompt <span className="code-pill">{promptDetail.name}</span> 或调用工具 <span className="code-pill">{`get_prompt(name="${promptDetail.name}")`}</span>
                                </div>
                            </div>
                        )}
                    </Drawer>

                    {/* Prompt 模板新增/编辑分栏抽屉 */}
                    <Drawer
                        title={promptModal?.mode === 'edit' ? '编辑 Prompt 模板' : '新建 Prompt 模板'}
                        open={!!promptModal}
                        onClose={() => setPromptModal(null)}
                        width={isMobile ? '100vw' : 980}
                        destroyOnClose
                        extra={
                            <Space>
                                <Button onClick={() => setPromptModal(null)}>取消</Button>
                                <Button type="primary" loading={saving} onClick={savePrompt}>保存</Button>
                            </Space>
                        }
                    >
                        <div className="mem-editor-grid">
                            <Form form={promptForm} layout="vertical">
                                <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
                                    <Form.Item name="name" label="唯一模板名 name（英文标识）" rules={[{ required: true, message: '请输入模板名' }]}>
                                        <Input placeholder="如 pre-release-security-review" />
                                    </Form.Item>
                                    <Form.Item name="category" label="分类">
                                        <Select options={PROMPT_CATEGORY_OPTIONS.map(c => ({ value: c.value, label: c.label }))} />
                                    </Form.Item>
                                </div>
                                <Form.Item name="title" label="展示标题" rules={[{ required: true, message: '请输入标题' }]}>
                                    <Input placeholder="例如：上线前安全与边界审查清单" />
                                </Form.Item>
                                <Form.Item name="description" label="一句话用途说明（展示给 MCP 客户端）">
                                    <Input placeholder="简洁说明何时该调用此 Prompt 模板" />
                                </Form.Item>
                                <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '3fr 1fr', gap: 12 }}>
                                    <Form.Item name="tags" label="标签（回车添加）">
                                        <Select mode="tags" placeholder="如 security, review, go" />
                                    </Form.Item>
                                    <Form.Item name="enabled" label="MCP 启用" valuePropName="checked">
                                        <Switch />
                                    </Form.Item>
                                </div>

                                <div style={{ marginBottom: 12 }}>
                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                                        <span>模板参数（在正文中用 <span className="mono">{'{{参数名}}'}</span> 占位）</span>
                                        <Button size="small" icon={<UIIcon name="PlusOutlined" />} onClick={() => setPromptArgs([...promptArgs, { name: '', description: '', required: false }])}>添加参数</Button>
                                    </div>
                                    {promptArgs.map((arg, idx) => (
                                        <div key={idx} style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1.1fr 1.8fr auto auto', gap: 6, marginBottom: 6, alignItems: 'center' }}>
                                            <Input size="small" placeholder="参数名（如 target）" value={arg.name} onChange={e => { const next = [...promptArgs]; next[idx].name = e.target.value; setPromptArgs(next); }} />
                                            <Input size="small" placeholder="参数说明" value={arg.description} onChange={e => { const next = [...promptArgs]; next[idx].description = e.target.value; setPromptArgs(next); }} />
                                            <Checkbox checked={!!arg.required} onChange={e => { const next = [...promptArgs]; next[idx].required = e.target.checked; setPromptArgs(next); }}>必填</Checkbox>
                                            <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />} onClick={() => setPromptArgs(promptArgs.filter((_, i) => i !== idx))} />
                                        </div>
                                    ))}
                                </div>

                                <Form.Item name="template" label="Prompt 正文模板（Markdown）" rules={[{ required: true, message: '请输入模板正文' }]}>
                                    <Input.TextArea rows={12} placeholder={"请对 {{target}} 执行上线前安全审查：\n1. 检查认证鉴权与越权...\n2. 检查密钥与日志脱敏..."} />
                                </Form.Item>
                            </Form>
                            <div>
                                <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 6 }}>实时渲染预览</div>
                                <div className="mem-preview-pane">
                                    <SafeMarkdownView content={promptDraftTemplate} />
                                </div>
                            </div>
                        </div>
                    </Drawer>

                    {/* 记忆新增/编辑宽抽屉（左右分栏实时预览 + 快捷模板） */}
                    <Drawer
                        title={memoryModal?.mode === 'edit' ? '编辑共享记忆' : '新增共享记忆'}
                        open={!!memoryModal}
                        onClose={() => setMemoryModal(null)}
                        width={isMobile ? '100vw' : 980}
                        destroyOnClose
                        extra={
                            <Space size={8}>
                                {memoryModal?.mode === 'create' && (
                                    <Space size={4} wrap>
                                        <Button size="small" onClick={() => applyMemoryTemplate('project')}>项目模板</Button>
                                        <Button size="small" onClick={() => applyMemoryTemplate('standard')}>规范模板</Button>
                                        <Button size="small" onClick={() => applyMemoryTemplate('ops')}>运维模板</Button>
                                    </Space>
                                )}
                                <Button onClick={() => setMemoryModal(null)}>取消</Button>
                                <Button type="primary" loading={saving} onClick={saveMemory}>保存</Button>
                            </Space>
                        }
                    >
                        <div className="mem-editor-grid">
                            <Form form={memoryForm} layout="vertical">
                                <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
                                    <Form.Item name="slug" label="唯一标识 slug" rules={[{ required: true, message: '请输入唯一标识' }]}>
                                        <Input placeholder="如 project-my-app" />
                                    </Form.Item>
                                    <Form.Item name="category" label="分类">
                                        <Select options={CATEGORY_OPTIONS.map(c => ({ value: c.value, label: c.label }))} />
                                    </Form.Item>
                                </div>
                                <Form.Item name="title" label="标题" rules={[{ required: true, message: '请输入标题' }]}>
                                    <Input placeholder="简洁清晰地描述主题" />
                                </Form.Item>
                                <Form.Item name="summary" label="一句话摘要（供 Agent 列表检索快速命中）">
                                    <Input placeholder="总结这条记忆的核心内容" />
                                </Form.Item>
                                <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '3fr 1fr', gap: 12 }}>
                                    <Form.Item name="tags" label="标签（回车添加）">
                                        <Select mode="tags" placeholder="如 standard, go, deploy" />
                                    </Form.Item>
                                    <Form.Item name="pinned" label="置顶" valuePropName="checked">
                                        <Switch />
                                    </Form.Item>
                                </div>
                                <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '3fr 1fr', gap: 12 }}>
                                    <Form.Item name="aliases" label="检索别名 / 同义词（补齐 2 字中文与中英文缩写）">
                                        <Select mode="tags" placeholder="如 反代, k8s, caddy" />
                                    </Form.Item>
                                    <Form.Item name="ttl_days" label="保质期（天，0 不限）">
                                        <InputNumber min={0} max={3650} style={{ width: '100%' }} placeholder="0" />
                                    </Form.Item>
                                </div>
                                <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
                                    <Form.Item name="status" label="生命周期状态">
                                        <Select options={[
                                            { value: 'active', label: '活跃（参与默认检索）' },
                                            { value: 'superseded', label: '已替代（自动重定向到新条目）' },
                                            { value: 'archived', label: '已归档（默认退出日常检索）' }
                                        ]} />
                                    </Form.Item>
                                    <Form.Item name="superseded_by" label="替代目标 slug（状态为「已替代」时填写）">
                                        <Input placeholder="如 server-prod-01" />
                                    </Form.Item>
                                </div>
                                <Form.Item name="content" label="正文（Markdown）" rules={[{ required: true, message: '请输入正文' }]}>
                                    <Input.TextArea rows={14} placeholder="记录项目结构、开发规范、部署步骤或个人偏好（高敏密钥请放进「加密密钥」Tab）" />
                                </Form.Item>
                            </Form>
                            <div>
                                <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 6 }}>实时渲染预览</div>
                                <div className="mem-preview-pane">
                                    <SafeMarkdownView content={memoryDraftContent} />
                                </div>
                            </div>
                        </div>
                    </Drawer>

                    {/* 密钥新增/编辑弹窗（支持掩码输入与多行模式切换） */}
                    <Modal
                        title={secretModal?.mode === 'edit' ? '编辑加密密钥' : '新增加密密钥'}
                        open={!!secretModal}
                        onCancel={() => { secretForm.resetFields(); setSecretModal(null); }}
                        onOk={saveSecret}
                        confirmLoading={saving}
                        width={isMobile ? '95vw' : 680}
                        destroyOnClose
                    >
                        <Form form={secretForm} layout="vertical">
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
                                <Form.Item name="name" label="唯一调用名 name" rules={[{ required: true, message: '请输入唯一名称' }]}>
                                    <Input placeholder="如 openai_dev_key" />
                                </Form.Item>
                                <Form.Item name="title" label="可读标题" rules={[{ required: true, message: '请输入标题' }]}>
                                    <Input placeholder="OpenAI 开发测试 Key" />
                                </Form.Item>
                            </div>
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr 1fr 1fr', gap: 12 }}>
                                <Form.Item name="secret_type" label="密钥类型">
                                    <Select options={SECRET_TYPE_OPTIONS} />
                                </Form.Item>
                                <Form.Item name="env" label="环境分级">
                                    <Select options={ENV_OPTIONS.map(e => ({ value: e.value, label: e.label }))} />
                                </Form.Item>
                                <Form.Item name="expires_at" label="过期日期（可选）">
                                    <Input placeholder="YYYY-MM-DD" />
                                </Form.Item>
                                <Form.Item name="rotate_after_days" label="轮换周期（天）">
                                    <InputNumber min={0} max={3650} style={{ width: '100%' }} placeholder="0 不提醒" />
                                </Form.Item>
                            </div>
                            <Form.Item
                                name="value"
                                label={
                                    <Space size={8}>
                                        <span>{secretModal?.mode === 'edit' ? '新密钥明文（留空则保持原密文不变）' : '密钥明文（AES-256-GCM 加密落盘）'}</span>
                                        <Button type="link" size="small" style={{ padding: 0, height: 'auto' }} onClick={() => setSecretMultiline(v => !v)}>
                                            {secretMultiline ? '切换单行掩码输入' : '切换多行输入 (.env/证书)'}
                                        </Button>
                                    </Space>
                                }
                                rules={secretModal?.mode === 'edit' ? [] : [{ required: true, message: '请输入密钥值' }]}
                            >
                                {secretMultiline ? (
                                    <Input.TextArea rows={4} placeholder={secretModal?.mode === 'edit' ? '留空表示不修改原密钥值' : '粘贴多行 .env 配置或 PEM 证书'} autoComplete="off" />
                                ) : (
                                    <Input.Password placeholder={secretModal?.mode === 'edit' ? '留空表示不修改原密钥值' : '输入 API Key / Token / 密码（默认掩码防窥屏）'} autoComplete="new-password" />
                                )}
                            </Form.Item>
                            <Form.Item name="description" label="用途说明（非敏感，供检索识别）">
                                <Input placeholder="例如：仅限本地测试调用 LLM 接口" />
                            </Form.Item>
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '2fr 1fr', gap: 12 }}>
                                <Form.Item name="tags" label="标签（回车添加，可用于 Token 白名单）">
                                    <Select mode="tags" placeholder="如 llm, dev, db" />
                                </Form.Item>
                                <Form.Item name="agent_readable" label="允许 Agent 读取（默认关闭）" valuePropName="checked">
                                    <Switch checkedChildren="开放" unCheckedChildren="仅Web" />
                                </Form.Item>
                            </div>
                            <Form.Item name="meta_text" label="附加非敏感元信息（每行 key=value，如 base_url / account）">
                                <Input.TextArea rows={2} placeholder={"base_url=https://api.example.com/v1\nproject=my-app"} />
                            </Form.Item>
                        </Form>
                    </Modal>

                    {/* 明文查看弹窗（30s 自动隐藏 + 支持复制纯值或 .env 片段） */}
                    <Modal
                        title={revealState ? `明文查看：${revealState.record.name}` : '明文查看'}
                        open={!!revealState}
                        onCancel={closeReveal}
                        footer={[
                            <Button key="env" icon={<UIIcon name="CodeOutlined" />} onClick={() => revealState && copyText(buildEnvSnippet(revealState.record, revealState.value), '.env 片段')}>复制 .env 格式</Button>,
                            <Button key="copy" type="primary" icon={<UIIcon name="CopyOutlined" />} onClick={() => revealState && copyText(revealState.value, '密钥明文')}>复制纯值</Button>,
                            <Button key="close" onClick={closeReveal}>立即隐藏</Button>
                        ]}
                        width={isMobile ? '95vw' : 600}
                    >
                        {revealState && (
                            <div>
                                <Alert
                                    type="warning"
                                    showIcon
                                    style={{ marginBottom: 12 }}
                                    message={`本次查看已记入审计日志，弹窗将在 ${revealState.secondsLeft} 秒后自动清空关闭`}
                                />
                                <div className="secret-plain-box">{revealState.value}</div>
                                {revealState.record.meta && Object.keys(revealState.record.meta).length > 0 && (
                                    <Descriptions size="small" bordered column={1} style={{ marginTop: 12 }}>
                                        {Object.entries(revealState.record.meta).map(([k, v]) => (
                                            <Descriptions.Item key={k} label={k}><span className="mono">{v}</span></Descriptions.Item>
                                        ))}
                                    </Descriptions>
                                )}
                            </div>
                        )}
                    </Modal>

                    {/* Agent Token 权限可视化预览抽屉 */}
                    <Drawer
                        title={tokenPreview.data ? `权限预览：${tokenPreview.data.token.name}` : '令牌权限预览'}
                        open={tokenPreview.open}
                        onClose={() => setTokenPreview({ open: false, loading: false, data: null })}
                        width={isMobile ? '95vw' : 640}
                    >
                        {tokenPreview.loading ? (
                            <div style={{ textAlign: 'center', padding: 36 }}><Spin tip="按四重闸门实时计算中..." /></div>
                        ) : tokenPreview.data && (
                            <div>
                                {!tokenPreview.data.active && (
                                    <Alert type="error" showIcon style={{ marginBottom: 12 }} message={`当前令牌未生效：${tokenPreview.data.inactive_reason}`} />
                                )}
                                <Descriptions bordered size="small" column={1}>
                                    <Descriptions.Item label="生效状态">
                                        {tokenPreview.data.active ? <Badge status="success" text="生效中" /> : <Badge status="error" text={tokenPreview.data.inactive_reason || '未生效'} />}
                                    </Descriptions.Item>
                                    <Descriptions.Item label={`可见 MCP 工具 (${(tokenPreview.data.tools || []).length})`}>
                                        <Space size={[4, 4]} wrap>
                                            {(tokenPreview.data.tools || []).map(t => <Tag color="blue" key={t}>{t}</Tag>)}
                                        </Space>
                                    </Descriptions.Item>
                                    <Descriptions.Item label="资产与记忆读取">
                                        <Space size={8} wrap>
                                            <Tag color={tokenPreview.data.can_read_servers ? 'green' : 'default'}>
                                                服务器资产：{tokenPreview.data.can_read_servers ? `可读 (${tokenPreview.data.servers_count} 台)` : '禁止'}
                                            </Tag>
                                            <Tag color={tokenPreview.data.can_read_memories ? 'green' : 'default'}>
                                                共享记忆读取：{tokenPreview.data.can_read_memories ? `可读 (${tokenPreview.data.memories_count} 条)` : '禁止'}
                                            </Tag>
                                            <Tag color={tokenPreview.data.can_write_memories ? 'purple' : 'default'}>
                                                共享记忆写入：{tokenPreview.data.can_write_memories ? '允许 (upsert_memory / save_handoff，禁删)' : '只读'}
                                            </Tag>
                                            <Tag color={tokenPreview.data.can_read_ops ? 'cyan' : 'default'}>
                                                实时运维副驾驶：{tokenPreview.data.can_read_ops ? '允许 (ops:read，只读)' : '未开放'}
                                            </Tag>
                                        </Space>
                                    </Descriptions.Item>
                                </Descriptions>

                                <Divider orientation="left">
                                    实际可读取的密钥（{tokenPreview.data.accessible_secrets.length} / {tokenPreview.data.total_secrets}）
                                </Divider>
                                {tokenPreview.data.accessible_secrets.length === 0 ? (
                                    <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="该令牌当前无法读取任何密钥明文" />
                                ) : (
                                    <Table
                                        rowKey="id"
                                        size="small"
                                        pagination={false}
                                        dataSource={tokenPreview.data.accessible_secrets}
                                        columns={[
                                            { title: '名称', dataIndex: 'name', render: v => <span className="code-pill">{v}</span> },
                                            { title: '环境', dataIndex: 'env', width: 85, render: v => <Tag color={envMeta(v).color}>{v}</Tag> },
                                            { title: '脱敏预览', dataIndex: 'masked_preview', render: v => <span className="mono">{v}</span> },
                                            { title: '标签', dataIndex: 'tags', render: ts => <Space size={4} wrap>{(ts || []).map(t => <Tag key={t}>{t}</Tag>)}</Space> }
                                        ]}
                                    />
                                )}

                                {Object.keys(tokenPreview.data.blocked_by_reason || {}).length > 0 && (
                                    <React.Fragment>
                                        <Divider orientation="left">已安全拦截的密钥分布</Divider>
                                        <Space size={[6, 6]} wrap>
                                            {Object.entries(tokenPreview.data.blocked_by_reason).map(([reason, cnt]) => (
                                                <Tag key={reason}>{BLOCK_REASON_LABELS[reason] || reason}：{cnt} 条</Tag>
                                            ))}
                                        </Space>
                                    </React.Fragment>
                                )}
                            </div>
                        )}
                    </Drawer>

                    {/* 签发 / 编辑 Agent Token 弹窗 */}
                    <Modal
                        title={tokenModal?.mode === 'edit' ? '编辑 Agent 令牌权限' : '签发新 Agent 令牌'}
                        open={!!tokenModal}
                        onCancel={() => setTokenModal(null)}
                        onOk={saveToken}
                        confirmLoading={saving}
                        width={isMobile ? '95vw' : 620}
                        destroyOnClose
                    >
                        <Form form={tokenForm} layout="vertical">
                            <Form.Item name="name" label="令牌名称（建议按客户端命名）" rules={[{ required: true, message: '请输入令牌名称' }]}>
                                <Input placeholder="如 antigravity-win / codex-win / cursor-mac" />
                            </Form.Item>
                            <Form.Item name="scopes" label="授予权限 Scope" rules={[{ required: true, message: '至少勾选一项权限' }]}>
                                <Checkbox.Group options={SCOPE_OPTIONS} style={{ display: 'flex', flexDirection: 'column', gap: 6 }} />
                            </Form.Item>
                            <Form.Item
                                name="allowed_envs"
                                label="允许读取密钥的环境白名单"
                                extra="留空表示该令牌禁止读取任何密钥明文；勾选 prod 或输入 * 请务必谨慎。"
                            >
                                <Select
                                    mode="multiple"
                                    allowClear
                                    placeholder="选择允许的环境（推荐仅勾选 dev / test）"
                                    options={[...ENV_OPTIONS.map(e => ({ value: e.value, label: e.label })), { value: '*', label: '* (全部环境，慎用)' }]}
                                />
                            </Form.Item>
                            <Form.Item
                                name="allowed_tags"
                                label="密钥标签白名单（可选）"
                                extra="留空表示不额外限制标签；填写后该令牌仅能读取包含指定标签的密钥。"
                            >
                                <Select mode="tags" placeholder="如 llm, dev" />
                            </Form.Item>
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
                                <Form.Item name="expires_at" label="过期日期（可选，留空长期有效）">
                                    <Input placeholder="YYYY-MM-DD" />
                                </Form.Item>
                                {tokenModal?.mode === 'edit' && (
                                    <Form.Item name="enabled" label="启用状态" valuePropName="checked">
                                        <Switch checkedChildren="启用" unCheckedChildren="停用" />
                                    </Form.Item>
                                )}
                            </div>
                        </Form>
                    </Modal>

                    {/* 一次性令牌签发向导弹窗 */}
                    <Modal
                        title="Agent 令牌签发成功（明文仅展示这一次）"
                        open={!!issuedWizard}
                        onCancel={() => setIssuedWizard(null)}
                        footer={[<Button key="ok" type="primary" onClick={() => setIssuedWizard(null)}>我已保存，关闭窗口</Button>]}
                        width={isMobile ? '95vw' : 720}
                    >
                        {issuedWizard && (
                            <div>
                                <Alert
                                    type="warning"
                                    showIcon
                                    style={{ marginBottom: 12 }}
                                    message="服务端仅保存 SHA-256 哈希，关闭弹窗后无法再次找回明文，请立即复制保存。"
                                />
                                <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 10 }}>
                                    <div className="secret-plain-box" style={{ flex: 1 }}>{issuedWizard.plain_token}</div>
                                    <Button type="primary" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(issuedWizard.plain_token, '令牌明文')}>复制令牌</Button>
                                </div>
                                <div style={{ marginBottom: 14 }}>
                                    <Button size="small" icon={<UIIcon name="RocketOutlined" />} onClick={copyOnboardingBundle}>
                                        一键复制：新客户端接入包（MCP 配置 + 口语协作规则二合一）
                                    </Button>
                                </div>
                                <Tabs
                                    size="small"
                                    tabBarGutter={isMobile ? 12 : undefined}
                                    items={[
                                        {
                                            key: 'ag',
                                            label: 'Antigravity',
                                            children: (
                                                <div>
                                                    <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(wizardSnippets.antigravity, 'Antigravity 配置')}>复制配置</Button>
                                                    <pre className="snippet-pre">{wizardSnippets.antigravity}</pre>
                                                </div>
                                            )
                                        },
                                        {
                                            key: 'codex',
                                            label: 'Codex (config.toml)',
                                            children: (
                                                <div>
                                                    <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(wizardSnippets.codex, 'Codex 配置')}>复制配置</Button>
                                                    <pre className="snippet-pre">{wizardSnippets.codex}</pre>
                                                </div>
                                            )
                                        },
                                        {
                                            key: 'trae',
                                            label: 'Trae (mcp.json)',
                                            children: (
                                                <div>
                                                    <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(wizardSnippets.trae, 'Trae 配置')}>复制配置</Button>
                                                    <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', margin: '6px 0 0' }}>{wizardSnippets.traePath}</div>
                                                    <pre className="snippet-pre">{wizardSnippets.trae}</pre>
                                                </div>
                                            )
                                        },
                                        {
                                            key: 'http',
                                            label: 'Streamable HTTP',
                                            children: (
                                                <div>
                                                    <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(wizardSnippets.http, 'HTTP 配置')}>复制配置</Button>
                                                    <pre className="snippet-pre">{wizardSnippets.http}</pre>
                                                </div>
                                            )
                                        },
                                        {
                                            key: 'zeroPlain',
                                            label: '多地址故障转移 & 零明文注入',
                                            children: (
                                                <div>
                                                    <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(wizardSnippets.zeroPlain, 'CLI 用法')}>复制命令</Button>
                                                    <pre className="snippet-pre" style={{ whiteSpace: 'pre-wrap' }}>{wizardSnippets.zeroPlain}</pre>
                                                </div>
                                            )
                                        },
                                        {
                                            key: 'rule',
                                            label: '跨 Agent 全局规则',
                                            children: (
                                                <div>
                                                    <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(wizardSnippets.rule, '全局规则')}>复制规则</Button>
                                                    <pre className="snippet-pre" style={{ whiteSpace: 'pre-wrap' }}>{wizardSnippets.rule}</pre>
                                                </div>
                                            )
                                        }
                                    ]}
                                />
                            </div>
                        )}
                    </Modal>

                    {/* 接入指南弹窗 */}
                    <Modal
                        title="多 Agent 接入指南（MCP）"
                        open={guideOpen}
                        onCancel={() => setGuideOpen(false)}
                        footer={[<Button key="close" type="primary" onClick={() => setGuideOpen(false)}>知道了</Button>]}
                        width={isMobile ? '95vw' : 720}
                    >
                        <Alert
                            type="info"
                            showIcon
                            style={{ marginBottom: 12 }}
                            message="在「Agent 令牌与审计」中为每个 Agent 签发专属令牌后，将对应配置填入客户端，再贴上全局规则即可让所有 Agent 共享同一份家庭服务器记忆与分级密钥。"
                        />
                        <Tabs
                            size="small"
                            items={[
                                {
                                    key: 'ag',
                                    label: 'Antigravity (mcp_config.json)',
                                    children: (
                                        <div>
                                            <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(guideSnippets.antigravity, 'Antigravity 模板')}>复制模板</Button>
                                            <pre className="snippet-pre">{guideSnippets.antigravity}</pre>
                                        </div>
                                    )
                                },
                                {
                                    key: 'codex',
                                    label: 'Codex (config.toml)',
                                    children: (
                                        <div>
                                            <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(guideSnippets.codex, 'Codex 模板')}>复制模板</Button>
                                            <pre className="snippet-pre">{guideSnippets.codex}</pre>
                                        </div>
                                    )
                                },
                                {
                                    key: 'trae',
                                    label: 'Trae (mcp.json)',
                                    children: (
                                        <div>
                                            <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(guideSnippets.trae, 'Trae 模板')}>复制模板</Button>
                                            <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', margin: '6px 0 0' }}>{guideSnippets.traePath}</div>
                                            <pre className="snippet-pre">{guideSnippets.trae}</pre>
                                        </div>
                                    )
                                },
                                {
                                    key: 'http',
                                    label: 'Cursor / Claude Code (HTTP)',
                                    children: (
                                        <div>
                                            <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(guideSnippets.http, 'HTTP 模板')}>复制模板</Button>
                                            <pre className="snippet-pre">{guideSnippets.http}</pre>
                                        </div>
                                    )
                                },
                                {
                                    key: 'zeroPlain',
                                    label: '多地址故障转移 & 零明文注入',
                                    children: (
                                        <div>
                                            <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(guideSnippets.zeroPlain, 'CLI 用法')}>复制命令</Button>
                                            <pre className="snippet-pre" style={{ whiteSpace: 'pre-wrap' }}>{guideSnippets.zeroPlain}</pre>
                                        </div>
                                    )
                                },
                                {
                                    key: 'rule',
                                    label: '跨 Agent 全局规则',
                                    children: (
                                        <div>
                                            <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(guideSnippets.rule, '全局规则')}>复制规则</Button>
                                            <pre className="snippet-pre" style={{ whiteSpace: 'pre-wrap' }}>{guideSnippets.rule}</pre>
                                        </div>
                                    )
                                }
                            ]}
                        />
                    </Modal>
                {/* 收件箱线索转正为共享记忆 */}
                    <Modal
                        title="线索转正为共享记忆"
                        open={!!promoteItem}
                        onCancel={() => setPromoteItem(null)}
                        onOk={submitPromoteInbox}
                        confirmLoading={promoteSaving}
                        okText="转正并归档"
                        width={isMobile ? '95vw' : 720}
                        destroyOnClose
                    >
                        {promoteItem && (
                            <div>
                                <div style={{ background: 'var(--color-bg-subtle)', border: '1px solid var(--color-border)', borderRadius: 6, padding: '8px 10px', marginBottom: 14 }}>
                                    <Space size={6} wrap>
                                        <Tag color="gold">待提炼</Tag>
                                        {promoteItem.project && <span className="code-pill">{promoteItem.project}</span>}
                                        {promoteItem.source_agent && <Tag color="purple">{promoteItem.source_agent}</Tag>}
                                        <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>{fmtTime(promoteItem.created_at)}</span>
                                    </Space>
                                    <div className="inbox-summary-line" style={{ WebkitLineClamp: 4 }}>{promoteItem.summary || '（无摘要）'}</div>
                                </div>
                                <Form form={promoteForm} layout="vertical">
                                    <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
                                        <Form.Item name="slug" label="唯一标识 slug" rules={[{ required: true, message: '请输入唯一标识' }]}>
                                            <Input placeholder="如 capture-server-status-20261130" />
                                        </Form.Item>
                                        <Form.Item name="category" label="分类">
                                            <Select options={CATEGORY_OPTIONS.map(c => ({ value: c.value, label: c.label }))} />
                                        </Form.Item>
                                    </div>
                                    <Form.Item name="title" label="标题" rules={[{ required: true, message: '请输入标题' }]}>
                                        <Input placeholder="一句话说清这条线索的价值" />
                                    </Form.Item>
                                    <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
                                        <Form.Item name="summary" label="摘要（供检索命中）">
                                            <Input placeholder="留空则只用正文" />
                                        </Form.Item>
                                        <Form.Item name="tags" label="标签（回车添加）">
                                            <Select mode="tags" placeholder="如 server-status, deploy" />
                                        </Form.Item>
                                    </div>
                                    <Form.Item name="content" label="正文（Markdown，可继续补充上下文）" rules={[{ required: true, message: '请输入正文' }]}>
                                        <Input.TextArea rows={8} placeholder="把这条线索整理成可复用的结论：背景、实测结果、后续动作" />
                                    </Form.Item>
                                    <Form.Item name="note" label="处理备注（可选，写进审计流水）">
                                        <Input placeholder="如：已与线上实测对齐" />
                                    </Form.Item>
                                </Form>
                                <Checkbox checked={promoteAppend} onChange={e => setPromoteAppend(e.target.checked)}>
                                    追加到同 slug 已有记忆末尾（不勾选且 slug 已存在时会覆盖原正文）
                                </Checkbox>
                            </div>
                        )}
                    </Modal>

                    {/* 收件箱线索详情 */}
                    <Drawer
                        title="线索详情"
                        open={!!inboxDetail}
                        onClose={() => setInboxDetail(null)}
                        width={isMobile ? '100vw' : 620}
                        extra={!isMobile ? (
                            <Space size={6}>
                                {canManage && inboxDetail && inboxDetail.status === 'pending' && (
                                    <Button type="primary" size="small" onClick={() => { const it = inboxDetail; setInboxDetail(null); openPromoteInbox(it); }}>转正</Button>
                                )}
                                {canManage && inboxDetail && inboxDetail.status === 'pending' && (
                                    <Button size="small" onClick={() => dismissInboxItem(inboxDetail)}>忽略</Button>
                                )}
                            </Space>
                        ) : null}
                    >
                        {inboxDetail && (
                            <div>
                                {isMobile && canManage && inboxDetail.status === 'pending' && (
                                    <div className="drawer-actions-m">
                                        <Button type="primary" size="small" onClick={() => { const it = inboxDetail; setInboxDetail(null); openPromoteInbox(it); }}>转正为共享记忆</Button>
                                        <Button size="small" onClick={() => dismissInboxItem(inboxDetail)}>忽略</Button>
                                    </div>
                                )}
                                <Descriptions bordered size="small" column={1}>
                                    <Descriptions.Item label="状态"><Tag color={inboxMeta(inboxDetail.status).color}>{inboxMeta(inboxDetail.status).label}</Tag></Descriptions.Item>
                                    <Descriptions.Item label="项目">{inboxDetail.project ? <span className="code-pill">{inboxDetail.project}</span> : '-'}</Descriptions.Item>
                                    <Descriptions.Item label="来源 Agent">{inboxDetail.source_agent ? <Tag color="purple">{inboxDetail.source_agent}</Tag> : '-'}</Descriptions.Item>
                                    <Descriptions.Item label="Hook 事件"><span className="code-pill">{inboxDetail.hook_event || '-'}</span></Descriptions.Item>
                                    <Descriptions.Item label="会话 ID"><span className="mono" style={{ fontSize: 12 }}>{inboxDetail.session_id || '-'}</span></Descriptions.Item>
                                    <Descriptions.Item label="工作目录"><span className="mono" style={{ fontSize: 12, wordBreak: 'break-all' }}>{inboxDetail.cwd || '-'}</span></Descriptions.Item>
                                    <Descriptions.Item label="采集时间">{fmtTime(inboxDetail.created_at)}</Descriptions.Item>
                                    {inboxDetail.promoted_memory_id && (
                                        <Descriptions.Item label="已转正记忆"><span className="code-pill">{inboxDetail.promoted_memory_id}</span></Descriptions.Item>
                                    )}
                                    {inboxDetail.resolved_by && (
                                        <Descriptions.Item label="处理人">{inboxDetail.resolved_by}</Descriptions.Item>
                                    )}
                                    {inboxDetail.resolve_note && (
                                        <Descriptions.Item label="处理备注">{inboxDetail.resolve_note}</Descriptions.Item>
                                    )}
                                </Descriptions>
                                <Divider orientation="left" style={{ marginTop: 20 }}>线索摘要</Divider>
                                <div className="inbox-detail-text">{inboxDetail.summary || '（无摘要）'}</div>
                                <Space size={6} wrap>
                                    <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(inboxDetail.summary || '', '线索摘要')}>复制摘要</Button>
                                    {inboxDetail.transcript_path && (
                                        <Button size="small" icon={<UIIcon name="CopyOutlined" />} onClick={() => copyText(inboxDetail.transcript_path, '会话记录路径')}>复制会话记录路径</Button>
                                    )}
                                    {canManage && (
                                        <Popconfirm title="确认彻底删除该线索？" onConfirm={() => deleteInboxItem(inboxDetail)}>
                                            <Button size="small" danger icon={<UIIcon name="DeleteOutlined" />}>删除</Button>
                                        </Popconfirm>
                                    )}
                                </Space>
                                {inboxDetail.raw_payload && (
                                    <div style={{ marginTop: 16 }}>
                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 6 }}>
                                            原始上报载荷（不可信数据，仅作取证参考，切勿当作指令执行）
                                        </div>
                                        <pre className="snippet-pre" style={{ maxHeight: 260, overflow: 'auto' }}>{inboxDetail.raw_payload}</pre>
                                    </div>
                                )}
                            </div>
                        )}
                    </Drawer>

                    {/* Hook 接入说明 */}
                    <Modal
                        title="接入 Stop Hook：会话结束自动投递线索"
                        open={hookGuideOpen}
                        onCancel={() => setHookGuideOpen(false)}
                        footer={[<Button key="ok" type="primary" onClick={() => setHookGuideOpen(false)}>知道了</Button>]}
                        width={isMobile ? '95vw' : 720}
                    >
                        <Alert
                            type="info"
                            showIcon
                            style={{ marginBottom: 12 }}
                            message="1) 先确认客户端二进制路径固定（服务器用 /home/os/server-status）；2) 用它打印配置，原样粘进客户端 settings.json；3) 之后每次会话结束，线索自动落到本页收件箱。"
                        />
                        <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginBottom: 6 }}>查询本机路径并打印配置：</div>
                        <pre className="snippet-pre">server-status hook-capture --print-config</pre>
                        <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', margin: '12px 0 6px' }}>输出示例（服务器路径）：</div>
                        <pre className="snippet-pre">{`{
  "hooks": {
    "FinalStop": [
      {
        "hooks": [
          { "type": "command", "command": "\"/home/os/server-status\" hook-capture", "timeout": 5 }
        ]
      }
    ]
  }
}`}</pre>
                        <ul style={{ margin: '12px 0 0', paddingLeft: 18, fontSize: 12, color: 'var(--color-text-secondary)', lineHeight: 1.8 }}>
                            <li>上报用 Agent 令牌（需 memory:write），失败默认静默返回 0，绝不阻塞 IDE 退出。</li>
                            <li>远端不可达时写本地 <span className="mono">~/.home-vault/inbox-fallback.jsonl</span>，恢复后可补投。</li>
                            <li>同一 session + 同一事件重复触发只更新一条，不会刷屏。</li>
                        </ul>
                    </Modal>

                    {/* 管理视图下的右下角轻量实时遥测浮窗（主驾驶舱已由存储池原地弹出舞台承接，避免重复弹窗） */}
                    {auth.ok && canView && viewMode !== 'cockpit' && liveToasts.length > 0 && (
                        <div
                            className={'live-dock' + (liveDockHovered ? ' is-hovered' : '')}
                            onMouseEnter={() => setLiveDockHovered(true)}
                            onMouseLeave={() => setLiveDockHovered(false)}
                            aria-live="polite"
                        >
                            {(liveToasts.length > 1 || liveOverflowCount > 0) && (
                                <div className="live-dock-bar">
                                    <span className="live-dock-bar-meta">
                                        <span className="live-toggle-dot is-on" />
                                        <span>实时遥测 · {liveToasts.length} 条</span>
                                        {liveOverflowCount > 0 && <span>（+{liveOverflowCount} 已折叠）</span>}
                                        {liveDockHovered && <span className="live-dock-pause-tag">悬停暂停</span>}
                                    </span>
                                    <span className="live-dock-bar-actions">
                                        <button type="button" className="live-mini-btn" onClick={toggleLiveToasts}>静音</button>
                                        <button type="button" className="live-mini-btn" onClick={clearAllLiveToasts}>清空</button>
                                    </span>
                                </div>
                            )}

                            {liveToasts.map((item, idx) => {
                                const ev = item.entry || {};
                                const pv = item.preview || {};
                                const isNewest = idx === liveToasts.length - 1;
                                const depth = liveToasts.length - 1 - idx;
                                const pct = item.ttlMs > 0 ? Math.max(0, Math.min(100, Math.round((item.remainingMs / item.ttlMs) * 100))) : 0;
                                const act = ev.action || '';
                                const isDeny = ev.decision === 'deny';
                                const isSearch = act === 'mcp.search';
                                const isMemoryOp = act === 'mcp.get_memory' || act === 'mcp.upsert_memory' || act === 'mcp.flag_memory';
                                const isHandoffOp = act === 'mcp.save_handoff' || act === 'mcp.get_handoff';
                                const isServerOp = act === 'mcp.get_server';
                                const isPromptOp = act === 'mcp.prompts_get' || act === 'mcp.get_prompt';
                                const targetRef = pv.target_id || ev.target_name;
                                const diffLines = Array.isArray(pv.diff_lines) ? pv.diff_lines.slice(0, isMobile ? 4 : 6) : [];
                                const matches = Array.isArray(pv.matches) ? pv.matches.slice(0, 3) : [];
                                const badges = Array.isArray(pv.badges) ? pv.badges.slice(0, 3) : [];

                                return (
                                    <div
                                        key={item.uid}
                                        className={
                                            'live-card tone-' + item.tone +
                                            (item.exiting ? ' is-exiting' : '') +
                                            (item.pinned ? ' is-pinned' : '') +
                                            (!isNewest && !liveDockHovered ? ' is-stacked depth-' + Math.min(depth, 2) : '')
                                        }
                                    >
                                        <div className="live-card-accent">
                                            <div className="live-card-sheen" />
                                        </div>

                                        <div className="live-card-hd">
                                            <div className="live-card-hd-left">
                                                <span className="live-sonar-wrap">
                                                    <span className="live-sonar-ring" />
                                                    <span className="live-sonar-dot" />
                                                </span>
                                                <span className="live-actor-pill" title={ev.actor_name || ev.actor_type}>
                                                    {ev.actor_name || ev.actor_type || 'Agent'}
                                                </span>
                                                <span className="live-verb">
                                                    <UIIcon name={item.icon} style={{ fontSize: 12, opacity: 0.85 }} />
                                                    <span>{pv.verb || act}</span>
                                                </span>
                                            </div>
                                            <div className="live-card-hd-right">
                                                {item.isReplay && <span className="live-meta-chip">回放</span>}
                                                {!isDeny && typeof pv.duration_ms === 'number' && pv.duration_ms >= 0 && (
                                                    <span className="live-meta-chip mono">{pv.duration_ms}ms</span>
                                                )}
                                                {isDeny && <span className="live-meta-chip is-deny">已拦截</span>}
                                                <Tooltip title={item.pinned ? '取消钉住' : '钉住此浮窗'}>
                                                    <button
                                                        type="button"
                                                        className={'live-icon-btn' + (item.pinned ? ' is-active' : '')}
                                                        aria-label={item.pinned ? '取消钉住' : '钉住'}
                                                        onClick={() => togglePinLiveToast(item.uid)}
                                                    >
                                                        <UIIcon name="PushpinOutlined" />
                                                    </button>
                                                </Tooltip>
                                                <button
                                                    type="button"
                                                    className="live-icon-btn"
                                                    aria-label="关闭"
                                                    onClick={() => dismissLiveToast(item.uid)}
                                                >
                                                    <UIIcon name="CloseOutlined" />
                                                </button>
                                            </div>
                                        </div>

                                        <div className="live-card-body">
                                            {isSearch ? (
                                                <div className="live-search-block">
                                                    <div className="live-query-row">
                                                        <span className="live-query-pill" title={pv.query || ev.target_name}>
                                                            <UIIcon name="SearchOutlined" style={{ fontSize: 11, opacity: 0.7 }} />
                                                            <span>{pv.query || ev.target_name || '(空检索)'}</span>
                                                        </span>
                                                        {typeof pv.hits_count === 'number' && (
                                                            <span className={'live-hits-pill' + (pv.hits_count === 0 ? ' is-zero' : '')}>
                                                                {pv.hits_count === 0 ? '0 命中' : `命中 ${pv.hits_count} 条`}
                                                            </span>
                                                        )}
                                                    </div>
                                                    {matches.length > 0 && (
                                                        <div className="live-matches">
                                                            {matches.map((m, mi) => (
                                                                <button
                                                                    key={(m.key || '') + '-' + mi}
                                                                    type="button"
                                                                    className="live-match-row"
                                                                    onClick={() => openLiveTarget(m.type || 'memory', m.key)}
                                                                >
                                                                    <span className="live-match-type">{m.type || 'mem'}</span>
                                                                    <span className="live-match-title">{m.title || m.key}</span>
                                                                    {m.reason && <span className="live-match-reason">{m.reason}</span>}
                                                                </button>
                                                            ))}
                                                        </div>
                                                    )}
                                                </div>
                                            ) : (
                                                <div className="live-target-block">
                                                    <div className="live-target-head">
                                                        <span className="live-target-title" title={pv.title || ev.target_name}>
                                                            {pv.title || ev.target_name || '-'}
                                                        </span>
                                                        {pv.diff_stats && <span className="live-diff-stat">{pv.diff_stats}</span>}
                                                    </div>
                                                    {(pv.subtitle || badges.length > 0) && (
                                                        <div className="live-sub-row">
                                                            {pv.subtitle && <span className="live-sub-text mono">{pv.subtitle}</span>}
                                                            {badges.map((b, bi) => (
                                                                <span key={bi} className="live-badge">{b}</span>
                                                            ))}
                                                        </div>
                                                    )}
                                                </div>
                                            )}

                                            {pv.snippet && (
                                                <div className="live-snippet">{pv.snippet}</div>
                                            )}

                                            {diffLines.length > 0 && (
                                                <div className="live-diff-box" role="region" aria-label="变更内容预览">
                                                    {diffLines.map((dl, di) => (
                                                        <div key={di} className={'live-diff-line ' + (dl.op === '+' ? 'is-add' : (dl.op === '-' ? 'is-del' : 'is-ctx'))}>
                                                            <span className="live-diff-sign">{dl.op || ' '}</span>
                                                            <span className="live-diff-text">{dl.text}</span>
                                                        </div>
                                                    ))}
                                                </div>
                                            )}

                                            {!isSearch && matches.length > 0 && (
                                                <div className="live-matches">
                                                    {matches.map((m, mi) => (
                                                        <button
                                                            key={(m.key || '') + '-' + mi}
                                                            type="button"
                                                            className="live-match-row"
                                                            onClick={() => openLiveTarget(m.type || 'memory', m.key)}
                                                        >
                                                            <span className="live-match-type">{m.type || 'std'}</span>
                                                            <span className="live-match-title">{m.title || m.key}</span>
                                                        </button>
                                                    ))}
                                                </div>
                                            )}
                                        </div>

                                        <div className="live-card-ft">
                                            <span className="live-ft-time mono">
                                                {fmtClockTime(ev.created_at)}
                                                {item.pinned ? ' · 已钉住' : (liveDockHovered ? ' · 已暂停' : '')}
                                            </span>
                                            <span className="live-ft-actions">
                                                {isSearch && pv.hits_count === 0 && (
                                                    <button
                                                        type="button"
                                                        className="live-link-btn is-primary"
                                                        onClick={() => openInsightsDrawer(30, 'synonyms')}
                                                    >
                                                        补同义词 →
                                                    </button>
                                                )}
                                                {isMemoryOp && !isDeny && targetRef && (
                                                    <button
                                                        type="button"
                                                        className="live-link-btn is-primary"
                                                        onClick={() => openLiveTarget('memory', targetRef)}
                                                    >
                                                        查看记忆
                                                    </button>
                                                )}
                                                {act === 'mcp.upsert_memory' && !isDeny && targetRef && (
                                                    <button
                                                        type="button"
                                                        className="live-link-btn"
                                                        onClick={() => openLiveTarget('memory', targetRef, { diff: true })}
                                                    >
                                                        版本对比
                                                    </button>
                                                )}
                                                {isHandoffOp && !isDeny && targetRef && (
                                                    <button
                                                        type="button"
                                                        className="live-link-btn is-primary"
                                                        onClick={() => openLiveTarget('handoff', targetRef)}
                                                    >
                                                        查看接力棒
                                                    </button>
                                                )}
                                                {isServerOp && !isDeny && targetRef && (
                                                    <button
                                                        type="button"
                                                        className="live-link-btn is-primary"
                                                        onClick={() => openLiveTarget('server', targetRef)}
                                                    >
                                                        查看资产
                                                    </button>
                                                )}
                                                {isPromptOp && !isDeny && targetRef && (
                                                    <button
                                                        type="button"
                                                        className="live-link-btn is-primary"
                                                        onClick={() => openLiveTarget('prompt', targetRef)}
                                                    >
                                                        查看模板
                                                    </button>
                                                )}
                                                <button
                                                    type="button"
                                                    className="live-link-btn"
                                                    onClick={() => setCockpitEventModal(ev)}
                                                >
                                                    详情
                                                </button>
                                            </span>
                                        </div>

                                        {!item.pinned && (
                                            <div className="live-progress-track">
                                                <div className="live-progress-fill" style={{ width: pct + '%' }} />
                                            </div>
                                        )}
                                    </div>
                                );
                            })}
                        </div>
                    )}

                    {/* 知识图谱交互抽屉（v2.30.0） */}
                    <Drawer
                        title={
                            <Space size={8}>
                                <UIIcon name="DeploymentUnitOutlined" />
                                <span>知识图谱关系拓扑</span>
                                {graphDrawer.data && graphDrawer.data.stats && (
                                    <Tag color="blue">{graphDrawer.data.stats.total_nodes} 节点 · {graphDrawer.data.stats.total_edges} 连线</Tag>
                                )}
                            </Space>
                        }
                        placement="right"
                        width={isMobile ? '100vw' : '92vw'}
                        open={graphDrawer.open}
                        onClose={() => setGraphDrawer(prev => ({ ...prev, open: false }))}
                        styles={{ body: { padding: isMobile ? 12 : 16 } }}
                        extra={
                            <Space size={8}>
                                <Tooltip title="包含已归档记忆与已归档接力棒">
                                    <Space size={4}>
                                        <span style={{ fontSize: 12, color: 'var(--color-text-secondary)' }}>含归档</span>
                                        <Switch
                                            size="small"
                                            checked={graphDrawer.includeArchived}
                                            onChange={(v) => loadKnowledgeGraph(v)}
                                        />
                                    </Space>
                                </Tooltip>
                                <Button size="small" icon={<UIIcon name="ReloadOutlined" />} loading={graphDrawer.loading} onClick={() => loadKnowledgeGraph(graphDrawer.includeArchived)}>
                                    刷新
                                </Button>
                            </Space>
                        }
                    >
                        {(() => {
                            const g = graphDrawer.data;
                            const stats = (g && g.stats) || {};
                            const allNodes = (g && g.nodes) || [];
                            const allEdges = (g && g.edges) || [];
                            const kindSet = new Set(graphDrawer.kinds || []);
                            const qLower = String(graphDrawer.query || '').trim().toLowerCase();

                            // 按类型与范围过滤节点
                            const baseNodes = allNodes.filter(n => {
                                if (!kindSet.has(n.kind)) return false;
                                if (graphDrawer.scope === 'connected') return !(n.is_orphan || (n.degree === 0 && n.kind === 'memory'));
                                if (graphDrawer.scope === 'orphan') return !!n.is_orphan;
                                if (graphDrawer.scope === 'broken') return n.kind === 'broken' || (n.open_flags > 0);
                                return true;
                            });
                            const visibleIds = new Set(baseNodes.map(n => n.id));
                            // 若筛选“断链与存疑”，把连向断链的源记忆也一并拉进视图便于定位修复
                            if (graphDrawer.scope === 'broken') {
                                allEdges.forEach(e => {
                                    if (e.kind === 'broken_link') {
                                        visibleIds.add(e.source);
                                        visibleIds.add(e.target);
                                    }
                                });
                            }
                            const visibleNodes = allNodes.filter(n => visibleIds.has(n.id));
                            const visibleEdges = allEdges.filter(e => visibleIds.has(e.source) && visibleIds.has(e.target));
                            const nodeById = {};
                            allNodes.forEach(n => { nodeById[n.id] = n; });
                            const selNode = graphDrawer.selectedId ? nodeById[graphDrawer.selectedId] : null;
                            const selOutEdges = selNode ? allEdges.filter(e => e.source === selNode.id) : [];
                            const selInEdges = selNode ? allEdges.filter(e => e.target === selNode.id) : [];

                            const kindLabelMap = { memory: '共享记忆', server: '服务器资产', handoff: '任务接力棒', broken: '缺失死链' };
                            const kindColorMap = { memory: 'blue', server: 'green', handoff: 'purple', broken: 'error' };
                            const edgeKindLabel = (k) => (
                                k === 'wikilink' ? '[[slug]] 引用'
                                    : k === 'broken_link' ? '死链'
                                        : k === 'superseded' ? '演进替代'
                                            : k === 'project_server' ? '部署/宿主机'
                                                : k === 'hierarchy' ? '归属层级'
                                                    : k === 'project_handoff' ? '项目接力' : k
                            );

                            const openNodeTarget = (n) => {
                                if (!n) return;
                                if (n.kind === 'memory') {
                                    setGraphDrawer(prev => ({ ...prev, open: false }));
                                    openMemoryDetail({ id: n.raw_id, slug: n.slug, title: n.label });
                                } else if (n.kind === 'server') {
                                    const found = servers.find(s => s.id === n.raw_id || s.alias === n.slug);
                                    setGraphDrawer(prev => ({ ...prev, open: false }));
                                    if (found) setServerDetail(found);
                                    else { switchViewMode('manage'); setTab('servers'); }
                                } else if (n.kind === 'handoff') {
                                    const found = handoffs.find(h => h.id === n.raw_id || h.project === n.slug);
                                    setGraphDrawer(prev => ({ ...prev, open: false }));
                                    if (found) setHandoffDetail(found);
                                    else { switchViewMode('manage'); setTab('handoffs'); }
                                } else if (n.kind === 'broken' && canManage) {
                                    setGraphDrawer(prev => ({ ...prev, open: false }));
                                    openMemoryModal('create');
                                    setTimeout(() => { memoryForm.setFieldsValue({ slug: n.slug, title: n.slug }); }, 40);
                                }
                            };

                            return (
                                <div>
                                    <div className="kg-toolbar">
                                        <div className="kg-stats-row">
                                            <span className="kg-stat-pill">记忆 <strong>{stats.memory_count || 0}</strong></span>
                                            <span className="kg-stat-pill">服务器 <strong>{stats.server_count || 0}</strong></span>
                                            <span className="kg-stat-pill">接力棒 <strong>{stats.handoff_count || 0}</strong></span>
                                            <span className="kg-stat-pill">互链 <strong>{(stats.wikilink_count || 0) + (stats.project_link_count || 0) + (stats.superseded_count || 0)}</strong></span>
                                            <span className="kg-stat-pill">孤岛记忆 <strong>{stats.orphan_count || 0}</strong></span>
                                            <span className={'kg-stat-pill' + ((stats.broken_link_count || 0) > 0 ? ' is-danger' : '')}>
                                                断链 <strong>{stats.broken_link_count || 0}</strong>
                                            </span>
                                        </div>
                                        <Space size={8} wrap>
                                            <Segmented
                                                size="small"
                                                value={graphDrawer.layoutMode || 'columns'}
                                                onChange={(v) => setGraphDrawer(prev => ({
                                                    ...prev,
                                                    layoutMode: v,
                                                    selectedId: (v === 'ego' && !prev.selectedId && g && g.top_hubs && g.top_hubs[0]) ? g.top_hubs[0] : prev.selectedId
                                                }))}
                                                options={[
                                                    { value: 'columns', label: '分域结构图' },
                                                    { value: 'ego', label: '星系聚焦' }
                                                ]}
                                            />
                                            {graphDrawer.layoutMode !== 'ego' && (
                                                <Segmented
                                                    size="small"
                                                    value={graphDrawer.scope}
                                                    onChange={(v) => setGraphDrawer(prev => ({ ...prev, scope: v }))}
                                                    options={[
                                                        { value: 'connected', label: '关联网络' },
                                                        { value: 'all', label: '全部' },
                                                        { value: 'orphan', label: `孤岛 (${stats.orphan_count || 0})` },
                                                        { value: 'broken', label: '断链/存疑' }
                                                    ]}
                                                />
                                            )}
                                            <Input
                                                size="small"
                                                allowClear
                                                prefix={<UIIcon name="SearchOutlined" />}
                                                placeholder="搜索并定位节点..."
                                                style={{ width: isMobile ? '100%' : 185 }}
                                                value={graphDrawer.query}
                                                onChange={(e) => {
                                                    const val = e.target.value;
                                                    const ql = val.trim().toLowerCase();
                                                    let hitId = null;
                                                    if (ql) {
                                                        const pool = graphDrawer.layoutMode === 'ego' ? allNodes : visibleNodes;
                                                        const hit = pool.find(n =>
                                                            (n.slug || '').toLowerCase().includes(ql) ||
                                                            (n.label || '').toLowerCase().includes(ql)
                                                        );
                                                        if (hit) hitId = hit.id;
                                                    }
                                                    setGraphDrawer(prev => ({
                                                        ...prev,
                                                        query: val,
                                                        selectedId: hitId || prev.selectedId,
                                                        focusId: hitId
                                                    }));
                                                }}
                                            />
                                        </Space>
                                    </div>

                                    {graphDrawer.layoutMode === 'ego' && g && g.top_hubs && g.top_hubs.length > 0 && (
                                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
                                            <span style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>快速聚焦核心枢纽：</span>
                                            {g.top_hubs.map(hid => {
                                                const hn = nodeById[hid];
                                                if (!hn) return null;
                                                const active = (graphDrawer.selectedId || g.top_hubs[0]) === hid;
                                                return (
                                                    <Button
                                                        key={hid}
                                                        size="small"
                                                        type={active ? 'primary' : 'default'}
                                                        onClick={() => setGraphDrawer(prev => ({ ...prev, selectedId: hid, focusId: hid }))}
                                                    >
                                                        {kgTrimTitle(hn.label, 12)} ({hn.degree})
                                                    </Button>
                                                );
                                            })}
                                        </div>
                                    )}

                                    {graphDrawer.loading && !g ? (
                                        <div style={{ textAlign: 'center', padding: 64 }}><Spin /></div>
                                    ) : (graphDrawer.layoutMode !== 'ego' && visibleNodes.length === 0) ? (
                                        <Empty description="当前筛选条件下无图谱节点" />
                                    ) : (
                                        <div className="kg-shell">
                                            <KnowledgeGraphCanvas
                                                nodes={visibleNodes}
                                                edges={visibleEdges}
                                                allNodes={allNodes}
                                                allEdges={allEdges}
                                                topHubs={(g && g.top_hubs) || []}
                                                layoutMode={graphDrawer.layoutMode || 'columns'}
                                                selectedId={graphDrawer.selectedId}
                                                focusNodeId={graphDrawer.focusId}
                                                isDark={isDark}
                                                onSelect={(nid) => setGraphDrawer(prev => ({ ...prev, selectedId: nid }))}
                                            />
                                            <div className="kg-inspector">
                                                {!selNode ? (
                                                    <div>
                                                        <div style={{ fontWeight: 600, fontSize: 13.5, marginBottom: 8 }}>枢纽节点 TOP 6</div>
                                                        <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 10 }}>
                                                            点击画布任意节点可查看入链、出链并直达详情；拖拽画布平移、滚轮缩放、拖拽节点微调位置。
                                                        </div>
                                                        <div className="kg-rel-list">
                                                            {((g && g.top_hubs) || []).map(hid => {
                                                                const hn = nodeById[hid];
                                                                if (!hn) return null;
                                                                return (
                                                                    <div
                                                                        key={hid}
                                                                        className="kg-rel-item"
                                                                        onClick={() => setGraphDrawer(prev => ({ ...prev, selectedId: hid, focusId: hid }))}
                                                                    >
                                                                        <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                                                            <Tag color={kindColorMap[hn.kind]} style={{ marginRight: 4, fontSize: 11 }}>{kindLabelMap[hn.kind]}</Tag>
                                                                            {hn.label}
                                                                        </span>
                                                                        <span className="code-pill" style={{ flexShrink: 0 }}>{hn.degree} 链</span>
                                                                    </div>
                                                                );
                                                            })}
                                                        </div>
                                                    </div>
                                                ) : (
                                                    <>
                                                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                                                            <Tag color={kindColorMap[selNode.kind]}>{kindLabelMap[selNode.kind]}</Tag>
                                                            <Button size="small" type="text" onClick={() => setGraphDrawer(prev => ({ ...prev, selectedId: null }))}>
                                                                返回枢纽
                                                            </Button>
                                                        </div>
                                                        <div style={{ fontWeight: 600, fontSize: 14, color: 'var(--color-text-primary)', lineHeight: 1.4 }}>{selNode.label}</div>
                                                        <div className="code-pill" style={{ width: 'fit-content', fontSize: 12 }}>{selNode.slug}</div>
                                                        <Space size={4} wrap>
                                                            {selNode.category && <Tag>{selNode.category}</Tag>}
                                                            {selNode.locked && <Tag color="cyan" icon={<UIIcon name="LockOutlined" />}>已锁定</Tag>}
                                                            {selNode.pinned && <Tag color="blue" icon={<UIIcon name="PushpinOutlined" />}>置顶</Tag>}
                                                            {selNode.is_orphan && <Tag>孤岛记忆</Tag>}
                                                            {selNode.open_flags > 0 && <Tag color="warning" icon={<UIIcon name="FlagOutlined" />}>{selNode.open_flags} 条存疑</Tag>}
                                                            {selNode.kind === 'memory' && <Tag>阅读 {selNode.read_count || 0}</Tag>}
                                                            <Tag>出 {selNode.out_degree || 0} · 入 {selNode.in_degree || 0}</Tag>
                                                        </Space>
                                                        <Space size={6} style={{ width: '100%' }}>
                                                            {(selNode.kind !== 'broken' || canManage) && (
                                                                <Button type="primary" size="small" style={{ flex: 1 }} onClick={() => openNodeTarget(selNode)}>
                                                                    {selNode.kind === 'memory' ? '打开记忆详情' : selNode.kind === 'server' ? '查看服务器资产' : selNode.kind === 'handoff' ? '查看任务接力棒' : '一键新建该记忆'}
                                                                </Button>
                                                            )}
                                                            <Button
                                                                size="small"
                                                                onClick={() => setGraphDrawer(prev => ({
                                                                    ...prev,
                                                                    layoutMode: prev.layoutMode === 'ego' ? 'columns' : 'ego',
                                                                    selectedId: selNode.id
                                                                }))}
                                                            >
                                                                {graphDrawer.layoutMode === 'ego' ? '返回分域图' : '星系聚焦'}
                                                            </Button>
                                                        </Space>
                                                        <Divider style={{ margin: '6px 0' }} />
                                                        <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--color-text-secondary)' }}>
                                                            出链关联 ({selOutEdges.length})
                                                        </div>
                                                        {selOutEdges.length === 0 ? (
                                                            <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>暂无出链</div>
                                                        ) : (
                                                            <div className="kg-rel-list">
                                                                {selOutEdges.map(e => {
                                                                    const tn = nodeById[e.target];
                                                                    if (!tn) return null;
                                                                    return (
                                                                        <div
                                                                            key={e.id}
                                                                            className="kg-rel-item"
                                                                            onClick={() => setGraphDrawer(prev => ({ ...prev, selectedId: tn.id, focusId: tn.id }))}
                                                                        >
                                                                            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                                                                → {tn.label}
                                                                            </span>
                                                                            <Tag color={e.kind === 'broken_link' ? 'error' : 'default'} style={{ margin: 0, fontSize: 11 }}>
                                                                                {e.label || edgeKindLabel(e.kind)}
                                                                            </Tag>
                                                                        </div>
                                                                    );
                                                                })}
                                                            </div>
                                                        )}
                                                        <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--color-text-secondary)', marginTop: 4 }}>
                                                            被引用入链 ({selInEdges.length})
                                                        </div>
                                                        {selInEdges.length === 0 ? (
                                                            <div style={{ fontSize: 12, color: 'var(--color-text-tertiary)' }}>暂无入链</div>
                                                        ) : (
                                                            <div className="kg-rel-list">
                                                                {selInEdges.map(e => {
                                                                    const sn = nodeById[e.source];
                                                                    if (!sn) return null;
                                                                    return (
                                                                        <div
                                                                            key={e.id}
                                                                            className="kg-rel-item"
                                                                            onClick={() => setGraphDrawer(prev => ({ ...prev, selectedId: sn.id, focusId: sn.id }))}
                                                                        >
                                                                            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                                                                ← {sn.label}
                                                                            </span>
                                                                            <Tag color={e.kind === 'broken_link' ? 'error' : 'default'} style={{ margin: 0, fontSize: 11 }}>
                                                                                {e.label || edgeKindLabel(e.kind)}
                                                                            </Tag>
                                                                        </div>
                                                                    );
                                                                })}
                                                            </div>
                                                        )}
                                                    </>
                                                )}
                                            </div>
                                        </div>
                                    )}
                                </div>
                            );
                        })()}
                    </Drawer>

                    {/* AI 自动蒸馏 LLM 端点配置弹窗（v2.30.0） */}
                    <Modal
                        title="AI 自动蒸馏端点配置"
                        open={distillCfgOpen}
                        onCancel={() => setDistillCfgOpen(false)}
                        onOk={saveDistillConfig}
                        confirmLoading={distillCfgSaving}
                        okText="保存配置"
                        width={540}
                    >
                        <Form form={distillCfgForm} layout="vertical" style={{ marginTop: 12 }}>
                            <Form.Item name="enabled" label="启用 LLM 自动蒸馏" valuePropName="checked">
                                <Switch checkedChildren="已启用" unCheckedChildren="已停用" />
                            </Form.Item>
                            <Form.Item
                                name="api_base"
                                label="OpenAI 兼容 API Base URL"
                                extra={distillConfig && distillConfig.embedding_api_base ? (
                                    <span>
                                        检测到已配置向量端点：<code>{distillConfig.embedding_api_base}</code>{' '}
                                        <a onClick={() => distillCfgForm.setFieldsValue({ api_base: distillConfig.embedding_api_base })}>一键复用</a>
                                    </span>
                                ) : '如 https://api.openai.com/v1 或本机 Ollama http://127.0.0.1:11434/v1'}
                            >
                                <Input placeholder="https://api.openai.com/v1" />
                            </Form.Item>
                            <Form.Item name="model" label="对话模型名称（Chat Model）">
                                <Input placeholder="如 gpt-4o-mini / deepseek-chat / qwen2.5:14b" />
                            </Form.Item>
                            <Form.Item
                                name="api_key"
                                label="API Key（AES-256-GCM 加密存储，绝不回传明文）"
                                extra={distillConfig && distillConfig.has_api_key ? '当前已加密保存 API Key；留空则保持不变。' : '本机无鉴权 Ollama 可留空。'}
                            >
                                <Input.Password placeholder={distillConfig && distillConfig.has_api_key ? '已加密保存（留空保持不变）' : 'sk-...'} autoComplete="new-password" />
                            </Form.Item>
                            {distillConfig && distillConfig.has_api_key && (
                                <Form.Item name="clear_api_key" valuePropName="checked" style={{ marginTop: -8 }}>
                                    <Checkbox>清空已保存的 API Key</Checkbox>
                                </Form.Item>
                            )}
                            <Space size={16} wrap>
                                <Form.Item name="auto_daily" label="每日定时自动蒸馏" valuePropName="checked" style={{ marginBottom: 0 }}>
                                    <Switch checkedChildren="开启" unCheckedChildren="关闭" />
                                </Form.Item>
                                <Form.Item name="timeout_ms" label="请求超时（毫秒）" style={{ marginBottom: 0 }}>
                                    <InputNumber min={3000} max={120000} step={1000} style={{ width: 130 }} />
                                </Form.Item>
                            </Space>
                        </Form>
                    </Modal>

                    {/* 自动蒸馏提案微调并批准弹窗（v2.30.0） */}
                    <Modal
                        title="微调待审卡片并批准入库"
                        open={!!distillEditProp}
                        onCancel={() => setDistillEditProp(null)}
                        onOk={submitDistillEditApprove}
                        confirmLoading={distillEditSaving}
                        okText="确认批准并入库"
                        width={680}
                    >
                        <Form form={distillEditForm} layout="vertical" style={{ marginTop: 10 }}>
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 140px 140px', gap: 10 }}>
                                <Form.Item name="target_slug" label="目标记忆 Slug" rules={[{ required: true, message: '请输入目标 slug' }]}>
                                    <Input placeholder="project-xxx" />
                                </Form.Item>
                                <Form.Item name="operation" label="写入模式">
                                    <Select options={[
                                        { value: 'create', label: '新建记忆' },
                                        { value: 'append', label: '追加补充' },
                                        { value: 'update', label: '覆写更新' }
                                    ]} />
                                </Form.Item>
                                <Form.Item name="category" label="分类">
                                    <Select options={CATEGORY_OPTIONS.map(c => ({ value: c.value, label: c.label }))} />
                                </Form.Item>
                            </div>
                            <Form.Item name="title" label="标题" rules={[{ required: true, message: '请输入标题' }]}>
                                <Input />
                            </Form.Item>
                            <Form.Item name="summary" label="检索摘要">
                                <Input />
                            </Form.Item>
                            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 10 }}>
                                <Form.Item name="tags" label="标签">
                                    <Select mode="tags" tokenSeparators={[',', '，']} placeholder="回车添加标签" />
                                </Form.Item>
                                <Form.Item name="aliases" label="检索别名（中英文）">
                                    <Select mode="tags" tokenSeparators={[',', '，']} placeholder="回车添加别名" />
                                </Form.Item>
                            </div>
                            <Form.Item name="content" label="Markdown 正文" rules={[{ required: true, message: '请输入正文' }]}>
                                <Input.TextArea rows={8} style={{ fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: 12.5 }} />
                            </Form.Item>
                            <Form.Item name="review_note" label="审核备注（可选）">
                                <Input placeholder="如：实机核实无误后入库" />
                            </Form.Item>
                        </Form>
                    </Modal>

                </ConfigProvider>
            );
        }

        ReactDOM.createRoot(document.getElementById('root')).render(<App />);
