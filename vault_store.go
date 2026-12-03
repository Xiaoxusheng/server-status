package main

// ==================== Agent 记忆与密钥库存储层（SQLite + AES-256-GCM）====================
//
// 独立 SQLite 文件 agent_vault.db（与 private_notes.db、ops_center.db 物理隔离），
// 单连接 + WAL 模式，所有时间以 UTC RFC3339 TEXT 存储。
// 密钥明文通过领域隔离的 AES-256-GCM（AAD 绑定记录 ID）加密落盘，列表与检索接口永不解密。

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

// ==================== 常量与枚举白名单 ====================

const (
	vaultMaxNameLen         = 80
	vaultMaxTitleLen        = 160
	vaultMaxSummaryLen      = 500
	vaultMaxContentBytes    = 128 * 1024
	vaultMaxSecretBytes     = 64 * 1024
	vaultMaxTags            = 20
	vaultMaxServices        = 50
	vaultMaxHandoffItems    = 30
	vaultMaxPromptArgs      = 12
	vaultMaxRevisionsPerMem = 20
	vaultMaxOpenFlagsPerMem = 20
	vaultMaxFlagReasonLen   = 300
	vaultMaxFlagEvidenceLen = 2000
	vaultMaxAuditRows       = 5000
	vaultAuditArchiveDays   = 365
	vaultTokenPrefixTag     = "svt_"
)

// vaultMetaHeatSince 记忆热度统计观察期起点（vault_meta 键）；
// cold_memory 体检仅在观察期满 90 天后才产出，避免上线初期把全部存量记忆误报为冷记忆。
const (
	vaultMetaHeatSince   = "vault_heat_since"
	vaultHeatObserveDays = 90
)

var (
	vaultErrNotFound        = errors.New("记录不存在")
	vaultErrConflict        = errors.New("标识已存在")
	vaultErrVersionConflict = errors.New("版本冲突")
	vaultErrContentDrift    = errors.New("内容已发生变化")
	vaultErrInvalidArg      = errors.New("参数无效")
	vaultErrLocked          = errors.New("该记忆已锁定")
	vaultErrTokenAuth       = errors.New("令牌无效或已过期")
	vaultIdentifierRe     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,79}$`)
	vaultPromptArgRe      = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]{0,47}$`)
	vaultValidCategory    = map[string]bool{"server": true, "project": true, "network": true, "account": true, "command": true, "preference": true, "note": true}
	vaultValidPromptCat   = map[string]bool{"review": true, "debug": true, "release": true, "frontend": true, "backend": true, "ops": true, "general": true}
	vaultValidSecType     = map[string]bool{"api_key": true, "token": true, "db_dsn": true, "password": true, "env_bundle": true, "cert": true, "other": true}
	vaultValidEnv         = map[string]bool{"dev": true, "test": true, "staging": true, "prod": true, "personal": true}
	vaultValidAuthMeth    = map[string]bool{"key": true, "password": true, "ref": true, "other": true}
	vaultValidScope       = map[string]bool{"server:read": true, "memory:read": true, "memory:write": true, "secret:read": true, "ops:read": true}
	vaultValidHandoffStat = map[string]bool{"in_progress": true, "blocked": true, "ready_for_review": true, "done": true, "archived": true}
	vaultValidFlagStat    = map[string]bool{"open": true, "resolved": true, "dismissed": true}
	vaultValidMemStatus   = map[string]bool{"active": true, "superseded": true, "archived": true}
	vaultPrivateKeyRe     = regexp.MustCompile(`(?i)-----\s*BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY\s*-----`)
	vaultDefaultEncrypt   = "server_status_user_data_encryption_key_2024"
)

// ==================== 数据模型 ====================

// VaultServerService 服务器上运行的服务/项目摘要
type VaultServerService struct {
	Name string `json:"name"`
	Port string `json:"port,omitempty"`
	Dir  string `json:"dir,omitempty"`
	URL  string `json:"url,omitempty"`
	Note string `json:"note,omitempty"`
}

// VaultServer 服务器资产档案
type VaultServer struct {
	ID         string               `json:"id"`
	Alias      string               `json:"alias"`
	Name       string               `json:"name"`
	Host       string               `json:"host"`
	Port       int                  `json:"port"`
	SSHUser    string               `json:"ssh_user"`
	ProxyJump  string               `json:"proxy_jump,omitempty"`
	AuthMethod string               `json:"auth_method"`
	Region     string               `json:"region,omitempty"`
	RoleTags   []string             `json:"role_tags"`
	Services   []VaultServerService `json:"services"`
	Notes      string               `json:"notes,omitempty"`
	CreatedAt  string               `json:"created_at"`
	UpdatedAt  string               `json:"updated_at"`
}

// VaultMemory 跨 Agent 共享记忆条目
type VaultMemory struct {
	ID             string            `json:"id"`
	Slug           string            `json:"slug"`
	Title          string            `json:"title"`
	Category       string            `json:"category"`
	Tags           []string          `json:"tags"`
	Aliases        []string          `json:"aliases"`
	Summary        string            `json:"summary,omitempty"`
	Content        string            `json:"content"`
	Pinned         bool              `json:"pinned"`
	Locked         bool              `json:"locked"`
	Status         string            `json:"status,omitempty"`        // active / superseded / archived
	SupersededBy   string            `json:"superseded_by,omitempty"` // status=superseded 时指向替代目标 slug
	UpdatedByType  string            `json:"updated_by_type,omitempty"`
	UpdatedBy      string            `json:"updated_by,omitempty"`
	ReadCount      int               `json:"read_count"`
	LastReadAt     string            `json:"last_read_at,omitempty"`
	VerifiedAt     string            `json:"verified_at,omitempty"`
	TTLDays        int               `json:"ttl_days,omitempty"`
	NeedsReview    bool              `json:"needs_review,omitempty"`
	OpenFlagsCount int               `json:"open_flags_count"`
	OpenFlags      []VaultMemoryFlag `json:"open_flags,omitempty"`
	CreatedAt      string            `json:"created_at"`
	UpdatedAt      string            `json:"updated_at"`
}

// VaultMemoryFlag 共享记忆存疑/冲突吹哨标记（只读 Agent 亦可提交，供人工或质检复核）
type VaultMemoryFlag struct {
	ID           string `json:"id"`
	MemoryID     string `json:"memory_id"`
	Slug         string `json:"slug"`
	MemoryTitle  string `json:"memory_title,omitempty"`
	Status       string `json:"status"` // open / resolved / dismissed
	Reason       string `json:"reason"`
	Evidence     string `json:"evidence,omitempty"`
	SuggestedFix string `json:"suggested_fix,omitempty"`
	ReporterType string `json:"reporter_type"`
	ReporterName string `json:"reporter_name"`
	ResolvedBy   string `json:"resolved_by,omitempty"`
	ResolveNote  string `json:"resolve_note,omitempty"`
	CreatedAt    string `json:"created_at"`
	ResolvedAt   string `json:"resolved_at,omitempty"`
}

// VaultMemoryRevision 共享记忆历史版本快照（每次更新前自动留档，支持 Diff 与一键回滚）
type VaultMemoryRevision struct {
	ID         string   `json:"id"`
	MemoryID   string   `json:"memory_id"`
	Slug       string   `json:"slug"`
	Version    int      `json:"version"`
	Title      string   `json:"title"`
	Category   string   `json:"category"`
	Tags       []string `json:"tags"`
	Summary    string   `json:"summary,omitempty"`
	Content    string   `json:"content"`
	ActorType  string   `json:"actor_type"`
	ActorName  string   `json:"actor_name"`
	ChangeNote string   `json:"change_note,omitempty"`
	CreatedAt  string   `json:"created_at"`
}

// VaultHandoff 跨 Agent 项目任务接力棒（按 project 唯一记录当前进度与待办）
// VaultHandoffTimelineEntry 接力棒历史进展简史条目（防止覆盖写冲掉前几轮关键决策）
type VaultHandoffTimelineEntry struct {
	At      string `json:"at"`
	Status  string `json:"status"`
	Agent   string `json:"agent,omitempty"`
	Branch  string `json:"branch,omitempty"`
	Summary string `json:"summary"`
}

const vaultMaxHandoffTimeline = 5

type VaultHandoff struct {
	ID             string                      `json:"id"`
	Project        string                      `json:"project"`
	Title          string                      `json:"title"`
	Status         string                      `json:"status"` // in_progress / blocked / ready_for_review / done / archived
	Branch         string                      `json:"branch,omitempty"`
	SourceAgent    string                      `json:"source_agent,omitempty"`
	Summary        string                      `json:"summary,omitempty"`
	Done           []string                    `json:"done"`
	NextSteps      []string                    `json:"next_steps"`
	Blockers       []string                    `json:"blockers"`
	TouchedFiles   []string                    `json:"touched_files"`
	Notes          string                      `json:"notes,omitempty"`
	RecentTimeline []VaultHandoffTimelineEntry `json:"recent_timeline,omitempty"`
	CreatedAt      string                      `json:"created_at"`
	UpdatedAt      string                      `json:"updated_at"`
}

// VaultPromptArg MCP Prompt 模板参数定义
type VaultPromptArg struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required"`
}

// VaultPrompt 跨 Agent 共享可复用 Prompt 模板（同时通过原生 MCP prompts/list & prompts/get 与工具暴露）
type VaultPrompt struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Title       string           `json:"title"`
	Category    string           `json:"category"`
	Description string           `json:"description,omitempty"`
	Tags        []string         `json:"tags"`
	Arguments   []VaultPromptArg `json:"arguments"`
	Template    string           `json:"template"`
	Enabled     bool             `json:"enabled"`
	CreatedAt   string           `json:"created_at"`
	UpdatedAt   string           `json:"updated_at"`
}

// VaultSecret 加密密钥元信息（永远不包含明文）
type VaultSecret struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Title           string            `json:"title"`
	SecretType      string            `json:"secret_type"`
	Env             string            `json:"env"`
	Tags            []string          `json:"tags"`
	Description     string            `json:"description,omitempty"`
	Meta            map[string]string `json:"meta,omitempty"`
	MaskedPreview   string            `json:"masked_preview"`
	AgentReadable   bool              `json:"agent_readable"`
	ExpiresAt       string            `json:"expires_at,omitempty"`
	Expired         bool              `json:"expired"`
	RotateAfterDays int               `json:"rotate_after_days,omitempty"`
	LastAccessedAt  string            `json:"last_accessed_at,omitempty"`
	AccessCount     int               `json:"access_count"`
	LastAccessedBy  string            `json:"last_accessed_by,omitempty"`
	SuspectUnused   bool              `json:"suspect_unused"`
	CreatedAt       string            `json:"created_at"`
	UpdatedAt       string            `json:"updated_at"`
}

// VaultSecretInput 密钥新增/更新入参（Value 更新时为空表示保持原密文不变）
type VaultSecretInput struct {
	Name            string            `json:"name"`
	Title           string            `json:"title"`
	SecretType      string            `json:"secret_type"`
	Env             string            `json:"env"`
	Tags            []string          `json:"tags"`
	Description     string            `json:"description"`
	Meta            map[string]string `json:"meta"`
	Value           string            `json:"value"`
	AgentReadable   bool              `json:"agent_readable"`
	ExpiresAt       string            `json:"expires_at"`
	RotateAfterDays int               `json:"rotate_after_days"`
}

// VaultSecretReveal 单条密钥解密结果（仅用于显式 reveal 或通过四重闸门的 MCP get_secret）
type VaultSecretReveal struct {
	VaultSecret
	Value string `json:"value"`
}

// VaultToken Agent 访问令牌元信息（不存也不返回明文）
type VaultToken struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	TokenPrefix string   `json:"token_prefix"`
	Scopes      []string `json:"scopes"`
	AllowedEnvs []string `json:"allowed_envs"`
	AllowedTags []string `json:"allowed_tags"`
	Enabled     bool     `json:"enabled"`
	ExpiresAt   string   `json:"expires_at,omitempty"`
	Expired     bool     `json:"expired"`
	LastUsedAt  string   `json:"last_used_at,omitempty"`
	LastUsedIP  string   `json:"last_used_ip,omitempty"`
	CreatedBy   string   `json:"created_by,omitempty"`
	CreatedAt   string   `json:"created_at"`
	RevokedAt   string   `json:"revoked_at,omitempty"`
}

// VaultTokenInput 创建/更新令牌入参
type VaultTokenInput struct {
	Name        string   `json:"name"`
	Scopes      []string `json:"scopes"`
	AllowedEnvs []string `json:"allowed_envs"`
	AllowedTags []string `json:"allowed_tags"`
	Enabled     *bool    `json:"enabled,omitempty"`
	ExpiresAt   string   `json:"expires_at"`
}

// VaultAccessLog 访问审计流水（绝不记录密钥明文）
type VaultAccessLog struct {
	ID         string `json:"id"`
	CreatedAt  string `json:"created_at"`
	ActorType  string `json:"actor_type"`
	ActorName  string `json:"actor_name"`
	ClientIP   string `json:"client_ip"`
	Action     string `json:"action"`
	TargetType string `json:"target_type"`
	TargetName string `json:"target_name"`
	Decision   string `json:"decision"`
	Reason     string `json:"reason,omitempty"`
}

// VaultSummary 概览统计
type VaultSummary struct {
	ServersCount              int    `json:"servers_count"`
	MemoriesCount             int    `json:"memories_count"`
	LockedMemoriesCount       int    `json:"locked_memories_count"`
	NeedsReviewMemoriesCount  int    `json:"needs_review_memories_count"`
	FlaggedMemoriesCount      int    `json:"flagged_memories_count"`
	OpenFlagsCount            int    `json:"open_flags_count"`
	ActiveHandoffsCount       int    `json:"active_handoffs_count"`
	PromptsCount              int    `json:"prompts_count"`
	SecretsCount              int    `json:"secrets_count"`
	AgentReadableSecretsCount int    `json:"agent_readable_secrets_count"`
	ExpiringSecretsCount      int    `json:"expiring_secrets_count"`
	ActiveTokensCount         int    `json:"active_tokens_count"`
	RecentDenyCount           int    `json:"recent_deny_count"`
	SynonymsCount             int    `json:"synonyms_count"`
	ArchivedMemoriesCount     int    `json:"archived_memories_count"`
	EmbeddingEnabled          bool   `json:"embedding_enabled"`
	EmbeddingIndexedCount     int    `json:"embedding_indexed_count"`
	EncryptKeyConfigured      bool   `json:"encrypt_key_configured"`
	AlertEmailConfigured      bool   `json:"alert_email_configured"`
	DailyDigestEnabled        bool   `json:"daily_digest_enabled"`
	DailyDigestLastSentAt     string `json:"daily_digest_last_sent_at,omitempty"`
}

// VaultSearchHit 跨类型检索命中结果（绝不包含密钥明文）
type VaultSearchHit struct {
	Type           string   `json:"type"` // server / memory / secret / handoff / prompt
	ID             string   `json:"id"`
	Key            string   `json:"key"` // alias / slug / name
	Title          string   `json:"title"`
	Category       string   `json:"category,omitempty"`
	Env            string   `json:"env,omitempty"`
	Region         string   `json:"region,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	Snippet        string   `json:"snippet,omitempty"`         // FTS5 高亮片段（【】标记关键词）
	Section        string   `json:"section,omitempty"`         // 命中所处的 Markdown 小节标题（便于 get_memory 按节读取）
	MatchMode      string   `json:"match_mode,omitempty"`      // 检索命中阶段（fts_and / fts_or / token_fallback / semantic_rrf）
	RelatedSlugs   []string `json:"related_slugs,omitempty"`   // 一跳 [[slug]] 关联记忆提示
	RedirectedFrom string   `json:"redirected_from,omitempty"` // 命中 superseded 条目并自动重定向时记录原 slug
	MaskedPreview  string   `json:"masked_preview,omitempty"`
	AgentReadable  *bool    `json:"agent_readable,omitempty"`
	Tags           []string `json:"tags"`
	UpdatedAt      string   `json:"updated_at"`
	Score          int      `json:"-"`
}

// VaultSynonymGroup 全局同义词组（组内词在检索阶段自动双向扩展）
type VaultSynonymGroup struct {
	ID        string   `json:"id"`
	GroupName string   `json:"group_name"`
	Terms     []string `json:"terms"`
	Enabled   bool     `json:"enabled"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

// VaultIgnoredZeroHit 被忽略的 0 命中噪声搜索词
type VaultIgnoredZeroHit struct {
	QueryLower string `json:"query_lower"`
	QueryRaw   string `json:"query_raw"`
	Note       string `json:"note,omitempty"`
	CreatedAt  string `json:"created_at"`
}

// VaultSearchSuggestions 0 命中检索智能纠错建议
type VaultSearchSuggestions struct {
	SuggestedTags     []string `json:"suggested_tags,omitempty"`
	SuggestedSlugs    []string `json:"suggested_slugs,omitempty"`
	SuggestedProjects []string `json:"suggested_projects,omitempty"`
	Hint              string   `json:"hint,omitempty"`
}

// VaultSimilarMemory 写入查重命中的疑似重复记忆
type VaultSimilarMemory struct {
	ID       string `json:"id"`
	Slug     string `json:"slug"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Score    int    `json:"score"`
	Reason   string `json:"reason"`
}

// VaultMemoryListOpts 记忆列表多维过滤选项
type VaultMemoryListOpts struct {
	Category      string
	Tag           string
	Query         string
	FlaggedOnly   bool
	LockedOnly    bool
	NeedsReview   bool
	UpdatedByType string
	Status        string // active / superseded / archived / all（空默认 all 以兼容旧列表调用）
	Limit         int
}

// VaultMemoryBatchResult 批量治理操作结果
type VaultMemoryBatchResult struct {
	Action  string   `json:"action"`
	Updated int      `json:"updated"`
	Skipped int      `json:"skipped"`
	Slugs   []string `json:"slugs"`
}

// VaultMemoryMergeResult 记忆合并结果
type VaultMemoryMergeResult struct {
	Source *VaultMemory `json:"source"`
	Target *VaultMemory `json:"target"`
}

// VaultMemoryLink 共享记忆 [[slug]] 双向关联项（一跳图谱展开，低 token 消耗）
type VaultMemoryLink struct {
	Slug     string `json:"slug"`
	Title    string `json:"title,omitempty"`
	Category string `json:"category,omitempty"`
	Exists   bool   `json:"exists"`
}

// VaultCaptureInboxItem 会话结束 Hook 自动捕获的待提炼线索（零污染候选收件箱）
type VaultCaptureInboxItem struct {
	ID               string `json:"id"`
	SourceAgent      string `json:"source_agent"`
	Project          string `json:"project"`
	CWD              string `json:"cwd"`
	SessionID        string `json:"session_id"`
	TranscriptPath   string `json:"transcript_path"`
	HookEvent        string `json:"hook_event"`
	Summary          string `json:"summary"`
	RawPayload       string `json:"raw_payload,omitempty"`
	Status           string `json:"status"` // pending / promoted / dismissed
	PromotedMemoryID string `json:"promoted_memory_id,omitempty"`
	ResolvedBy       string `json:"resolved_by,omitempty"`
	ResolveNote      string `json:"resolve_note,omitempty"`
	CreatedAt        string `json:"created_at"`
	UpdatedAt        string `json:"updated_at"`
}

// ==================== 存储引擎 ====================

// VaultStore Agent 记忆与密钥库存储
type VaultStore struct {
	mu            sync.Mutex
	db            *sql.DB
	path          string
	auditWrites   int
	synonymMu     sync.RWMutex
	synonymCache  []VaultSynonymGroup
	synonymLoaded bool
	embedMu       sync.RWMutex
	embedCache    map[string][]float32
	embedModel    string
	embedLoaded   bool
	embedCtx      context.Context
	embedCancel   context.CancelFunc
	embedCh       chan string
	embedWG       sync.WaitGroup
}

var vaultStore *VaultStore

// initVaultStore 启动时初始化全局 agent_vault.db
func initVaultStore() {
	dbPath := filepath.Join(dataRoot(), "agent_vault.db")
	st, err := NewVaultStore(dbPath)
	if err != nil {
		log.Printf("⚠️ 初始化 Agent 知识密钥库失败: %v", err)
		return
	}
	vaultStore = st
	log.Printf("✅ Agent 知识密钥库已就绪: %s", dbPath)
}

// NewVaultStore 打开并迁移 agent_vault.db
func NewVaultStore(path string) (*VaultStore, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, fmt.Errorf("创建目录失败: %w", err)
	}
	// PRAGMA 经 DSN _pragma 参数下发：每条新建连接自动生效，
	// 避免仅 Exec 一次、连接因错误重建后 busy_timeout/foreign_keys 静默丢失
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开数据库失败: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	if _, err := db.Exec(`
		PRAGMA journal_mode = WAL;
		PRAGMA busy_timeout = 5000;
		PRAGMA synchronous = NORMAL;
		PRAGMA foreign_keys = ON;
	`); err != nil {
		db.Close()
		return nil, fmt.Errorf("配置 SQLite PRAGMA 失败: %w", err)
	}

	embedCtx, embedCancel := context.WithCancel(context.Background())
	s := &VaultStore{
		db:          db,
		path:        path,
		embedCtx:    embedCtx,
		embedCancel: embedCancel,
		embedCh:     make(chan string, 128),
	}
	if err := s.migrate(); err != nil {
		embedCancel()
		db.Close()
		return nil, fmt.Errorf("数据库迁移失败: %w", err)
	}
	s.startEmbeddingWorker()
	// Linux 下收紧数据库文件权限为 0600，防止同机非 root 用户读取
	_ = os.Chmod(path, 0600)
	return s, nil
}

// Close 释放数据库连接（先优雅停止后台向量同步协程，避免 Close 后访问已关连接）
func (s *VaultStore) Close() error {
	if s == nil {
		return nil
	}
	s.stopEmbeddingWorker()
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *VaultStore) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS vault_servers (
			id TEXT PRIMARY KEY,
			alias TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL,
			host TEXT NOT NULL,
			port INTEGER NOT NULL DEFAULT 22,
			ssh_user TEXT NOT NULL DEFAULT 'root',
			proxy_jump TEXT NOT NULL DEFAULT '',
			auth_method TEXT NOT NULL DEFAULT 'key',
			region TEXT NOT NULL DEFAULT '',
			role_tags_json TEXT NOT NULL DEFAULT '[]',
			services_json TEXT NOT NULL DEFAULT '[]',
			notes TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_servers_region ON vault_servers(region);`,
		`CREATE TABLE IF NOT EXISTS vault_memories (
			id TEXT PRIMARY KEY,
			slug TEXT NOT NULL UNIQUE,
			title TEXT NOT NULL,
			category TEXT NOT NULL DEFAULT 'note',
			tags_json TEXT NOT NULL DEFAULT '[]',
			summary TEXT NOT NULL DEFAULT '',
			content TEXT NOT NULL DEFAULT '',
			pinned INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_memories_category ON vault_memories(category);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_memories_pinned ON vault_memories(pinned DESC, updated_at DESC);`,
		`CREATE TABLE IF NOT EXISTS vault_secrets (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL UNIQUE,
			title TEXT NOT NULL,
			secret_type TEXT NOT NULL DEFAULT 'api_key',
			env TEXT NOT NULL DEFAULT 'dev',
			tags_json TEXT NOT NULL DEFAULT '[]',
			description TEXT NOT NULL DEFAULT '',
			meta_json TEXT NOT NULL DEFAULT '{}',
			masked_preview TEXT NOT NULL DEFAULT '****',
			value_enc BLOB NOT NULL,
			agent_readable INTEGER NOT NULL DEFAULT 0,
			expires_at TEXT NOT NULL DEFAULT '',
			last_accessed_at TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_secrets_env ON vault_secrets(env);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_secrets_readable ON vault_secrets(agent_readable);`,
		`CREATE TABLE IF NOT EXISTS vault_tokens (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL UNIQUE,
			token_prefix TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			scopes_json TEXT NOT NULL DEFAULT '[]',
			allowed_envs_json TEXT NOT NULL DEFAULT '[]',
			allowed_tags_json TEXT NOT NULL DEFAULT '[]',
			enabled INTEGER NOT NULL DEFAULT 1,
			expires_at TEXT NOT NULL DEFAULT '',
			last_used_at TEXT NOT NULL DEFAULT '',
			last_used_ip TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			revoked_at TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE TABLE IF NOT EXISTS vault_access_logs (
			id TEXT PRIMARY KEY,
			created_at TEXT NOT NULL,
			actor_type TEXT NOT NULL,
			actor_name TEXT NOT NULL,
			client_ip TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL,
			target_type TEXT NOT NULL DEFAULT '',
			target_name TEXT NOT NULL DEFAULT '',
			decision TEXT NOT NULL DEFAULT 'allow',
			reason TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_access_logs_time ON vault_access_logs(created_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_access_logs_actor ON vault_access_logs(actor_name, created_at DESC);`,
		`CREATE TABLE IF NOT EXISTS vault_memory_revisions (
			id TEXT PRIMARY KEY,
			memory_id TEXT NOT NULL,
			slug TEXT NOT NULL,
			version INTEGER NOT NULL,
			title TEXT NOT NULL,
			category TEXT NOT NULL,
			tags_json TEXT NOT NULL DEFAULT '[]',
			summary TEXT NOT NULL DEFAULT '',
			content TEXT NOT NULL DEFAULT '',
			actor_type TEXT NOT NULL DEFAULT 'web_user',
			actor_name TEXT NOT NULL DEFAULT '',
			change_note TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			FOREIGN KEY(memory_id) REFERENCES vault_memories(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_mem_rev_mid ON vault_memory_revisions(memory_id, version DESC);`,
		`CREATE TABLE IF NOT EXISTS vault_handoffs (
			id TEXT PRIMARY KEY,
			project TEXT NOT NULL UNIQUE,
			title TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'in_progress',
			branch TEXT NOT NULL DEFAULT '',
			source_agent TEXT NOT NULL DEFAULT '',
			summary TEXT NOT NULL DEFAULT '',
			done_json TEXT NOT NULL DEFAULT '[]',
			next_steps_json TEXT NOT NULL DEFAULT '[]',
			blockers_json TEXT NOT NULL DEFAULT '[]',
			touched_files_json TEXT NOT NULL DEFAULT '[]',
			notes TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_handoffs_status ON vault_handoffs(status, updated_at DESC);`,
		`CREATE TABLE IF NOT EXISTS vault_prompts (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL UNIQUE,
			title TEXT NOT NULL,
			category TEXT NOT NULL DEFAULT 'general',
			description TEXT NOT NULL DEFAULT '',
			tags_json TEXT NOT NULL DEFAULT '[]',
			arguments_json TEXT NOT NULL DEFAULT '[]',
			template TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_prompts_enabled ON vault_prompts(enabled, category, name);`,
		`CREATE TABLE IF NOT EXISTS vault_memory_flags (
			id TEXT PRIMARY KEY,
			memory_id TEXT NOT NULL,
			slug TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'open',
			reason TEXT NOT NULL,
			evidence TEXT NOT NULL DEFAULT '',
			suggested_fix TEXT NOT NULL DEFAULT '',
			reporter_type TEXT NOT NULL DEFAULT 'agent_token',
			reporter_name TEXT NOT NULL DEFAULT '',
			resolved_by TEXT NOT NULL DEFAULT '',
			resolve_note TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			resolved_at TEXT NOT NULL DEFAULT '',
			FOREIGN KEY(memory_id) REFERENCES vault_memories(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_mem_flags_mid ON vault_memory_flags(memory_id, status, created_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_mem_flags_status ON vault_memory_flags(status, created_at DESC);`,
		`CREATE TABLE IF NOT EXISTS vault_meta (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		// 记忆历史段落归档（append-only；删除记忆时随 FK 级联清理）
		`CREATE TABLE IF NOT EXISTS vault_memory_archives (
			id TEXT PRIMARY KEY,
			memory_id TEXT NOT NULL,
			slug TEXT NOT NULL,
			title TEXT NOT NULL DEFAULT '',
			content TEXT NOT NULL,
			section_count INTEGER NOT NULL DEFAULT 0,
			char_count INTEGER NOT NULL DEFAULT 0,
			actor_type TEXT NOT NULL DEFAULT '',
			actor_name TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			FOREIGN KEY(memory_id) REFERENCES vault_memories(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_mem_archives_mid ON vault_memory_archives(memory_id, created_at DESC);`,
		// 审计流水长期归档：滚动裁剪被移出的行按原结构留档，保留 365 天（vaultAuditArchiveDays）
		`CREATE TABLE IF NOT EXISTS vault_audit_archive (
			id TEXT PRIMARY KEY,
			created_at TEXT NOT NULL,
			actor_type TEXT NOT NULL DEFAULT '',
			actor_name TEXT NOT NULL DEFAULT '',
			client_ip TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL DEFAULT '',
			target_type TEXT NOT NULL DEFAULT '',
			target_name TEXT NOT NULL DEFAULT '',
			decision TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			archived_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_audit_archive_time ON vault_audit_archive(created_at DESC);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return err
		}
	}
	// 增量幂等迁移：为存量 vault_memories 表补齐锁定保护与修改来源列
	for _, col := range []struct {
		name string
		ddl  string
	}{
		{"locked", `ALTER TABLE vault_memories ADD COLUMN locked INTEGER NOT NULL DEFAULT 0`},
		{"updated_by_type", `ALTER TABLE vault_memories ADD COLUMN updated_by_type TEXT NOT NULL DEFAULT ''`},
		{"updated_by", `ALTER TABLE vault_memories ADD COLUMN updated_by TEXT NOT NULL DEFAULT ''`},
	} {
		if err := s.ensureColumn("vault_memories", col.name, col.ddl); err != nil {
			return err
		}
	}
	// 增量幂等迁移：密钥使用台账列（被取次数 / 最近使用方）
	for _, col := range []struct {
		name string
		ddl  string
	}{
		{"access_count", `ALTER TABLE vault_secrets ADD COLUMN access_count INTEGER NOT NULL DEFAULT 0`},
		{"last_accessed_by", `ALTER TABLE vault_secrets ADD COLUMN last_accessed_by TEXT NOT NULL DEFAULT ''`},
	} {
		if err := s.ensureColumn("vault_secrets", col.name, col.ddl); err != nil {
			return err
		}
	}
	// 增量幂等迁移：记忆热度列（Agent 被读次数 / 最近读取时间）
	for _, col := range []struct {
		name string
		ddl  string
	}{
		{"read_count", `ALTER TABLE vault_memories ADD COLUMN read_count INTEGER NOT NULL DEFAULT 0`},
		{"last_read_at", `ALTER TABLE vault_memories ADD COLUMN last_read_at TEXT NOT NULL DEFAULT ''`},
		{"aliases_json", `ALTER TABLE vault_memories ADD COLUMN aliases_json TEXT NOT NULL DEFAULT '[]'`},
		{"verified_at", `ALTER TABLE vault_memories ADD COLUMN verified_at TEXT NOT NULL DEFAULT ''`},
		{"ttl_days", `ALTER TABLE vault_memories ADD COLUMN ttl_days INTEGER NOT NULL DEFAULT 0`},
		{"status", `ALTER TABLE vault_memories ADD COLUMN status TEXT NOT NULL DEFAULT 'active'`},
		{"superseded_by", `ALTER TABLE vault_memories ADD COLUMN superseded_by TEXT NOT NULL DEFAULT ''`},
	} {
		if err := s.ensureColumn("vault_memories", col.name, col.ddl); err != nil {
			return err
		}
	}
	if err := s.ensureColumn("vault_secrets", "rotate_after_days", `ALTER TABLE vault_secrets ADD COLUMN rotate_after_days INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	if err := s.ensureColumn("vault_handoffs", "timeline_json", `ALTER TABLE vault_handoffs ADD COLUMN timeline_json TEXT NOT NULL DEFAULT '[]'`); err != nil {
		return err
	}
	// 记录热度统计观察期起点（幂等：已有值不覆盖），cold_memory 体检以此判定观察期是否足够
	if v, _ := s.GetMeta(vaultMetaHeatSince); strings.TrimSpace(v) == "" {
		_ = s.SetMeta(vaultMetaHeatSince, vaultNowUTC())
	}
	// 利用已有历史快照回填缺失的最近修改来源（仅回填 updated_by 为空的旧行）
	_, _ = s.db.Exec(`
		UPDATE vault_memories
		SET updated_by_type = COALESCE((SELECT r.actor_type FROM vault_memory_revisions r WHERE r.memory_id = vault_memories.id ORDER BY r.version DESC LIMIT 1), ''),
		    updated_by      = COALESCE((SELECT r.actor_name FROM vault_memory_revisions r WHERE r.memory_id = vault_memories.id ORDER BY r.version DESC LIMIT 1), '')
		WHERE updated_by = '' AND EXISTS (SELECT 1 FROM vault_memory_revisions r WHERE r.memory_id = vault_memories.id)
	`)
	// 功能 4：[[slug]] 双向链接索引表 + 首次空表自动回填
	for _, ddl := range []string{
		`CREATE TABLE IF NOT EXISTS vault_memory_links (
			from_id TEXT NOT NULL,
			from_slug TEXT NOT NULL,
			to_slug TEXT NOT NULL,
			PRIMARY KEY (from_id, to_slug)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_memory_links_to ON vault_memory_links(to_slug);`,
		// 功能 5：会话结束自动捕获待提炼收件箱（Hook 零 token 落队，人工/Agent 审核转正）
		`CREATE TABLE IF NOT EXISTS vault_capture_inbox (
			id TEXT PRIMARY KEY,
			source_agent TEXT NOT NULL DEFAULT '',
			project TEXT NOT NULL DEFAULT '',
			cwd TEXT NOT NULL DEFAULT '',
			session_id TEXT NOT NULL DEFAULT '',
			transcript_path TEXT NOT NULL DEFAULT '',
			hook_event TEXT NOT NULL DEFAULT 'FinalStop',
			summary TEXT NOT NULL DEFAULT '',
			raw_payload TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending',
			promoted_memory_id TEXT NOT NULL DEFAULT '',
			resolved_by TEXT NOT NULL DEFAULT '',
			resolve_note TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_capture_inbox_status ON vault_capture_inbox(status, created_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_capture_inbox_project ON vault_capture_inbox(project, created_at DESC);`,
		// 全局同义词词典表（支持检索自动双向扩展）
		`CREATE TABLE IF NOT EXISTS vault_synonyms (
			id TEXT PRIMARY KEY,
			group_name TEXT NOT NULL DEFAULT '',
			terms_json TEXT NOT NULL DEFAULT '[]',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		// 洞察 0 命中盲区忽略噪声词表
		`CREATE TABLE IF NOT EXISTS vault_ignored_zero_hits (
			query_lower TEXT PRIMARY KEY,
			query_raw TEXT NOT NULL DEFAULT '',
			note TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL
		);`,
		// SQLite 轻量本地向量表（float32 小端序 BLOB，纯 Go 内存余弦检索 + RRF 融合）
		`CREATE TABLE IF NOT EXISTS vault_memory_embeddings (
			memory_id TEXT PRIMARY KEY,
			model TEXT NOT NULL DEFAULT '',
			dim INTEGER NOT NULL DEFAULT 0,
			content_hash TEXT NOT NULL DEFAULT '',
			vec_blob BLOB NOT NULL,
			updated_at TEXT NOT NULL,
			FOREIGN KEY(memory_id) REFERENCES vault_memories(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_memories_status ON vault_memories(status, updated_at DESC);`,
		// AI 自动蒸馏待审提案表（收件箱 / 每日变更自动提炼为结构化待审卡片，管理员一键批准入库）
		`CREATE TABLE IF NOT EXISTS vault_distill_proposals (
			id TEXT PRIMARY KEY,
			source_type TEXT NOT NULL DEFAULT 'inbox',
			source_ids_json TEXT NOT NULL DEFAULT '[]',
			target_slug TEXT NOT NULL,
			operation TEXT NOT NULL DEFAULT 'create',
			title TEXT NOT NULL,
			category TEXT NOT NULL DEFAULT 'note',
			tags_json TEXT NOT NULL DEFAULT '[]',
			aliases_json TEXT NOT NULL DEFAULT '[]',
			summary TEXT NOT NULL DEFAULT '',
			content TEXT NOT NULL DEFAULT '',
			rationale TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending',
			reviewed_by TEXT NOT NULL DEFAULT '',
			review_note TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_vault_distill_proposals_status ON vault_distill_proposals(status, created_at DESC);`,
	} {
		if _, err := s.db.Exec(ddl); err != nil {
			return err
		}
	}
	s.backfillMemoryLinksIfEmpty()
	s.seedDefaultSynonyms()
	// 历史数据清理：把浏览器 new Date().toISOString() 写入的带毫秒 verified_at 规范为无毫秒 RFC3339，修复 SQL 字符串比较误判待复核
	_, _ = s.db.Exec(`
		UPDATE vault_memories
		SET verified_at = substr(verified_at, 1, 19) || 'Z'
		WHERE length(verified_at) > 20 AND substr(verified_at, 20, 1) = '.' AND substr(verified_at, -1) = 'Z'
	`)
	// 历史数据修复：早期 Web 端「确认核验」把浏览器时间写进 verified_at（本机实测比服务器慢约 4 秒），
	// 同一次保存又用服务器时间刷了 updated_at，于是点过核验的条目仍被判为待复核。
	// 判定依据用内容版本而不是时间差：核验之后没有任何新版本 ⇒ 此后只有核验/元数据变动，条目确实是已核验状态。
	if res, err := s.db.Exec(`
		UPDATE vault_memories
		SET verified_at = updated_at
		WHERE updated_by_type = 'agent_token'
		  AND verified_at != ''
		  AND verified_at < updated_at
		  AND NOT EXISTS (
		      SELECT 1 FROM vault_memory_revisions r
		      WHERE r.memory_id = vault_memories.id AND r.created_at > vault_memories.verified_at
		  )
	`); err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			log.Printf("🩹 已修复 %d 条「已核验仍待复核」记录（浏览器时钟落后导致，无后续内容版本佐证）", n)
		}
	}
	s.seedBuiltinPrompts()
	// FTS5 全文检索虚表 + 触发器 + 重建（失败仅告警，检索自动回退包含匹配）
	migrateVaultFTS(s)
	return nil
}

// seedBuiltinPrompts 幂等预置内置系统级 Prompt 模板（仅当同名模板不存在时写入，不覆盖用户自定义修改）
func (s *VaultStore) seedBuiltinPrompts() {
	if s == nil || s.db == nil {
		return
	}
	tmpl := `你现在担任 home-vault 共享记忆库的质检审计师。请按以下流程对共享记忆库执行一次严谨的交叉对账与质检，重点巡检范围：` + "`" + `{{scope}}` + "`" + `（留空则全库巡检），超期未核验阈值：` + "`" + `{{stale_days}}` + "`" + ` 天（留空默认 60 天）。

## 核心铁律（不可违背）
1. **代码/实机高于记忆**：共享记忆仅作上下文线索而非绝对真理；凡涉及源码、路径、端口、配置、Git 分支/提交或线上运行状态，一律以当前仓库代码与实机探测结果为准。
2. **冲突必报、只出提案**：未经用户确认，严禁直接覆写任何记忆正文，更不可尝试绕过 ` + "`" + `locked=true` + "`" + ` 核心条目；发现高置信度错误或过时内容时，必须附实测依据并调用 ` + "`" + `flag_memory` + "`" + ` 吹哨落档。
3. **严守安全红线**：若在普通记忆中发现疑似明文密码、API Key、Token 或私钥，严禁在报告中回显原文，仅报告 slug、位置与凭据类型并建议迁移至「加密密钥」Tab。

## 质检执行步骤
1. **静态体检**：先调用 ` + "`" + `audit_memories` + "`" + `（传入 ` + "`" + `stale_days` + "`" + `，默认 60）获取全库确定性体检清单（控制字符污染、疑似明文凭证、未解决存疑、重复标题、空正文、Append 膨胀、超期未核验）。
2. **存疑与近期变更盘点**：调用 ` + "`" + `list_memories(flagged_only=true)` + "`" + ` 查看全部待核存疑条目，再调用 ` + "`" + `list_memories(limit=50)` + "`" + ` 重点排查最近由 Agent 写入（` + "`" + `updated_by_type="agent_token"` + "`" + `）以及与 ` + "`" + `{{scope}}` + "`" + ` 相关的条目。
3. **代码与实机交叉对账**：
   - 对项目类记忆：结合本机仓库目录、最新 Git log、配置文件与路由/表结构核验关键描述是否仍与现状一致。
   - 对服务器/运维类记忆：若当前令牌具备 ` + "`" + `ops:read` + "`" + `，调用 ` + "`" + `server_health` + "`" + `、` + "`" + `docker_status` + "`" + `、` + "`" + `ports_and_services` + "`" + `、` + "`" + `recent_alerts` + "`" + ` 与记忆中的端口、容器、服务状态逐项比对。
4. **吹哨落档**：对已确认与代码/实机不符、或已锁定但需修订的记忆，调用 ` + "`" + `flag_memory(slug, reason, evidence, suggested_fix)` + "`" + ` 记录实测依据（文件路径/行号/commit/命令输出摘要）与建议修订内容。

## 输出格式：《home-vault 共享记忆质检与修订提案》
请用简体中文按以下四个分组输出可执行提案（每条注明 ` + "`" + `slug` + "`" + `、问题类型、实测依据、建议动作：` + "`" + `修正` + "`" + ` / ` + "`" + `合并` + "`" + ` / ` + "`" + `归档删除` + "`" + ` / ` + "`" + `加锁保护` + "`" + ` / ` + "`" + `驳回存疑` + "`" + `）：
1. **高危阻断项**（控制字符/转义损坏、疑似明文凭据、与代码/实机严重冲突的事实错误）
2. **待核存疑（open_flags）核验结论**（逐条给出核实结果与推荐处理动作）
3. **膨胀 / 重复 / 过时条目整理建议**（需要压缩合并的 Append 堆叠条目、重复标题或已结案临时记忆）
4. **核心条目锁定保护建议**（建议设为 ` + "`" + `locked=true` + "`" + ` 防止被 Agent 误覆写的核心规范与拓扑条目）

最后询问用户确认哪些提案需要立即落地，等待确认后再执行具体修订。`
	s.seedOneBuiltinPrompt(
		"memory-quality-audit",
		"共享记忆库全量质检与实机交叉对账",
		"ops",
		"定期交叉核验 home-vault 共享记忆与仓库源码/线上实机状态，输出结构化修订提案（只提建议，不盲目覆写锁定核心条目）",
		[]string{"memory", "audit", "quality", "home-vault"},
		[]VaultPromptArg{
			{Name: "scope", Description: "本次重点巡检范围（如 all / server-status / 某分类，留空默认全库）", Required: false},
			{Name: "stale_days", Description: "判定长期未核验记忆的天数阈值（默认 60）", Required: false},
		},
		tmpl,
	)
	s.seedOneBuiltinPrompt(
		"inbox-daily-distill",
		"待提炼收件箱批量蒸馏与去重入库",
		"ops",
		"批量审阅 Hook 自动捕获的待提炼收件箱（Inbox），过滤空噪声、合并去重到已有项目记忆或新建精炼条目，并回写处理结果",
		[]string{"inbox", "distill", "memory", "home-vault"},
		[]VaultPromptArg{
			{Name: "project", Description: "限定项目名（留空处理全部 pending 条目）", Required: false},
			{Name: "limit", Description: "单次处理上限（默认 20）", Required: false},
		},
		`你现在负责整理 home-vault 的待提炼会话收件箱（Capture Inbox）。限定项目：`+"`"+`{{project}}`+"`"+`（留空处理全部），单次上限：`+"`"+`{{limit}}`+"`"+`。

## 执行步骤
1. 调用 `+"`"+`list_inbox(status="pending", project="{{project}}")`+"`"+` 拉取待处理线索。
2. 逐条判别价值：
   - **纯噪声**（如无实质进展的 `+"`"+`session ended`+"`"+`、一次性闲聊、未验证猜测）：调用 `+"`"+`resolve_inbox(id, status="dismissed", note="原因")`+"`"+` 直接忽略。
   - **已有记忆的增量补充**：先用 `+"`"+`vault_search`+"`"+` 确认目标记忆 slug，调用 `+"`"+`upsert_memory(slug, content, append=true, reason="distill from inbox")`+"`"+` 合并精炼结论，再 `+"`"+`resolve_inbox(id, status="promoted", memory_slug=slug)`+"`"+`。
   - **全新独立知识/踩坑**：按清晰规范 slug 新建记忆并补充中英文 `+"`"+`aliases`+"`"+` 与一句话 `+"`"+`summary`+"`"+`，随后标记 `+"`"+`promoted`+"`"+`。
3. 严禁写入密码、Token、私钥；涉及已锁定条目改用 `+"`"+`flag_memory`+"`"+`。
4. 最后用表格汇总：已转正条数（含目标 slug）、已忽略噪声条数、需人工确认项。`,
	)
	s.seedOneBuiltinPrompt(
		"memory-compact-split",
		"超长膨胀记忆按主题拆篇瘦身与图谱重构",
		"ops",
		"将超过 12KB 或多次 Append 堆叠的膨胀记忆蒸馏为「精炼总览 + 按主题原子子记忆 + [[slug]] 互链」，消除新旧结论冲突并降低 Token 消耗",
		[]string{"memory", "compact", "split", "wikilink", "home-vault"},
		[]VaultPromptArg{
			{Name: "slug", Description: "需要瘦身或拆篇的目标记忆 slug", Required: true},
		},
		`请对 home-vault 中的超长记忆 `+"`"+`{{slug}}`+"`"+` 执行「蒸馏瘦身与主题拆篇」。

## 铁律
- 严禁丢失任何当前仍在生效的端口、路径、配置、排障结论或避坑要点。
- 严禁把已被推翻的旧结论混入最新正文（过时过程可归入摘要历史或交由系统版本快照保留）。
- 如目标记忆已锁定（`+"`"+`locked=true`+"`"+`），只输出拆篇提案，不要尝试直接覆写。

## 执行步骤
1. 调用 `+"`"+`get_memory(slug="{{slug}}", full=true)`+"`"+` 读取全文与已有出链/入链。
2. 识别可独立检索的主题块，先向用户展示《拆篇瘦身方案》：
   - 主索引条保留：当前最新状态总览 + 核心速查表 + 用 `+"`"+`[[子记忆slug]]`+"`"+` 链接各专题子条；
   - 专题子条清单：每条拟定的 `+"`"+`slug`+"`"+`、`+"`"+`title`+"`"+`、中英文 `+"`"+`aliases`+"`"+`、`+"`"+`summary`+"`"+` 及预计字数（单条控制在 4KB 内）。
3. 经用户确认后执行写入，并为合并废弃的旧重复条目设置 `+"`"+`status="superseded"`+"`"+` 与 `+"`"+`superseded_by`+"`"+`。`,
	)
}

func (s *VaultStore) seedOneBuiltinPrompt(name, title, category, description string, tags []string, args []VaultPromptArg, tmpl string) {
	if s == nil || s.db == nil {
		return
	}
	var exists int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM vault_prompts WHERE name = ?`, name).Scan(&exists); err != nil || exists > 0 {
		return
	}
	now := vaultNowUTC()
	_, _ = s.db.Exec(`
		INSERT OR IGNORE INTO vault_prompts (
			id, name, title, category, description, tags_json, arguments_json, template, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
		vaultRandomID("prm"),
		name,
		title,
		category,
		description,
		vaultMarshalJSON(tags, "[]"),
		vaultMarshalJSON(args, "[]"),
		tmpl,
		now,
		now,
	)
}

func (s *VaultStore) ensureColumn(table, column, alterDDL string) error {
	rows, err := s.db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if strings.EqualFold(name, column) {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.Exec(alterDDL)
	return err
}

// GetMeta 读取 vault_meta 键值（不存在返回空字符串与 nil）
func (s *VaultStore) GetMeta(key string) (string, error) {
	if s == nil || s.db == nil {
		return "", nil
	}
	var val string
	err := s.db.QueryRow(`SELECT value FROM vault_meta WHERE key = ? LIMIT 1`, strings.TrimSpace(key)).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return val, err
}

// SetMeta 写入或更新 vault_meta 键值
func (s *VaultStore) SetMeta(key, value string) error {
	if s == nil || s.db == nil {
		return nil
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return vaultErrInvalidArg
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO vault_meta (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, vaultNowUTC(),
	)
	return err
}

// ==================== 加密、脱敏与基础工具 ====================

func vaultNowUTC() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func vaultRandomID(prefix string) string {
	b := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano())
	}
	return prefix + "_" + hex.EncodeToString(b)
}

// vaultIsEncryptKeyConfigured 检查是否配置了非默认加密密钥
func vaultIsEncryptKeyConfigured() bool {
	if envVal := strings.TrimSpace(os.Getenv("SERVER_STATUS_ENCRYPT_KEY")); envVal != "" {
		return envVal != vaultDefaultEncrypt
	}
	return encryptionKey != "" && encryptionKey != vaultDefaultEncrypt
}

// vaultAEAD 基于 SERVER_STATUS_ENCRYPT_KEY 派生领域隔离的 AES-256-GCM 实例
func vaultAEAD() (cipher.AEAD, error) {
	key := sha256.Sum256([]byte("agent-vault-v1:" + encryptionKey))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// vaultEncryptSecret 使用 AES-256-GCM 加密密钥明文，并以记录 ID 作为 AAD 防跨行替换
func vaultEncryptSecret(secretID, plaintext string) ([]byte, error) {
	aead, err := vaultAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	aad := []byte("vault-secret:" + secretID)
	return aead.Seal(nonce, nonce, []byte(plaintext), aad), nil
}

// vaultDecryptSecret 使用 AAD 校验并解密密钥密文
func vaultDecryptSecret(secretID string, blob []byte) (string, error) {
	aead, err := vaultAEAD()
	if err != nil {
		return "", err
	}
	ns := aead.NonceSize()
	if len(blob) <= ns {
		return "", errors.New("密文数据损坏")
	}
	aad := []byte("vault-secret:" + secretID)
	plain, err := aead.Open(nil, blob[:ns], blob[ns:], aad)
	if err != nil {
		return "", errors.New("密文解密或完整性校验失败")
	}
	return string(plain), nil
}

// vaultMaskSecret 生成不可逆脱敏预览
func vaultMaskSecret(value string) string {
	if value == "" {
		return "****"
	}
	if strings.ContainsAny(value, "\r\n") {
		lines := 0
		for _, ln := range strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n") {
			if strings.TrimSpace(ln) != "" {
				lines++
			}
		}
		if lines == 0 {
			lines = 1
		}
		return fmt.Sprintf("[multiline: %d lines]", lines)
	}
	runes := []rune(value)
	n := len(runes)
	switch {
	case n <= 8:
		return "****"
	case n <= 12:
		return string(runes[:2]) + "****" + string(runes[n-2:])
	default:
		return string(runes[:3]) + "****" + string(runes[n-4:])
	}
}

func vaultNormalizeTags(tags []string) []string {
	seen := make(map[string]struct{}, len(tags))
	out := make([]string, 0, len(tags))
	for _, raw := range tags {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" || len(t) > 40 {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
		if len(out) >= vaultMaxTags {
			break
		}
	}
	return out
}

func vaultMarshalJSON(v interface{}, fallback string) string {
	b, err := json.Marshal(v)
	if err != nil || len(b) == 0 || string(b) == "null" {
		return fallback
	}
	return string(b)
}

func vaultUnmarshalStringSlice(raw string) []string {
	var out []string
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		return []string{}
	}
	return out
}

func vaultIsExpired(expiresAt string) bool {
	if strings.TrimSpace(expiresAt) == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return false
	}
	return time.Now().UTC().After(t)
}

func vaultValidateExpiresAt(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	// 支持 RFC3339 或 YYYY-MM-DD（按当天 23:59:59 UTC 处理）
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC().Format(time.RFC3339), nil
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		return time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, time.UTC).Format(time.RFC3339), nil
	}
	return "", fmt.Errorf("%w: 过期时间格式需为 RFC3339 或 YYYY-MM-DD", vaultErrInvalidArg)
}

func vaultValidateIdentifier(val, field string) (string, error) {
	val = strings.TrimSpace(val)
	if val == "" || len(val) > vaultMaxNameLen || !vaultIdentifierRe.MatchString(val) {
		return "", fmt.Errorf("%w: %s 仅允许字母、数字及 . _ : / -，长度 1~%d", vaultErrInvalidArg, field, vaultMaxNameLen)
	}
	return val, nil
}

func vaultIsUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint failed") || strings.Contains(msg, "constraint failed: unique")
}

func vaultHasTag(tags []string, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		return true
	}
	for _, t := range tags {
		if strings.ToLower(t) == want {
			return true
		}
	}
	return false
}

// ==================== 服务器资产 CRUD ====================

func normalizeVaultServer(in *VaultServer) error {
	alias, err := vaultValidateIdentifier(in.Alias, "别名 alias")
	if err != nil {
		return err
	}
	in.Alias = alias
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		in.Name = in.Alias
	}
	if utf8.RuneCountInString(in.Name) > vaultMaxTitleLen {
		return fmt.Errorf("%w: 名称过长", vaultErrInvalidArg)
	}
	in.Host = strings.TrimSpace(in.Host)
	if in.Host == "" || len(in.Host) > 255 {
		return fmt.Errorf("%w: 主机地址无效", vaultErrInvalidArg)
	}
	if in.Port == 0 {
		in.Port = 22
	}
	if in.Port < 1 || in.Port > 65535 {
		return fmt.Errorf("%w: 端口需在 1~65535 之间", vaultErrInvalidArg)
	}
	in.SSHUser = strings.TrimSpace(in.SSHUser)
	if in.SSHUser == "" {
		in.SSHUser = "root"
	}
	in.ProxyJump = strings.TrimSpace(in.ProxyJump)
	in.AuthMethod = strings.ToLower(strings.TrimSpace(in.AuthMethod))
	if in.AuthMethod == "" {
		in.AuthMethod = "key"
	}
	if !vaultValidAuthMeth[in.AuthMethod] {
		return fmt.Errorf("%w: 不支持的认证方式", vaultErrInvalidArg)
	}
	in.Region = strings.TrimSpace(in.Region)
	in.RoleTags = vaultNormalizeTags(in.RoleTags)
	if len(in.Services) > vaultMaxServices {
		return fmt.Errorf("%w: 服务条目超过上限 %d", vaultErrInvalidArg, vaultMaxServices)
	}
	cleanSvcs := make([]VaultServerService, 0, len(in.Services))
	for _, svc := range in.Services {
		svc.Name = strings.TrimSpace(svc.Name)
		if svc.Name == "" {
			continue
		}
		svc.Port = strings.TrimSpace(svc.Port)
		svc.Dir = strings.TrimSpace(svc.Dir)
		svc.URL = strings.TrimSpace(svc.URL)
		svc.Note = strings.TrimSpace(svc.Note)
		cleanSvcs = append(cleanSvcs, svc)
	}
	in.Services = cleanSvcs
	if len(in.Notes) > vaultMaxContentBytes {
		return fmt.Errorf("%w: 备注内容超过 128KB 限制", vaultErrInvalidArg)
	}
	return nil
}

func scanVaultServer(scan func(dest ...interface{}) error) (*VaultServer, error) {
	var sv VaultServer
	var tagsJSON, svcsJSON string
	if err := scan(
		&sv.ID, &sv.Alias, &sv.Name, &sv.Host, &sv.Port, &sv.SSHUser,
		&sv.ProxyJump, &sv.AuthMethod, &sv.Region, &tagsJSON, &svcsJSON,
		&sv.Notes, &sv.CreatedAt, &sv.UpdatedAt,
	); err != nil {
		return nil, err
	}
	sv.RoleTags = vaultUnmarshalStringSlice(tagsJSON)
	if strings.TrimSpace(svcsJSON) != "" {
		_ = json.Unmarshal([]byte(svcsJSON), &sv.Services)
	}
	if sv.Services == nil {
		sv.Services = []VaultServerService{}
	}
	return &sv, nil
}

// ListServers 列出服务器资产，支持按 region / tag / query 过滤
func (s *VaultStore) ListServers(region, tag, query string) ([]VaultServer, error) {
	rows, err := s.db.Query(`
		SELECT id, alias, name, host, port, ssh_user, proxy_jump, auth_method,
		       region, role_tags_json, services_json, notes, created_at, updated_at
		FROM vault_servers
		ORDER BY updated_at DESC, alias ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	region = strings.ToLower(strings.TrimSpace(region))
	tag = strings.ToLower(strings.TrimSpace(tag))
	q := strings.ToLower(strings.TrimSpace(query))

	out := make([]VaultServer, 0, 16)
	for rows.Next() {
		sv, err := scanVaultServer(rows.Scan)
		if err != nil {
			return nil, err
		}
		if region != "" && !strings.Contains(strings.ToLower(sv.Region), region) {
			continue
		}
		if tag != "" && !vaultHasTag(sv.RoleTags, tag) {
			continue
		}
		if q != "" && !vaultServerMatches(sv, q) {
			continue
		}
		out = append(out, *sv)
	}
	return out, rows.Err()
}

func vaultServerMatches(sv *VaultServer, q string) bool {
	if strings.Contains(strings.ToLower(sv.Alias), q) ||
		strings.Contains(strings.ToLower(sv.Name), q) ||
		strings.Contains(strings.ToLower(sv.Host), q) ||
		strings.Contains(strings.ToLower(sv.Region), q) ||
		strings.Contains(strings.ToLower(sv.Notes), q) {
		return true
	}
	for _, t := range sv.RoleTags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	for _, svc := range sv.Services {
		if strings.Contains(strings.ToLower(svc.Name), q) ||
			strings.Contains(strings.ToLower(svc.Dir), q) ||
			strings.Contains(strings.ToLower(svc.Note), q) {
			return true
		}
	}
	return false
}

// GetServerByAliasOrID 按 alias 或 id 查单台服务器
func (s *VaultStore) GetServerByAliasOrID(key string) (*VaultServer, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, vaultErrInvalidArg
	}
	row := s.db.QueryRow(`
		SELECT id, alias, name, host, port, ssh_user, proxy_jump, auth_method,
		       region, role_tags_json, services_json, notes, created_at, updated_at
		FROM vault_servers
		WHERE alias = ? OR id = ?
		LIMIT 1`, key, key)
	sv, err := scanVaultServer(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, vaultErrNotFound
	}
	return sv, err
}

// CreateServer 新增服务器资产
func (s *VaultStore) CreateServer(in VaultServer) (*VaultServer, error) {
	if err := normalizeVaultServer(&in); err != nil {
		return nil, err
	}
	now := vaultNowUTC()
	in.ID = vaultRandomID("srv")
	in.CreatedAt = now
	in.UpdatedAt = now

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO vault_servers (
			id, alias, name, host, port, ssh_user, proxy_jump, auth_method,
			region, role_tags_json, services_json, notes, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.ID, in.Alias, in.Name, in.Host, in.Port, in.SSHUser, in.ProxyJump, in.AuthMethod,
		in.Region, vaultMarshalJSON(in.RoleTags, "[]"), vaultMarshalJSON(in.Services, "[]"),
		in.Notes, in.CreatedAt, in.UpdatedAt,
	)
	if err != nil {
		if vaultIsUniqueErr(err) {
			return nil, fmt.Errorf("%w: 服务器别名 %s 已存在", vaultErrConflict, in.Alias)
		}
		return nil, err
	}
	vaultEventsHub.publishChange("server", "create", in.ID, in.Alias, "", "")
	return &in, nil
}

// UpdateServer 更新服务器资产
func (s *VaultStore) UpdateServer(id string, in VaultServer) (*VaultServer, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, vaultErrInvalidArg
	}
	if err := normalizeVaultServer(&in); err != nil {
		return nil, err
	}
	now := vaultNowUTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`
		UPDATE vault_servers
		SET alias = ?, name = ?, host = ?, port = ?, ssh_user = ?, proxy_jump = ?,
		    auth_method = ?, region = ?, role_tags_json = ?, services_json = ?,
		    notes = ?, updated_at = ?
		WHERE id = ?`,
		in.Alias, in.Name, in.Host, in.Port, in.SSHUser, in.ProxyJump,
		in.AuthMethod, in.Region, vaultMarshalJSON(in.RoleTags, "[]"),
		vaultMarshalJSON(in.Services, "[]"), in.Notes, now, id,
	)
	if err != nil {
		if vaultIsUniqueErr(err) {
			return nil, fmt.Errorf("%w: 服务器别名 %s 已存在", vaultErrConflict, in.Alias)
		}
		return nil, err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return nil, vaultErrNotFound
	}
	updated, gerr := s.GetServerByAliasOrID(id)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("server", "update", updated.ID, updated.Alias, "", "")
	}
	return updated, gerr
}

// DeleteServer 删除服务器资产
func (s *VaultStore) DeleteServer(id string) (*VaultServer, error) {
	existing, err := s.GetServerByAliasOrID(id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM vault_servers WHERE id = ?`, existing.ID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	vaultEventsHub.publishChange("server", "delete", existing.ID, existing.Alias, "", "")
	return existing, nil
}

// ==================== 共享记忆 CRUD ====================

// vaultFindControlChars 检测文本中不应出现的异常 ASCII 控制字符（如 \0/\a/\b/\v/\f，常见于脚本或 JSON 转义损坏）
func vaultFindControlChars(text string) []byte {
	seen := make(map[byte]struct{})
	out := make([]byte, 0)
	for i := 0; i < len(text); i++ {
		b := text[i]
		if b < 0x20 && b != '\n' && b != '\r' && b != '\t' {
			if _, ok := seen[b]; !ok {
				seen[b] = struct{}{}
				out = append(out, b)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func normalizeVaultMemory(in *VaultMemory) error {
	slug, err := vaultValidateIdentifier(in.Slug, "标识 slug")
	if err != nil {
		return err
	}
	in.Slug = slug
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" || utf8.RuneCountInString(in.Title) > vaultMaxTitleLen {
		return fmt.Errorf("%w: 标题不能为空且不超过 %d 字", vaultErrInvalidArg, vaultMaxTitleLen)
	}
	in.Category = strings.ToLower(strings.TrimSpace(in.Category))
	if in.Category == "" {
		in.Category = "note"
	}
	if !vaultValidCategory[in.Category] {
		return fmt.Errorf("%w: 不支持的记忆分类", vaultErrInvalidArg)
	}
	in.Tags = vaultNormalizeTags(in.Tags)
	in.Aliases = vaultNormalizeTags(in.Aliases)
	in.Status = strings.ToLower(strings.TrimSpace(in.Status))
	if in.Status == "" {
		in.Status = "active"
	}
	if !vaultValidMemStatus[in.Status] {
		return fmt.Errorf("%w: 不支持的记忆状态（可选 active/superseded/archived）", vaultErrInvalidArg)
	}
	in.SupersededBy = strings.TrimSpace(in.SupersededBy)
	if in.SupersededBy != "" {
		if target, verr := vaultValidateIdentifier(in.SupersededBy, "替代目标 superseded_by"); verr != nil {
			return verr
		} else if strings.EqualFold(target, in.Slug) {
			return fmt.Errorf("%w: superseded_by 不能指向自身", vaultErrInvalidArg)
		} else {
			in.SupersededBy = target
		}
		if in.Status == "active" {
			in.Status = "superseded"
		}
	}
	if in.Status != "superseded" {
		in.SupersededBy = ""
	}
	if in.TTLDays < 0 {
		in.TTLDays = 0
	} else if in.TTLDays > 3650 {
		in.TTLDays = 3650
	}
	in.VerifiedAt = strings.TrimSpace(in.VerifiedAt)
	if in.VerifiedAt != "" {
		if ts, perr := time.Parse(time.RFC3339, in.VerifiedAt); perr == nil {
			in.VerifiedAt = ts.UTC().Format(time.RFC3339)
		} else if ts, perr := time.Parse("2006-01-02", in.VerifiedAt); perr == nil {
			in.VerifiedAt = ts.UTC().Format(time.RFC3339)
		} else {
			return fmt.Errorf("%w: verified_at 时间格式无效（需 RFC3339 或 YYYY-MM-DD）", vaultErrInvalidArg)
		}
	}
	in.Summary = strings.TrimSpace(in.Summary)
	if utf8.RuneCountInString(in.Summary) > vaultMaxSummaryLen {
		return fmt.Errorf("%w: 摘要过长", vaultErrInvalidArg)
	}
	if len(in.Content) > vaultMaxContentBytes {
		return fmt.Errorf("%w: 正文超过 128KB 限制", vaultErrInvalidArg)
	}
	if bad := vaultFindControlChars(in.Title + "\n" + in.Summary + "\n" + in.Content); len(bad) > 0 {
		codes := make([]string, 0, len(bad))
		for _, b := range bad {
			codes = append(codes, fmt.Sprintf("0x%02x", b))
		}
		return fmt.Errorf("%w: 文本包含异常控制字符 (%s)，常见于反斜杠转义错误，请检查清理后再保存", vaultErrInvalidArg, strings.Join(codes, ", "))
	}
	return nil
}

func scanVaultMemory(scan func(dest ...interface{}) error) (*VaultMemory, error) {
	var m VaultMemory
	var tagsJSON, aliasesJSON string
	var pinned, locked int
	if err := scan(
		&m.ID, &m.Slug, &m.Title, &m.Category, &tagsJSON, &aliasesJSON,
		&m.Summary, &m.Content, &pinned, &locked, &m.Status, &m.SupersededBy,
		&m.UpdatedByType, &m.UpdatedBy,
		&m.ReadCount, &m.LastReadAt, &m.VerifiedAt, &m.TTLDays,
		&m.OpenFlagsCount, &m.CreatedAt, &m.UpdatedAt,
	); err != nil {
		return nil, err
	}
	m.Tags = vaultUnmarshalStringSlice(tagsJSON)
	m.Aliases = vaultUnmarshalStringSlice(aliasesJSON)
	m.Pinned = pinned != 0
	m.Locked = locked != 0
	if strings.TrimSpace(m.Status) == "" {
		m.Status = "active"
	}
	vaultApplyReviewState(&m)
	return &m, nil
}

// vaultApplyReviewState 统一派生“AI 写入但尚未经管理员复核”标记（内存态字段，不落库）；
// 判定口径与 Summary/GetVaultInsights 的 SQL 保持一致，避免不同读路径给出矛盾结论。
func vaultNormalizeRFC3339UTC(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC().Format(time.RFC3339)
	}
	return s
}

func vaultApplyReviewState(m *VaultMemory) {
	if m == nil {
		return
	}
	if m.UpdatedByType != "agent_token" {
		m.NeedsReview = false
		return
	}
	vs := strings.TrimSpace(m.VerifiedAt)
	if vs == "" {
		m.NeedsReview = true
		return
	}
	vt, verr := time.Parse(time.RFC3339Nano, vs)
	ut, uerr := time.Parse(time.RFC3339Nano, strings.TrimSpace(m.UpdatedAt))
	if verr == nil && uerr == nil {
		m.NeedsReview = vt.Before(ut)
		return
	}
	m.NeedsReview = vs < m.UpdatedAt
}

const vaultMemorySelectCols = `
	m.id, m.slug, m.title, m.category, m.tags_json, m.aliases_json, m.summary, m.content,
	m.pinned, m.locked, COALESCE(NULLIF(m.status, ''), 'active'), COALESCE(m.superseded_by, ''),
	m.updated_by_type, m.updated_by,
	m.read_count, m.last_read_at, m.verified_at, m.ttl_days,
	(SELECT COUNT(*) FROM vault_memory_flags f WHERE f.memory_id = m.id AND f.status = 'open') AS open_flags_count,
	m.created_at, m.updated_at`

// ListMemories 列出记忆条目
func (s *VaultStore) ListMemories(category, tag, query string, limit int) ([]VaultMemory, error) {
	return s.ListMemoriesFiltered(category, tag, query, false, false, "", limit)
}

// ListMemoriesFiltered 列出记忆条目（支持按存疑状态、锁定状态与最后修改来源类型过滤）
func (s *VaultStore) ListMemoriesFiltered(category, tag, query string, flaggedOnly, lockedOnly bool, updatedByType string, limit int) ([]VaultMemory, error) {
	return s.ListMemoriesByOptions(VaultMemoryListOpts{
		Category:      category,
		Tag:           tag,
		Query:         query,
		FlaggedOnly:   flaggedOnly,
		LockedOnly:    lockedOnly,
		UpdatedByType: updatedByType,
		Status:        "all",
		Limit:         limit,
	})
}

// ListMemoriesByOptions 按多维条件列出记忆条目（支持 status/needs_review/category/tag/query 过滤）
func (s *VaultStore) ListMemoriesByOptions(opts VaultMemoryListOpts) ([]VaultMemory, error) {
	rows, err := s.db.Query(`
		SELECT ` + vaultMemorySelectCols + `
		FROM vault_memories m
		ORDER BY open_flags_count DESC, m.pinned DESC, m.updated_at DESC, m.slug ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	category := strings.ToLower(strings.TrimSpace(opts.Category))
	tag := strings.ToLower(strings.TrimSpace(opts.Tag))
	q := strings.ToLower(strings.TrimSpace(opts.Query))
	updatedByType := strings.ToLower(strings.TrimSpace(opts.UpdatedByType))
	status := strings.ToLower(strings.TrimSpace(opts.Status))
	if status == "" {
		status = "all"
	}

	out := make([]VaultMemory, 0, 32)
	for rows.Next() {
		m, err := scanVaultMemory(rows.Scan)
		if err != nil {
			return nil, err
		}
		if opts.FlaggedOnly && m.OpenFlagsCount == 0 {
			continue
		}
		if opts.LockedOnly && !m.Locked {
			continue
		}
		if opts.NeedsReview && !m.NeedsReview {
			continue
		}
		if status != "all" && m.Status != status {
			continue
		}
		if updatedByType != "" && strings.ToLower(m.UpdatedByType) != updatedByType {
			continue
		}
		if category != "" && m.Category != category {
			continue
		}
		if tag != "" && !vaultHasTag(m.Tags, tag) {
			continue
		}
		if q != "" && !vaultMemoryMatches(m, q) {
			continue
		}
		out = append(out, *m)
		if opts.Limit > 0 && len(out) >= opts.Limit {
			break
		}
	}
	return out, rows.Err()
}

func vaultMemoryMatches(m *VaultMemory, q string) bool {
	if strings.Contains(strings.ToLower(m.Slug), q) ||
		strings.Contains(strings.ToLower(m.Title), q) ||
		strings.Contains(strings.ToLower(m.Summary), q) ||
		strings.Contains(strings.ToLower(m.Content), q) ||
		strings.Contains(strings.ToLower(m.UpdatedBy), q) {
		return true
	}
	for _, t := range m.Tags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	for _, a := range m.Aliases {
		if strings.Contains(strings.ToLower(a), q) {
			return true
		}
	}
	return false
}

// RecordMemoryRead 记录一次 MCP 记忆读取（热度统计口径：仅 Agent 读取计数，Web 用户查看不计）
func (s *VaultStore) RecordMemoryRead(id string) {
	if s == nil || s.db == nil || strings.TrimSpace(id) == "" {
		return
	}
	s.mu.Lock()
	_, _ = s.db.Exec(`UPDATE vault_memories SET read_count = read_count + 1, last_read_at = ? WHERE id = ?`, vaultNowUTC(), id)
	s.mu.Unlock()
}

// GetMemoryBySlugOrID 按 slug 或 id 查询记忆详情（附带未解决的存疑吹哨标记）
func (s *VaultStore) GetMemoryBySlugOrID(key string) (*VaultMemory, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, vaultErrInvalidArg
	}
	row := s.db.QueryRow(`
		SELECT `+vaultMemorySelectCols+`
		FROM vault_memories m
		WHERE m.slug = ? OR m.id = ?
		LIMIT 1`, key, key)
	m, err := scanVaultMemory(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, vaultErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if m.OpenFlagsCount > 0 {
		if flags, ferr := s.listMemoryFlagsByID(m.ID, "open", vaultMaxOpenFlagsPerMem); ferr == nil && len(flags) > 0 {
			m.OpenFlags = flags
		}
	}
	return m, nil
}

// CreateMemory 新增记忆（默认记为 web_user）
func (s *VaultStore) CreateMemory(in VaultMemory) (*VaultMemory, error) {
	return s.CreateMemoryWithActor(in, "web_user", "")
}

// CreateMemoryWithActor 新增记忆并记录创建者来源（updated_by_type / updated_by）
func (s *VaultStore) CreateMemoryWithActor(in VaultMemory, actorType, actorName string) (*VaultMemory, error) {
	if err := normalizeVaultMemory(&in); err != nil {
		return nil, err
	}
	now := vaultNowUTC()
	in.ID = vaultRandomID("mem")
	in.CreatedAt = now
	in.UpdatedAt = now
	if actorType == "" {
		actorType = "web_user"
	}
	in.UpdatedByType = actorType
	in.UpdatedBy = strings.TrimSpace(actorName)
	pinned := 0
	if in.Pinned {
		pinned = 1
	}
	locked := 0
	if in.Locked {
		locked = 1
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO vault_memories (
			id, slug, title, category, tags_json, aliases_json, summary, content, pinned, locked,
			status, superseded_by,
			updated_by_type, updated_by, verified_at, ttl_days, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.ID, in.Slug, in.Title, in.Category, vaultMarshalJSON(in.Tags, "[]"), vaultMarshalJSON(in.Aliases, "[]"),
		in.Summary, in.Content, pinned, locked,
		in.Status, in.SupersededBy,
		in.UpdatedByType, in.UpdatedBy, in.VerifiedAt, in.TTLDays, in.CreatedAt, in.UpdatedAt,
	)
	if err != nil {
		if vaultIsUniqueErr(err) {
			return nil, fmt.Errorf("%w: 记忆标识 %s 已存在", vaultErrConflict, in.Slug)
		}
		return nil, err
	}
	s.syncMemoryLinksExec(s.db, in.ID, in.Slug, in.Content)
	// 返回前补派生标记：创建路径不经 scanVaultMemory，不补会漏掉 AI 写入待复核标记
	vaultApplyReviewState(&in)
	vaultEventsHub.publishChange("memory", "create", in.ID, in.Slug, actorType, actorName)
	s.ScheduleMemoryEmbeddingSync(in.ID)
	return &in, nil
}

// UpdateMemory 更新记忆（兼容旧调用方，默认记为 web_user 更新并自动留存历史快照）
func (s *VaultStore) UpdateMemory(id string, in VaultMemory) (*VaultMemory, error) {
	return s.UpdateMemoryWithActor(id, in, "web_user", "", "web.update")
}

// UpdateMemoryWithActor 更新记忆并在覆盖前自动将旧版本写入 vault_memory_revisions（单条保留最近 20 版）。
// 读旧行与写回收口在同一临界区内（TOCTOU 修复：并发锁定/追加不会基于过期快照覆盖）。
func (s *VaultStore) UpdateMemoryWithActor(id string, in VaultMemory, actorType, actorName, changeNote string) (*VaultMemory, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, vaultErrInvalidArg
	}
	if err := normalizeVaultMemory(&in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, err := s.GetMemoryBySlugOrID(id)
	if err != nil {
		return nil, err
	}
	return s.updateMemoryWithExistingLocked(existing, in, actorType, actorName, changeNote)
}

// updateMemoryWithExistingLocked 在持有 s.mu 的前提下完成快照留档与更新（调用方必须已 Lock）。
// 注意：不得在本函数内再次 Lock（GetMemoryBySlugOrID 等纯读不加锁，可直接调用）。
func (s *VaultStore) updateMemoryWithExistingLocked(existing *VaultMemory, in VaultMemory, actorType, actorName, changeNote string) (*VaultMemory, error) {
	now := vaultNowUTC()
	pinned := 0
	if in.Pinned {
		pinned = 1
	}
	locked := 0
	if in.Locked {
		locked = 1
	}
	if actorType == "" {
		actorType = "web_user"
	}
	actorName = strings.TrimSpace(actorName)

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	// 1. 仅当内容/标题/摘要/分类/标签发生实际变化时才写快照，避免无意义重复版本
	changed := existing.Title != in.Title ||
		existing.Category != in.Category ||
		existing.Summary != in.Summary ||
		existing.Content != in.Content ||
		vaultMarshalJSON(existing.Tags, "[]") != vaultMarshalJSON(in.Tags, "[]") ||
		vaultMarshalJSON(existing.Aliases, "[]") != vaultMarshalJSON(in.Aliases, "[]")
	if changed {
		var maxVer int
		_ = tx.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM vault_memory_revisions WHERE memory_id = ?`, existing.ID).Scan(&maxVer)
		if _, err := tx.Exec(`
			INSERT INTO vault_memory_revisions (
				id, memory_id, slug, version, title, category, tags_json, summary, content,
				actor_type, actor_name, change_note, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			vaultRandomID("mrev"), existing.ID, existing.Slug, maxVer+1,
			existing.Title, existing.Category, vaultMarshalJSON(existing.Tags, "[]"),
			existing.Summary, existing.Content,
			actorType, actorName, changeNote, now,
		); err != nil {
			return nil, err
		}
		_, _ = tx.Exec(`
			DELETE FROM vault_memory_revisions
			WHERE memory_id = ? AND id NOT IN (
				SELECT id FROM vault_memory_revisions WHERE memory_id = ? ORDER BY version DESC LIMIT ?
			)`, existing.ID, existing.ID, vaultMaxRevisionsPerMem)
	}

	nextActorType := existing.UpdatedByType
	nextActorName := existing.UpdatedBy
	if changed || nextActorType == "" {
		nextActorType = actorType
		nextActorName = actorName
	}

	nextUpdatedAt := existing.UpdatedAt
	if changed || nextUpdatedAt == "" {
		nextUpdatedAt = now
	}
	nextVerifiedAt := vaultNormalizeRFC3339UTC(in.VerifiedAt)
	if nextVerifiedAt == "" {
		nextVerifiedAt = vaultNormalizeRFC3339UTC(existing.VerifiedAt)
	} else if actorType == "web_user" {
		// 前端确认核验传来的浏览器时钟可能带毫秒（ASCII '.' < 'Z'）或落后服务器几秒，统一对齐服务端时钟
		nextVerifiedAt = now
	}
	res, err := tx.Exec(`
		UPDATE vault_memories
		SET slug = ?, title = ?, category = ?, tags_json = ?, aliases_json = ?, summary = ?, content = ?,
		    pinned = ?, locked = ?, status = ?, superseded_by = ?,
		    updated_by_type = ?, updated_by = ?, verified_at = ?, ttl_days = ?, updated_at = ?
		WHERE id = ?`,
		in.Slug, in.Title, in.Category, vaultMarshalJSON(in.Tags, "[]"), vaultMarshalJSON(in.Aliases, "[]"),
		in.Summary, in.Content, pinned, locked, in.Status, in.SupersededBy,
		nextActorType, nextActorName, nextVerifiedAt, in.TTLDays, nextUpdatedAt, existing.ID,
	)
	if err != nil {
		if vaultIsUniqueErr(err) {
			return nil, fmt.Errorf("%w: 记忆标识 %s 已存在", vaultErrConflict, in.Slug)
		}
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	// slug 改名时同步子表的冗余 slug 列（flags/archives），避免旧标识悬挂导致归档查询错配
	if existing.Slug != in.Slug {
		_, _ = tx.Exec(`UPDATE vault_memory_flags SET slug = ? WHERE memory_id = ?`, in.Slug, existing.ID)
		_, _ = tx.Exec(`UPDATE vault_memory_archives SET slug = ? WHERE memory_id = ?`, in.Slug, existing.ID)
	}
	s.syncMemoryLinksExec(tx, existing.ID, in.Slug, in.Content)
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	tx = nil
	updated, gerr := s.GetMemoryBySlugOrID(existing.ID)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("memory", "update", updated.ID, updated.Slug, nextActorType, nextActorName)
		if changed || existing.Status != in.Status {
			s.ScheduleMemoryEmbeddingSync(updated.ID)
		}
	}
	return updated, gerr
}

// SetMemoryLocked 快捷切换核心记忆的锁定保护状态（不影响内容来源追踪与快照）
func (s *VaultStore) SetMemoryLocked(idOrSlug string, locked bool) (*VaultMemory, error) {
	existing, err := s.GetMemoryBySlugOrID(idOrSlug)
	if err != nil {
		return nil, err
	}
	val := 0
	if locked {
		val = 1
	}
	s.mu.Lock()
	_, err = s.db.Exec(`UPDATE vault_memories SET locked = ? WHERE id = ?`, val, existing.ID)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	updated, gerr := s.GetMemoryBySlugOrID(existing.ID)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("memory", "lock", updated.ID, updated.Slug, "", "")
	}
	return updated, gerr
}

// ListMemoryRevisions 列出单条记忆的历史版本快照（按版本号倒序）
func (s *VaultStore) ListMemoryRevisions(memoryIDOrSlug string, limit int) ([]VaultMemoryRevision, error) {
	mem, err := s.GetMemoryBySlugOrID(memoryIDOrSlug)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > vaultMaxRevisionsPerMem {
		limit = vaultMaxRevisionsPerMem
	}
	rows, err := s.db.Query(`
		SELECT id, memory_id, slug, version, title, category, tags_json, summary, content,
		       actor_type, actor_name, change_note, created_at
		FROM vault_memory_revisions
		WHERE memory_id = ?
		ORDER BY version DESC
		LIMIT ?`, mem.ID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VaultMemoryRevision, 0, limit)
	for rows.Next() {
		var rev VaultMemoryRevision
		var tagsJSON string
		if err := rows.Scan(
			&rev.ID, &rev.MemoryID, &rev.Slug, &rev.Version, &rev.Title, &rev.Category,
			&tagsJSON, &rev.Summary, &rev.Content, &rev.ActorType, &rev.ActorName,
			&rev.ChangeNote, &rev.CreatedAt,
		); err != nil {
			return nil, err
		}
		rev.Tags = vaultUnmarshalStringSlice(tagsJSON)
		out = append(out, rev)
	}
	return out, rows.Err()
}

// RollbackMemoryRevision 将记忆回滚到指定历史版本（回滚前会自动把当前版本存为新快照，确保回滚本身也可逆）
func (s *VaultStore) RollbackMemoryRevision(memoryIDOrSlug, revisionID, actorName string) (*VaultMemory, int, error) {
	mem, err := s.GetMemoryBySlugOrID(memoryIDOrSlug)
	if err != nil {
		return nil, 0, err
	}
	var rev VaultMemoryRevision
	var tagsJSON string
	err = s.db.QueryRow(`
		SELECT id, memory_id, slug, version, title, category, tags_json, summary, content,
		       actor_type, actor_name, change_note, created_at
		FROM vault_memory_revisions
		WHERE id = ? AND memory_id = ?
		LIMIT 1`, strings.TrimSpace(revisionID), mem.ID).Scan(
		&rev.ID, &rev.MemoryID, &rev.Slug, &rev.Version, &rev.Title, &rev.Category,
		&tagsJSON, &rev.Summary, &rev.Content, &rev.ActorType, &rev.ActorName,
		&rev.ChangeNote, &rev.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, vaultErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	rev.Tags = vaultUnmarshalStringSlice(tagsJSON)

	restored, err := s.UpdateMemoryWithActor(mem.ID, VaultMemory{
		Slug:     mem.Slug,
		Title:    rev.Title,
		Category: rev.Category,
		Tags:     rev.Tags,
		Summary:  rev.Summary,
		Content:  rev.Content,
		Pinned:   mem.Pinned,
		Locked:   mem.Locked,
	}, "web_user", actorName, fmt.Sprintf("rollback to v%d", rev.Version))
	if err != nil {
		return nil, 0, err
	}
	return restored, rev.Version, nil
}

// vaultContainsPrivateKey 拦截明显的 PEM 私钥内容，避免 Agent 误将高危私钥写入普通明文记忆
func vaultContainsPrivateKey(text string) bool {
	return vaultPrivateKeyRe.MatchString(text)
}

// UpsertMemoryByAgent 供持有 memory:write 权限的 Agent 创建、更新或追加普通共享记忆。
// 安全与防误覆盖规则：
//   - 新建记忆强制 pinned=false、locked=false（仅管理员在 Web/CLI 可置顶与锁定）；
//   - 若目标记忆已由管理员锁定（locked=true），拒绝直接覆写或追加，提示改用 flag_memory；
//   - 更新/追加已有记忆时保留原有 pinned/locked 状态并自动留存旧版快照，未传字段沿用原值；
//   - appendMode=true 在原正文末尾安全追加段落，避免覆写丢失历史记录；
//   - 拦截 PEM 私钥等高危凭据，严禁写入普通记忆表。
// vaultTimestampsEqual 宽松比对两个 RFC3339 时间戳是否指向同一瞬间（兼容带/不带毫秒、Z 与 +00:00）
func vaultTimestampsEqual(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return true
	}
	if a == "" || b == "" {
		return false
	}
	ta, errA := time.Parse(time.RFC3339Nano, a)
	if errA != nil {
		ta, errA = time.Parse(time.RFC3339, a)
	}
	tb, errB := time.Parse(time.RFC3339Nano, b)
	if errB != nil {
		tb, errB = time.Parse(time.RFC3339, b)
	}
	if errA != nil || errB != nil {
		return false
	}
	return ta.UTC().Equal(tb.UTC())
}

// UpsertMemoryByAgent 兼容旧调用，等价于不带乐观锁的 UpsertMemoryByAgentWithCAS。
func (s *VaultStore) UpsertMemoryByAgent(in VaultMemory, appendMode bool, actorName, changeNote string) (*VaultMemory, string, error) {
	return s.UpsertMemoryByAgentWithCAS(in, appendMode, "", actorName, changeNote)
}

// UpsertMemoryByAgentWithCAS Agent 写入记忆（支持可选 expectedUpdatedAt 乐观锁防止多 Agent 并发覆盖）。
// 冲突时返回 (*existing, "", vaultErrVersionConflict)，便于上层回传当前最新版本信息。
func (s *VaultStore) UpsertMemoryByAgentWithCAS(in VaultMemory, appendMode bool, expectedUpdatedAt, actorName, changeNote string) (*VaultMemory, string, error) {
	slug, err := vaultValidateIdentifier(in.Slug, "标识 slug")
	if err != nil {
		return nil, "", err
	}
	in.Slug = slug
	in.Content = strings.TrimSpace(in.Content)
	if in.Content == "" {
		return nil, "", fmt.Errorf("%w: 正文 content 不能为空", vaultErrInvalidArg)
	}
	if vaultContainsPrivateKey(in.Content) {
		return nil, "", fmt.Errorf("%w: 检测到私钥内容，禁止写入普通共享记忆，请由管理员录入加密密钥库", vaultErrInvalidArg)
	}
	expTS := strings.TrimSpace(expectedUpdatedAt)

	// TOCTOU 收口：读旧行、锁定校验、乐观锁校验、append 拼接与写回收口在同一临界区内完成，
	// 并发锁定/并发追加/并发覆盖不再可能基于过期快照丢更新
	s.mu.Lock()
	existing, err := s.GetMemoryBySlugOrID(slug)
	if errors.Is(err, vaultErrNotFound) {
		s.mu.Unlock()
		if expTS != "" {
			return nil, "", fmt.Errorf("%w: 记忆 %s 不存在或已被删除，无法基于 expected_updated_at=%s 乐观锁写入", vaultErrVersionConflict, slug, expTS)
		}
		// 新建走独立临界区：并发同 slug 新建由唯一索引兜底（CreateMemoryWithActor 映射 409）
		if strings.TrimSpace(in.Title) == "" {
			in.Title = slug
		}
		in.Pinned = false
		in.Locked = false
		created, cerr := s.CreateMemoryWithActor(in, "agent_token", actorName)
		if cerr != nil {
			return nil, "", cerr
		}
		return created, "create", nil
	}
	if err != nil {
		s.mu.Unlock()
		return nil, "", err
	}
	if existing.Locked {
		s.mu.Unlock()
		return nil, "", fmt.Errorf("%w: 记忆 %s 已由管理员锁定，禁止 Agent 直接修改或追加；若发现错误或过时，请调用 flag_memory 吹哨标记并附上实测证据与修改建议", vaultErrLocked, existing.Slug)
	}
	if expTS != "" && !vaultTimestampsEqual(existing.UpdatedAt, expTS) {
		who := existing.UpdatedBy
		if who == "" {
			who = existing.UpdatedByType
		}
		if who == "" {
			who = "未知修改者"
		}
		s.mu.Unlock()
		return existing, "", fmt.Errorf("%w: 记忆 %s 已于 %s 由 %s 更新（传入 expected_updated_at=%s 已过期），请重新调用 get_memory 获取最新版后再提交", vaultErrVersionConflict, existing.Slug, existing.UpdatedAt, who, expTS)
	}

	merged := *existing
	if t := strings.TrimSpace(in.Title); t != "" {
		merged.Title = t
	}
	if c := strings.ToLower(strings.TrimSpace(in.Category)); c != "" {
		merged.Category = c
	}
	if sm := strings.TrimSpace(in.Summary); sm != "" {
		merged.Summary = sm
	}
	if len(in.Tags) > 0 {
		if appendMode {
			merged.Tags = vaultNormalizeTags(append(append([]string(nil), existing.Tags...), in.Tags...))
		} else {
			merged.Tags = vaultNormalizeTags(in.Tags)
		}
	}
	if len(in.Aliases) > 0 {
		if appendMode {
			merged.Aliases = vaultNormalizeTags(append(append([]string(nil), existing.Aliases...), in.Aliases...))
		} else {
			merged.Aliases = vaultNormalizeTags(in.Aliases)
		}
	}
	if in.TTLDays > 0 {
		merged.TTLDays = in.TTLDays
	}
	if strings.TrimSpace(in.VerifiedAt) != "" {
		merged.VerifiedAt = in.VerifiedAt
	}
	if st := strings.ToLower(strings.TrimSpace(in.Status)); st != "" {
		merged.Status = st
	}
	if sb := strings.TrimSpace(in.SupersededBy); sb != "" {
		merged.SupersededBy = sb
		if merged.Status == "" || merged.Status == "active" {
			merged.Status = "superseded"
		}
	}
	op := "update"
	if appendMode {
		op = "append"
		base := strings.TrimRight(existing.Content, "\r\n")
		if base != "" {
			merged.Content = base + "\n\n" + in.Content
		} else {
			merged.Content = in.Content
		}
	} else {
		merged.Content = in.Content
	}
	// 始终保持管理员原有的 pinned / locked 设置，防止 Agent 篡改置顶或锁定状态
	merged.Pinned = existing.Pinned
	merged.Locked = existing.Locked
	if nerr := normalizeVaultMemory(&merged); nerr != nil {
		s.mu.Unlock()
		return nil, "", nerr
	}

	note := "agent." + op
	if strings.TrimSpace(changeNote) != "" {
		note += ": " + strings.TrimSpace(changeNote)
	}
	updated, uerr := s.updateMemoryWithExistingLocked(existing, merged, "agent_token", actorName, note)
	s.mu.Unlock()
	if uerr != nil {
		return nil, "", uerr
	}
	return updated, op, nil
}

// ==================== 共享记忆存疑吹哨标记（flag_memory）====================

func scanVaultMemoryFlag(scan func(dest ...interface{}) error) (*VaultMemoryFlag, error) {
	var f VaultMemoryFlag
	if err := scan(
		&f.ID, &f.MemoryID, &f.Slug, &f.MemoryTitle, &f.Status,
		&f.Reason, &f.Evidence, &f.SuggestedFix,
		&f.ReporterType, &f.ReporterName,
		&f.ResolvedBy, &f.ResolveNote, &f.CreatedAt, &f.ResolvedAt,
	); err != nil {
		return nil, err
	}
	return &f, nil
}

func (s *VaultStore) listMemoryFlagsByID(memoryID, status string, limit int) ([]VaultMemoryFlag, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	where := []string{"f.memory_id = ?"}
	args := []interface{}{memoryID}
	if st := strings.ToLower(strings.TrimSpace(status)); st != "" && st != "all" {
		where = append(where, "f.status = ?")
		args = append(args, st)
	}
	args = append(args, limit)
	rows, err := s.db.Query(`
		SELECT f.id, f.memory_id, f.slug, COALESCE(m.title, ''), f.status,
		       f.reason, f.evidence, f.suggested_fix,
		       f.reporter_type, f.reporter_name,
		       f.resolved_by, f.resolve_note, f.created_at, f.resolved_at
		FROM vault_memory_flags f
		LEFT JOIN vault_memories m ON m.id = f.memory_id
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY CASE WHEN f.status = 'open' THEN 0 ELSE 1 END, f.created_at DESC
		LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VaultMemoryFlag, 0, 8)
	for rows.Next() {
		item, err := scanVaultMemoryFlag(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

// CreateMemoryFlag 为指定记忆提交存疑/冲突吹哨标记（同一报告者重复提交相同原因时幂等去重）
func (s *VaultStore) CreateMemoryFlag(memoryIDOrSlug, reason, evidence, suggestedFix, reporterType, reporterName string) (*VaultMemoryFlag, bool, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || utf8.RuneCountInString(reason) > vaultMaxFlagReasonLen {
		return nil, false, fmt.Errorf("%w: 存疑原因 reason 不能为空且不超过 %d 字", vaultErrInvalidArg, vaultMaxFlagReasonLen)
	}
	evidence = strings.TrimSpace(evidence)
	if utf8.RuneCountInString(evidence) > vaultMaxFlagEvidenceLen {
		return nil, false, fmt.Errorf("%w: 实测依据 evidence 不超过 %d 字", vaultErrInvalidArg, vaultMaxFlagEvidenceLen)
	}
	suggestedFix = strings.TrimSpace(suggestedFix)
	if utf8.RuneCountInString(suggestedFix) > vaultMaxFlagEvidenceLen {
		return nil, false, fmt.Errorf("%w: 修订建议 suggested_fix 不超过 %d 字", vaultErrInvalidArg, vaultMaxFlagEvidenceLen)
	}
	if vaultContainsPrivateKey(reason) || vaultContainsPrivateKey(evidence) || vaultContainsPrivateKey(suggestedFix) {
		return nil, false, fmt.Errorf("%w: 检测到私钥内容，禁止写入存疑标记", vaultErrInvalidArg)
	}
	if bad := vaultFindControlChars(reason + "\n" + evidence + "\n" + suggestedFix); len(bad) > 0 {
		return nil, false, fmt.Errorf("%w: 标记文本包含异常控制字符，请清理后重试", vaultErrInvalidArg)
	}
	if reporterType == "" {
		reporterType = "agent_token"
	}
	reporterName = strings.TrimSpace(reporterName)

	// TOCTOU 收口：读取、幂等去重、上限判断与插入在同一临界区内（并发重复提交不再产生重复标记）
	s.mu.Lock()
	defer s.mu.Unlock()
	mem, err := s.GetMemoryBySlugOrID(memoryIDOrSlug)
	if err != nil {
		return nil, false, err
	}

	// 幂等去重：同报告者对同记忆已存在相同原因的 open 标记时直接复用
	existingOpen, err := s.listMemoryFlagsByID(mem.ID, "open", vaultMaxOpenFlagsPerMem+1)
	if err != nil {
		return nil, false, err
	}
	for i := range existingOpen {
		if existingOpen[i].ReporterName == reporterName && strings.EqualFold(existingOpen[i].Reason, reason) {
			return &existingOpen[i], false, nil
		}
	}
	if len(existingOpen) >= vaultMaxOpenFlagsPerMem {
		return nil, false, fmt.Errorf("%w: 该记忆未处理存疑标记已达上限（%d 条），请等待管理员处理", vaultErrConflict, vaultMaxOpenFlagsPerMem)
	}

	now := vaultNowUTC()
	flag := VaultMemoryFlag{
		ID:           vaultRandomID("mflg"),
		MemoryID:     mem.ID,
		Slug:         mem.Slug,
		MemoryTitle:  mem.Title,
		Status:       "open",
		Reason:       reason,
		Evidence:     evidence,
		SuggestedFix: suggestedFix,
		ReporterType: reporterType,
		ReporterName: reporterName,
		CreatedAt:    now,
	}

	_, err = s.db.Exec(`
		INSERT INTO vault_memory_flags (
			id, memory_id, slug, status, reason, evidence, suggested_fix,
			reporter_type, reporter_name, resolved_by, resolve_note, created_at, resolved_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, '')`,
		flag.ID, flag.MemoryID, flag.Slug, flag.Status,
		flag.Reason, flag.Evidence, flag.SuggestedFix,
		flag.ReporterType, flag.ReporterName, flag.CreatedAt,
	)
	if err != nil {
		return nil, false, err
	}
	vaultEventsHub.publishChange("flag", "create", flag.MemoryID, flag.Slug, flag.ReporterType, flag.ReporterName)
	return &flag, true, nil
}

// ListMemoryFlags 列出单条记忆或全库的存疑标记
func (s *VaultStore) ListMemoryFlags(memoryIDOrSlug, status string, limit int) ([]VaultMemoryFlag, error) {
	if strings.TrimSpace(memoryIDOrSlug) != "" {
		mem, err := s.GetMemoryBySlugOrID(memoryIDOrSlug)
		if err != nil {
			return nil, err
		}
		return s.listMemoryFlagsByID(mem.ID, status, limit)
	}
	if limit <= 0 || limit > 200 {
		limit = 80
	}
	where := make([]string, 0, 2)
	args := make([]interface{}, 0, 4)
	if st := strings.ToLower(strings.TrimSpace(status)); st != "" && st != "all" {
		where = append(where, "f.status = ?")
		args = append(args, st)
	}
	sqlStr := `
		SELECT f.id, f.memory_id, f.slug, COALESCE(m.title, ''), f.status,
		       f.reason, f.evidence, f.suggested_fix,
		       f.reporter_type, f.reporter_name,
		       f.resolved_by, f.resolve_note, f.created_at, f.resolved_at
		FROM vault_memory_flags f
		LEFT JOIN vault_memories m ON m.id = f.memory_id`
	if len(where) > 0 {
		sqlStr += " WHERE " + strings.Join(where, " AND ")
	}
	sqlStr += " ORDER BY CASE WHEN f.status = 'open' THEN 0 ELSE 1 END, f.created_at DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VaultMemoryFlag, 0, 16)
	for rows.Next() {
		item, err := scanVaultMemoryFlag(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

// ResolveMemoryFlag 管理员核实解决或驳回存疑标记
func (s *VaultStore) ResolveMemoryFlag(flagID, status, resolvedBy, resolveNote string) (*VaultMemoryFlag, error) {
	flagID = strings.TrimSpace(flagID)
	if flagID == "" {
		return nil, vaultErrInvalidArg
	}
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "" {
		status = "resolved"
	}
	if status != "resolved" && status != "dismissed" {
		return nil, fmt.Errorf("%w: 状态仅支持 resolved 或 dismissed", vaultErrInvalidArg)
	}
	resolveNote = strings.TrimSpace(resolveNote)
	if utf8.RuneCountInString(resolveNote) > 500 {
		resolveNote = string([]rune(resolveNote)[:500])
	}
	now := vaultNowUTC()

	s.mu.Lock()
	res, err := s.db.Exec(`
		UPDATE vault_memory_flags
		SET status = ?, resolved_by = ?, resolve_note = ?, resolved_at = ?
		WHERE id = ?`,
		status, strings.TrimSpace(resolvedBy), resolveNote, now, flagID,
	)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	row := s.db.QueryRow(`
		SELECT f.id, f.memory_id, f.slug, COALESCE(m.title, ''), f.status,
		       f.reason, f.evidence, f.suggested_fix,
		       f.reporter_type, f.reporter_name,
		       f.resolved_by, f.resolve_note, f.created_at, f.resolved_at
		FROM vault_memory_flags f
		LEFT JOIN vault_memories m ON m.id = f.memory_id
		WHERE f.id = ? LIMIT 1`, flagID)
	item, err := scanVaultMemoryFlag(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, vaultErrNotFound
	}
	if err == nil && item != nil {
		vaultEventsHub.publishChange("flag", "resolve", item.MemoryID, item.Slug, "web_user", resolvedBy)
	}
	return item, err
}

// ==================== 跨 Agent 任务接力棒（Task Handoff）====================

func vaultNormalizeStringList(items []string, maxCount, maxItemLen int) []string {
	out := make([]string, 0, len(items))
	for _, raw := range items {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if utf8.RuneCountInString(t) > maxItemLen {
			t = string([]rune(t)[:maxItemLen])
		}
		out = append(out, t)
		if len(out) >= maxCount {
			break
		}
	}
	return out
}

func normalizeVaultHandoff(in *VaultHandoff) error {
	proj, err := vaultValidateIdentifier(in.Project, "项目标识 project")
	if err != nil {
		return err
	}
	in.Project = proj
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" {
		in.Title = in.Project + " 任务接力"
	}
	if utf8.RuneCountInString(in.Title) > vaultMaxTitleLen {
		return fmt.Errorf("%w: 标题过长", vaultErrInvalidArg)
	}
	in.Status = strings.ToLower(strings.TrimSpace(in.Status))
	if in.Status == "" {
		in.Status = "in_progress"
	}
	if !vaultValidHandoffStat[in.Status] {
		return fmt.Errorf("%w: 不支持的接力状态（可选 in_progress/blocked/ready_for_review/done/archived）", vaultErrInvalidArg)
	}
	in.Branch = strings.TrimSpace(in.Branch)
	if utf8.RuneCountInString(in.Branch) > 120 {
		in.Branch = string([]rune(in.Branch)[:120]) // 按 rune 截断，防止劈断多字节字符落库非法 UTF-8
	}
	in.SourceAgent = strings.TrimSpace(in.SourceAgent)
	if utf8.RuneCountInString(in.SourceAgent) > 80 {
		in.SourceAgent = string([]rune(in.SourceAgent)[:80])
	}
	in.Summary = strings.TrimSpace(in.Summary)
	if utf8.RuneCountInString(in.Summary) > vaultMaxSummaryLen {
		return fmt.Errorf("%w: 摘要过长", vaultErrInvalidArg)
	}
	in.Done = vaultNormalizeStringList(in.Done, vaultMaxHandoffItems, 300)
	in.NextSteps = vaultNormalizeStringList(in.NextSteps, vaultMaxHandoffItems, 300)
	in.Blockers = vaultNormalizeStringList(in.Blockers, vaultMaxHandoffItems, 300)
	in.TouchedFiles = vaultNormalizeStringList(in.TouchedFiles, vaultMaxHandoffItems, 260)
	in.Notes = strings.TrimSpace(in.Notes)
	if len(in.Notes) > vaultMaxContentBytes {
		return fmt.Errorf("%w: 备注超过 128KB 限制", vaultErrInvalidArg)
	}
	// 私钥/凭证扫描覆盖全部文本字段（含列表项），防止借接力棒任意字段持久化敏感内容
	handoffTexts := []string{in.Title, in.Summary, in.Notes, in.Branch, in.SourceAgent}
	handoffTexts = append(handoffTexts, in.Done...)
	handoffTexts = append(handoffTexts, in.NextSteps...)
	handoffTexts = append(handoffTexts, in.Blockers...)
	handoffTexts = append(handoffTexts, in.TouchedFiles...)
	for _, s := range handoffTexts {
		if vaultContainsPrivateKey(s) {
			return fmt.Errorf("%w: 检测到私钥内容，禁止写入任务接力棒", vaultErrInvalidArg)
		}
	}
	return nil
}

func scanVaultHandoff(scan func(dest ...interface{}) error) (*VaultHandoff, error) {
	var h VaultHandoff
	var doneJSON, nextJSON, blockJSON, filesJSON, timelineJSON string
	if err := scan(
		&h.ID, &h.Project, &h.Title, &h.Status, &h.Branch, &h.SourceAgent,
		&h.Summary, &doneJSON, &nextJSON, &blockJSON, &filesJSON,
		&h.Notes, &timelineJSON, &h.CreatedAt, &h.UpdatedAt,
	); err != nil {
		return nil, err
	}
	h.Done = vaultUnmarshalStringSlice(doneJSON)
	h.NextSteps = vaultUnmarshalStringSlice(nextJSON)
	h.Blockers = vaultUnmarshalStringSlice(blockJSON)
	h.TouchedFiles = vaultUnmarshalStringSlice(filesJSON)
	if strings.TrimSpace(timelineJSON) != "" && timelineJSON != "[]" {
		_ = json.Unmarshal([]byte(timelineJSON), &h.RecentTimeline)
	}
	return &h, nil
}

// ListHandoffs 列出项目接力棒（进行中/阻塞/待验收优先，再按更新时间倒序）
func (s *VaultStore) ListHandoffs(status, query string, limit int) ([]VaultHandoff, error) {
	rows, err := s.db.Query(`
		SELECT id, project, title, status, branch, source_agent, summary,
		       done_json, next_steps_json, blockers_json, touched_files_json,
		       notes, timeline_json, created_at, updated_at
		FROM vault_handoffs
		ORDER BY
			CASE status
				WHEN 'blocked' THEN 0
				WHEN 'in_progress' THEN 1
				WHEN 'ready_for_review' THEN 2
				WHEN 'done' THEN 3
				ELSE 4
			END ASC,
			updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	status = strings.ToLower(strings.TrimSpace(status))
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]VaultHandoff, 0, 16)
	for rows.Next() {
		h, err := scanVaultHandoff(rows.Scan)
		if err != nil {
			return nil, err
		}
		if status == "active" {
			if h.Status == "done" || h.Status == "archived" {
				continue
			}
		} else if status != "" && h.Status != status {
			continue
		}
		if q != "" && !vaultHandoffMatches(h, q) {
			continue
		}
		out = append(out, *h)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}

func vaultHandoffMatches(h *VaultHandoff, q string) bool {
	if strings.Contains(strings.ToLower(h.Project), q) ||
		strings.Contains(strings.ToLower(h.Title), q) ||
		strings.Contains(strings.ToLower(h.Branch), q) ||
		strings.Contains(strings.ToLower(h.SourceAgent), q) ||
		strings.Contains(strings.ToLower(h.Summary), q) ||
		strings.Contains(strings.ToLower(h.Notes), q) {
		return true
	}
	for _, list := range [][]string{h.Done, h.NextSteps, h.Blockers, h.TouchedFiles} {
		for _, item := range list {
			if strings.Contains(strings.ToLower(item), q) {
				return true
			}
		}
	}
	return false
}

// GetHandoff 按 project 或 id 查询单条接力棒
func (s *VaultStore) GetHandoff(key string) (*VaultHandoff, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, vaultErrInvalidArg
	}
	row := s.db.QueryRow(`
		SELECT id, project, title, status, branch, source_agent, summary,
		       done_json, next_steps_json, blockers_json, touched_files_json,
		       notes, timeline_json, created_at, updated_at
		FROM vault_handoffs
		WHERE project = ? OR id = ?
		LIMIT 1`, key, key)
	h, err := scanVaultHandoff(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, vaultErrNotFound
	}
	return h, err
}

// UpsertHandoff 新增或按 project 更新跨 Agent 任务接力棒。
// 读与写收口在同一临界区内（TOCTOU 修复）：并发同 project 新建/更新不再依赖先查后插的过期判断。
func (s *VaultStore) UpsertHandoff(in VaultHandoff) (*VaultHandoff, string, error) {
	if err := normalizeVaultHandoff(&in); err != nil {
		return nil, "", err
	}
	now := vaultNowUTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, err := s.GetHandoff(in.Project)
	if err != nil && !errors.Is(err, vaultErrNotFound) {
		return nil, "", err
	}
	if errors.Is(err, vaultErrNotFound) {
		in.ID = vaultRandomID("hnd")
		in.CreatedAt = now
		in.UpdatedAt = now
		_, ierr := s.db.Exec(`
			INSERT INTO vault_handoffs (
				id, project, title, status, branch, source_agent, summary,
				done_json, next_steps_json, blockers_json, touched_files_json,
				notes, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			in.ID, in.Project, in.Title, in.Status, in.Branch, in.SourceAgent, in.Summary,
			vaultMarshalJSON(in.Done, "[]"),
			vaultMarshalJSON(in.NextSteps, "[]"),
			vaultMarshalJSON(in.Blockers, "[]"),
			vaultMarshalJSON(in.TouchedFiles, "[]"),
			in.Notes, in.CreatedAt, in.UpdatedAt,
		)
		if ierr != nil {
			if vaultIsUniqueErr(ierr) {
				// 并发同 project 新建：唯一索引冲突映射为友好的 409，而不是裸 SQL 错误
				return nil, "", fmt.Errorf("%w: 接力棒 %s 已存在（可能被并发创建）", vaultErrConflict, in.Project)
			}
			return nil, "", ierr
		}
		vaultEventsHub.publishChange("handoff", "create", in.ID, in.Project, "", in.SourceAgent)
		return &in, "create", nil
	}

	timeline := buildNextHandoffTimeline(existing, in.Status, in.Summary, in.Notes, in.Done)

	_, uerr := s.db.Exec(`
		UPDATE vault_handoffs
		SET title = ?, status = ?, branch = ?, source_agent = ?, summary = ?,
		    done_json = ?, next_steps_json = ?, blockers_json = ?, touched_files_json = ?,
		    notes = ?, timeline_json = ?, updated_at = ?
		WHERE id = ?`,
		in.Title, in.Status, in.Branch, in.SourceAgent, in.Summary,
		vaultMarshalJSON(in.Done, "[]"),
		vaultMarshalJSON(in.NextSteps, "[]"),
		vaultMarshalJSON(in.Blockers, "[]"),
		vaultMarshalJSON(in.TouchedFiles, "[]"),
		in.Notes, vaultMarshalJSON(timeline, "[]"), now, existing.ID,
	)
	if uerr != nil {
		return nil, "", uerr
	}
	updated, gerr := s.GetHandoff(existing.ID)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("handoff", "update", updated.ID, updated.Project, "", updated.SourceAgent)
	}
	return updated, "update", gerr
}

func buildNextHandoffTimeline(existing *VaultHandoff, nextStatus, nextSummary, nextNotes string, nextDone []string) []VaultHandoffTimelineEntry {
	timeline := append([]VaultHandoffTimelineEntry(nil), existing.RecentTimeline...)
	changed := existing.Status != nextStatus || existing.Summary != nextSummary || existing.Notes != nextNotes ||
		vaultMarshalJSON(existing.Done, "[]") != vaultMarshalJSON(nextDone, "[]")
	if !changed {
		return timeline
	}
	prevSum := strings.TrimSpace(existing.Summary)
	if prevSum == "" {
		prevSum = strings.TrimSpace(existing.Title)
	}
	if utf8.RuneCountInString(prevSum) > 160 {
		prevSum = string([]rune(prevSum)[:160]) + "…"
	}
	entry := VaultHandoffTimelineEntry{
		At:      existing.UpdatedAt,
		Status:  existing.Status,
		Agent:   existing.SourceAgent,
		Branch:  existing.Branch,
		Summary: prevSum,
	}
	timeline = append([]VaultHandoffTimelineEntry{entry}, timeline...)
	if len(timeline) > vaultMaxHandoffTimeline {
		timeline = timeline[:vaultMaxHandoffTimeline]
	}
	return timeline
}

// UpdateHandoffByID 按 ID 更新接力棒（Web 端编辑同样追加最近 5 次历史时间线）
func (s *VaultStore) UpdateHandoffByID(id string, in VaultHandoff) (*VaultHandoff, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, vaultErrInvalidArg
	}
	if err := normalizeVaultHandoff(&in); err != nil {
		return nil, err
	}
	now := vaultNowUTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, err := s.GetHandoff(id)
	if err != nil {
		return nil, err
	}
	timeline := buildNextHandoffTimeline(existing, in.Status, in.Summary, in.Notes, in.Done)
	res, err := s.db.Exec(`
		UPDATE vault_handoffs
		SET project = ?, title = ?, status = ?, branch = ?, source_agent = ?, summary = ?,
		    done_json = ?, next_steps_json = ?, blockers_json = ?, touched_files_json = ?,
		    notes = ?, timeline_json = ?, updated_at = ?
		WHERE id = ?`,
		in.Project, in.Title, in.Status, in.Branch, in.SourceAgent, in.Summary,
		vaultMarshalJSON(in.Done, "[]"),
		vaultMarshalJSON(in.NextSteps, "[]"),
		vaultMarshalJSON(in.Blockers, "[]"),
		vaultMarshalJSON(in.TouchedFiles, "[]"),
		in.Notes, vaultMarshalJSON(timeline, "[]"), now, id,
	)
	if err != nil {
		if vaultIsUniqueErr(err) {
			return nil, fmt.Errorf("%w: 项目 %s 已有接力单", vaultErrConflict, in.Project)
		}
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	updated, gerr := s.GetHandoff(id)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("handoff", "update", updated.ID, updated.Project, "", updated.SourceAgent)
	}
	return updated, gerr
}

// UpdateHandoffStatus 快捷变更接力状态（状态流转同样记录时间线）
func (s *VaultStore) UpdateHandoffStatus(idOrProject, status string) (*VaultHandoff, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if !vaultValidHandoffStat[status] {
		return nil, fmt.Errorf("%w: 不支持的接力状态", vaultErrInvalidArg)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, err := s.GetHandoff(idOrProject)
	if err != nil {
		return nil, err
	}
	timeline := buildNextHandoffTimeline(existing, status, existing.Summary, existing.Notes, existing.Done)
	_, err = s.db.Exec(`UPDATE vault_handoffs SET status = ?, timeline_json = ?, updated_at = ? WHERE id = ?`,
		status, vaultMarshalJSON(timeline, "[]"), vaultNowUTC(), existing.ID)
	if err != nil {
		return nil, err
	}
	updated, gerr := s.GetHandoff(existing.ID)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("handoff", "status", updated.ID, updated.Project, "", "")
	}
	return updated, gerr
}

// DeleteHandoff 删除接力棒
func (s *VaultStore) DeleteHandoff(idOrProject string) (*VaultHandoff, error) {
	existing, err := s.GetHandoff(idOrProject)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	res, err := s.db.Exec(`DELETE FROM vault_handoffs WHERE id = ?`, existing.ID)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	vaultEventsHub.publishChange("handoff", "delete", existing.ID, existing.Project, "", "")
	return existing, nil
}

// ==================== MCP Prompts 模板中心 CRUD ====================

func normalizeVaultPrompt(in *VaultPrompt) error {
	name, err := vaultValidateIdentifier(in.Name, "模板标识 name")
	if err != nil {
		return err
	}
	in.Name = name
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" {
		in.Title = in.Name
	}
	if utf8.RuneCountInString(in.Title) > vaultMaxTitleLen {
		return fmt.Errorf("%w: 标题过长", vaultErrInvalidArg)
	}
	in.Category = strings.ToLower(strings.TrimSpace(in.Category))
	if in.Category == "" {
		in.Category = "general"
	}
	if !vaultValidPromptCat[in.Category] {
		return fmt.Errorf("%w: 不支持的模板分类", vaultErrInvalidArg)
	}
	in.Description = strings.TrimSpace(in.Description)
	if utf8.RuneCountInString(in.Description) > vaultMaxSummaryLen {
		return fmt.Errorf("%w: 描述过长", vaultErrInvalidArg)
	}
	in.Tags = vaultNormalizeTags(in.Tags)

	seenArg := make(map[string]struct{}, len(in.Arguments))
	cleanArgs := make([]VaultPromptArg, 0, len(in.Arguments))
	for _, a := range in.Arguments {
		an := strings.TrimSpace(a.Name)
		if an == "" {
			continue
		}
		if !vaultPromptArgRe.MatchString(an) {
			return fmt.Errorf("%w: 参数名 %q 仅允许字母/数字/下划线/连字符且以字母或下划线开头", vaultErrInvalidArg, an)
		}
		if _, dup := seenArg[an]; dup {
			continue
		}
		seenArg[an] = struct{}{}
		desc := strings.TrimSpace(a.Description)
		if utf8.RuneCountInString(desc) > 200 {
			desc = string([]rune(desc)[:200])
		}
		cleanArgs = append(cleanArgs, VaultPromptArg{
			Name:        an,
			Description: desc,
			Required:    a.Required,
		})
		if len(cleanArgs) >= vaultMaxPromptArgs {
			break
		}
	}
	in.Arguments = cleanArgs

	in.Template = strings.TrimSpace(in.Template)
	if in.Template == "" {
		return fmt.Errorf("%w: Prompt 模板正文不能为空", vaultErrInvalidArg)
	}
	if len(in.Template) > vaultMaxContentBytes {
		return fmt.Errorf("%w: Prompt 模板正文超过 128KB 限制", vaultErrInvalidArg)
	}
	if vaultContainsPrivateKey(in.Template) {
		return fmt.Errorf("%w: 检测到私钥内容，禁止写入 Prompt 模板", vaultErrInvalidArg)
	}
	return nil
}

func scanVaultPrompt(scan func(dest ...interface{}) error) (*VaultPrompt, error) {
	var p VaultPrompt
	var tagsJSON, argsJSON string
	var enabled int
	if err := scan(
		&p.ID, &p.Name, &p.Title, &p.Category, &p.Description,
		&tagsJSON, &argsJSON, &p.Template, &enabled, &p.CreatedAt, &p.UpdatedAt,
	); err != nil {
		return nil, err
	}
	p.Tags = vaultUnmarshalStringSlice(tagsJSON)
	p.Arguments = []VaultPromptArg{}
	if argsJSON != "" {
		var args []VaultPromptArg
		if err := json.Unmarshal([]byte(argsJSON), &args); err == nil && args != nil {
			p.Arguments = args
		}
	}
	p.Enabled = enabled != 0
	return &p, nil
}

func vaultPromptMatches(p *VaultPrompt, q string) bool {
	if strings.Contains(strings.ToLower(p.Name), q) ||
		strings.Contains(strings.ToLower(p.Title), q) ||
		strings.Contains(strings.ToLower(p.Description), q) ||
		strings.Contains(strings.ToLower(p.Template), q) {
		return true
	}
	for _, t := range p.Tags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	return false
}

// ListPrompts 列出共享 Prompt 模板
func (s *VaultStore) ListPrompts(category, tag, query string, enabledOnly bool) ([]VaultPrompt, error) {
	rows, err := s.db.Query(`
		SELECT id, name, title, category, description, tags_json, arguments_json, template, enabled, created_at, updated_at
		FROM vault_prompts
		ORDER BY enabled DESC, category ASC, name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	category = strings.ToLower(strings.TrimSpace(category))
	tag = strings.ToLower(strings.TrimSpace(tag))
	q := strings.ToLower(strings.TrimSpace(query))

	out := make([]VaultPrompt, 0, 16)
	for rows.Next() {
		p, err := scanVaultPrompt(rows.Scan)
		if err != nil {
			return nil, err
		}
		if enabledOnly && !p.Enabled {
			continue
		}
		if category != "" && p.Category != category {
			continue
		}
		if tag != "" && !vaultHasTag(p.Tags, tag) {
			continue
		}
		if q != "" && !vaultPromptMatches(p, q) {
			continue
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// GetPromptByNameOrID 按唯一名称或 ID 获取单条 Prompt 模板
func (s *VaultStore) GetPromptByNameOrID(key string) (*VaultPrompt, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, vaultErrInvalidArg
	}
	row := s.db.QueryRow(`
		SELECT id, name, title, category, description, tags_json, arguments_json, template, enabled, created_at, updated_at
		FROM vault_prompts
		WHERE name = ? OR id = ?
		LIMIT 1`, key, key)
	p, err := scanVaultPrompt(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, vaultErrNotFound
	}
	return p, err
}

// CreatePrompt 新增 Prompt 模板
func (s *VaultStore) CreatePrompt(in VaultPrompt) (*VaultPrompt, error) {
	if err := normalizeVaultPrompt(&in); err != nil {
		return nil, err
	}
	now := vaultNowUTC()
	in.ID = vaultRandomID("prm")
	in.CreatedAt = now
	in.UpdatedAt = now
	enabled := 0
	if in.Enabled {
		enabled = 1
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO vault_prompts (
			id, name, title, category, description, tags_json, arguments_json, template, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.ID, in.Name, in.Title, in.Category, in.Description,
		vaultMarshalJSON(in.Tags, "[]"), vaultMarshalJSON(in.Arguments, "[]"),
		in.Template, enabled, in.CreatedAt, in.UpdatedAt,
	)
	if err != nil {
		if vaultIsUniqueErr(err) {
			return nil, fmt.Errorf("%w: 模板名称 %s 已存在", vaultErrConflict, in.Name)
		}
		return nil, err
	}
	vaultEventsHub.publishChange("prompt", "create", in.ID, in.Name, "", "")
	return &in, nil
}

// UpdatePrompt 更新 Prompt 模板
func (s *VaultStore) UpdatePrompt(id string, in VaultPrompt) (*VaultPrompt, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, vaultErrInvalidArg
	}
	if err := normalizeVaultPrompt(&in); err != nil {
		return nil, err
	}
	now := vaultNowUTC()
	enabled := 0
	if in.Enabled {
		enabled = 1
	}

	s.mu.Lock()
	res, err := s.db.Exec(`
		UPDATE vault_prompts
		SET name = ?, title = ?, category = ?, description = ?, tags_json = ?, arguments_json = ?, template = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		in.Name, in.Title, in.Category, in.Description,
		vaultMarshalJSON(in.Tags, "[]"), vaultMarshalJSON(in.Arguments, "[]"),
		in.Template, enabled, now, id,
	)
	s.mu.Unlock()
	if err != nil {
		if vaultIsUniqueErr(err) {
			return nil, fmt.Errorf("%w: 模板名称 %s 已存在", vaultErrConflict, in.Name)
		}
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	updated, gerr := s.GetPromptByNameOrID(id)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("prompt", "update", updated.ID, updated.Name, "", "")
	}
	return updated, gerr
}

// SetPromptEnabled 快捷启停 Prompt 模板
func (s *VaultStore) SetPromptEnabled(id string, enabled bool) (*VaultPrompt, error) {
	existing, err := s.GetPromptByNameOrID(id)
	if err != nil {
		return nil, err
	}
	flag := 0
	if enabled {
		flag = 1
	}
	s.mu.Lock()
	_, err = s.db.Exec(`UPDATE vault_prompts SET enabled = ?, updated_at = ? WHERE id = ?`, flag, vaultNowUTC(), existing.ID)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	updated, gerr := s.GetPromptByNameOrID(existing.ID)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("prompt", "toggle", updated.ID, updated.Name, "", "")
	}
	return updated, gerr
}

// DeletePrompt 删除 Prompt 模板
func (s *VaultStore) DeletePrompt(id string) (*VaultPrompt, error) {
	existing, err := s.GetPromptByNameOrID(id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	res, err := s.db.Exec(`DELETE FROM vault_prompts WHERE id = ?`, existing.ID)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	vaultEventsHub.publishChange("prompt", "delete", existing.ID, existing.Name, "", "")
	return existing, nil
}

var vaultPlaceholderRe = regexp.MustCompile(`\{\{\s*([a-zA-Z_][a-zA-Z0-9_-]*)\s*\}\}`)

// RenderVaultPrompt 安全渲染 Prompt 模板：校验必填参数并替换 {{var}} 占位符（纯文本替换，无模板代码执行风险）
func RenderVaultPrompt(p *VaultPrompt, args map[string]string) (string, error) {
	if p == nil {
		return "", vaultErrNotFound
	}
	if args == nil {
		args = map[string]string{}
	}
	missing := make([]string, 0)
	for _, def := range p.Arguments {
		if def.Required && strings.TrimSpace(args[def.Name]) == "" {
			missing = append(missing, def.Name)
		}
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("%w: 缺少必填参数: %s", vaultErrInvalidArg, strings.Join(missing, ", "))
	}
	rendered := vaultPlaceholderRe.ReplaceAllStringFunc(p.Template, func(match string) string {
		sub := vaultPlaceholderRe.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		if val, ok := args[sub[1]]; ok {
			return val
		}
		return ""
	})
	return rendered, nil
}

// DeleteMemory 删除记忆
func (s *VaultStore) DeleteMemory(id string) (*VaultMemory, error) {
	existing, err := s.GetMemoryBySlugOrID(id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM vault_memories WHERE id = ?`, existing.ID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	_, _ = s.db.Exec(`DELETE FROM vault_memory_links WHERE from_id = ?`, existing.ID)
	_, _ = s.db.Exec(`DELETE FROM vault_memory_embeddings WHERE memory_id = ?`, existing.ID)
	s.removeEmbeddingCache(existing.ID)
	vaultEventsHub.publishChange("memory", "delete", existing.ID, existing.Slug, "", "")
	return existing, nil
}

// ==================== 加密密钥 CRUD ====================

func normalizeVaultSecretInput(in *VaultSecretInput, requireValue bool) error {
	name, err := vaultValidateIdentifier(in.Name, "密钥名 name")
	if err != nil {
		return err
	}
	in.Name = name
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" {
		in.Title = in.Name
	}
	if utf8.RuneCountInString(in.Title) > vaultMaxTitleLen {
		return fmt.Errorf("%w: 标题过长", vaultErrInvalidArg)
	}
	in.SecretType = strings.ToLower(strings.TrimSpace(in.SecretType))
	if in.SecretType == "" {
		in.SecretType = "api_key"
	}
	if !vaultValidSecType[in.SecretType] {
		return fmt.Errorf("%w: 不支持的密钥类型", vaultErrInvalidArg)
	}
	in.Env = strings.ToLower(strings.TrimSpace(in.Env))
	if in.Env == "" {
		in.Env = "dev"
	}
	if !vaultValidEnv[in.Env] {
		return fmt.Errorf("%w: 不支持的环境分类（可选 dev/test/staging/prod/personal）", vaultErrInvalidArg)
	}
	in.Tags = vaultNormalizeTags(in.Tags)
	if in.RotateAfterDays < 0 {
		in.RotateAfterDays = 0
	} else if in.RotateAfterDays > 3650 {
		in.RotateAfterDays = 3650
	}
	in.Description = strings.TrimSpace(in.Description)
	if utf8.RuneCountInString(in.Description) > vaultMaxSummaryLen {
		return fmt.Errorf("%w: 说明过长", vaultErrInvalidArg)
	}
	cleanMeta := make(map[string]string, len(in.Meta))
	for k, v := range in.Meta {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || len(k) > 64 || len(v) > 512 {
			continue
		}
		cleanMeta[k] = v
		if len(cleanMeta) >= 20 {
			break
		}
	}
	in.Meta = cleanMeta
	exp, err := vaultValidateExpiresAt(in.ExpiresAt)
	if err != nil {
		return err
	}
	in.ExpiresAt = exp
	if requireValue && in.Value == "" {
		return fmt.Errorf("%w: 密钥值不能为空", vaultErrInvalidArg)
	}
	if len(in.Value) > vaultMaxSecretBytes {
		return fmt.Errorf("%w: 密钥值超过 64KB 限制", vaultErrInvalidArg)
	}
	return nil
}

func scanVaultSecretMeta(scan func(dest ...interface{}) error) (*VaultSecret, error) {
	var sec VaultSecret
	var tagsJSON, metaJSON string
	var readable int
	if err := scan(
		&sec.ID, &sec.Name, &sec.Title, &sec.SecretType, &sec.Env,
		&tagsJSON, &sec.Description, &metaJSON, &sec.MaskedPreview,
		&readable, &sec.ExpiresAt, &sec.RotateAfterDays, &sec.LastAccessedAt,
		&sec.AccessCount, &sec.LastAccessedBy, &sec.CreatedAt, &sec.UpdatedAt,
	); err != nil {
		return nil, err
	}
	sec.SuspectUnused = vaultSecretSuspectUnused(sec.LastAccessedAt, sec.CreatedAt)
	sec.Tags = vaultUnmarshalStringSlice(tagsJSON)
	if strings.TrimSpace(metaJSON) != "" {
		_ = json.Unmarshal([]byte(metaJSON), &sec.Meta)
	}
	if sec.Meta == nil {
		sec.Meta = map[string]string{}
	}
	sec.AgentReadable = readable != 0
	sec.Expired = vaultIsExpired(sec.ExpiresAt)
	return &sec, nil
}

// ListSecrets 仅返回密钥元信息与脱敏预览，绝不读取密文字段
func (s *VaultStore) ListSecrets(env, secretType, tag, query string, onlyAgentReadable bool) ([]VaultSecret, error) {
	rows, err := s.db.Query(`
		SELECT id, name, title, secret_type, env, tags_json, description, meta_json,
		       masked_preview, agent_readable, expires_at, rotate_after_days, last_accessed_at,
		       access_count, last_accessed_by, created_at, updated_at
		FROM vault_secrets
		ORDER BY updated_at DESC, name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	env = strings.ToLower(strings.TrimSpace(env))
	secretType = strings.ToLower(strings.TrimSpace(secretType))
	tag = strings.ToLower(strings.TrimSpace(tag))
	q := strings.ToLower(strings.TrimSpace(query))

	out := make([]VaultSecret, 0, 32)
	for rows.Next() {
		sec, err := scanVaultSecretMeta(rows.Scan)
		if err != nil {
			return nil, err
		}
		if onlyAgentReadable && !sec.AgentReadable {
			continue
		}
		if env != "" && sec.Env != env {
			continue
		}
		if secretType != "" && sec.SecretType != secretType {
			continue
		}
		if tag != "" && !vaultHasTag(sec.Tags, tag) {
			continue
		}
		if q != "" && !vaultSecretMatches(sec, q) {
			continue
		}
		out = append(out, *sec)
	}
	return out, rows.Err()
}

func vaultSecretMatches(sec *VaultSecret, q string) bool {
	if strings.Contains(strings.ToLower(sec.Name), q) ||
		strings.Contains(strings.ToLower(sec.Title), q) ||
		strings.Contains(strings.ToLower(sec.Description), q) ||
		strings.Contains(strings.ToLower(sec.Env), q) ||
		strings.Contains(strings.ToLower(sec.SecretType), q) {
		return true
	}
	for _, t := range sec.Tags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	for k, v := range sec.Meta {
		if strings.Contains(strings.ToLower(k), q) || strings.Contains(strings.ToLower(v), q) {
			return true
		}
	}
	return false
}

// GetSecretMetaByNameOrID 获取单条密钥元数据（不解密）
func (s *VaultStore) GetSecretMetaByNameOrID(key string) (*VaultSecret, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, vaultErrInvalidArg
	}
	row := s.db.QueryRow(`
		SELECT id, name, title, secret_type, env, tags_json, description, meta_json,
		       masked_preview, agent_readable, expires_at, rotate_after_days, last_accessed_at,
		       access_count, last_accessed_by, created_at, updated_at
		FROM vault_secrets
		WHERE name = ? OR id = ?
		LIMIT 1`, key, key)
	sec, err := scanVaultSecretMeta(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, vaultErrNotFound
	}
	return sec, err
}

// RevealSecret 解密单条密钥明文并刷新使用台账（last_accessed_at / access_count / last_accessed_by；
// 调用方必须已完成鉴权与审计，actor 为令牌名或 Web 账号，仅用于台账展示，绝不落密钥明文）
func (s *VaultStore) RevealSecret(key string, actor string) (*VaultSecretReveal, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, vaultErrInvalidArg
	}
	var sec VaultSecret
	var tagsJSON, metaJSON string
	var readable int
	var blob []byte
	err := s.db.QueryRow(`
		SELECT id, name, title, secret_type, env, tags_json, description, meta_json,
		       masked_preview, value_enc, agent_readable, expires_at, rotate_after_days, last_accessed_at,
		       access_count, last_accessed_by, created_at, updated_at
		FROM vault_secrets
		WHERE name = ? OR id = ?
		LIMIT 1`, key, key).Scan(
		&sec.ID, &sec.Name, &sec.Title, &sec.SecretType, &sec.Env,
		&tagsJSON, &sec.Description, &metaJSON, &sec.MaskedPreview,
		&blob, &readable, &sec.ExpiresAt, &sec.RotateAfterDays, &sec.LastAccessedAt,
		&sec.AccessCount, &sec.LastAccessedBy, &sec.CreatedAt, &sec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, vaultErrNotFound
	}
	if err != nil {
		return nil, err
	}
	plain, err := vaultDecryptSecret(sec.ID, blob)
	if err != nil {
		return nil, err
	}
	sec.Tags = vaultUnmarshalStringSlice(tagsJSON)
	if strings.TrimSpace(metaJSON) != "" {
		_ = json.Unmarshal([]byte(metaJSON), &sec.Meta)
	}
	if sec.Meta == nil {
		sec.Meta = map[string]string{}
	}
	sec.AgentReadable = readable != 0
	sec.Expired = vaultIsExpired(sec.ExpiresAt)
	now := vaultNowUTC()
	sec.LastAccessedAt = now
	sec.AccessCount++
	sec.LastAccessedBy = strings.TrimSpace(actor)

	s.mu.Lock()
	_, _ = s.db.Exec(`UPDATE vault_secrets SET last_accessed_at = ?, access_count = access_count + 1, last_accessed_by = ? WHERE id = ?`, now, sec.LastAccessedBy, sec.ID)
	s.mu.Unlock()

	return &VaultSecretReveal{VaultSecret: sec, Value: plain}, nil
}

// vaultSecretUnusedDays 密钥「疑似废弃」判定阈值：创建满 90 天且最近 90 天无任何成功取用
const vaultSecretUnusedDays = 90

// vaultAgeDaysRFC3339 返回 RFC3339 时间字符串距今天数（解析失败返回 -1）
func vaultAgeDaysRFC3339(ts string) int {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(ts))
	if err != nil {
		return -1
	}
	return int(time.Since(t).Hours() / 24)
}

// vaultSecretSuspectUnused 创建未满 90 天的一律不判定（观察期保护）
func vaultSecretSuspectUnused(lastAccessedAt, createdAt string) bool {
	return vaultSecretSuspectUnusedDays(lastAccessedAt, createdAt, vaultSecretUnusedDays)
}

// vaultSecretSuspectUnusedDays 阈值可参数化版本（vault-cli secret-unused 自定义阈值用）
func vaultSecretSuspectUnusedDays(lastAccessedAt, createdAt string, days int) bool {
	if vaultAgeDaysRFC3339(createdAt) < days {
		return false
	}
	if strings.TrimSpace(lastAccessedAt) == "" {
		return true // 从未被取用
	}
	lastAge := vaultAgeDaysRFC3339(lastAccessedAt)
	return lastAge < 0 || lastAge >= days
}

// ListSuspectUnusedSecrets 按阈值列出疑似废弃密钥（vault-cli secret-unused 用；days<=0 时用默认 90 天）
func (s *VaultStore) ListSuspectUnusedSecrets(days int) ([]VaultSecret, error) {
	if days <= 0 {
		days = vaultSecretUnusedDays
	}
	list, err := s.ListSecrets("", "", "", "", false)
	if err != nil {
		return nil, err
	}
	out := make([]VaultSecret, 0, len(list))
	for i := range list {
		if vaultSecretSuspectUnusedDays(list[i].LastAccessedAt, list[i].CreatedAt, days) {
			out = append(out, list[i])
		}
	}
	return out, nil
}

// ListColdMemories 冷记忆候选即时预览（vault-cli memory-cold 用）：创建满 days 且长期无 Agent 读取，
// 跳过置顶/锁定。与体检 cold_memory 的区别：不检查观察期，纯 what-if 预览，不做任何删除。
func (s *VaultStore) ListColdMemories(days int) ([]VaultMemory, error) {
	if days <= 0 {
		days = vaultHeatObserveDays
	}
	memories, err := s.ListMemories("", "", "", 0)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	cutoff := time.Duration(days) * 24 * time.Hour
	out := make([]VaultMemory, 0, 8)
	for _, m := range memories {
		if m.Pinned || m.Locked {
			continue
		}
		if vaultAgeDaysRFC3339(m.CreatedAt) < days {
			continue
		}
		cold := false
		if lr := strings.TrimSpace(m.LastReadAt); lr == "" {
			cold = m.ReadCount == 0
		} else if lt, lerr := time.Parse(time.RFC3339, lr); lerr == nil {
			cold = now.Sub(lt) >= cutoff
		}
		if cold {
			out = append(out, m)
		}
	}
	return out, nil
}

// CreateSecret 加密写入新密钥
func (s *VaultStore) CreateSecret(in VaultSecretInput) (*VaultSecret, error) {
	if err := normalizeVaultSecretInput(&in, true); err != nil {
		return nil, err
	}
	id := vaultRandomID("sec")
	enc, err := vaultEncryptSecret(id, in.Value)
	if err != nil {
		return nil, fmt.Errorf("加密密钥失败: %w", err)
	}
	now := vaultNowUTC()
	masked := vaultMaskSecret(in.Value)
	readable := 0
	if in.AgentReadable {
		readable = 1
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.Exec(`
		INSERT INTO vault_secrets (
			id, name, title, secret_type, env, tags_json, description, meta_json,
			masked_preview, value_enc, agent_readable, expires_at, rotate_after_days, last_accessed_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)`,
		id, in.Name, in.Title, in.SecretType, in.Env,
		vaultMarshalJSON(in.Tags, "[]"), in.Description, vaultMarshalJSON(in.Meta, "{}"),
		masked, enc, readable, in.ExpiresAt, in.RotateAfterDays, now, now,
	)
	if err != nil {
		if vaultIsUniqueErr(err) {
			return nil, fmt.Errorf("%w: 密钥名称 %s 已存在", vaultErrConflict, in.Name)
		}
		return nil, err
	}
	created, gerr := s.GetSecretMetaByNameOrID(id)
	if gerr == nil && created != nil {
		vaultEventsHub.publishChange("secret", "create", created.ID, created.Name, "", "")
	}
	return created, gerr
}

// UpdateSecret 更新密钥元数据（若 Value 非空则重新加密替换）
func (s *VaultStore) UpdateSecret(id string, in VaultSecretInput) (*VaultSecret, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, vaultErrInvalidArg
	}
	if err := normalizeVaultSecretInput(&in, false); err != nil {
		return nil, err
	}
	now := vaultNowUTC()
	readable := 0
	if in.AgentReadable {
		readable = 1
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	var res sql.Result
	var err error
	if in.Value != "" {
		enc, encErr := vaultEncryptSecret(id, in.Value)
		if encErr != nil {
			return nil, fmt.Errorf("加密密钥失败: %w", encErr)
		}
		masked := vaultMaskSecret(in.Value)
		res, err = s.db.Exec(`
			UPDATE vault_secrets
			SET name = ?, title = ?, secret_type = ?, env = ?, tags_json = ?,
			    description = ?, meta_json = ?, masked_preview = ?, value_enc = ?,
			    agent_readable = ?, expires_at = ?, rotate_after_days = ?, updated_at = ?
			WHERE id = ?`,
			in.Name, in.Title, in.SecretType, in.Env, vaultMarshalJSON(in.Tags, "[]"),
			in.Description, vaultMarshalJSON(in.Meta, "{}"), masked, enc,
			readable, in.ExpiresAt, in.RotateAfterDays, now, id,
		)
	} else {
		res, err = s.db.Exec(`
			UPDATE vault_secrets
			SET name = ?, title = ?, secret_type = ?, env = ?, tags_json = ?,
			    description = ?, meta_json = ?, agent_readable = ?, expires_at = ?, rotate_after_days = ?, updated_at = ?
			WHERE id = ?`,
			in.Name, in.Title, in.SecretType, in.Env, vaultMarshalJSON(in.Tags, "[]"),
			in.Description, vaultMarshalJSON(in.Meta, "{}"), readable, in.ExpiresAt, in.RotateAfterDays, now, id,
		)
	}
	if err != nil {
		if vaultIsUniqueErr(err) {
			return nil, fmt.Errorf("%w: 密钥名称 %s 已存在", vaultErrConflict, in.Name)
		}
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	updated, gerr := s.GetSecretMetaByNameOrID(id)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("secret", "update", updated.ID, updated.Name, "", "")
	}
	return updated, gerr
}

// SetSecretAgentReadable 快捷切换单条密钥是否允许 Agent 读取
func (s *VaultStore) SetSecretAgentReadable(id string, readable bool) (*VaultSecret, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, vaultErrInvalidArg
	}
	v := 0
	if readable {
		v = 1
	}
	s.mu.Lock()
	res, err := s.db.Exec(`UPDATE vault_secrets SET agent_readable = ?, updated_at = ? WHERE id = ?`, v, vaultNowUTC(), id)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	updated, gerr := s.GetSecretMetaByNameOrID(id)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("secret", "toggle", updated.ID, updated.Name, "", "")
	}
	return updated, gerr
}

// DeleteSecret 删除密钥
func (s *VaultStore) DeleteSecret(id string) (*VaultSecret, error) {
	existing, err := s.GetSecretMetaByNameOrID(id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM vault_secrets WHERE id = ?`, existing.ID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	vaultEventsHub.publishChange("secret", "delete", existing.ID, existing.Name, "", "")
	return existing, nil
}

// ==================== Agent Token 与四重权限闸门 ====================

func vaultHashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func vaultNormalizeScopes(scopes []string) ([]string, error) {
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		sc = strings.ToLower(strings.TrimSpace(sc))
		if sc == "" {
			continue
		}
		if !vaultValidScope[sc] {
			return nil, fmt.Errorf("%w: 不支持的权限 Scope %q", vaultErrInvalidArg, sc)
		}
		if _, ok := seen[sc]; !ok {
			seen[sc] = struct{}{}
			out = append(out, sc)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: 至少选择一个权限 Scope", vaultErrInvalidArg)
	}
	return out, nil
}

func vaultNormalizeAllowedEnvs(envs []string) ([]string, error) {
	seen := make(map[string]struct{}, len(envs))
	out := make([]string, 0, len(envs))
	for _, e := range envs {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if e != "*" && !vaultValidEnv[e] {
			return nil, fmt.Errorf("%w: 不支持的环境白名单 %q", vaultErrInvalidArg, e)
		}
		if _, ok := seen[e]; !ok {
			seen[e] = struct{}{}
			out = append(out, e)
		}
	}
	return out, nil
}

func scanVaultToken(scan func(dest ...interface{}) error) (*VaultToken, string, error) {
	var tok VaultToken
	var hash, scopesJSON, envsJSON, tagsJSON string
	var enabled int
	if err := scan(
		&tok.ID, &tok.Name, &tok.TokenPrefix, &hash,
		&scopesJSON, &envsJSON, &tagsJSON,
		&enabled, &tok.ExpiresAt, &tok.LastUsedAt, &tok.LastUsedIP,
		&tok.CreatedBy, &tok.CreatedAt, &tok.RevokedAt,
	); err != nil {
		return nil, "", err
	}
	tok.Scopes = vaultUnmarshalStringSlice(scopesJSON)
	tok.AllowedEnvs = vaultUnmarshalStringSlice(envsJSON)
	tok.AllowedTags = vaultUnmarshalStringSlice(tagsJSON)
	tok.Enabled = enabled != 0
	tok.Expired = vaultIsExpired(tok.ExpiresAt)
	return &tok, hash, nil
}

// CreateToken 签发新的 Agent Token，返回元信息与仅此一次展示的明文 Token
func (s *VaultStore) CreateToken(in VaultTokenInput, createdBy string) (*VaultToken, string, error) {
	name, err := vaultValidateIdentifier(in.Name, "令牌名称 name")
	if err != nil {
		return nil, "", err
	}
	scopes, err := vaultNormalizeScopes(in.Scopes)
	if err != nil {
		return nil, "", err
	}
	allowedEnvs, err := vaultNormalizeAllowedEnvs(in.AllowedEnvs)
	if err != nil {
		return nil, "", err
	}
	allowedTags := vaultNormalizeTags(in.AllowedTags)
	exp, err := vaultValidateExpiresAt(in.ExpiresAt)
	if err != nil {
		return nil, "", err
	}

	rawBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, rawBytes); err != nil {
		return nil, "", fmt.Errorf("生成随机令牌失败: %w", err)
	}
	plainToken := vaultTokenPrefixTag + base64.RawURLEncoding.EncodeToString(rawBytes)
	prefix := plainToken
	if len(prefix) > 10 {
		prefix = prefix[:10]
	}
	hash := vaultHashToken(plainToken)
	now := vaultNowUTC()
	id := vaultRandomID("tok")
	enabled := 1
	if in.Enabled != nil && !*in.Enabled {
		enabled = 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.Exec(`
		INSERT INTO vault_tokens (
			id, name, token_prefix, token_hash, scopes_json, allowed_envs_json, allowed_tags_json,
			enabled, expires_at, last_used_at, last_used_ip, created_by, created_at, revoked_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, ?, '')`,
		id, name, prefix, hash,
		vaultMarshalJSON(scopes, "[]"),
		vaultMarshalJSON(allowedEnvs, "[]"),
		vaultMarshalJSON(allowedTags, "[]"),
		enabled, exp, createdBy, now,
	)
	if err != nil {
		if vaultIsUniqueErr(err) {
			return nil, "", fmt.Errorf("%w: 令牌名称 %s 已存在", vaultErrConflict, name)
		}
		return nil, "", err
	}
	tok, err := s.GetTokenByID(id)
	if err != nil {
		return nil, "", err
	}
	vaultEventsHub.publishChange("token", "create", tok.ID, tok.Name, "web_user", createdBy)
	return tok, plainToken, nil
}

// ListTokens 列出全部 Agent Token
func (s *VaultStore) ListTokens() ([]VaultToken, error) {
	rows, err := s.db.Query(`
		SELECT id, name, token_prefix, token_hash, scopes_json, allowed_envs_json, allowed_tags_json,
		       enabled, expires_at, last_used_at, last_used_ip, created_by, created_at, revoked_at
		FROM vault_tokens
		ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VaultToken, 0, 16)
	for rows.Next() {
		tok, _, err := scanVaultToken(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, *tok)
	}
	return out, rows.Err()
}

// GetTokenByID 获取单条令牌元信息
func (s *VaultStore) GetTokenByID(id string) (*VaultToken, error) {
	row := s.db.QueryRow(`
		SELECT id, name, token_prefix, token_hash, scopes_json, allowed_envs_json, allowed_tags_json,
		       enabled, expires_at, last_used_at, last_used_ip, created_by, created_at, revoked_at
		FROM vault_tokens WHERE id = ? LIMIT 1`, strings.TrimSpace(id))
	tok, _, err := scanVaultToken(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, vaultErrNotFound
	}
	return tok, err
}

// UpdateToken 更新令牌权限、白名单与启用状态
func (s *VaultStore) UpdateToken(id string, in VaultTokenInput) (*VaultToken, error) {
	existing, err := s.GetTokenByID(id)
	if err != nil {
		return nil, err
	}
	// 已吊销令牌禁止再编辑：吊销是终态（认证侧有 revoked_at 兜底，此处保证状态机不被搅乱）
	if existing.RevokedAt != "" {
		return nil, fmt.Errorf("%w: 令牌已吊销，禁止修改（如需恢复请重新签发）", vaultErrInvalidArg)
	}
	name := existing.Name
	if strings.TrimSpace(in.Name) != "" {
		if name, err = vaultValidateIdentifier(in.Name, "令牌名称 name"); err != nil {
			return nil, err
		}
	}
	scopes, err := vaultNormalizeScopes(in.Scopes)
	if err != nil {
		return nil, err
	}
	allowedEnvs, err := vaultNormalizeAllowedEnvs(in.AllowedEnvs)
	if err != nil {
		return nil, err
	}
	allowedTags := vaultNormalizeTags(in.AllowedTags)
	exp, err := vaultValidateExpiresAt(in.ExpiresAt)
	if err != nil {
		return nil, err
	}
	enabled := 1
	if in.Enabled != nil {
		if !*in.Enabled {
			enabled = 0
		}
	} else if !existing.Enabled {
		enabled = 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`
		UPDATE vault_tokens
		SET name = ?, scopes_json = ?, allowed_envs_json = ?, allowed_tags_json = ?, enabled = ?, expires_at = ?
		WHERE id = ?`,
		name,
		vaultMarshalJSON(scopes, "[]"),
		vaultMarshalJSON(allowedEnvs, "[]"),
		vaultMarshalJSON(allowedTags, "[]"),
		enabled, exp, existing.ID,
	)
	if err != nil {
		if vaultIsUniqueErr(err) {
			return nil, fmt.Errorf("%w: 令牌名称 %s 已存在", vaultErrConflict, name)
		}
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	updated, gerr := s.GetTokenByID(existing.ID)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("token", "update", updated.ID, updated.Name, "", "")
	}
	return updated, gerr
}

// RevokeToken 吊销令牌（不可逆）
func (s *VaultStore) RevokeToken(id string) (*VaultToken, error) {
	existing, err := s.GetTokenByID(id)
	if err != nil {
		return nil, err
	}
	now := vaultNowUTC()
	s.mu.Lock()
	_, err = s.db.Exec(`UPDATE vault_tokens SET enabled = 0, revoked_at = ? WHERE id = ?`, now, existing.ID)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	updated, gerr := s.GetTokenByID(existing.ID)
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("token", "revoke", updated.ID, updated.Name, "", "")
	}
	return updated, gerr
}

// DeleteToken 删除令牌记录
func (s *VaultStore) DeleteToken(id string) (*VaultToken, error) {
	existing, err := s.GetTokenByID(id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM vault_tokens WHERE id = ?`, existing.ID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	vaultEventsHub.publishChange("token", "delete", existing.ID, existing.Name, "", "")
	return existing, nil
}

// AuthenticateToken 验证 Bearer Token 并刷新最近使用时间与来源 IP
func (s *VaultStore) AuthenticateToken(rawToken, clientIP string) (*VaultToken, string, error) {
	rawToken = strings.TrimSpace(rawToken)
	if !strings.HasPrefix(rawToken, vaultTokenPrefixTag) || len(rawToken) < 20 {
		return nil, "invalid_token_format", vaultErrTokenAuth
	}
	wantHash := vaultHashToken(rawToken)
	row := s.db.QueryRow(`
		SELECT id, name, token_prefix, token_hash, scopes_json, allowed_envs_json, allowed_tags_json,
		       enabled, expires_at, last_used_at, last_used_ip, created_by, created_at, revoked_at
		FROM vault_tokens WHERE token_hash = ? LIMIT 1`, wantHash)
	tok, dbHash, err := scanVaultToken(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "token_not_found", vaultErrTokenAuth
	}
	if err != nil {
		return nil, "db_error", err
	}
	if subtle.ConstantTimeCompare([]byte(wantHash), []byte(dbHash)) != 1 {
		return nil, "token_mismatch", vaultErrTokenAuth
	}
	if tok.RevokedAt != "" {
		return tok, "token_revoked", vaultErrTokenAuth
	}
	if !tok.Enabled {
		return tok, "token_disabled", vaultErrTokenAuth
	}
	if tok.Expired {
		return tok, "token_expired", vaultErrTokenAuth
	}
	now := vaultNowUTC()
	tok.LastUsedAt = now
	tok.LastUsedIP = clientIP
	s.mu.Lock()
	_, _ = s.db.Exec(`UPDATE vault_tokens SET last_used_at = ?, last_used_ip = ? WHERE id = ?`, now, clientIP, tok.ID)
	s.mu.Unlock()
	return tok, "", nil
}

// HasScope 检查令牌是否拥有指定 Scope
func (t *VaultToken) HasScope(scope string) bool {
	if t == nil {
		return false
	}
	for _, sc := range t.Scopes {
		if sc == scope {
			return true
		}
	}
	return false
}

// CheckSecretAccess 执行密钥四重权限闸门（不含 Token 有效期检查，假定已通过认证）
func (t *VaultToken) CheckSecretAccess(sec *VaultSecret) (bool, string) {
	if t == nil || sec == nil {
		return false, "invalid_context"
	}
	if !t.HasScope("secret:read") {
		return false, "missing_scope_secret_read"
	}
	if !sec.AgentReadable {
		return false, "agent_readable_disabled"
	}
	envAllowed := false
	for _, e := range t.AllowedEnvs {
		if e == "*" || strings.EqualFold(e, sec.Env) {
			envAllowed = true
			break
		}
	}
	if !envAllowed {
		return false, "env_not_allowed"
	}
	if len(t.AllowedTags) > 0 {
		tagAllowed := false
		for _, want := range t.AllowedTags {
			if want == "*" || vaultHasTag(sec.Tags, want) {
				tagAllowed = true
				break
			}
		}
		if !tagAllowed {
			return false, "tag_not_allowed"
		}
	}
	return true, ""
}

// ==================== 跨类型安全搜索 ====================

// Search 为 MCP 提供的跨资产/记忆/密钥联合搜索（默认不含已归档记忆；密钥仅返回元数据与脱敏预览，且严格按 Token 权限过滤）
func (s *VaultStore) Search(tok *VaultToken, query, targetType, tag string, limit int) ([]VaultSearchHit, error) {
	return s.SearchWithOptions(tok, query, targetType, tag, limit, false)
}

// SearchWithOptions 跨资产/记忆/接力棒/Prompt/密钥五类统一混合检索（支持多词拆词、中文 2-gram、同义词扩展、状态过滤与可选向量 RRF）。
func (s *VaultStore) SearchWithOptions(tok *VaultToken, query, targetType, tag string, limit int, includeArchived bool) ([]VaultSearchHit, error) {
	if limit <= 0 {
		limit = 10
	}
	if limit > 30 {
		limit = 30
	}
	q := strings.ToLower(strings.TrimSpace(query))
	targetType = strings.ToLower(strings.TrimSpace(targetType))
	if targetType == "" {
		targetType = "all"
	}
	tag = strings.ToLower(strings.TrimSpace(tag))

	hits := make([]VaultSearchHit, 0, limit*2)

	if (targetType == "all" || targetType == "server") && tok.HasScope("server:read") {
		hits = append(hits, s.searchServersHybrid(q, tag, limit)...)
	}

	if (targetType == "all" || targetType == "memory") && tok.HasScope("memory:read") {
		hits = append(hits, s.searchMemoriesHybridWithOptions(q, tag, limit, includeArchived)...)
	}

	if (targetType == "all" || targetType == "handoff") && tok.HasScope("memory:read") {
		hits = append(hits, s.searchHandoffsHybrid(q, tag, limit)...)
	}

	if (targetType == "all" || targetType == "prompt") && tok.HasScope("memory:read") {
		hits = append(hits, s.searchPromptsHybrid(q, tag, true, limit)...)
	}

	if (targetType == "all" || targetType == "secret") && tok.HasScope("secret:read") {
		hits = append(hits, s.searchSecretsHybrid(tok, q, tag, limit)...)
	}

	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].UpdatedAt > hits[j].UpdatedAt
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

// SearchAllForWeb 为 Web 管理端 Ctrl+K 全局搜索提供跨服务器/记忆/接力棒/Prompt/脱敏密钥的联合混合检索（绝不返回密钥明文）
func (s *VaultStore) SearchAllForWeb(query string, limit int) ([]VaultSearchHit, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	q := strings.ToLower(strings.TrimSpace(query))
	hits := make([]VaultSearchHit, 0, limit*2)

	hits = append(hits, s.searchServersHybrid(q, "", limit)...)
	hits = append(hits, s.searchMemoriesHybridWithOptions(q, "", limit, false)...)
	hits = append(hits, s.searchHandoffsHybrid(q, "", limit)...)
	hits = append(hits, s.searchPromptsHybrid(q, "", false, limit)...)
	hits = append(hits, s.searchSecretsHybrid(nil, q, "", limit)...)

	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].UpdatedAt > hits[j].UpdatedAt
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

// VaultTokenPreview 单个 Agent 令牌的实际权限预览（实时按四重闸门推演，绝不返回明文）
type VaultTokenPreview struct {
	Token             VaultToken     `json:"token"`
	Active            bool           `json:"active"`
	InactiveReason    string         `json:"inactive_reason,omitempty"`
	Tools             []string       `json:"tools"`
	CanReadServers    bool           `json:"can_read_servers"`
	ServersCount      int            `json:"servers_count"`
	CanReadMemories   bool           `json:"can_read_memories"`
	CanWriteMemories  bool           `json:"can_write_memories"`
	CanReadOps        bool           `json:"can_read_ops"`
	MemoriesCount     int            `json:"memories_count"`
	AccessibleSecrets []VaultSecret  `json:"accessible_secrets"`
	BlockedByReason   map[string]int `json:"blocked_by_reason"`
	TotalSecrets      int            `json:"total_secrets"`
}

// PreviewTokenAccess 实时计算指定令牌可见的 MCP 工具与实际命中的脱敏密钥清单
func (s *VaultStore) PreviewTokenAccess(tokenID string) (*VaultTokenPreview, error) {
	tok, err := s.GetTokenByID(tokenID)
	if err != nil {
		return nil, err
	}
	p := &VaultTokenPreview{
		Token:             *tok,
		Active:            true,
		Tools:             []string{},
		CanReadServers:    tok.HasScope("server:read"),
		CanReadMemories:   tok.HasScope("memory:read"),
		CanWriteMemories:  tok.HasScope("memory:write"),
		CanReadOps:        tok.HasScope("ops:read"),
		AccessibleSecrets: []VaultSecret{},
		BlockedByReason:   map[string]int{},
	}
	switch {
	case tok.RevokedAt != "":
		p.Active = false
		p.InactiveReason = "令牌已吊销"
	case !tok.Enabled:
		p.Active = false
		p.InactiveReason = "令牌已停用"
	case tok.Expired:
		p.Active = false
		p.InactiveReason = "令牌已过期"
	}

	for _, td := range buildMCPToolsForToken(tok) {
		p.Tools = append(p.Tools, td.Name)
	}
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_servers`).Scan(&p.ServersCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_memories`).Scan(&p.MemoriesCount)

	secrets, err := s.ListSecrets("", "", "", "", false)
	if err != nil {
		return nil, err
	}
	p.TotalSecrets = len(secrets)
	for i := range secrets {
		if ok, reason := tok.CheckSecretAccess(&secrets[i]); ok {
			p.AccessibleSecrets = append(p.AccessibleSecrets, secrets[i])
		} else {
			p.BlockedByReason[reason]++
		}
	}
	return p, nil
}

// ==================== 审计日志与统计 ====================

// RecordAccessLog 写入访问审计日志，并按需同步一份摘要到全站 audit.log
func (s *VaultStore) RecordAccessLog(actorType, actorName, clientIP, action, targetType, targetName, decision, reason string, mirrorGlobal bool) {
	s.RecordAccessLogWithPreview(actorType, actorName, clientIP, action, targetType, targetName, decision, reason, mirrorGlobal, nil)
}

// RecordAccessLogWithPreview 写入访问审计日志，并随 /ws/vault-events 附带瞬时可视化预览（不落库，零密钥明文）
func (s *VaultStore) RecordAccessLogWithPreview(actorType, actorName, clientIP, action, targetType, targetName, decision, reason string, mirrorGlobal bool, preview *VaultLivePreview) {
	if s == nil || s.db == nil {
		return
	}
	if decision == "" {
		decision = "allow"
	}
	now := vaultNowUTC()
	id := vaultRandomID("vlog")

	s.mu.Lock()
	_, err := s.db.Exec(`
		INSERT INTO vault_access_logs (
			id, created_at, actor_type, actor_name, client_ip, action, target_type, target_name, decision, reason
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, now, actorType, actorName, clientIP, action, targetType, targetName, decision, reason,
	)
	if err == nil {
		s.auditWrites++
		// 每写入 100 条做一次滚动清理：被裁的行先搬入 vault_audit_archive 长期留档，再删主表（同一事务原子完成）
		if s.auditWrites%100 == 0 {
			if err := s.archiveRotatedAuditLogs(); err != nil {
				log.Printf("VAULT 审计归档失败（仅影响留档完整性，不影响审计主流程）: %v", err)
			}
		}
	}
	s.mu.Unlock()

	if err == nil {
		// 落库成功后再推送，避免面板出现并未真正写入的记录；broadcast 非阻塞，
		// 慢客户端只丢帧，绝不拖慢 MCP 主请求（见 vault_audit_stream.go / vault_realtime.go）。
		entry := VaultAccessLog{
			ID:         id,
			CreatedAt:  now,
			ActorType:  actorType,
			ActorName:  actorName,
			ClientIP:   clientIP,
			Action:     action,
			TargetType: targetType,
			TargetName: targetName,
			Decision:   decision,
			Reason:     reason,
		}
		vaultAuditHub.broadcast(entry)
		vaultEventsHub.broadcastAuditWithPreview(entry, preview)
	}

	if mirrorGlobal {
		detail := fmt.Sprintf("actor=%s(%s) target=%s:%s decision=%s", actorName, actorType, targetType, targetName, decision)
		if reason != "" {
			detail += " reason=" + reason
		}
		writeAuditEntry(actorName, clientIP, "vault."+action, detail)
	}
}

// archiveRotatedAuditLogs 把滚动裁剪将删除的审计行搬入 vault_audit_archive（同一事务内先归档再删除，
// 保证"要么留在主表、要么进了归档"，不会凭空消失），并顺手清理超期归档行。调用方必须已持有 s.mu。
func (s *VaultStore) archiveRotatedAuditLogs() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()
	if _, err := tx.Exec(`
		INSERT INTO vault_audit_archive (
			id, created_at, actor_type, actor_name, client_ip, action, target_type, target_name, decision, reason, archived_at
		)
		SELECT id, created_at, actor_type, actor_name, client_ip, action, target_type, target_name, decision, reason, ?
		FROM vault_access_logs
		WHERE id NOT IN (
			SELECT id FROM vault_access_logs ORDER BY created_at DESC, rowid DESC LIMIT ?
		)`, vaultNowUTC(), vaultMaxAuditRows); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		DELETE FROM vault_access_logs
		WHERE id NOT IN (
			SELECT id FROM vault_access_logs ORDER BY created_at DESC, rowid DESC LIMIT ?
		)`, vaultMaxAuditRows); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM vault_audit_archive WHERE created_at < ?`,
		time.Now().UTC().AddDate(0, 0, -vaultAuditArchiveDays).Format(time.RFC3339)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	tx = nil
	return nil
}

// VaultNameCount 通用名称计数对（运营摘要 TOP、归档按月分布等）
type VaultNameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// VaultAuditArchiveStats 审计流水与归档的规模统计（vault-cli audit-archive-stats 用）
type VaultAuditArchiveStats struct {
	LiveRows     int              `json:"live_rows"`
	ArchivedRows int              `json:"archived_rows"`
	Monthly      []VaultNameCount `json:"monthly"`
}

// AuditArchiveStats 统计主表现存行数、归档总行数与归档行按月分布
func (s *VaultStore) AuditArchiveStats() (*VaultAuditArchiveStats, error) {
	stats := &VaultAuditArchiveStats{}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM vault_access_logs`).Scan(&stats.LiveRows); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM vault_audit_archive`).Scan(&stats.ArchivedRows); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT strftime('%Y-%m', created_at) AS m, COUNT(*) FROM vault_audit_archive GROUP BY m ORDER BY m DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stats.Monthly = make([]VaultNameCount, 0, 8)
	for rows.Next() {
		var nc VaultNameCount
		if err := rows.Scan(&nc.Name, &nc.Count); err != nil {
			return nil, err
		}
		stats.Monthly = append(stats.Monthly, nc)
	}
	return stats, rows.Err()
}

// ListAccessLogs 查询最近审计记录（支持按调用方、操作、结果与关键词综合过滤）
func (s *VaultStore) ListAccessLogs(actor, action, decision, query string, limit int) ([]VaultAccessLog, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := make([]string, 0, 4)
	args := make([]interface{}, 0, 8)
	// LIKE 通配符转义：用户输入中的 %/_ 不应被当作模式符（配合 ESCAPE '\'）
	vaultLikeEscape := func(s string) string {
		s = strings.ReplaceAll(s, `\`, `\\`)
		s = strings.ReplaceAll(s, "%", `\%`)
		s = strings.ReplaceAll(s, "_", `\_`)
		return s
	}
	if a := strings.TrimSpace(actor); a != "" {
		where = append(where, `actor_name LIKE ? ESCAPE '\'`)
		args = append(args, "%"+vaultLikeEscape(a)+"%")
	}
	if act := strings.TrimSpace(action); act != "" {
		where = append(where, `action LIKE ? ESCAPE '\'`)
		args = append(args, "%"+vaultLikeEscape(act)+"%")
	}
	if dec := strings.TrimSpace(decision); dec != "" {
		where = append(where, "decision = ?")
		args = append(args, dec)
	}
	if q := strings.TrimSpace(query); q != "" {
		like := "%" + vaultLikeEscape(q) + "%"
		where = append(where, `(actor_name LIKE ? ESCAPE '\' OR action LIKE ? ESCAPE '\' OR target_name LIKE ? ESCAPE '\' OR client_ip LIKE ? ESCAPE '\' OR reason LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like, like)
	}
	sqlStr := `SELECT id, created_at, actor_type, actor_name, client_ip, action, target_type, target_name, decision, reason FROM vault_access_logs`
	if len(where) > 0 {
		sqlStr += " WHERE " + strings.Join(where, " AND ")
	}
	sqlStr += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VaultAccessLog, 0, limit)
	for rows.Next() {
		var item VaultAccessLog
		if err := rows.Scan(
			&item.ID, &item.CreatedAt, &item.ActorType, &item.ActorName,
			&item.ClientIP, &item.Action, &item.TargetType, &item.TargetName,
			&item.Decision, &item.Reason,
		); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// Summary 获取知识密钥库概览统计
func (s *VaultStore) Summary() (*VaultSummary, error) {
	sum := &VaultSummary{
		EncryptKeyConfigured: vaultIsEncryptKeyConfigured(),
		AlertEmailConfigured: vaultSecurityAlertEmailConfigured(),
	}
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_servers`).Scan(&sum.ServersCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_memories`).Scan(&sum.MemoriesCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_memories WHERE locked = 1`).Scan(&sum.LockedMemoriesCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_memories WHERE COALESCE(NULLIF(status, ''), 'active') = 'active' AND updated_by_type = 'agent_token' AND (verified_at = '' OR verified_at < updated_at)`).Scan(&sum.NeedsReviewMemoriesCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_memories WHERE status IN ('archived', 'superseded')`).Scan(&sum.ArchivedMemoriesCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_synonyms WHERE enabled = 1`).Scan(&sum.SynonymsCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_memory_embeddings`).Scan(&sum.EmbeddingIndexedCount)
	sum.EmbeddingEnabled = s.GetEmbeddingConfig().Enabled
	_ = s.db.QueryRow(`SELECT COUNT(DISTINCT memory_id) FROM vault_memory_flags WHERE status = 'open'`).Scan(&sum.FlaggedMemoriesCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_memory_flags WHERE status = 'open'`).Scan(&sum.OpenFlagsCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_handoffs WHERE status NOT IN ('done', 'archived')`).Scan(&sum.ActiveHandoffsCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_prompts WHERE enabled = 1`).Scan(&sum.PromptsCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_secrets`).Scan(&sum.SecretsCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_secrets WHERE agent_readable = 1`).Scan(&sum.AgentReadableSecretsCount)

	digestCfg := s.GetDigestConfig()
	sum.DailyDigestEnabled = digestCfg.Enabled
	sum.DailyDigestLastSentAt = digestCfg.LastSentAt

	now := time.Now().UTC()
	soon := now.Add(14 * 24 * time.Hour).Format(time.RFC3339)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_secrets WHERE expires_at != '' AND expires_at <= ?`, soon).Scan(&sum.ExpiringSecretsCount)

	tokens, err := s.ListTokens()
	if err == nil {
		for _, t := range tokens {
			if t.Enabled && t.RevokedAt == "" && !t.Expired {
				sum.ActiveTokensCount++
			}
		}
	}
	dayAgo := now.Add(-24 * time.Hour).Format(time.RFC3339)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_access_logs WHERE decision = 'deny' AND created_at >= ?`, dayAgo).Scan(&sum.RecentDenyCount)
	return sum, nil
}

// ==================== 项目模糊匹配与知识库洞察统计 ====================

// ResolveHandoffFuzzy 按精确标识或口语模糊匹配定位项目接力棒：
// 1. 先按 project/id 精确查找；
// 2. 回退按所有接力棒的 project/title/summary/branch 子串匹配；
// 3. 仍未命中时，通过记忆库的 title/aliases/tags 关联匹配（例如口语“服务器监控面板”→ 关联到 server-status）。
func (s *VaultStore) ResolveHandoffFuzzy(query string) (*VaultHandoff, bool, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, false, vaultErrInvalidArg
	}
	if h, err := s.GetHandoff(q); err == nil && h != nil {
		return h, false, nil
	}
	all, err := s.ListHandoffs("", "", 100)
	if err != nil {
		return nil, false, err
	}
	if len(all) == 0 {
		return nil, false, vaultErrNotFound
	}
	lq := strings.ToLower(q)
	bestIdx := -1
	bestScore := 0
	for i, h := range all {
		score := 0
		lp := strings.ToLower(h.Project)
		lt := strings.ToLower(h.Title)
		ls := strings.ToLower(h.Summary)
		lb := strings.ToLower(h.Branch)
		if lp == lq {
			score = 100
		} else if strings.Contains(lp, lq) || strings.Contains(lq, lp) {
			score = 70
		} else if strings.Contains(lt, lq) {
			score = 60
		} else if strings.Contains(ls, lq) || strings.Contains(lb, lq) {
			score = 40
		}
		if score > bestScore {
			bestScore = score
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		matched := all[bestIdx]
		return &matched, true, nil
	}

	if mems, merr := s.ListMemoriesFiltered("", "", q, false, false, "", 20); merr == nil && len(mems) > 0 {
		for _, m := range mems {
			hay := strings.ToLower(m.Slug + " " + m.Title + " " + strings.Join(m.Aliases, " ") + " " + strings.Join(m.Tags, " "))
			for i, h := range all {
				lp := strings.ToLower(strings.TrimSpace(h.Project))
				if lp != "" && strings.Contains(hay, lp) {
					matched := all[i]
					return &matched, true, nil
				}
			}
		}
	}
	return nil, false, vaultErrNotFound
}

// VaultZeroHitQuery 0 命中搜索词聚合项（数据驱动发现缺失别名或文档盲区）
type VaultZeroHitQuery struct {
	Query      string `json:"query"`
	Count      int    `json:"count"`
	LastAt     string `json:"last_at"`
	LastActor  string `json:"last_actor,omitempty"`
	NowCovered bool   `json:"now_covered,omitempty"`
}

// VaultTopMemory 高频读取记忆排行项
type VaultTopMemory struct {
	ID          string `json:"id"`
	Slug        string `json:"slug"`
	Title       string `json:"title"`
	ReadCount   int    `json:"read_count"`
	LastReadAt  string `json:"last_read_at,omitempty"`
	NeedsReview bool   `json:"needs_review,omitempty"`
}

// VaultAgentActivity 多 Agent 实时协作活动项（含单 Agent 检索质量、最近 5 分钟活跃状态与鉴权异常下钻）
type VaultAgentActivity struct {
	AgentName      string              `json:"agent_name"`
	CallsCount     int                 `json:"calls_count"`
	LastAt         string              `json:"last_at"`
	LastAction     string              `json:"last_action"`
	LastTarget     string              `json:"last_target,omitempty"`
	LastProject    string              `json:"last_project,omitempty"`
	ActiveNow      bool                `json:"active_now"`
	IdleSeconds    int                 `json:"idle_seconds,omitempty"`
	CurrentAction  string              `json:"current_action,omitempty"`
	CurrentTarget  string              `json:"current_target,omitempty"`
	CurrentSummary string              `json:"current_summary,omitempty"`
	RecentTargets  []string            `json:"recent_targets,omitempty"`
	SearchTotal    int                 `json:"search_total"`
	SearchZeroHit  int                 `json:"search_zero_hit"`
	SearchHitRate  float64             `json:"search_hit_rate"`
	AuthFailCount  int                 `json:"auth_fail_count"`
	TopZeroHits    []VaultZeroHitQuery `json:"top_zero_hits,omitempty"`
}

// VaultCollisionInfo 多 Agent 在时间窗内并发读写同一条记忆时的软碰撞预警
type VaultCollisionInfo struct {
	Slug          string `json:"slug"`
	Title         string `json:"title,omitempty"`
	MemoryID      string `json:"memory_id,omitempty"`
	OtherAgent    string `json:"other_agent"`
	OtherAction   string `json:"other_action"` // update | read
	SecondsAgo    int    `json:"seconds_ago"`
	CurrentAgent  string `json:"current_agent"`
	CurrentAction string `json:"current_action"` // update | read
	Message       string `json:"message"`
	At            string `json:"at"`
}

func vaultParseAuditTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return ts, true
	}
	if ts, err := time.Parse(time.RFC3339, raw); err == nil {
		return ts, true
	}
	return time.Time{}, false
}

func vaultDescribeAgentActivity(action, target string) string {
	t := strings.TrimSpace(target)
	if t == "*" {
		t = ""
	}
	if t != "" {
		t = vaultTruncateRunes(t, 44)
	}
	switch action {
	case "mcp.upsert_memory":
		if t != "" {
			return "正在改 " + t
		}
		return "正在写入共享记忆"
	case "mcp.get_memory":
		if t != "" {
			return "正在读 " + t
		}
		return "正在读取共享记忆"
	case "mcp.search":
		if t != "" {
			return "正在搜 " + t
		}
		return "正在检索知识库"
	case "mcp.save_handoff":
		if t != "" {
			return "正在交接 " + t
		}
		return "正在更新任务接力棒"
	case "mcp.get_handoff":
		if t != "" {
			return "正在接手 " + t
		}
		return "正在读取任务接力棒"
	case "mcp.session_bootstrap":
		if t != "" {
			return "正在开工 " + t
		}
		return "正在拉取开工上下文"
	case "mcp.get_server":
		if t != "" {
			return "正在查服务器 " + t
		}
		return "正在查阅服务器档案"
	case "mcp.flag_memory":
		if t != "" {
			return "正在标疑 " + t
		}
		return "正在标记存疑记忆"
	case "mcp.get_secret":
		if t != "" {
			return "正在取密钥 " + t
		}
		return "正在读取授权密钥"
	case "mcp.prompts_get", "mcp.get_prompt":
		if t != "" {
			return "正在用模板 " + t
		}
		return "正在调用 Prompt 模板"
	case "inbox.capture", "inbox.quick_ingest":
		if t != "" {
			return "正在采集 " + t
		}
		return "正在投递收件箱线索"
	case "mcp.prompts_list", "mcp.list_prompts":
		return "正在拉取 Prompt 模板"
	case "mcp.list_memories":
		return "正在浏览记忆清单"
	case "mcp.list_servers":
		return "正在查看服务器清单"
	case "mcp.list_handoffs":
		return "正在查看接力棒清单"
	default:
		short := strings.TrimPrefix(action, "mcp.")
		if t != "" {
			return "正在执行 " + short + " · " + t
		}
		return "正在执行 " + short
	}
}

func vaultIsConcreteAgentAction(action, target string) bool {
	t := strings.TrimSpace(target)
	if t == "" || t == "*" {
		return false
	}
	switch action {
	case "mcp.upsert_memory", "mcp.get_memory", "mcp.search", "mcp.save_handoff", "mcp.get_handoff",
		"mcp.session_bootstrap", "mcp.get_server", "mcp.flag_memory", "mcp.get_secret",
		"mcp.prompts_get", "mcp.get_prompt", "inbox.capture", "inbox.quick_ingest":
		return true
	default:
		return false
	}
}

// VaultInsightsReport 知识库检索命中率、0 命中词、高频记忆与多 Agent 活跃度报告
type VaultInsightsReport struct {
	Days               int                   `json:"days"`
	SearchTotal        int                   `json:"search_total"`
	SearchZeroHit      int                   `json:"search_zero_hit"`
	SearchHitRate      float64               `json:"search_hit_rate"`
	SearchTotal7d      int                   `json:"search_total_7d"`
	SearchHitRate7d    float64               `json:"search_hit_rate_7d"`
	SearchTotal24h     int                   `json:"search_total_24h"`
	SearchHitRate24h   float64               `json:"search_hit_rate_24h"`
	EffectiveHitRate   float64               `json:"effective_hit_rate"`
	SearchAdoptionRate float64               `json:"search_adoption_rate"`
	ZeroHitQueries     []VaultZeroHitQuery   `json:"zero_hit_queries"`
	IgnoredZeroHits    []VaultIgnoredZeroHit `json:"ignored_zero_hits,omitempty"`
	TopReadMemories    []VaultTopMemory      `json:"top_read_memories"`
	AgentActivity      []VaultAgentActivity  `json:"agent_activity"`
}

func vaultLogIsZeroHit(reason string) bool {
	return strings.HasSuffix(reason, "hits=0") || strings.Contains(reason, "hits=0 ")
}

// GetVaultInsights 聚合最近 N 天审计流水与记忆热度，供面板洞察看板与多 Agent 状态条展示。
func (s *VaultStore) GetVaultInsights(days int) (*VaultInsightsReport, error) {
	if days <= 0 {
		days = 30
	}
	if days > 365 {
		days = 365
	}
	nowUTC := time.Now().UTC()
	since := nowUTC.AddDate(0, 0, -days).Format(time.RFC3339)
	since7d := nowUTC.AddDate(0, 0, -7).Format(time.RFC3339)
	since24h := nowUTC.Add(-24 * time.Hour).Format(time.RFC3339)

	rep := &VaultInsightsReport{
		Days:            days,
		ZeroHitQueries:  []VaultZeroHitQuery{},
		IgnoredZeroHits: []VaultIgnoredZeroHit{},
		TopReadMemories: []VaultTopMemory{},
		AgentActivity:   []VaultAgentActivity{},
	}

	ignoredList, _ := s.ListIgnoredZeroHits()
	ignoredSet := make(map[string]bool, len(ignoredList))
	for _, ig := range ignoredList {
		ignoredSet[ig.QueryLower] = true
	}
	rep.IgnoredZeroHits = ignoredList

	type searchEvent struct {
		actor   string
		query   string
		zeroHit bool
		at      time.Time
		atRaw   string
	}
	var searchEvents []searchEvent
	var total7d, zero7d, total24h, zero24h int

	rows, err := s.db.Query(`
		SELECT actor_name, target_name, reason, created_at
		FROM vault_access_logs
		WHERE action = 'mcp.search' AND created_at >= ?
		ORDER BY created_at DESC, rowid DESC`, since)
	if err != nil {
		return nil, err
	}
	zeroMap := make(map[string]*VaultZeroHitQuery)
	agentZeroMap := make(map[string]map[string]*VaultZeroHitQuery)
	for rows.Next() {
		var actor, target, reason, createdAt string
		if err := rows.Scan(&actor, &target, &reason, &createdAt); err != nil {
			rows.Close()
			return nil, err
		}
		isZero := vaultLogIsZeroHit(reason)
		ts, _ := time.Parse(time.RFC3339Nano, createdAt)
		searchEvents = append(searchEvents, searchEvent{
			actor:   strings.TrimSpace(actor),
			query:   strings.TrimSpace(target),
			zeroHit: isZero,
			at:      ts,
			atRaw:   createdAt,
		})
		rep.SearchTotal++
		if createdAt >= since7d {
			total7d++
			if isZero {
				zero7d++
			}
		}
		if createdAt >= since24h {
			total24h++
			if isZero {
				zero24h++
			}
		}
		if isZero {
			rep.SearchZeroHit++
			q := strings.TrimSpace(target)
			if q == "" {
				continue
			}
			key := strings.ToLower(q)
			if !ignoredSet[key] {
				if cur, ok := zeroMap[key]; ok {
					cur.Count++
				} else {
					zeroMap[key] = &VaultZeroHitQuery{
						Query:     q,
						Count:     1,
						LastAt:    createdAt,
						LastActor: actor,
					}
				}
			}
			aName := strings.TrimSpace(actor)
			if aName != "" {
				if agentZeroMap[aName] == nil {
					agentZeroMap[aName] = make(map[string]*VaultZeroHitQuery)
				}
				if cur, ok := agentZeroMap[aName][key]; ok {
					cur.Count++
				} else {
					agentZeroMap[aName][key] = &VaultZeroHitQuery{
						Query:     q,
						Count:     1,
						LastAt:    createdAt,
						LastActor: aName,
					}
				}
			}
		}
	}
	rows.Close()
	if rep.SearchTotal > 0 {
		rep.SearchHitRate = float64(rep.SearchTotal-rep.SearchZeroHit) * 100.0 / float64(rep.SearchTotal)
	}
	rep.SearchTotal7d = total7d
	if total7d > 0 {
		rep.SearchHitRate7d = float64(total7d-zero7d) * 100.0 / float64(total7d)
	}
	rep.SearchTotal24h = total24h
	if total24h > 0 {
		rep.SearchHitRate24h = float64(total24h-zero24h) * 100.0 / float64(total24h)
	}

	// 30s 同 Agent 会话去重有效命中率：若 0 命中后 30 秒内同一 Agent 换词命中，视为一次已恢复的有效检索
	if len(searchEvents) > 0 {
		// searchEvents 当前为时间倒序，按时间正序扫描计算
		recoveredZeros := 0
		for i := len(searchEvents) - 1; i >= 0; i-- {
			ev := searchEvents[i]
			if !ev.zeroHit || ev.at.IsZero() {
				continue
			}
			for j := i - 1; j >= 0; j-- {
				next := searchEvents[j]
				if next.at.IsZero() {
					continue
				}
				if next.at.Sub(ev.at) > 30*time.Second {
					break
				}
				if next.actor == ev.actor && !next.zeroHit {
					recoveredZeros++
					break
				}
			}
		}
		effTotal := rep.SearchTotal - recoveredZeros
		if effTotal <= 0 {
			effTotal = 1
		}
		effHits := rep.SearchTotal - rep.SearchZeroHit
		rep.EffectiveHitRate = float64(effHits) * 100.0 / float64(effTotal)
		if rep.EffectiveHitRate > 100 {
			rep.EffectiveHitRate = 100
		}
	}

	for _, z := range zeroMap {
		rep.ZeroHitQueries = append(rep.ZeroHitQueries, *z)
	}
	sort.Slice(rep.ZeroHitQueries, func(i, j int) bool {
		if rep.ZeroHitQueries[i].Count != rep.ZeroHitQueries[j].Count {
			return rep.ZeroHitQueries[i].Count > rep.ZeroHitQueries[j].Count
		}
		return rep.ZeroHitQueries[i].LastAt > rep.ZeroHitQueries[j].LastAt
	})
	if len(rep.ZeroHitQueries) > 20 {
		rep.ZeroHitQueries = rep.ZeroHitQueries[:20]
	}
	// 对 Top 20 历史 0 命中词做实时回测，标注当前引擎是否已能命中（升级分词/加别名后立即可见效果）
	for i := range rep.ZeroHitQueries {
		if hits, herr := s.SearchAllForWeb(rep.ZeroHitQueries[i].Query, 1); herr == nil && len(hits) > 0 {
			rep.ZeroHitQueries[i].NowCovered = true
		}
	}

	mRows, err := s.db.Query(`
		SELECT id, slug, title, read_count, last_read_at, updated_by_type, verified_at, updated_at
		FROM vault_memories
		WHERE read_count > 0 AND COALESCE(NULLIF(status, ''), 'active') = 'active'
		ORDER BY read_count DESC, last_read_at DESC
		LIMIT 10`)
	if err != nil {
		return nil, err
	}
	for mRows.Next() {
		var item VaultTopMemory
		var updType, verAt, updAt string
		if err := mRows.Scan(&item.ID, &item.Slug, &item.Title, &item.ReadCount, &item.LastReadAt, &updType, &verAt, &updAt); err != nil {
			mRows.Close()
			return nil, err
		}
		item.NeedsReview = updType == "agent_token" && (strings.TrimSpace(verAt) == "" || verAt < updAt)
		rep.TopReadMemories = append(rep.TopReadMemories, item)
	}
	mRows.Close()

	// 同时扫描 Agent 全量日志以统计多 Agent 活跃度、单 Agent 命中率、鉴权失败与搜索后 60 秒读取采用率
	aRows, err := s.db.Query(`
		SELECT actor_name, action, target_type, target_name, decision, reason, created_at
		FROM vault_access_logs
		WHERE actor_type = 'agent_token' AND created_at >= ?
		ORDER BY created_at DESC, rowid DESC`, since)
	if err != nil {
		return nil, err
	}
	agentMap := make(map[string]*VaultAgentActivity)
	agentRecentTargets := make(map[string]map[string]bool)
	agentHasConcreteCurrent := make(map[string]bool)
	type getEvent struct {
		actor string
		at    time.Time
	}
	var getEvents []getEvent
	for aRows.Next() {
		var actor, action, ttype, target, decision, reason, createdAt string
		if err := aRows.Scan(&actor, &action, &ttype, &target, &decision, &reason, &createdAt); err != nil {
			aRows.Close()
			return nil, err
		}
		actor = strings.TrimSpace(actor)
		if actor == "" {
			continue
		}
		ts, tsOK := vaultParseAuditTime(createdAt)
		idleSec := -1
		if tsOK {
			idleSec = int(nowUTC.Sub(ts).Seconds())
			if idleSec < 0 {
				idleSec = 0
			}
		}
		cur, ok := agentMap[actor]
		if !ok {
			cur = &VaultAgentActivity{
				AgentName:      actor,
				LastAt:         createdAt,
				LastAction:     action,
				LastTarget:     target,
				CurrentAction:  action,
				CurrentTarget:  target,
				CurrentSummary: vaultDescribeAgentActivity(action, target),
			}
			if idleSec >= 0 {
				cur.IdleSeconds = idleSec
				cur.ActiveNow = idleSec <= 300
			}
			agentMap[actor] = cur
			agentRecentTargets[actor] = make(map[string]bool)
			if decision == "allow" && vaultIsConcreteAgentAction(action, target) {
				agentHasConcreteCurrent[actor] = true
			}
		} else if !agentHasConcreteCurrent[actor] && decision == "allow" && vaultIsConcreteAgentAction(action, target) {
			// 若最近一条只是 prompts_list 等探活/列举，且 5 分钟内有更具体的读写/搜索目标，优先展示正在忙的具体对象
			if idleSec >= 0 && idleSec <= 300 {
				cur.CurrentAction = action
				cur.CurrentTarget = target
				cur.CurrentSummary = vaultDescribeAgentActivity(action, target)
				agentHasConcreteCurrent[actor] = true
			}
		}
		if decision == "allow" && vaultIsConcreteAgentAction(action, target) && len(cur.RecentTargets) < 3 {
			cleanT := strings.TrimSpace(target)
			if cleanT != "" && !agentRecentTargets[actor][cleanT] {
				agentRecentTargets[actor][cleanT] = true
				cur.RecentTargets = append(cur.RecentTargets, cleanT)
			}
		}
		cur.CallsCount++
		if action == "mcp.search" {
			cur.SearchTotal++
			if vaultLogIsZeroHit(reason) {
				cur.SearchZeroHit++
			}
		}
		if decision == "deny" && (action == "mcp.auth" || action == "mcp.origin_block") {
			cur.AuthFailCount++
		}
		if decision == "allow" && (action == "mcp.get_memory" || action == "mcp.get_server" || action == "mcp.get_handoff" || action == "mcp.get_prompt" || action == "mcp.get_secret" || action == "mcp.prompts_get") {
			if tsOK {
				getEvents = append(getEvents, getEvent{actor: actor, at: ts})
			}
		}
		if cur.LastProject == "" && target != "" && target != "*" {
			if ttype == "handoff" || action == "mcp.session_bootstrap" || action == "mcp.save_handoff" || action == "mcp.get_handoff" {
				cur.LastProject = target
			}
		}
	}
	aRows.Close()

	// 计算搜索采用率：非 0 命中检索后 60 秒内同一 Agent 实际点开详情的比例
	nonZeroSearches := 0
	adoptedSearches := 0
	for _, sev := range searchEvents {
		if sev.zeroHit || sev.at.IsZero() {
			continue
		}
		nonZeroSearches++
		for _, gev := range getEvents {
			if gev.actor != sev.actor {
				continue
			}
			delta := gev.at.Sub(sev.at)
			if delta >= 0 && delta <= 60*time.Second {
				adoptedSearches++
				break
			}
		}
	}
	if nonZeroSearches > 0 {
		rep.SearchAdoptionRate = float64(adoptedSearches) * 100.0 / float64(nonZeroSearches)
	}

	for name, a := range agentMap {
		if a.SearchTotal > 0 {
			a.SearchHitRate = float64(a.SearchTotal-a.SearchZeroHit) * 100.0 / float64(a.SearchTotal)
		}
		if zm := agentZeroMap[name]; len(zm) > 0 {
			zs := make([]VaultZeroHitQuery, 0, len(zm))
			for _, z := range zm {
				zs = append(zs, *z)
			}
			sort.Slice(zs, func(i, j int) bool {
				if zs[i].Count != zs[j].Count {
					return zs[i].Count > zs[j].Count
				}
				return zs[i].LastAt > zs[j].LastAt
			})
			if len(zs) > 5 {
				zs = zs[:5]
			}
			a.TopZeroHits = zs
		}
		rep.AgentActivity = append(rep.AgentActivity, *a)
	}
	sort.Slice(rep.AgentActivity, func(i, j int) bool {
		return rep.AgentActivity[i].LastAt > rep.AgentActivity[j].LastAt
	})

	return rep, nil
}

// DetectRecentMemoryCollision 检测时间窗（默认 180 秒）内是否有其他 Agent 读写过同一条记忆。
// 规则：仅当至少一方涉及写入（写-读、写-写、读-写）时触发软提醒，避免两个 Agent 并发只读公共规范产生无意义噪点。
func (s *VaultStore) DetectRecentMemoryCollision(slug, memoryID, title, currentAgent, currentAction string, windowSec int) *VaultCollisionInfo {
	if s == nil || s.db == nil {
		return nil
	}
	slug = strings.TrimSpace(slug)
	currentAgent = strings.TrimSpace(currentAgent)
	if slug == "" || currentAgent == "" {
		return nil
	}
	if windowSec <= 0 {
		windowSec = 180
	}
	nowUTC := time.Now().UTC()
	since := nowUTC.Add(-time.Duration(windowSec) * time.Second).Format(time.RFC3339)

	var query string
	if currentAction == "read" {
		// 当前为读操作：仅当另一 Agent 刚更新过本条记忆时提醒核对最新版
		query = `
			SELECT actor_name, action, created_at
			FROM vault_access_logs
			WHERE actor_type = 'agent_token'
			  AND decision = 'allow'
			  AND target_type = 'memory'
			  AND lower(target_name) = lower(?)
			  AND actor_name != ?
			  AND created_at >= ?
			  AND action = 'mcp.upsert_memory'
			ORDER BY created_at DESC, rowid DESC
			LIMIT 1`
	} else {
		// 当前为写操作：优先匹配另一 Agent 的写入，其次匹配另一 Agent 的读取
		query = `
			SELECT actor_name, action, created_at
			FROM vault_access_logs
			WHERE actor_type = 'agent_token'
			  AND decision = 'allow'
			  AND target_type = 'memory'
			  AND lower(target_name) = lower(?)
			  AND actor_name != ?
			  AND created_at >= ?
			  AND action IN ('mcp.upsert_memory', 'mcp.get_memory')
			ORDER BY CASE WHEN action = 'mcp.upsert_memory' THEN 0 ELSE 1 END, created_at DESC, rowid DESC
			LIMIT 1`
	}

	var otherAgent, otherRawAction, createdAt string
	err := s.db.QueryRow(query, slug, currentAgent, since).Scan(&otherAgent, &otherRawAction, &createdAt)
	if err != nil {
		return nil
	}
	otherAgent = strings.TrimSpace(otherAgent)
	if otherAgent == "" || otherAgent == currentAgent {
		return nil
	}
	ts, ok := vaultParseAuditTime(createdAt)
	if !ok {
		return nil
	}
	sec := int(nowUTC.Sub(ts).Seconds())
	if sec < 0 {
		sec = 0
	}
	if sec > windowSec {
		return nil
	}

	otherAction := "read"
	if otherRawAction == "mcp.upsert_memory" {
		otherAction = "update"
	}

	var msg string
	switch {
	case otherAction == "update" && currentAction == "update":
		msg = fmt.Sprintf("%s %d 秒前刚更新过本条记忆（%s），建议先核对最新版避免互相覆盖", otherAgent, sec, slug)
	case otherAction == "update" && currentAction == "read":
		msg = fmt.Sprintf("%s %d 秒前刚更新过本条记忆（%s），建议先核对最新版再改动", otherAgent, sec, slug)
	default:
		msg = fmt.Sprintf("%s %d 秒前刚读取过本条记忆（%s），你刚写入的新版可能与对方上下文存在并发差异", otherAgent, sec, slug)
	}

	return &VaultCollisionInfo{
		Slug:          slug,
		Title:         strings.TrimSpace(title),
		MemoryID:      strings.TrimSpace(memoryID),
		OtherAgent:    otherAgent,
		OtherAction:   otherAction,
		SecondsAgo:    sec,
		CurrentAgent:  currentAgent,
		CurrentAction: currentAction,
		Message:       msg,
		At:            nowUTC.Format(time.RFC3339),
	}
}

// ==================== 功能 4：[[slug]] 双向链接与一跳图谱 ====================

type vaultSQLExecer interface {
	Exec(query string, args ...interface{}) (sql.Result, error)
}

// parseVaultWikiLinks 从 Markdown 正文解析 [[slug]] 或 [[slug|显示名]]，自动跳过代码围栏与行内反引号。
func parseVaultWikiLinks(content string) []string {
	if !strings.Contains(content, "[[") {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0, 8)
	inFence := false
	var fenceChar byte
	fenceLen := 0
	for _, rawLine := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if !inFence {
			if len(trimmed) >= 3 && (trimmed[0] == '`' || trimmed[0] == '~') {
				ch := trimmed[0]
				n := 0
				for n < len(trimmed) && trimmed[n] == ch {
					n++
				}
				if n >= 3 && (ch != '`' || !strings.Contains(trimmed[n:], "`")) {
					inFence = true
					fenceChar = ch
					fenceLen = n
					continue
				}
			}
		} else {
			if len(trimmed) >= fenceLen && trimmed[0] == fenceChar {
				n := 0
				for n < len(trimmed) && trimmed[n] == fenceChar {
					n++
				}
				if n >= fenceLen && strings.TrimSpace(trimmed[n:]) == "" {
					inFence = false
				}
			}
			continue
		}
		// 扫描非行内代码区域的 [[...]]
		inInlineCode := false
		for i := 0; i < len(rawLine); i++ {
			if rawLine[i] == '`' {
				inInlineCode = !inInlineCode
				continue
			}
			if inInlineCode || i+1 >= len(rawLine) || rawLine[i] != '[' || rawLine[i+1] != '[' {
				continue
			}
			end := strings.Index(rawLine[i+2:], "]]")
			if end <= 0 {
				continue
			}
			inner := strings.TrimSpace(rawLine[i+2 : i+2+end])
			i = i + 2 + end + 1
			if bar := strings.IndexByte(inner, '|'); bar >= 0 {
				inner = strings.TrimSpace(inner[:bar])
			}
			if hash := strings.IndexByte(inner, '#'); hash >= 0 {
				inner = strings.TrimSpace(inner[:hash])
			}
			slug := strings.ToLower(strings.TrimSpace(inner))
			if slug == "" || len(slug) > 120 || seen[slug] {
				continue
			}
			valid := true
			for _, r := range slug {
				if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
					valid = false
					break
				}
			}
			if !valid {
				continue
			}
			seen[slug] = true
			out = append(out, slug)
		}
	}
	return out
}

func (s *VaultStore) syncMemoryLinksExec(ex vaultSQLExecer, memoryID, fromSlug, content string) {
	if ex == nil || memoryID == "" {
		return
	}
	_, _ = ex.Exec(`DELETE FROM vault_memory_links WHERE from_id = ?`, memoryID)
	links := parseVaultWikiLinks(content)
	fromLower := strings.ToLower(strings.TrimSpace(fromSlug))
	for _, toSlug := range links {
		if toSlug == fromLower {
			continue
		}
		_, _ = ex.Exec(
			`INSERT OR IGNORE INTO vault_memory_links (from_id, from_slug, to_slug) VALUES (?, ?, ?)`,
			memoryID, fromSlug, toSlug,
		)
	}
}

func (s *VaultStore) backfillMemoryLinksIfEmpty() {
	var cnt int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vault_memory_links`).Scan(&cnt)
	if cnt > 0 {
		return
	}
	rows, err := s.db.Query(`SELECT id, slug, content FROM vault_memories WHERE content LIKE '%[[%'`)
	if err != nil {
		return
	}
	type rec struct{ id, slug, content string }
	var list []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.id, &r.slug, &r.content); err == nil {
			list = append(list, r)
		}
	}
	rows.Close()
	for _, r := range list {
		s.syncMemoryLinksExec(s.db, r.id, r.slug, r.content)
	}
}

// GetMemoryGraphLinks 返回某条记忆的一跳出链（links_out）与反向入链（backlinks）。
func (s *VaultStore) GetMemoryGraphLinks(memoryID, slug string) ([]VaultMemoryLink, []VaultMemoryLink) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	var outLinks []VaultMemoryLink
	if rows, err := s.db.Query(`
		SELECT l.to_slug, COALESCE(m.title, ''), COALESCE(m.category, ''), CASE WHEN m.id IS NOT NULL THEN 1 ELSE 0 END
		FROM vault_memory_links l
		LEFT JOIN vault_memories m ON lower(m.slug) = lower(l.to_slug)
		WHERE l.from_id = ?
		ORDER BY l.to_slug ASC
		LIMIT 30`, memoryID); err == nil {
		for rows.Next() {
			var lk VaultMemoryLink
			var ex int
			if rows.Scan(&lk.Slug, &lk.Title, &lk.Category, &ex) == nil {
				lk.Exists = ex != 0
				outLinks = append(outLinks, lk)
			}
		}
		rows.Close()
	}

	var backLinks []VaultMemoryLink
	if rows, err := s.db.Query(`
		SELECT m.slug, m.title, m.category
		FROM vault_memory_links l
		JOIN vault_memories m ON m.id = l.from_id
		WHERE lower(l.to_slug) = lower(?) AND l.from_id != ?
		ORDER BY m.pinned DESC, m.updated_at DESC
		LIMIT 30`, slug, memoryID); err == nil {
		for rows.Next() {
			var lk VaultMemoryLink
			if rows.Scan(&lk.Slug, &lk.Title, &lk.Category) == nil {
				lk.Exists = true
				backLinks = append(backLinks, lk)
			}
		}
		rows.Close()
	}
	return outLinks, backLinks
}

// ==================== 功能 5：待提炼会话收件箱（Capture Inbox） ====================

func vaultInferProjectFromCWD(cwd string) string {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		return ""
	}
	cwd = strings.ReplaceAll(cwd, "\\", "/")
	cwd = strings.TrimRight(cwd, "/")
	if idx := strings.LastIndexByte(cwd, '/'); idx >= 0 && idx+1 < len(cwd) {
		return strings.TrimSpace(cwd[idx+1:])
	}
	return cwd
}

func vaultTruncateRunes(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= max {
		return string(r)
	}
	return string(r[:max]) + "…"
}

func (s *VaultStore) CreateCaptureInboxItem(in VaultCaptureInboxItem) (*VaultCaptureInboxItem, error) {
	in.SourceAgent = vaultTruncateRunes(in.SourceAgent, 80)
	in.CWD = vaultTruncateRunes(in.CWD, 500)
	in.Project = vaultTruncateRunes(in.Project, 120)
	if in.Project == "" {
		in.Project = vaultTruncateRunes(vaultInferProjectFromCWD(in.CWD), 120)
	}
	in.SessionID = vaultTruncateRunes(in.SessionID, 128)
	in.TranscriptPath = vaultTruncateRunes(in.TranscriptPath, 500)
	in.HookEvent = vaultTruncateRunes(in.HookEvent, 64)
	if in.HookEvent == "" {
		in.HookEvent = "FinalStop"
	}
	in.Summary = vaultTruncateRunes(in.Summary, 4000)
	in.RawPayload = vaultTruncateRunes(in.RawPayload, 16000)
	if in.Summary == "" && in.TranscriptPath == "" && in.SessionID == "" {
		return nil, fmt.Errorf("%w: summary、session_id 或 transcript_path 至少需提供一项", vaultErrInvalidArg)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := vaultNowUTC()
	// 同 session_id + hook_event 且仍处于 pending 时幂等更新，避免重复触发 Hook 刷屏
	if in.SessionID != "" {
		var existID string
		err := s.db.QueryRow(
			`SELECT id FROM vault_capture_inbox WHERE session_id = ? AND hook_event = ? AND status = 'pending' ORDER BY created_at DESC LIMIT 1`,
			in.SessionID, in.HookEvent,
		).Scan(&existID)
		if err == nil && existID != "" {
			_, uerr := s.db.Exec(`
				UPDATE vault_capture_inbox
				SET source_agent = CASE WHEN ? != '' THEN ? ELSE source_agent END,
				    project = CASE WHEN ? != '' THEN ? ELSE project END,
				    cwd = CASE WHEN ? != '' THEN ? ELSE cwd END,
				    transcript_path = CASE WHEN ? != '' THEN ? ELSE transcript_path END,
				    summary = CASE WHEN ? != '' THEN ? ELSE summary END,
				    raw_payload = CASE WHEN ? != '' THEN ? ELSE raw_payload END,
				    updated_at = ?
				WHERE id = ?`,
				in.SourceAgent, in.SourceAgent,
				in.Project, in.Project,
				in.CWD, in.CWD,
				in.TranscriptPath, in.TranscriptPath,
				in.Summary, in.Summary,
				in.RawPayload, in.RawPayload,
				now, existID,
			)
			if uerr != nil {
				return nil, uerr
			}
			return s.getCaptureInboxItemLocked(existID)
		}
	}

	in.ID = vaultRandomID("inb")
	in.Status = "pending"
	in.CreatedAt = now
	in.UpdatedAt = now
	_, err := s.db.Exec(`
		INSERT INTO vault_capture_inbox (
			id, source_agent, project, cwd, session_id, transcript_path, hook_event,
			summary, raw_payload, status, promoted_memory_id, resolved_by, resolve_note, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', ?, ?)`,
		in.ID, in.SourceAgent, in.Project, in.CWD, in.SessionID, in.TranscriptPath, in.HookEvent,
		in.Summary, in.RawPayload, in.Status, in.CreatedAt, in.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	vaultEventsHub.publishChange("inbox", "create", in.ID, in.Project, "agent_token", in.SourceAgent)
	return &in, nil
}

func (s *VaultStore) getCaptureInboxItemLocked(id string) (*VaultCaptureInboxItem, error) {
	var it VaultCaptureInboxItem
	err := s.db.QueryRow(`
		SELECT id, source_agent, project, cwd, session_id, transcript_path, hook_event,
		       summary, raw_payload, status, promoted_memory_id, resolved_by, resolve_note, created_at, updated_at
		FROM vault_capture_inbox WHERE id = ?`, id).Scan(
		&it.ID, &it.SourceAgent, &it.Project, &it.CWD, &it.SessionID, &it.TranscriptPath, &it.HookEvent,
		&it.Summary, &it.RawPayload, &it.Status, &it.PromotedMemoryID, &it.ResolvedBy, &it.ResolveNote, &it.CreatedAt, &it.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, vaultErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &it, nil
}

func (s *VaultStore) GetCaptureInboxItem(id string) (*VaultCaptureInboxItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getCaptureInboxItemLocked(strings.TrimSpace(id))
}

func (s *VaultStore) ListCaptureInbox(status, project string, limit int) ([]VaultCaptureInboxItem, error) {
	if limit <= 0 {
		limit = 30
	}
	if limit > 200 {
		limit = 200
	}
	sqlStr := `
		SELECT id, source_agent, project, cwd, session_id, transcript_path, hook_event,
		       summary, status, promoted_memory_id, resolved_by, resolve_note, created_at, updated_at
		FROM vault_capture_inbox WHERE 1=1`
	var args []interface{}
	if st := strings.ToLower(strings.TrimSpace(status)); st != "" && st != "all" {
		sqlStr += ` AND status = ?`
		args = append(args, st)
	}
	if pr := strings.TrimSpace(project); pr != "" {
		sqlStr += ` AND lower(project) = lower(?)`
		args = append(args, pr)
	}
	sqlStr += ` ORDER BY updated_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]VaultCaptureInboxItem, 0, limit)
	for rows.Next() {
		var it VaultCaptureInboxItem
		if err := rows.Scan(
			&it.ID, &it.SourceAgent, &it.Project, &it.CWD, &it.SessionID, &it.TranscriptPath, &it.HookEvent,
			&it.Summary, &it.Status, &it.PromotedMemoryID, &it.ResolvedBy, &it.ResolveNote, &it.CreatedAt, &it.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

func (s *VaultStore) ResolveCaptureInboxItem(id, status, promotedMemoryID, resolvedBy, note string) (*VaultCaptureInboxItem, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "promoted" && status != "dismissed" && status != "pending" {
		return nil, fmt.Errorf("%w: status 仅支持 promoted / dismissed / pending", vaultErrInvalidArg)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := vaultNowUTC()
	res, err := s.db.Exec(`
		UPDATE vault_capture_inbox
		SET status = ?, promoted_memory_id = ?, resolved_by = ?, resolve_note = ?, updated_at = ?
		WHERE id = ?`,
		status, strings.TrimSpace(promotedMemoryID), vaultTruncateRunes(resolvedBy, 80), vaultTruncateRunes(note, 500), now, strings.TrimSpace(id),
	)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, vaultErrNotFound
	}
	updated, gerr := s.getCaptureInboxItemLocked(strings.TrimSpace(id))
	if gerr == nil && updated != nil {
		vaultEventsHub.publishChange("inbox", status, updated.ID, updated.Project, "web_user", resolvedBy)
	}
	return updated, gerr
}

func (s *VaultStore) DeleteCaptureInboxItem(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM vault_capture_inbox WHERE id = ?`, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return vaultErrNotFound
	}
	vaultEventsHub.publishChange("inbox", "delete", strings.TrimSpace(id), "", "", "")
	return nil
}
