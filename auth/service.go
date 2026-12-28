package auth

import (
	"context"
	"sync"
	"time"

	"github.com/shibingli/ydx/log"
)

// Token purposes used by Service. | Service 使用的令牌用途。
const (
	// PurposeVerifyEmail marks an email-verification token. | PurposeVerifyEmail 标记邮箱验证令牌。
	PurposeVerifyEmail = "verify_email"
	// PurposeResetPassword marks a password-reset token. | PurposeResetPassword 标记口令重置令牌。
	PurposeResetPassword = "reset_password"
	// PurposeInvite marks an account-invitation token. | PurposeInvite 标记账号邀请令牌。
	PurposeInvite = "invite"
	// PurposeMFARecovery marks a recovery-code challenge. | PurposeMFARecovery 标记恢复码挑战。
	PurposeMFARecovery = "mfa_recovery"
	// PurposeMFALogin marks a short-lived challenge issued after the password phase. | PurposeMFALogin
	// 标记口令阶段之后签发的短期挑战。
	PurposeMFALogin = "mfa_login"
)

// defaultMFATokenTTL is the lifetime of the password-phase MFA challenge. | defaultMFATokenTTL 是口令阶段
// MFA 挑战的寿命。
const defaultMFATokenTTL = 5 * time.Minute

// LockoutPolicy configures failed-login lockout. | LockoutPolicy 配置登录失败锁定。
type LockoutPolicy struct {
	// MaxAttempts is the consecutive failure count that triggers a lock; zero defaults to 5. | MaxAttempts 是触发锁定的连续失败次数；零值默认 5。
	MaxAttempts int
	// BaseLockout is the first lock duration; zero defaults to one minute. | BaseLockout 是首次锁定时长；零值默认 1 分钟。
	BaseLockout time.Duration
	// MaxLockout caps exponential backoff; zero defaults to one hour. | MaxLockout 限制指数退避；零值默认 1 小时。
	MaxLockout time.Duration
}

// DefaultLockoutPolicy returns the default failed-login policy. | DefaultLockoutPolicy 返回默认登录失败策略。
func DefaultLockoutPolicy() LockoutPolicy {
	return LockoutPolicy{MaxAttempts: 5, BaseLockout: time.Minute, MaxLockout: time.Hour}
}

// lockDuration returns the exponential lock duration for attempt count. | lockDuration 返回尝试次数的指数锁定时长。
func (p LockoutPolicy) lockDuration(attempts int) time.Duration {
	maxAttempts := p.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	base := p.BaseLockout
	if base <= 0 {
		base = time.Minute
	}
	maxLock := p.MaxLockout
	if maxLock <= 0 {
		maxLock = time.Hour
	}
	over := attempts - maxAttempts
	if over < 0 {
		over = 0
	}
	if over > 16 {
		over = 16
	}
	d := base << uint(over)
	if d > maxLock || d <= 0 {
		return maxLock
	}
	return d
}

// Hooks are optional lifecycle callbacks. | Hooks 是可选的生命周期回调。
//
// A non-nil error aborts the operation; After callbacks run only after the state change succeeded. | 非空错误会中止操作；After 回调只在状态变更成功后运行。
type Hooks struct {
	// BeforeRegister runs before a user is persisted. | BeforeRegister 在用户持久化前运行。
	BeforeRegister func(ctx context.Context, user *User) error
	// AfterRegister runs after a user is persisted. | AfterRegister 在用户持久化后运行。
	AfterRegister func(ctx context.Context, user *User) error
	// BeforeLogin runs after the password verified but before a session is created. | BeforeLogin 在口令校验通过、会话创建前运行。
	BeforeLogin func(ctx context.Context, user *User) error
	// AfterLogin runs after a session is created. | AfterLogin 在会话创建后运行。
	AfterLogin func(ctx context.Context, user *User, session *Session) error
	// AfterAudit runs after an audit event is stored. | AfterAudit 在审计事件存储后运行。
	AfterAudit func(ctx context.Context, event *AuditEvent)
}

// Hooks run while Service holds the per-user lock for login, registration and
// credential mutations. A hook must not call back into Service methods for the
// same user (it would deadlock) and should be short; use a queue or goroutine
// for slow external work. | 钩子在 Service 持有登录、注册与凭据变更的每用户锁时运行。
// 钩子不得回调同一用户的 Service 方法（会死锁）且应保持短小；慢速外部工作请使用队列
// 或协程。

// Config configures Service. | Config 配置 Service。
type Config struct {
	// Stores are the persistence ports. | Stores 是持久化端口。
	Stores Stores
	// Passwords is the password hash manager; nil means Argon2id with recommended parameters. | Passwords 是口令哈希管理器；空值表示推荐参数的 Argon2id。
	Passwords PasswordHasher
	// Policy is the password policy. Unset length fields and a nil CommonPasswords are filled per
	// field from DefaultPasswordPolicy; boolean rules keep their literal values. | Policy 是口令策略。
	// 未设置的长度字段与 nil 的 CommonPasswords 会逐字段从 DefaultPasswordPolicy 补齐；布尔规则按
	// 字面值生效。
	Policy PasswordPolicy
	// Session is the session configuration; the zero value uses DefaultSessionConfig. | Session 是会话配置；零值使用 DefaultSessionConfig。
	Session SessionConfig
	// Lockout is the failed-login policy; the zero value uses DefaultLockoutPolicy. | Lockout 是登录失败策略；零值使用 DefaultLockoutPolicy。
	Lockout LockoutPolicy
	// RequireEmailVerification puts new accounts in UserPending until the email is verified. It
	// applies to password registration and to federated provisioning when the upstream identity
	// carries a non-empty but unverified email. Identities without an email and already linked
	// accounts are never moved to UserPending, so existing users cannot be locked out. |
	// RequireEmailVerification 让新账号在邮箱验证前处于 UserPending。该规则适用于口令注册，以及上游
	// 身份带有非空但未验证邮箱时的联邦预配。没有邮箱的身份与已关联账号绝不会被置为 UserPending，
	// 因此既有用户不会被锁死。
	RequireEmailVerification bool
	// ResetTokenTTL is the password-reset token lifetime; zero defaults to one hour. | ResetTokenTTL 是口令重置令牌寿命；零值默认 1 小时。
	ResetTokenTTL time.Duration
	// VerifyTokenTTL is the email-verification token lifetime; zero defaults to 24 hours. | VerifyTokenTTL 是邮箱验证令牌寿命；零值默认 24 小时。
	VerifyTokenTTL time.Duration
	// MFATokenTTL is the password-phase MFA challenge lifetime; zero defaults to 5 minutes. | MFATokenTTL
	// 是口令阶段 MFA 挑战的寿命；零值默认 5 分钟。
	MFATokenTTL time.Duration
	// RequireMFAToken rejects CompleteMFA calls that omit the MFAToken returned by Authenticate. It
	// is implied unless AllowLegacyMFAFlow is set, and remains honored when the legacy flow is
	// enabled. | RequireMFAToken 拒绝未回传 Authenticate 所返回 MFAToken 的 CompleteMFA 调用。
	// 除非设置 AllowLegacyMFAFlow，否则该约束始终生效；启用旧流程后显式设置仍会被遵守。
	RequireMFAToken bool
	// AllowLegacyMFAFlow permits CompleteMFA calls that omit the MFAToken returned by Authenticate.
	// The default false requires the token, so knowledge of a user ID and a valid factor code is no
	// longer enough to complete a login. Enable it only for compatibility with callers that have not
	// adopted the password-phase challenge; such callers skip proof of the password phase. |
	// AllowLegacyMFAFlow 允许 CompleteMFA 省略 Authenticate 返回的 MFAToken。默认 false 要求回传
	// 令牌，因此仅知道用户 ID 与有效因素验证码不足以完成登录。仅应为尚未接入口令阶段挑战的调用方
	// 兼容而启用；这类调用方跳过了口令阶段证明。
	AllowLegacyMFAFlow bool
	// LoginSnapshot reports whether Service updates LastLoginAt and LastLoginIP. | LoginSnapshot 报告 Service 是否更新 LastLoginAt 与 LastLoginIP。
	LoginSnapshot bool
	// Hooks are optional lifecycle callbacks. | Hooks 是可选生命周期回调。
	Hooks Hooks
	// Logger receives operational warnings; nil disables logging. | Logger 接收运行告警；空值禁用日志。
	Logger *log.Logger
	// Clock overrides time for tests. | Clock 为测试替换时间。
	Clock func() time.Time
}

// Service is the account-lifecycle facade over the stores and session manager. | Service 是存储与会话管理器之上的账号生命周期门面。
type Service struct {
	stores      Stores
	hash        PasswordHasher
	policy      PasswordPolicy
	sessions    *SessionManager
	lockout     LockoutPolicy
	config      Config
	verifiers   map[CredentialType]MFAVerifier
	verifiersMu sync.RWMutex
	dummyHash   string
	dummyOnce   sync.Once
	mfaTokenTTL time.Duration
	logger      *log.Logger
	now         func() time.Time
	// userLocks serializes read-verify-write sequences per user stripe. Without
	// it, a slow password verification could write back a stale user record and
	// undo a concurrent reset, disable or lock; parallel failures could also
	// lose lockout increments. | userLocks 按用户分片串行化读-校验-写序列。否则慢速
	// 口令校验会写回过期用户记录，撤销并发的重置/禁用/锁定；并发失败也会丢失锁定计数。
	userLocks [userLockStripes]sync.Mutex
}

// userLockStripes is the number of per-user lock stripes. | userLockStripes 是每
// 用户锁分片数。
const userLockStripes = 256

// userLockIndex maps a user identifier to a lock stripe with FNV-1a. |
// userLockIndex 用 FNV-1a 把用户标识映射到锁分片。
func userLockIndex(id string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(id); i++ {
		h ^= uint32(id[i])
		h *= 16777619
	}
	return h % userLockStripes
}

// lockUser acquires the stripe lock for id and returns its release function. |
// lockUser 获取 id 对应的分片锁并返回释放函数。
func (s *Service) lockUser(id string) func() {
	lock := &s.userLocks[userLockIndex(id)]
	lock.Lock()
	return lock.Unlock
}

// New returns a Service. | New 返回 Service。
func New(config Config) (*Service, error) {
	if err := config.Stores.Validate(); err != nil {
		return nil, err
	}
	hash := config.Passwords
	if hash == nil {
		defaultHash, err := NewArgon2idHasher(DefaultArgon2idConfig())
		if err != nil {
			return nil, err
		}
		hash = defaultHash
	}
	policy := config.Policy.withDefaults()
	lockout := config.Lockout
	defaults := DefaultLockoutPolicy()
	if lockout.MaxAttempts <= 0 {
		lockout.MaxAttempts = defaults.MaxAttempts
	}
	if lockout.BaseLockout <= 0 {
		lockout.BaseLockout = defaults.BaseLockout
	}
	if lockout.MaxLockout <= 0 {
		lockout.MaxLockout = defaults.MaxLockout
	}
	if config.ResetTokenTTL <= 0 {
		config.ResetTokenTTL = time.Hour
	}
	if config.VerifyTokenTTL <= 0 {
		config.VerifyTokenTTL = 24 * time.Hour
	}
	if config.MFATokenTTL <= 0 {
		config.MFATokenTTL = defaultMFATokenTTL
	}
	manager, err := NewSessionManager(config.Stores.Sessions, config.Stores.Users, config.Session)
	if err != nil {
		return nil, err
	}
	if config.Clock != nil {
		manager.SetClock(config.Clock)
	}
	return &Service{
		stores:      config.Stores,
		hash:        hash,
		policy:      policy,
		sessions:    manager,
		lockout:     lockout,
		config:      config,
		verifiers:   make(map[CredentialType]MFAVerifier),
		mfaTokenTTL: config.MFATokenTTL,
		logger:      config.Logger,
		now:         config.Clock,
	}, nil
}

// Stores returns the persistence ports. | Stores 返回持久化端口。
func (s *Service) Stores() Stores { return s.stores }

// Sessions returns the session manager. | Sessions 返回会话管理器。
func (s *Service) Sessions() *SessionManager { return s.sessions }

// Policy returns the password policy. | Policy 返回口令策略。
func (s *Service) Policy() PasswordPolicy { return s.policy }

// PasswordHasher returns the configured password hash manager. | PasswordHasher 返回配置的口令哈希管理器。
func (s *Service) PasswordHasher() PasswordHasher { return s.hash }

// RegisterMFAVerifier installs the verifier for one factor type. | RegisterMFAVerifier 安装一种因素类型的校验器。
func (s *Service) RegisterMFAVerifier(typ CredentialType, verifier MFAVerifier) {
	s.verifiersMu.Lock()
	defer s.verifiersMu.Unlock()
	if s.verifiers == nil {
		s.verifiers = make(map[CredentialType]MFAVerifier)
	}
	s.verifiers[typ] = verifier
}

// mfaVerifier returns the verifier registered for typ. | mfaVerifier 返回为 typ 注册的校验器。
func (s *Service) mfaVerifier(typ CredentialType) MFAVerifier {
	s.verifiersMu.RLock()
	defer s.verifiersMu.RUnlock()
	return s.verifiers[typ]
}

// nowTime returns the current UTC time. | nowTime 返回当前 UTC 时间。
func (s *Service) nowTime() time.Time { return Now(s.now) }

// minInt returns the smaller of a and b. | minInt 返回 a 与 b 的较小值。
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
