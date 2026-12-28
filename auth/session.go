package auth

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/shibingli/ydx/errs"
)

// Session is a server-side login session. | Session 是服务端登录会话。
type Session struct {
	// ID is the opaque bearer value carried by the session cookie. | ID 是会话 Cookie 携带的不透明承载值。
	ID string `json:"id"`
	// UserID is the authenticated user. | UserID 是已认证用户。
	UserID string `json:"userId"`
	// ClientID is the application or OAuth client that created the session. | ClientID 是创建会话的应用或 OAuth 客户端。
	ClientID string `json:"clientId,omitempty"`
	// DeviceID is an optional stable device identifier. | DeviceID 是可选的稳定设备标识。
	DeviceID string `json:"deviceId,omitempty"`
	// IP is the source address at creation time. | IP 是创建时的来源地址。
	IP string `json:"ip,omitempty"`
	// UserAgent is the source user agent at creation time. | UserAgent 是创建时的来源 User-Agent。
	UserAgent string `json:"userAgent,omitempty"`
	// CreatedAt is the creation time. | CreatedAt 是创建时间。
	CreatedAt time.Time `json:"createdAt"`
	// AuthenticatedAt is when the end user actually authenticated. Rotation advances CreatedAt but
	// preserves AuthenticatedAt, so the OIDC auth_time stays stable. The zero value means CreatedAt. |
	// AuthenticatedAt 是最终用户实际完成认证的时间。轮换会推进 CreatedAt 但保留 AuthenticatedAt，
	// 因此 OIDC auth_time 保持稳定。零值表示使用 CreatedAt。
	AuthenticatedAt time.Time `json:"authenticatedAt,omitempty"`
	// UpdatedAt is the last persisted update time. | UpdatedAt 是最后持久化更新时间。
	UpdatedAt time.Time `json:"updatedAt"`
	// LastSeenAt is the last validation time. | LastSeenAt 是最后一次校验时间。
	LastSeenAt time.Time `json:"lastSeenAt"`
	// IdleExpiresAt and ExpiresAt are the idle and absolute deadlines. | IdleExpiresAt 与 ExpiresAt 是空闲与绝对期限。
	IdleExpiresAt time.Time `json:"idleExpiresAt"`
	// ExpiresAt is the absolute deadline; the zero value means no absolute deadline. | ExpiresAt 是绝对期限；零值表示没有绝对期限。
	ExpiresAt time.Time `json:"expiresAt"`
	// RevokedAt is set when the session is revoked. | RevokedAt 在会话被撤销时设置。
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
	// RevokeReason is a diagnostic reason for revocation. | RevokeReason 是撤销的诊断原因。
	RevokeReason string `json:"revokeReason,omitempty"`
	// AMR lists the authentication methods used. | AMR 列出使用的认证方法。
	AMR []string `json:"amr,omitempty"`
	// ACR is the authentication context class reference. | ACR 是认证上下文类引用。
	ACR string `json:"acr,omitempty"`
	// CSRFSecret is the per-session CSRF secret. | CSRFSecret 是每会话的 CSRF 密钥。
	CSRFSecret string `json:"-"`
	// Data holds application-defined scalar attributes. | Data 保存应用自定义的标量属性。
	Data map[string]string `json:"data,omitempty"`
}

// Active reports whether the session may be used at now. | Active 报告会话在 now 时刻是否可用。
func (s *Session) Active(now time.Time) bool {
	if s == nil || s.RevokedAt != nil || s.ID == "" {
		return false
	}
	if !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt) {
		return false
	}
	if !s.IdleExpiresAt.IsZero() && !now.Before(s.IdleExpiresAt) {
		return false
	}
	return true
}

// Clone returns a deep copy of s. | Clone 返回 s 的深拷贝。
func (s *Session) Clone() *Session {
	if s == nil {
		return nil
	}
	c := *s
	if s.RevokedAt != nil {
		t := *s.RevokedAt
		c.RevokedAt = &t
	}
	c.AMR = append([]string(nil), s.AMR...)
	if len(s.Data) > 0 {
		c.Data = make(map[string]string, len(s.Data))
		for k, v := range s.Data {
			c.Data[k] = v
		}
	}
	return &c
}

// SameSite controls cross-site cookie sending without depending on net/http. | SameSite 控制跨站
// Cookie 发送，不依赖 net/http。
type SameSite int

// SameSite modes. | SameSite 模式。
const (
	// SameSiteDefault selects the documented Lax default. | SameSiteDefault 选择文档约定的 Lax 默认值。
	SameSiteDefault SameSite = iota
	// SameSiteLax is the default browser policy. | SameSiteLax 是浏览器默认策略。
	SameSiteLax
	// SameSiteStrict restricts the cookie to same-site requests. | SameSiteStrict 把 Cookie 限制为同站请求。
	SameSiteStrict
	// SameSiteNone allows cross-site sending and requires Secure. | SameSiteNone 允许跨站发送并要求 Secure。
	SameSiteNone
)

// SessionCookie is the transport-neutral description of the session cookie. HTTP adapters convert
// it to their own cookie type. | SessionCookie 是会话 Cookie 与传输无关的描述。HTTP 适配器把它转换为
// 自己的 Cookie 类型。
type SessionCookie struct {
	// Name and Value identify the cookie. | Name 与 Value 标识 Cookie。
	Name string
	// Value is the session identifier or an empty deletion value. | Value 是会话标识或空的删除值。
	Value string
	// Domain and Path scope the cookie. | Domain 与 Path 限定 Cookie 范围。
	Domain string
	// Path is the cookie path. | Path 是 Cookie 路径。
	Path string
	// Expires is the absolute expiry. | Expires 是绝对过期时间。
	Expires time.Time
	// MaxAge is the lifetime in seconds; -1 deletes the cookie. | MaxAge 是以秒计的寿命；-1 删除 Cookie。
	MaxAge int
	// HTTPOnly and Secure mirror the standard cookie flags. | HTTPOnly 与 Secure 对应标准 Cookie 标志。
	HTTPOnly bool
	// Secure marks the cookie HTTPS-only. | Secure 标记 Cookie 仅 HTTPS。
	Secure bool
	// SameSite controls cross-site sending. | SameSite 控制跨站发送。
	SameSite SameSite
}

// SessionConfig configures session lifetime management and the transport-neutral session cookie. | SessionConfig
// 配置会话生命周期管理以及与传输无关的会话 Cookie。
type SessionConfig struct {
	// CookieName is the cookie name; defaults to "ydx_session". | CookieName 是 Cookie 名；默认 "ydx_session"。
	CookieName string
	// Domain and Path scope the cookie; Path defaults to "/". | Domain 与 Path 限定 Cookie 范围；Path 默认 "/"。
	Domain string
	// Path is the cookie path. | Path 是 Cookie 路径。
	Path string
	// Secure marks the cookie HTTPS-only; production deployments must set it. | Secure 标记 Cookie 仅 HTTPS；生产部署必须设置。
	Secure bool
	// HTTPOnly prevents script access; it defaults to true and should only be disabled for a
	// deliberate double-submit CSRF scheme. | HTTPOnly 阻止脚本访问；默认 true，仅在有意的双提交 CSRF 方案中才应关闭。
	HTTPOnly bool
	// SameSite controls cross-site sending; the default selects Lax. | SameSite 控制跨站发送；默认选择 Lax。
	SameSite SameSite
	// IdleTimeout is the sliding inactivity deadline; zero disables idle expiry. | IdleTimeout 是滑动空闲期限；零值禁用空闲过期。
	IdleTimeout time.Duration
	// AbsoluteTimeout is the fixed session lifetime; zero means 24 hours. | AbsoluteTimeout 是固定会话寿命；零值表示 24 小时。
	AbsoluteTimeout time.Duration
	// RotateAfter rotates the session identifier after the given age; zero disables rotation. | RotateAfter 在给定年龄后轮换会话标识；零值禁用轮换。
	RotateAfter time.Duration
	// TouchInterval throttles LastSeenAt writes; zero means 30 seconds. | TouchInterval 限制 LastSeenAt 写入频率；零值表示 30 秒。
	TouchInterval time.Duration
	// MaxSessions is the per-user active session cap; zero means unlimited. | MaxSessions 是每用户活跃会话上限；零值表示不限。
	MaxSessions int
	// CSRFHeader is the request header carrying the CSRF token; defaults to "X-CSRF-Token". | CSRFHeader 是携带 CSRF 令牌的请求头；默认 "X-CSRF-Token"。
	CSRFHeader string
	// CSRFParam is the form field carrying the CSRF token; defaults to "csrf_token". | CSRFParam 是携带 CSRF 令牌的表单字段；默认 "csrf_token"。
	CSRFParam string
}

// ClientInfo is the transport-neutral metadata of the client that started a session. HTTP adapters
// fill it from the request; other transports can fill it from their own connection metadata. | ClientInfo
// 是启动会话的客户端与传输无关的元数据。HTTP 适配器从请求填充；其它传输可从自己的连接元数据填充。
type ClientInfo struct {
	// IP is the direct peer address. | IP 是直接对端地址。
	IP string
	// UserAgent is the client software identifier. | UserAgent 是客户端软件标识。
	UserAgent string
	// DeviceID is the caller's device identifier. | DeviceID 是调用方的设备标识。
	DeviceID string
}

// DefaultSessionConfig returns a conservative session configuration. | DefaultSessionConfig 返回保守的会话配置。
func DefaultSessionConfig() SessionConfig {
	return SessionConfig{
		CookieName:      "ydx_session",
		Path:            "/",
		HTTPOnly:        true,
		SameSite:        SameSiteLax,
		IdleTimeout:     30 * time.Minute,
		AbsoluteTimeout: 24 * time.Hour,
		TouchInterval:   30 * time.Second,
		CSRFHeader:      "X-CSRF-Token",
		CSRFParam:       "csrf_token",
	}
}

// SessionManager creates, validates and revokes login sessions. | SessionManager 创建、校验与撤销登录会话。
//
// It is safe for concurrent use. The HTTP middlewares live in the ydx/auth/router adapter module;
// this type exposes the transport-neutral seams they build on: Validate, VerifyCSRF, RotateIfDue,
// Principal and Cookie. | 它可并发安全使用。HTTP 中间件位于 ydx/auth/router 适配模块；本类型提供
// 它们所依赖的与传输无关的接缝：Validate、VerifyCSRF、RotateIfDue、Principal 与 Cookie。
type SessionManager struct {
	// store persists sessions. | store 持久化会话。
	store SessionStore
	// users resolves the session owner. | users 解析会话属主。
	users UserStore
	// config is the normalized configuration. | config 是规范化后的配置。
	config SessionConfig
	// clock overrides time for tests. | clock 为测试替换时间。
	clock func() time.Time
	// buildPrincipal projects a user and session into a principal. | buildPrincipal 把用户与会话投影为主体。
	buildPrincipal func(ctx context.Context, user *User, session *Session) (*Principal, error)
	// locks serializes validation and rotation per session stripe so a concurrent rotation cannot be
	// duplicated and a concurrent touch cannot resurrect a revoked session. | locks 按会话分片串行化
	// 校验与轮换，避免并发轮换重复执行，也避免并发触碰把已撤销会话写回。
	locks [sessionLockStripes]sync.Mutex
	// userLocks serializes session creation/rotation with RevokeUser so a replacement session cannot
	// be created after the revocation list was read. Lock order is user then session. | userLocks
	// 串行化会话创建/轮换与 RevokeUser，避免在撤销列表读取后创建替代会话。锁顺序为用户再会话。
	userLocks [sessionLockStripes]sync.Mutex
}

// lockUser acquires the per-user stripe lock used by Create and RevokeUser. |
// lockUser 获取 Create 与 RevokeUser 使用的每用户分片锁。
func (m *SessionManager) lockUser(id string) func() {
	lock := &m.userLocks[sessionLockIndex(id)]
	lock.Lock()
	return lock.Unlock
}

// sessionLockStripes is the number of per-session lock stripes. | sessionLockStripes 是每会话锁分片数。
const sessionLockStripes = 64

// lockSession acquires the stripe lock for id and returns its release function. | lockSession 获取 id
// 对应的分片锁并返回释放函数。
func (m *SessionManager) lockSession(id string) func() {
	lock := &m.locks[sessionLockIndex(id)]
	lock.Lock()
	return lock.Unlock
}

// sessionLockIndex maps a session identifier to a lock stripe with FNV-1a. | sessionLockIndex 用
// FNV-1a 把会话标识映射到锁分片。
func sessionLockIndex(id string) uint32 {
	const (
		offset32 = 2166136261
		prime32  = 16777619
	)
	h := uint32(offset32)
	for i := 0; i < len(id); i++ {
		h ^= uint32(id[i])
		h *= prime32
	}
	return h % sessionLockStripes
}

// NewSessionManager returns a session manager. | NewSessionManager 返回会话管理器。
func NewSessionManager(store SessionStore, users UserStore, config SessionConfig) (*SessionManager, error) {
	if store == nil {
		return nil, errs.Detail(ErrInvalidConfig, "session store is nil | 会话存储为空")
	}
	if users == nil {
		return nil, errs.Detail(ErrInvalidConfig, "user store is nil | 用户存储为空")
	}
	def := DefaultSessionConfig()
	if config.CookieName == "" {
		config.CookieName = def.CookieName
	}
	if config.Path == "" {
		config.Path = def.Path
	}
	if config.SameSite == SameSiteDefault {
		config.SameSite = def.SameSite
	}
	if config.CSRFHeader == "" {
		config.CSRFHeader = def.CSRFHeader
	}
	if config.CSRFParam == "" {
		config.CSRFParam = def.CSRFParam
	}
	if config.AbsoluteTimeout <= 0 {
		config.AbsoluteTimeout = def.AbsoluteTimeout
	}
	if config.TouchInterval <= 0 {
		config.TouchInterval = def.TouchInterval
	}
	if !config.HTTPOnly && config.SameSite != SameSiteNone {
		// HTTPOnly is the safe default; an explicit false is preserved only for a deliberate scheme. | HTTPOnly
		// 是安全默认值；只有有意的方案才保留显式 false。
		config.HTTPOnly = true
	}
	if config.SameSite == SameSiteNone && !config.Secure {
		return nil, errs.Detail(ErrInvalidConfig, "SameSite=None requires Secure | SameSite=None 需要 Secure")
	}
	return &SessionManager{store: store, users: users, config: config}, nil
}

// Config returns the normalized session configuration. | Config 返回规范化后的会话配置。
func (m *SessionManager) Config() SessionConfig { return m.config }

// SetClock replaces the time source; it is intended for deterministic tests. | SetClock 替换时间源；用于确定性测试。
func (m *SessionManager) SetClock(clock func() time.Time) { m.clock = clock }

// SetPrincipalBuilder replaces the projection from user and session to principal. | SetPrincipalBuilder 替换用户与会话到主体的投影。
func (m *SessionManager) SetPrincipalBuilder(fn func(ctx context.Context, user *User, session *Session) (*Principal, error)) {
	m.buildPrincipal = fn
}

// now returns the current UTC time. | now 返回当前 UTC 时间。
func (m *SessionManager) now() time.Time { return Now(m.clock) }

// Create starts a new session for userID. client may be nil when the transport has no client
// metadata. | Create 为 userID 创建新会话。传输没有客户端元数据时 client 可为空。
func (m *SessionManager) Create(ctx context.Context, userID, clientID string, client *ClientInfo, amr []string, acr string) (*Session, error) {
	if userID == "" {
		return nil, errs.Detail(ErrInvalidRequest, "user id is empty | 用户 ID 为空")
	}
	unlockUser := m.lockUser(userID)
	defer unlockUser()
	now := m.now()
	id, err := RandomToken(32)
	if err != nil {
		return nil, err
	}
	csrf, err := RandomToken(32)
	if err != nil {
		return nil, err
	}
	session := &Session{
		ID:              id,
		UserID:          userID,
		ClientID:        clientID,
		CreatedAt:       now,
		AuthenticatedAt: now,
		UpdatedAt:       now,
		LastSeenAt:      now,
		ExpiresAt:       now.Add(m.config.AbsoluteTimeout),
		CSRFSecret:      csrf,
		AMR:             append([]string(nil), amr...),
		ACR:             acr,
		Data:            make(map[string]string),
	}
	if m.config.IdleTimeout > 0 {
		session.IdleExpiresAt = now.Add(m.config.IdleTimeout)
	}
	if client != nil {
		session.IP = client.IP
		session.UserAgent = client.UserAgent
		session.DeviceID = client.DeviceID
	}
	if m.config.MaxSessions > 0 {
		if err := m.enforceMaxSessions(ctx, userID, now); err != nil {
			return nil, err
		}
	}
	if err := m.store.CreateSession(ctx, session); err != nil {
		return nil, err
	}
	return session, nil
}

// enforceMaxSessions revokes the oldest active sessions above the configured cap. | enforceMaxSessions 撤销超过配置上限的最旧活跃会话。
func (m *SessionManager) enforceMaxSessions(ctx context.Context, userID string, now time.Time) error {
	sessions, err := m.store.ListSessionsByUser(ctx, userID)
	if err != nil {
		return err
	}
	active := make([]*Session, 0, len(sessions))
	for _, session := range sessions {
		if session.Active(now) {
			active = append(active, session)
		}
	}
	// Stores do not promise an ordering, so sort by creation time and revoke from the oldest end. | 存储
	// 不保证顺序，因此按创建时间排序并从最旧的一端撤销。
	sort.SliceStable(active, func(i, j int) bool {
		return active[i].CreatedAt.Before(active[j].CreatedAt)
	})
	// Reserve one slot for the session being created; otherwise the cap is exceeded by one. | 为正在
	// 创建的会话预留一个槽位，否则会超出上限一个。
	excess := len(active) - m.config.MaxSessions + 1
	if excess > len(active) {
		excess = len(active)
	}
	for i := 0; i < excess; i++ {
		unlock := m.lockSession(active[i].ID)
		session, err := m.store.GetSession(ctx, active[i].ID)
		if err != nil {
			unlock()
			if errors.Is(err, ErrSessionNotFound) {
				continue
			}
			return err
		}
		if session.RevokedAt != nil {
			unlock()
			continue
		}
		revoked := now
		session.RevokedAt = &revoked
		session.RevokeReason = "max_sessions"
		session.UpdatedAt = now
		if err := m.store.UpdateSession(ctx, session); err != nil {
			unlock()
			return err
		}
		unlock()
	}
	return nil
}

// Get returns a stored session without validating it. | Get 返回已存会话但不校验。
func (m *SessionManager) Get(ctx context.Context, id string) (*Session, error) {
	return m.store.GetSession(ctx, id)
}

// Validate returns a session when it is active at now and refreshes its sliding deadline. | Validate
// 在会话于 now 时刻活跃时返回它，并刷新滑动期限。
func (m *SessionManager) Validate(ctx context.Context, id string) (*Session, error) {
	unlock := m.lockSession(id)
	defer unlock()
	now := m.now()
	session, err := m.store.GetSession(ctx, id)
	if err != nil {
		return nil, err
	}
	if session.RevokedAt != nil {
		return nil, errs.Detail(ErrSessionRevoked, "id %[1]q | ID %[1]q", id)
	}
	if !session.Active(now) {
		return nil, errs.Detail(ErrSessionExpired, "id %[1]q | ID %[1]q", id)
	}
	session.LastSeenAt = now
	storedIdleExpiresAt := session.IdleExpiresAt
	if m.config.IdleTimeout > 0 {
		session.IdleExpiresAt = now.Add(m.config.IdleTimeout)
	}
	touch := now.Sub(session.UpdatedAt) >= m.config.TouchInterval
	if !touch && m.config.IdleTimeout > 0 && !storedIdleExpiresAt.IsZero() &&
		!storedIdleExpiresAt.After(now.Add(m.config.TouchInterval)) {
		// The stored sliding deadline would lapse before the next interval-based touch, so persist
		// the refreshed deadline now; otherwise an active client is logged out early. | 存储的滑动期限
		// 会在下一次基于间隔的触碰前失效，因此立即持久化刷新后的期限，否则活跃客户端会被提前登出。
		touch = true
	}
	if touch {
		session.UpdatedAt = now
		if err := m.store.UpdateSession(ctx, session); err != nil {
			return nil, err
		}
	}
	return session, nil
}

// Revoke marks a session revoked. | Revoke 标记会话已撤销。
func (m *SessionManager) Revoke(ctx context.Context, id, reason string) error {
	unlock := m.lockSession(id)
	defer unlock()
	session, err := m.store.GetSession(ctx, id)
	if err != nil {
		return err
	}
	if session.RevokedAt != nil {
		return nil
	}
	now := m.now()
	session.RevokedAt = &now
	session.RevokeReason = reason
	session.UpdatedAt = now
	return m.store.UpdateSession(ctx, session)
}

// RevokeUser revokes every session of a user. | RevokeUser 撤销用户的全部会话。
func (m *SessionManager) RevokeUser(ctx context.Context, userID, reason string) (int, error) {
	unlockUser := m.lockUser(userID)
	defer unlockUser()
	sessions, err := m.store.ListSessionsByUser(ctx, userID)
	if err != nil {
		return 0, err
	}
	now := m.now()
	n := 0
	for _, listed := range sessions {
		unlock := m.lockSession(listed.ID)
		session, err := m.store.GetSession(ctx, listed.ID)
		if err != nil {
			unlock()
			if errors.Is(err, ErrSessionNotFound) {
				continue
			}
			return n, err
		}
		if session.RevokedAt == nil {
			revoked := now
			session.RevokedAt = &revoked
			session.RevokeReason = reason
			session.UpdatedAt = now
			if err := m.store.UpdateSession(ctx, session); err != nil {
				unlock()
				return n, err
			}
			n++
		}
		unlock()
	}
	return n, nil
}

// List returns every session of a user. | List 返回用户的全部会话。
func (m *SessionManager) List(ctx context.Context, userID string) ([]*Session, error) {
	return m.store.ListSessionsByUser(ctx, userID)
}

// errorsIsSessionExpired reports whether err is an expiry or revocation failure. | errorsIsSessionExpired 报告 err 是否为过期或撤销失败。
func errorsIsSessionExpired(err error) bool {
	return errors.Is(err, ErrSessionExpired) || errors.Is(err, ErrSessionRevoked) || errors.Is(err, ErrSessionNotFound)
}
