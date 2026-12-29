package federation

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/errs"
)

// LoginResult is the successful federated login outcome passed to custom success
// handlers. | LoginResult 是传给自定义成功处理器的联合登录成功结果。
type LoginResult struct {
	// Provider is the registered provider name. | Provider 是注册的提供方名称。
	Provider string
	// Identity is the normalized upstream identity. | Identity 是规范化上游身份。
	Identity *Identity
	// User is the linked or just-in-time provisioned local account. | User 是已关联或即时预配的本地账号。
	User *auth.User
	// Session is the newly created local session. | Session 是新建的本地会话。
	Session *auth.Session
}

// LoginStart is the transport-neutral outcome of beginning a login. The HTTP adapter converts it
// into a redirect and the browser binding cookie. | LoginStart 是开始登录的传输无关结果。HTTP 适配层
// 把它转换为重定向与浏览器绑定 Cookie。
type LoginStart struct {
	// URL is the provider authorization URL. | URL 是提供方授权 URL。
	URL string
	// Binding is the browser binding value to persist in a cookie. | Binding 是要写入 Cookie 的浏览器
	// 绑定值。
	Binding string
	// SameSite selects the binding cookie's SameSite mode. | SameSite 选择绑定 Cookie 的 SameSite 模式。
	SameSite SameSite
	// MaxAge is the binding cookie lifetime in seconds. | MaxAge 是绑定 Cookie 生命周期（秒）。
	MaxAge int
	// Expires is the binding cookie expiry. | Expires 是绑定 Cookie 过期时间。
	Expires time.Time
	// Provider is the registered provider. | Provider 是已注册的提供方。
	Provider *Provider
}

// BrokerConfig configures a Broker. | BrokerConfig 配置 Broker。
type BrokerConfig struct {
	// Service is the ydx auth service. | Service 是 ydx auth 服务。
	Service *auth.Service
	// Providers maps route names to providers. | Providers 把路由名称映射到提供方。
	Providers map[string]*Provider
	// StateStore stores authorization state; the default is a MemoryStateStore. |
	// StateStore 保存授权 state；默认是 MemoryStateStore。
	StateStore StateStore
	// HTTPClient is the fallback provider HTTP client. | HTTPClient 是提供方 HTTP 回退客户端。
	HTTPClient HTTPClient
	// StateTTL is the authorization state lifetime. | StateTTL 是授权 state 有效期。
	StateTTL time.Duration
	// LinkByEmail enables account linking by verified upstream email only. |
	// LinkByEmail 仅启用按已验证上游邮箱关联账号。
	LinkByEmail bool
	// SuccessRedirect is the post-login redirect target. | SuccessRedirect 是登录后重定向目标。
	SuccessRedirect string
	// ClientID is recorded on created sessions; the default is "federation". |
	// ClientID 记录在新建会话上，默认值为 "federation"。
	ClientID string
	// Now overrides the broker clock. | Now 替换代理时钟。
	Now func() time.Time
	// DiscoveryTTL is the default OIDC discovery cache lifetime for providers that do
	// not set their own. Zero disables periodic refresh. | DiscoveryTTL 是未单独配置的
	// 提供方默认 OIDC 发现缓存有效期。零值禁用周期性刷新。
	DiscoveryTTL time.Duration
	// DiscoveryTTLMin clamps the effective discovery cache lifetime from below. Zero disables the
	// lower bound. | DiscoveryTTLMin 从下方限制生效的发现缓存有效期；零值禁用下界。
	DiscoveryTTLMin time.Duration
	// DiscoveryTTLMax clamps the effective discovery cache lifetime from above. Zero disables the
	// upper bound. | DiscoveryTTLMax 从上方限制生效的发现缓存有效期；零值禁用上界。
	DiscoveryTTLMax time.Duration
	// DiscoveryJitter randomizes each cache lifetime by +/- this fraction. | DiscoveryJitter
	// 按该比例正负随机化每次缓存有效期。
	DiscoveryJitter float64
	// DiscoveryMaxStale bounds stale fallback after a failed refresh. Zero means one
	// effective TTL; a negative value disables stale fallback. | DiscoveryMaxStale
	// 限制刷新失败后的过期回退。零值表示一个生效 TTL；负值禁用过期回退。
	DiscoveryMaxStale time.Duration
	// BindingCookie is the browser binding cookie name; empty uses
	// "ydx_federation_binding". The cookie is HttpOnly and scoped to "/" with the state
	// lifetime. | BindingCookie 是浏览器绑定 Cookie 的名称；空值使用
	// "ydx_federation_binding"。该 Cookie 为 HttpOnly，作用域为 "/"，生命周期与 state 一致。
	BindingCookie string
	// BindingSameSite selects the binding cookie's SameSite mode; zero uses Lax.
	// Providers returning response_mode=form_post (for example Apple) post cross-site
	// and need None together with HTTPS. | BindingSameSite 选择绑定 Cookie 的 SameSite
	// 模式；零值使用 Lax。使用 response_mode=form_post 的提供方（例如 Apple）跨站 POST，
	// 需要 None 并配合 HTTPS。
	BindingSameSite SameSite
}

// Broker implements the provider-neutral authorization-code login flow. Configure exported fields
// before serving requests; concurrent configuration is not supported. The HTTP adapter in
// auth/router/protocol/federation owns redirects, cookies and response writing. | Broker 实现提供方
// 无关的授权码登录流程。请在开始服务前配置导出字段；不支持并发修改配置。
// auth/router/protocol/federation 中的 HTTP 适配层负责重定向、Cookie 与响应写出。
type Broker struct {
	// Service is the ydx auth service. | Service 是 ydx auth 服务。
	Service *auth.Service
	// Providers maps route names to providers. | Providers 把路由名称映射到提供方。
	Providers map[string]*Provider
	// StateStore stores authorization state. | StateStore 保存授权 state。
	StateStore StateStore
	// HTTPClient is the fallback provider HTTP client. | HTTPClient 是提供方 HTTP 回退客户端。
	HTTPClient HTTPClient
	// LinkByEmail enables account linking by verified upstream email only. |
	// LinkByEmail 仅启用按已验证上游邮箱关联账号。
	LinkByEmail bool
	// SuccessRedirect is the post-login redirect target. | SuccessRedirect 是登录后重定向目标。
	SuccessRedirect string
	// ClientID is recorded on created sessions. | ClientID 记录在新建会话上。
	ClientID string
	// StateTTL is the authorization state lifetime. | StateTTL 是授权 state 有效期。
	StateTTL time.Duration
	// Now overrides the broker clock. | Now 替换代理时钟。
	Now func() time.Time
	// DiscoveryTTL is the default OIDC discovery cache lifetime. | DiscoveryTTL 是默认
	// OIDC 发现缓存有效期。
	DiscoveryTTL time.Duration
	// DiscoveryTTLMin clamps the effective discovery cache lifetime from below. |
	// DiscoveryTTLMin 从下方限制生效的发现缓存有效期。
	DiscoveryTTLMin time.Duration
	// DiscoveryTTLMax clamps the effective discovery cache lifetime from above. |
	// DiscoveryTTLMax 从上方限制生效的发现缓存有效期。
	DiscoveryTTLMax time.Duration
	// DiscoveryJitter randomizes each cache lifetime by +/- this fraction. | DiscoveryJitter
	// 按该比例正负随机化每次缓存有效期。
	DiscoveryJitter float64
	// DiscoveryMaxStale bounds stale fallback after a failed refresh. | DiscoveryMaxStale
	// 限制刷新失败后的过期回退。
	DiscoveryMaxStale time.Duration
	// BindingCookie is the browser binding cookie name. | BindingCookie 是浏览器绑定 Cookie 的名称。
	BindingCookie string
	// BindingSameSite selects the binding cookie's SameSite mode. | BindingSameSite 选择
	// 绑定 Cookie 的 SameSite 模式。
	BindingSameSite SameSite

	mu       sync.RWMutex
	adapters map[string]ProviderAdapter
}

// NewBroker validates config and returns a broker. | NewBroker 校验配置并返回代理。
func NewBroker(config BrokerConfig) (*Broker, error) {
	if config.Service == nil {
		return nil, errs.Detail(ErrInvalidConfig, "auth service is nil | auth 服务为空")
	}
	if en, zh := discoverySettingsProblem(config.DiscoveryTTL, config.DiscoveryTTLMin, config.DiscoveryTTLMax, config.DiscoveryJitter); en != "" {
		return nil, errs.Detail(ErrInvalidConfig, "broker has invalid discovery settings: %s | 代理的发现配置非法：%s", en, zh)
	}
	ttl := config.StateTTL
	if ttl <= 0 {
		ttl = DefaultStateTTL
	}
	clientID := strings.TrimSpace(config.ClientID)
	if clientID == "" {
		clientID = "federation"
	}
	successRedirect := config.SuccessRedirect
	if successRedirect == "" {
		successRedirect = "/"
	}
	bindingCookie := strings.TrimSpace(config.BindingCookie)
	if bindingCookie == "" {
		bindingCookie = defaultBindingCookieName
	}
	if !validCookieName(bindingCookie) {
		return nil, errs.Detail(ErrInvalidConfig, "binding cookie name %q is invalid | 绑定 Cookie 名称 %q 非法", bindingCookie, bindingCookie)
	}
	bindingSameSite := config.BindingSameSite
	if bindingSameSite == SameSiteDefault {
		bindingSameSite = SameSiteLax
	}
	broker := &Broker{
		Service:           config.Service,
		Providers:         make(map[string]*Provider, len(config.Providers)),
		StateStore:        config.StateStore,
		HTTPClient:        config.HTTPClient,
		LinkByEmail:       config.LinkByEmail,
		SuccessRedirect:   successRedirect,
		ClientID:          clientID,
		StateTTL:          ttl,
		Now:               config.Now,
		DiscoveryTTL:      config.DiscoveryTTL,
		DiscoveryTTLMin:   config.DiscoveryTTLMin,
		DiscoveryTTLMax:   config.DiscoveryTTLMax,
		DiscoveryJitter:   config.DiscoveryJitter,
		DiscoveryMaxStale: config.DiscoveryMaxStale,
		BindingCookie:     bindingCookie,
		BindingSameSite:   bindingSameSite,
		adapters:          make(map[string]ProviderAdapter),
	}
	if broker.Now == nil {
		broker.Now = time.Now
	}
	if broker.StateStore == nil {
		broker.StateStore = NewMemoryStateStore(ttl, WithStateClock(broker.Now))
	}
	if broker.HTTPClient == nil {
		broker.HTTPClient = DefaultHTTPClient()
	}
	for name, provider := range config.Providers {
		if err := broker.RegisterProvider(name, provider); err != nil {
			return nil, err
		}
	}
	return broker, nil
}

// RegisterProvider registers or replaces a provider under name. The provider Name is
// set to name so sessions and identity links use the route name consistently. | RegisterProvider
// 在 name 下注册或替换提供方。提供方 Name 会被设为 name，使会话与身份关联始终使用路由名称。
func (b *Broker) RegisterProvider(name string, provider *Provider) error {
	if b == nil {
		return errs.Detail(ErrInvalidConfig, "broker is nil | 代理为空")
	}
	if provider == nil {
		return errs.Detail(ErrProviderConfig, "provider is nil | 提供方为空")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = strings.TrimSpace(provider.Name)
	}
	if name == "" {
		return errs.Detail(ErrProviderConfig, "provider name is empty | 提供方名称为空")
	}
	provider.Name = name
	if err := provider.Validate(); err != nil {
		return err
	}
	policy := discoveryPolicyFor(b, provider)
	if en, zh := policy.problem(); en != "" {
		return errs.Detail(ErrProviderConfig, "provider %s has invalid discovery settings: %s | 提供方 %s 的发现配置非法：%s", name, en, name, zh)
	}
	if policy.enabled() && provider.UseOIDC && strings.TrimSpace(provider.Issuer) == "" && provider.Adapter == nil {
		return errs.Detail(ErrProviderConfig, "provider %s needs an issuer to refresh discovery | 提供方 %s 需要 issuer 才能刷新发现", name, name)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.Providers == nil {
		b.Providers = make(map[string]*Provider)
	}
	if b.adapters == nil {
		b.adapters = make(map[string]ProviderAdapter)
	}
	b.Providers[name] = provider
	delete(b.adapters, name)
	return nil
}

// Login creates authorization state and returns the provider authorization URL together with the
// browser binding value the adapter must persist. existingBinding reuses a valid browser value so
// a second login in another tab does not invalidate the first flow. | Login 创建授权 state，返回提供方
// 授权 URL 以及适配层必须保存的浏览器绑定值。existingBinding 复用有效的浏览器值，使另一个标签页发起
// 第二次登录时不会让第一个流程失效。
func (b *Broker) Login(ctx context.Context, providerName, existingBinding string) (*LoginStart, error) {
	if b == nil {
		return nil, errs.Detail(ErrInvalidConfig, "broker is nil | 代理为空")
	}
	providerName = strings.TrimSpace(providerName)
	if providerName == "" {
		return nil, errs.Detail(ErrProviderNotFound, "provider name is empty | 提供方名称为空")
	}
	provider, adapter, err := b.adapter(providerName)
	if err != nil {
		return nil, err
	}
	if provider.RedirectURL == "" {
		return nil, errs.Detail(ErrProviderConfig, "provider %s has no redirect URL | 提供方 %s 缺少重定向 URL", providerName, providerName)
	}
	if b.StateStore == nil {
		return nil, errs.Detail(ErrInvalidConfig, "state store is nil | state 存储为空")
	}
	state, err := auth.RandomToken(32)
	if err != nil {
		return nil, errs.Detail(ErrInvalidRequest, "cannot generate state | 无法生成 state")
	}
	verifier := ""
	if provider.PKCE {
		verifier, err = oauth2.GenerateCodeVerifier()
		if err != nil {
			return nil, errs.Detail(ErrInvalidRequest, "cannot generate PKCE verifier | 无法生成 PKCE verifier")
		}
	}
	nonce := ""
	if provider.Nonce {
		nonce, err = auth.RandomToken(32)
		if err != nil {
			return nil, errs.Detail(ErrInvalidRequest, "cannot generate nonce | 无法生成 nonce")
		}
	}
	binding := ""
	if len(existingBinding) >= 16 {
		binding = existingBinding
	} else {
		binding, err = auth.RandomToken(32)
		if err != nil {
			return nil, errs.Detail(ErrInvalidRequest, "cannot generate browser binding | 无法生成浏览器绑定值")
		}
	}
	now := b.now()
	record := &StateRecord{
		State:       state,
		Provider:    providerName,
		Nonce:       nonce,
		Verifier:    verifier,
		RedirectURL: provider.RedirectURL,
		BindingHash: bindingHash(binding),
		CreatedAt:   now,
		ExpiresAt:   now.Add(b.stateTTL()),
	}
	if err := b.StateStore.Save(ctx, record); err != nil {
		return nil, err
	}
	target, err := adapter.AuthCodeURL(state, nonce, verifier)
	if err != nil {
		return nil, errs.Wrap(err, ErrProviderConfig)
	}
	maxAge := int(b.stateTTL() / time.Second)
	if maxAge < 1 {
		maxAge = 1
	}
	return &LoginStart{
		URL:      target,
		Binding:  binding,
		SameSite: b.bindingSameSiteFor(provider),
		MaxAge:   maxAge,
		Expires:  now.Add(b.stateTTL()),
		Provider: provider,
	}, nil
}

// Callback validates state, binds the response to the starting browser, exchanges the code, links
// or provisions a user and creates a local session. | Callback 校验 state、把响应绑定到发起流程的
// 浏览器、兑换授权码、关联或预配用户并创建本地会话。
func (b *Broker) Callback(ctx context.Context, providerName string, values url.Values, binding string, client *auth.ClientInfo) (*LoginResult, error) {
	if b == nil {
		return nil, errs.Detail(ErrInvalidConfig, "broker is nil | 代理为空")
	}
	providerName = strings.TrimSpace(providerName)
	if providerName == "" {
		return nil, errs.Detail(ErrProviderNotFound, "provider name is empty | 提供方名称为空")
	}
	provider, adapter, err := b.adapter(providerName)
	if err != nil {
		return nil, err
	}
	providerError := values.Get("error")
	state := values.Get("state")
	if state == "" {
		if providerError != "" {
			return nil, providerDeniedError(providerError)
		}
		return nil, ErrStateMismatch
	}
	if b.StateStore == nil {
		return nil, errs.Detail(ErrInvalidConfig, "state store is nil | state 存储为空")
	}
	record, err := b.StateStore.Consume(ctx, state)
	if err != nil {
		return nil, err
	}
	if record == nil || subtle.ConstantTimeCompare([]byte(record.Provider), []byte(providerName)) != 1 {
		return nil, ErrStateMismatch
	}
	// Bind the authorization response to the browser that started the flow. Without this
	// check an attacker can complete a login with their own account and deliver the
	// callback to a victim, silently logging the victim into the attacker's session
	// (login CSRF). | 把授权响应绑定到发起流程的浏览器。缺少该检查时，攻击者可用自己的账号
	// 完成登录并把回调交给受害者，使受害者静默进入攻击者的会话（登录 CSRF）。
	if binding == "" || record.BindingHash == "" ||
		subtle.ConstantTimeCompare([]byte(bindingHash(binding)), []byte(record.BindingHash)) != 1 {
		return nil, ErrStateMismatch
	}
	if providerError != "" {
		return nil, providerDeniedError(providerError)
	}
	code := values.Get("code")
	if code == "" {
		return nil, ErrMissingCode
	}
	token, err := adapter.Exchange(ctx, code, record.Verifier)
	if err != nil {
		return nil, err
	}
	if err := verifyNonce(provider, record, token); err != nil {
		return nil, err
	}
	identity, err := adapter.UserInfo(ctx, token)
	if err != nil {
		return nil, err
	}
	if identity == nil {
		return nil, errs.Detail(ErrUserInfo, "provider %s returned an empty identity | 提供方 %s 返回空身份", providerName, providerName)
	}
	identity.Provider = providerName
	if identity.Subject == "" {
		return nil, errs.Detail(ErrUserInfo, "provider %s identity has no subject | 提供方 %s 身份缺少主体", providerName, providerName)
	}
	localIdentity := toAuthIdentity(identity)
	user, err := b.Service.EnsureUserFromIdentity(ctx, localIdentity, b.LinkByEmail)
	if err != nil {
		if errors.Is(err, auth.ErrIdentityExists) || errors.Is(err, auth.ErrUserExists) || errors.Is(err, auth.ErrConflict) {
			return nil, errs.Wrap(err, ErrAccountLinkConflict)
		}
		return nil, err
	}
	if err := user.CanLogin(b.now()); err != nil {
		return nil, err
	}
	clientID := b.ClientID
	if strings.TrimSpace(clientID) == "" {
		clientID = "federation"
	}
	session, err := b.Service.Sessions().Create(ctx, user.ID, clientID, client, []string{"federated", providerName}, "")
	if err != nil {
		return nil, err
	}
	audit := &auth.AuditEvent{
		Type:      "federation.login.succeeded",
		ActorID:   user.ID,
		UserID:    user.ID,
		SessionID: session.ID,
		ClientID:  clientID,
		Outcome:   "success",
		Detail:    map[string]string{"provider": providerName},
		At:        b.now(),
	}
	if client != nil {
		audit.IP = client.IP
		audit.UserAgent = client.UserAgent
	}
	b.Service.Audit(ctx, audit)
	return &LoginResult{Provider: providerName, Identity: identity, User: user, Session: session}, nil
}

// RecordFailure records a safe audit event for a failed federated login. The HTTP adapter calls it
// before writing the failure response. | RecordFailure 为失败的联合登录记录安全审计事件。HTTP 适配层
// 在写出失败响应前调用它。
func (b *Broker) RecordFailure(ctx context.Context, providerName string, err error, client *auth.ClientInfo) {
	if b == nil || b.Service == nil {
		return
	}
	detail := map[string]string{"reason": FailureReason(err)}
	if safe := safeProviderName(providerName); safe != "" {
		detail["provider"] = safe
	}
	event := &auth.AuditEvent{
		Type:    "federation.login.failed",
		Outcome: "failure",
		Detail:  detail,
		At:      b.now(),
	}
	if client != nil {
		event.IP = client.IP
		event.UserAgent = client.UserAgent
	}
	b.Service.Audit(ctx, event)
}

// adapter returns a provider and its cached adapter. | adapter 返回提供方及其缓存适配器。
func (b *Broker) adapter(name string) (*Provider, ProviderAdapter, error) {
	b.mu.RLock()
	provider := b.Providers[name]
	cached := b.adapters[name]
	b.mu.RUnlock()
	if provider == nil {
		return nil, nil, errs.Detail(ErrProviderNotFound, "provider %s is not registered | 提供方 %s 未注册", name, name)
	}
	if provider.Adapter != nil {
		return provider, provider.Adapter, nil
	}
	if cached != nil {
		return provider, cached, nil
	}
	created := newAdapterWithPolicy(provider, b.HTTPClient, discoveryPolicyFor(b, provider), b.now)
	b.mu.Lock()
	if b.adapters == nil {
		b.adapters = make(map[string]ProviderAdapter)
	}
	if existing := b.adapters[name]; existing != nil {
		created = existing
	} else {
		b.adapters[name] = created
	}
	b.mu.Unlock()
	if created == nil {
		return nil, nil, errs.Detail(ErrProviderConfig, "provider %s has no adapter | 提供方 %s 没有适配器", name, name)
	}
	return provider, created, nil
}

// now returns the broker clock. | now 返回代理时钟。
func (b *Broker) now() time.Time {
	if b != nil && b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// defaultBindingCookieName is the browser binding cookie used when none is configured. |
// defaultBindingCookieName 是未配置时使用的浏览器绑定 Cookie。
const defaultBindingCookieName = "ydx_federation_binding"

// stateTTL returns the effective state lifetime. | stateTTL 返回生效的 state 有效期。
func (b *Broker) stateTTL() time.Duration {
	if b != nil && b.StateTTL > 0 {
		return b.StateTTL
	}
	return DefaultStateTTL
}

// bindingSameSiteFor selects the binding cookie mode for one provider. A provider that
// answers with response_mode=form_post posts cross-site, where Lax cookies are not sent,
// so such providers default to None (and therefore Secure) unless the caller chose a
// mode explicitly. | bindingSameSiteFor 为单个提供方选择绑定 Cookie 模式。使用
// response_mode=form_post 的提供方跨站 POST，Lax Cookie 不会被发送，因此这类提供方默认使用
// None（从而必须 Secure），除非调用方显式选择模式。
func (b *Broker) bindingSameSiteFor(provider *Provider) SameSite {
	if b != nil && b.BindingSameSite != SameSiteDefault {
		return b.BindingSameSite
	}
	if provider != nil && strings.EqualFold(provider.AuthParams["response_mode"], "form_post") {
		return SameSiteNone
	}
	return SameSiteLax
}

// bindingHash fingerprints a binding value for storage. | bindingHash 为绑定值生成存储用摘要。
func bindingHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// validCookieName reports whether name is a non-empty RFC 6265 token. | validCookieName 报告
// name 是否为非空的 RFC 6265 token。
func validCookieName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", rune(c)) {
			return false
		}
	}
	return true
}

// verifyNonce verifies the OIDC nonce recorded for the state. | verifyNonce 校验 state 中记录的 OIDC nonce。
func verifyNonce(provider *Provider, record *StateRecord, token *Token) error {
	if provider == nil || !provider.Nonce {
		return nil
	}
	if record == nil || record.Nonce == "" || token == nil || len(token.Claims) == 0 {
		return ErrNonceMismatch
	}
	got := token.Claims["nonce"]
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(record.Nonce)) != 1 {
		return ErrNonceMismatch
	}
	return nil
}

// providerDeniedError returns a safe provider-denial error. | providerDeniedError 返回安全的提供方拒绝错误。
func providerDeniedError(code string) error {
	code = sanitizeProviderCode(code)
	return errs.Detail(ErrProviderDenied, "provider returned %s | 提供方返回 %s", code, code)
}

// toAuthIdentity converts a federation identity into an auth identity. | toAuthIdentity
// 把 federation 身份转换为 auth 身份。
func toAuthIdentity(identity *Identity) *auth.Identity {
	if identity == nil {
		return nil
	}
	return &auth.Identity{
		Provider:      identity.Provider,
		Subject:       identity.Subject,
		Email:         identity.Email,
		EmailVerified: identity.EmailVerified,
		Username:      identity.Username,
		Name:          identity.Name,
		AvatarURL:     identity.AvatarURL,
		Raw:           cloneMap(identity.Raw),
	}
}

// FailureReason maps an error to a stable audit reason. | FailureReason 把错误映射为稳定审计原因。
func FailureReason(err error) string {
	switch {
	case errors.Is(err, ErrProviderDenied):
		return "provider_denied"
	case errors.Is(err, ErrStateExpired):
		return "state_expired"
	case errors.Is(err, ErrStateMismatch):
		return "state_mismatch"
	case errors.Is(err, ErrMissingCode):
		return "missing_code"
	case errors.Is(err, ErrNonceMismatch):
		return "nonce_mismatch"
	case errors.Is(err, ErrTokenExchange):
		return "token_exchange"
	case errors.Is(err, ErrUserInfo):
		return "user_info"
	case errors.Is(err, ErrAccountLinkConflict):
		return "account_link_conflict"
	case errors.Is(err, ErrProviderNotFound):
		return "provider_not_found"
	case errors.Is(err, auth.ErrAccountDisabled):
		return "account_disabled"
	case errors.Is(err, auth.ErrAccountLocked):
		return "account_locked"
	case errors.Is(err, auth.ErrAccountPending):
		return "account_pending"
	default:
		return "internal_error"
	}
}

// FailureCode returns a stable machine-readable failure code. | FailureCode 返回稳定机器可读失败码。
func FailureCode(err error) string {
	switch {
	case errors.Is(err, ErrProviderDenied):
		return "provider_denied"
	case errors.Is(err, ErrStateExpired), errors.Is(err, ErrStateMismatch):
		return "invalid_state"
	case errors.Is(err, ErrMissingCode):
		return "missing_code"
	case errors.Is(err, ErrNonceMismatch):
		return "nonce_mismatch"
	case errors.Is(err, ErrAccountLinkConflict):
		return "account_link_conflict"
	case errors.Is(err, ErrProviderNotFound):
		return "provider_not_found"
	case errors.Is(err, auth.ErrAccountDisabled), errors.Is(err, auth.ErrAccountLocked), errors.Is(err, auth.ErrAccountPending):
		return "account_unavailable"
	default:
		return "login_failed"
	}
}

// safeProviderName limits untrusted route text stored in audit details. | safeProviderName
// 限制写入审计详情的不可信路由文本。
func safeProviderName(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if len(value) > 64 {
		value = value[:64]
	}
	return sanitizeProviderCode(value)
}
