package oidc

import (
	"context"
	"crypto/subtle"
	"net/url"
	"strings"
	"time"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/auth/token/jose"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/json"
	"github.com/shibingli/ydx/log"
)

// BackchannelLogoutEvent is the OIDC back-channel logout event key. | BackchannelLogoutEvent 是 OIDC 后端登出事件键。
const BackchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// FrontchannelLogoutRequest carries the validated parameters of an OIDC Front-Channel Logout 1.0
// request. | FrontchannelLogoutRequest 携带已校验的 OIDC 前端登出 1.0 请求参数。
type FrontchannelLogoutRequest struct {
	// Issuer is the validated iss parameter. | Issuer 是已校验的 iss 参数。
	Issuer string
	// ClientID is the receiver client identifier configured through
	// ProviderConfig.FrontchannelLogoutClientID. A request that carried client_id or aud already
	// matched this value, so the identified session belongs to this client. | ClientID 是通过
	// ProviderConfig.FrontchannelLogoutClientID 配置的接收端客户端标识。携带 client_id 或 aud 的
	// 请求已与该值匹配，因此被标识的会话属于此客户端。
	ClientID string
	// SID is the sid parameter, empty when the request omitted it. | SID 是 sid 参数，请求未提供时为空。
	SID string
	// Subject is the sub parameter, empty when the request omitted it. | Subject 是 sub 参数，请求未
	// 提供时为空。
	Subject string
}

// FrontchannelLogoutHandler maps a validated front-channel logout request to local sessions and
// revokes them. | FrontchannelLogoutHandler 把已校验的前端登出请求映射到本地会话并撤销它们。
//
// The provider calls it only after method, iss, client binding and the sid/sub requirement passed,
// so Issuer and ClientID are trustworthy and at least one of SID and Subject is set. A returned
// error makes the receiver answer HTTP 500 instead of claiming success; return nil after the
// mapping is applied. Implementations must tolerate repeated requests because front-channel
// logout may be delivered more than once. | 提供方仅在方法、iss、客户端绑定与 sid/sub 要求均通过后
// 调用它，因此 Issuer 与 ClientID 可信，且 SID 与 Subject 至少一个非空。返回错误会让接收端回复
// HTTP 500 而不是声称成功；映射完成后返回 nil。前端登出可能重复投递，实现必须容忍重复请求。
type FrontchannelLogoutHandler interface {
	// FrontchannelLogout applies the validated logout request. | FrontchannelLogout 应用已校验的
	// 登出请求。
	FrontchannelLogout(ctx context.Context, request FrontchannelLogoutRequest) error
}

// FrontchannelLogoutFunc adapts a function to FrontchannelLogoutHandler. | FrontchannelLogoutFunc
// 把函数适配为 FrontchannelLogoutHandler。
type FrontchannelLogoutFunc func(ctx context.Context, request FrontchannelLogoutRequest) error

// FrontchannelLogout calls f; a nil f succeeds without doing anything. | FrontchannelLogout 调用
// f；nil f 直接成功且不执行任何操作。
func (f FrontchannelLogoutFunc) FrontchannelLogout(ctx context.Context, request FrontchannelLogoutRequest) error {
	if f == nil {
		return nil
	}
	return f(ctx, request)
}

// LogoutTokenClaims is an OIDC back-channel logout token. | LogoutTokenClaims 是 OIDC 后端登出令牌。
type LogoutTokenClaims struct {
	// Issuer is the iss claim. | Issuer 是 iss 声明。
	Issuer string `json:"iss"`
	// Subject is the sub claim. | Subject 是 sub 声明。
	Subject string `json:"sub,omitempty"`
	// Audience is the aud claim. | Audience 是 aud 声明。
	Audience Audience `json:"aud"`
	// AZP is the azp claim identifying the RP the token is directed to; it is required when the
	// token has multiple audiences. | AZP 是标识令牌目标 RP 的 azp 声明；令牌有多个受众时必填。
	AZP string `json:"azp,omitempty"`
	// IssuedAt is the iat claim. | IssuedAt 是 iat 声明。
	IssuedAt int64 `json:"iat"`
	// JTI is the jti claim. | JTI 是 jti 声明。
	JTI string `json:"jti"`
	// Events holds the back-channel logout event object. | Events 保存后端登出事件对象。
	Events map[string]any `json:"events"`
	// SID is the sid claim. | SID 是 sid 声明。
	SID string `json:"sid,omitempty"`
	// Nonce must be absent in a logout token. | Nonce 在登出令牌中必须缺失。
	Nonce string `json:"nonce,omitempty"`
}

// LogoutToken builds a signed back-channel logout token. | LogoutToken 构建已签名的后端登出令牌。
func (p *Provider) LogoutToken(client *oauth2.Client, subject, sid string) (string, error) {
	if client == nil {
		return "", errs.Detail(ErrInvalidConfig, "client is nil | 客户端为空")
	}
	claims := &LogoutTokenClaims{
		Issuer:   p.config.Issuer,
		Subject:  p.subjectForClient(client, subject),
		Audience: Audience{client.ID},
		IssuedAt: p.Now().Unix(),
		JTI:      auth.NewID("logout"),
		Events:   map[string]any{BackchannelLogoutEvent: map[string]any{}},
		SID:      sid,
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", errs.Wrap(err, ErrLogoutFailed)
	}
	signed, err := jose.Sign(payload, p.signingKey, jose.SignOptions{
		Alg: p.signingAlg,
		Kid: p.signingKey.Kid,
		Typ: "logout+jwt",
	})
	if err != nil {
		return "", errs.Wrap(err, ErrLogoutFailed)
	}
	return signed, nil
}

// ValidateLogoutToken verifies a back-channel logout token. The typ header must be logout+jwt,
// verification keys come from the configured back-channel key source (ProviderConfig
// BackchannelLogoutKeySet, BackchannelLogoutJWKSURI or BackchannelLogoutKeyResolver, defaulting
// to this provider's own keys for issuer), iat is evaluated against the provider clock, and nonce
// must be absent. When audience is non-empty, the aud claim must contain it and a present azp
// claim must equal it, while multiple audiences additionally require azp; an empty audience only
// requires a non-empty aud for callers that do not know their receiver identity yet. When
// ProviderConfig.LogoutReplay is set, an already accepted jti is rejected; the store keeps the
// identifier until the end of the iat acceptance window. Replay protection is opt-in because
// replaying a logout token only repeats an idempotent session revocation. | ValidateLogoutToken
// 校验后端登出令牌。
// typ 头部必须是 logout+jwt，校验密钥来自配置的后端登出密钥来源（ProviderConfig
// BackchannelLogoutKeySet、BackchannelLogoutJWKSURI 或 BackchannelLogoutKeyResolver，issuer
// 为本提供方时默认使用自身密钥），iat 用提供方时钟评估，nonce 必须缺失。audience 非空时，aud
// 声明必须包含它，出现的 azp 声明必须等于它，且多受众还要求提供 azp；空 audience 只要求 aud
// 非空，供尚不知道接收方标识的调用方使用。设置 ProviderConfig.LogoutReplay 后，已接受过的 jti
// 会被拒绝；存储会保留该标识至 iat 接受窗口结束。重放保护为选择性启用，因为重放登出令牌只会
// 重复幂等的会话撤销。
func (p *Provider) ValidateLogoutToken(ctx context.Context, raw, issuer, audience string) (*LogoutTokenClaims, error) {
	verified, err := jose.VerifyContext(ctx, raw, p.logoutTokenResolver(issuer), jose.VerifyOptions{
		Typ: "logout+jwt",
		Now: p.Now,
	})
	if err != nil {
		return nil, errs.Wrap(err, ErrInvalidToken)
	}
	if !verified.IsJSON() {
		return nil, errs.Detail(ErrInvalidToken, "logout token payload is not JSON | 登出令牌载荷不是 JSON")
	}
	var claims LogoutTokenClaims
	if err := json.Unmarshal(verified.Claims, &claims); err != nil {
		return nil, errs.Wrap(err, ErrInvalidToken)
	}
	if claims.Issuer != issuer {
		return nil, errs.Detail(ErrInvalidIssuer, "logout token issuer mismatch | 登出令牌签发方不匹配")
	}
	if len(claims.Audience) == 0 {
		return nil, errs.Detail(ErrInvalidAudience, "logout token audience is missing | 登出令牌缺少受众")
	}
	if audience != "" {
		if !claims.Audience.Contains(audience) {
			return nil, errs.Detail(ErrInvalidAudience, "logout token audience mismatch | 登出令牌受众不匹配")
		}
		// OIDC Back-Channel Logout 1.0 requires azp when aud has multiple values, and a present
		// azp must identify the receiving RP. | OIDC 后端登出 1.0 要求 aud 含多个值时提供 azp，
		// 且出现的 azp 必须标识接收 RP。
		if len(claims.Audience) > 1 && claims.AZP == "" {
			return nil, errs.Detail(ErrInvalidAudience, "logout token azp is required with multiple audiences | 多受众的登出令牌必须提供 azp")
		}
		if claims.AZP != "" && claims.AZP != audience {
			return nil, errs.Detail(ErrInvalidAudience, "logout token azp mismatch | 登出令牌 azp 不匹配")
		}
	}
	if claims.IssuedAt == 0 || p.Now().Sub(time.Unix(claims.IssuedAt, 0)).Abs() > 5*time.Minute {
		return nil, errs.Detail(ErrInvalidToken, "logout token iat is stale | 登出令牌 iat 过旧")
	}
	if claims.JTI == "" {
		return nil, errs.Detail(ErrInvalidToken, "logout token jti is missing | 登出令牌缺少 jti")
	}
	if claims.Nonce != "" {
		return nil, errs.Detail(ErrInvalidToken, "logout token must not contain nonce | 登出令牌不得包含 nonce")
	}
	event, ok := claims.Events[BackchannelLogoutEvent]
	if !ok {
		return nil, errs.Detail(ErrInvalidToken, "logout token event is missing | 登出令牌缺少事件")
	}
	if _, isObject := event.(map[string]any); !isObject {
		return nil, errs.Detail(ErrInvalidToken, "logout token event must be a JSON object | 登出令牌事件必须是 JSON 对象")
	}
	if claims.Subject == "" && claims.SID == "" {
		return nil, errs.Detail(ErrInvalidToken, "logout token needs sub or sid | 登出令牌需要 sub 或 sid")
	}
	if p.config.LogoutReplay != nil {
		// Record only after every other check succeeded so invalid tokens cannot poison the
		// store; keep the jti for the rest of the iat acceptance window. | 所有其他检查通过后才
		// 记录，避免非法令牌污染存储；jti 保留至 iat 接受窗口结束。
		expiresAt := time.Unix(claims.IssuedAt, 0).UTC().Add(5 * time.Minute)
		fresh, err := p.config.LogoutReplay.Accept(ctx, claims.JTI, expiresAt)
		if err != nil {
			return nil, errs.Wrap(err, ErrInvalidToken)
		}
		if !fresh {
			return nil, errs.Detail(ErrInvalidToken, "logout token replay detected | 检测到登出令牌重放")
		}
	}
	return &claims, nil
}

// logoutTokenResolver picks verification keys for a logout token expected from issuer. Tokens
// expected from the configured receiver issuer use its key source; tokens claiming this provider
// as issuer use the provider key set so an external receiver configuration does not break local
// validation. | logoutTokenResolver 为期望来自 issuer 的登出令牌选择校验密钥。期望来自配置的接收
// 方签发方的令牌使用其密钥来源；声明本提供方为签发方的令牌使用提供方密钥集，避免外部接收方配置
// 破坏本地校验。
func (p *Provider) logoutTokenResolver(issuer string) jose.KeyResolver {
	if p.backchannelResolver != nil && issuer == p.backchannelIssuer {
		return p.backchannelResolver
	}
	if issuer == p.config.Issuer {
		return p.keys.Resolver()
	}
	if p.backchannelResolver != nil {
		return p.backchannelResolver
	}
	return p.keys.Resolver()
}

// NotifyBackchannelLogout delivers a logout token to a client. | NotifyBackchannelLogout 把登出令牌投递给客户端。
func (p *Provider) NotifyBackchannelLogout(ctx context.Context, client *oauth2.Client, subject, sid string) error {
	if client == nil || client.BackchannelLogoutURI == "" {
		return nil
	}
	token, err := p.LogoutToken(client, subject, sid)
	if err != nil {
		return err
	}
	if p.fetcher == nil {
		return errs.Detail(ErrInvalidConfig, "back-channel logout delivery needs a configured Fetcher | 后端登出投递需要配置 Fetcher")
	}
	form := url.Values{"logout_token": {token}}
	response, err := p.fetcher.Fetch(ctx, &oauth2.FetchRequest{
		Method: "POST",
		URL:    client.BackchannelLogoutURI,
		Header: map[string][]string{
			"Content-Type": {"application/x-www-form-urlencoded"},
		},
		Body: []byte(form.Encode()),
	})
	if err != nil {
		return errs.Wrap(err, ErrLogoutFailed)
	}
	if response.Status < 200 || response.Status >= 300 {
		return errs.Detail(ErrLogoutFailed, "back-channel logout returned HTTP %[1]d | 后端登出返回 HTTP %[1]d", response.Status)
	}
	return nil
}

// EndSessionInput carries the parameters of an RP-initiated logout request. | EndSessionInput 携带
// RP 发起登出请求的参数。
type EndSessionInput struct {
	// IDTokenHint is the id_token_hint parameter. | IDTokenHint 是 id_token_hint 参数。
	IDTokenHint string
	// ClientID is the client_id parameter. | ClientID 是 client_id 参数。
	ClientID string
	// PostLogoutRedirectURI is the post_logout_redirect_uri parameter. | PostLogoutRedirectURI 是
	// post_logout_redirect_uri 参数。
	PostLogoutRedirectURI string
	// State is the state parameter. | State 是 state 参数。
	State string
}

// EndSessionResult is the transport-neutral result of the RP-initiated logout endpoint. |
// EndSessionResult 是 RP 发起登出端点的与传输无关结果。
type EndSessionResult struct {
	// RedirectURI is the validated post-logout redirect target, empty when the adapter should
	// render a logged-out page. | RedirectURI 是已校验的登出后重定向目标；为空时适配包应渲染已登出页面。
	RedirectURI string
}

// EndSession validates and applies RP-initiated logout. It revokes local sessions and delivers
// back-channel logout tokens per configuration. | EndSession 校验并应用 RP 发起登出。它按配置撤销
// 本地会话并投递后端登出令牌。
func (p *Provider) EndSession(ctx context.Context, input EndSessionInput) (*EndSessionResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	idTokenHint := input.IDTokenHint
	clientID := input.ClientID
	subject := ""
	sid := ""
	if idTokenHint != "" {
		// A logout hint is a bearer-style capability: reject an expired token so an old,
		// leaked ID token cannot repeatedly force logouts or trigger back-channel delivery. |
		// 登出 hint 是一种承载式凭据：拒绝过期令牌，避免旧的泄露 ID 令牌反复强制登出或触发
		// 后端登出投递。
		verified, verifyErr := jose.VerifyContext(ctx, idTokenHint, p.keys.Resolver(), jose.VerifyOptions{
			ValidateClaims: true,
			Issuer:         p.config.Issuer,
			RequireExp:     true,
			Leeway:         time.Minute,
			Now:            p.now,
		})
		if verifyErr != nil || !verified.IsJSON() {
			return nil, errs.Detail(ErrInvalidRequest, "id_token_hint is invalid | id_token_hint 无效")
		}
		var claims Claims
		if err := json.Unmarshal(verified.Claims, &claims); err != nil {
			return nil, errs.Detail(ErrInvalidRequest, "id_token_hint is invalid | id_token_hint 无效")
		}
		if claims.Issuer != p.config.Issuer {
			return nil, errs.Detail(ErrInvalidRequest, "id_token_hint issuer mismatch | id_token_hint 签发方不匹配")
		}
		if clientID == "" {
			if len(claims.Audience) != 1 {
				return nil, errs.Detail(ErrInvalidRequest, "client_id is required with a multi-audience id_token_hint | 多受众 id_token_hint 必须提供 client_id")
			}
			clientID = claims.Audience[0]
		} else if !claims.Audience.Contains(clientID) {
			return nil, errs.Detail(ErrInvalidRequest, "id_token_hint audience mismatch | id_token_hint 受众不匹配")
		}
		subject = claims.Subject
		sid = claims.SID
	}
	if clientID == "" {
		return nil, errs.Detail(ErrInvalidRequest, "client_id or id_token_hint is required | 需要 client_id 或 id_token_hint")
	}
	client, err := p.oauth.Config().Clients.GetClient(ctx, clientID)
	if err != nil {
		return nil, errs.Detail(ErrInvalidRequest, "unknown client | 未知客户端")
	}
	redirectURI := input.PostLogoutRedirectURI
	if redirectURI != "" && !client.AllowsPostLogoutRedirect(redirectURI) {
		return nil, errs.Detail(ErrInvalidRequest, "post_logout_redirect_uri is not registered | post_logout_redirect_uri 未注册")
	}
	if p.config.Sessions != nil {
		if sid != "" {
			_ = p.config.Sessions.Revoke(ctx, sid, "rp_initiated_logout")
		} else if subject != "" {
			_, _ = p.config.Sessions.RevokeUser(ctx, subject, "rp_initiated_logout")
		}
	}
	if p.config.BackchannelLogout && (subject != "" || sid != "") {
		_ = p.NotifyBackchannelLogout(ctx, client, subject, sid)
	}
	if redirectURI == "" {
		return &EndSessionResult{}, nil
	}
	location, err := url.Parse(redirectURI)
	if err != nil {
		return nil, errs.Detail(ErrInvalidRequest, "invalid post_logout_redirect_uri | 登出重定向 URI 无效")
	}
	if input.State != "" {
		query := location.Query()
		query.Set("state", input.State)
		location.RawQuery = query.Encode()
	}
	return &EndSessionResult{RedirectURI: location.String()}, nil
}

// BackchannelLogout processes a received back-channel logout token. The receiver acts as an RP and
// validates that the token iss equals ProviderConfig.BackchannelLogoutIssuer (defaulting to this
// provider's issuer) and that aud contains ProviderConfig.BackchannelLogoutClientID; tokens issued
// by another issuer or for another RP are rejected. Without a configured client ID the endpoint
// fails closed. | BackchannelLogout 处理收到的后端登出令牌。接收端以 RP 身份校验令牌 iss 等于
// ProviderConfig.BackchannelLogoutIssuer（默认使用本提供方签发方），且 aud 包含
// ProviderConfig.BackchannelLogoutClientID；由其他签发方签发或面向其他 RP 的令牌会被拒绝。未配置
// client ID 时端点按失败关闭处理。
func (p *Provider) BackchannelLogout(ctx context.Context, logoutToken string) error {
	clientID := strings.TrimSpace(p.config.BackchannelLogoutClientID)
	if clientID == "" {
		return errs.Detail(ErrInvalidConfig, "back-channel logout receiver has no client_id | 后端登出接收端未配置 client_id")
	}
	if logoutToken == "" {
		return errs.Detail(ErrInvalidRequest, "logout_token is required | 必须提供 logout_token")
	}
	issuer := p.backchannelIssuer
	if issuer == "" {
		issuer = p.config.Issuer
	}
	claims, err := p.ValidateLogoutToken(ctx, logoutToken, issuer, clientID)
	if err != nil {
		return errs.Wrap(err, ErrInvalidRequest)
	}
	if p.config.Sessions != nil {
		if claims.SID != "" {
			_ = p.config.Sessions.Revoke(ctx, claims.SID, "backchannel_logout")
		} else if claims.Subject != "" {
			_, _ = p.config.Sessions.RevokeUser(ctx, claims.Subject, "backchannel_logout")
		}
	}
	return nil
}

// ValidateFrontchannelLogout checks an OIDC Front-Channel Logout 1.0 query. It requires an iss
// that identifies this provider and at least one of sid or sub. When the request carries a
// client_id or aud parameter, it must identify ProviderConfig.FrontchannelLogoutClientID; without
// a configured client ID the check fails closed. | ValidateFrontchannelLogout 校验 OIDC 前端登出
// 1.0 查询。它要求 iss 标识本提供方，且 sid 或 sub 至少出现一个。请求携带 client_id 或 aud 参数
// 时，其必须标识 ProviderConfig.FrontchannelLogoutClientID；未配置 client ID 时按失败关闭处理。
func (p *Provider) ValidateFrontchannelLogout(query url.Values) (FrontchannelLogoutRequest, error) {
	clientID := strings.TrimSpace(p.config.FrontchannelLogoutClientID)
	if clientID == "" {
		return FrontchannelLogoutRequest{}, errs.Detail(ErrInvalidConfig, "front-channel logout receiver has no client_id | 前端登出接收端未配置 client_id")
	}
	issuer := query.Get("iss")
	sid := query.Get("sid")
	sub := query.Get("sub")
	if issuer == "" {
		return FrontchannelLogoutRequest{}, errs.Detail(ErrInvalidRequest, "iss is required | 必须提供 iss")
	}
	if issuer != p.config.Issuer {
		return FrontchannelLogoutRequest{}, errs.Detail(ErrInvalidRequest, "iss is not this provider | iss 不是本提供方")
	}
	if requested := strings.TrimSpace(query.Get("client_id")); requested != "" && requested != clientID {
		return FrontchannelLogoutRequest{}, errs.Detail(ErrInvalidRequest, "client_id is not this receiver | client_id 不是本接收端")
	}
	if audience := query.Get("aud"); audience != "" && !frontchannelAudienceMatches(audience, clientID) {
		return FrontchannelLogoutRequest{}, errs.Detail(ErrInvalidRequest, "aud does not contain this receiver | aud 不包含本接收端")
	}
	if sid == "" && sub == "" {
		return FrontchannelLogoutRequest{}, errs.Detail(ErrInvalidRequest, "sid or sub is required | 必须提供 sid 或 sub")
	}
	return FrontchannelLogoutRequest{Issuer: issuer, ClientID: clientID, SID: sid, Subject: sub}, nil
}

// ApplyFrontchannelLogout invokes the configured front-channel logout handler. |
// ApplyFrontchannelLogout 调用已配置的前端登出处理器。
func (p *Provider) ApplyFrontchannelLogout(ctx context.Context, request FrontchannelLogoutRequest) error {
	handler := p.config.FrontchannelLogoutHandler
	if handler == nil {
		return nil
	}
	if err := handler.FrontchannelLogout(ctx, request); err != nil {
		if p.config.Logger != nil {
			p.config.Logger.Warn("oidc: front-channel logout handler failed | oidc：前端登出处理器失败", log.Err(err))
		}
		return errs.Wrap(err, ErrLogoutFailed)
	}
	return nil
}

// frontchannelAudienceMatches reports whether a space- or comma-separated aud parameter contains
// clientID. | frontchannelAudienceMatches 报告以空格或逗号分隔的 aud 参数是否包含 clientID。
func frontchannelAudienceMatches(raw, clientID string) bool {
	for _, value := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t'
	}) {
		if value == clientID {
			return true
		}
	}
	return false
}

// EndSessionURL builds an RP-initiated logout URL. | EndSessionURL 构建 RP 发起登出 URL。
func (p *Provider) EndSessionURL(clientID, postLogoutRedirectURI, state, idTokenHint string) string {
	endpoint := p.Endpoint(p.config.EndSessionPath)
	query := url.Values{}
	if clientID != "" {
		query.Set("client_id", clientID)
	}
	if postLogoutRedirectURI != "" {
		query.Set("post_logout_redirect_uri", postLogoutRedirectURI)
	}
	if state != "" {
		query.Set("state", state)
	}
	if idTokenHint != "" {
		query.Set("id_token_hint", idTokenHint)
	}
	if len(query) == 0 {
		return endpoint
	}
	return endpoint + "?" + query.Encode()
}

// EqualAudience reports whether audience equals value. | EqualAudience 报告 audience 是否等于 value。
func EqualAudience(audience Audience, value string) bool {
	if len(audience) != 1 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(audience[0]), []byte(value)) == 1
}
