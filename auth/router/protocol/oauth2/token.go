package oauth2

import (
	"context"
	"net/url"
	"time"

	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/json"
)

// Token is a token-endpoint response. | Token 是令牌端点响应。
type Token struct {
	// AccessToken is the issued access token. | AccessToken 是签发的访问令牌。
	AccessToken string `json:"access_token"`
	// TokenType is Bearer or DPoP. | TokenType 取值为 Bearer 或 DPoP。
	TokenType string `json:"token_type"`
	// RefreshToken is the optional refresh token. | RefreshToken 是可选刷新令牌。
	RefreshToken string `json:"refresh_token,omitempty"`
	// ExpiresIn is the lifetime in seconds. | ExpiresIn 是寿命（秒）。
	ExpiresIn int64 `json:"expires_in,omitempty"`
	// Scope is the granted scope. | Scope 是已授予作用域。
	Scope string `json:"scope,omitempty"`
	// IDToken is the OpenID Connect ID token. | IDToken 是 OpenID Connect ID 令牌。
	IDToken string `json:"id_token,omitempty"`
	// IssuedTokenType is the RFC 8693 issued type. | IssuedTokenType 是 RFC 8693 签发类型。
	IssuedTokenType string `json:"issued_token_type,omitempty"`
	// Raw holds the whole response. | Raw 保存完整响应。
	Raw map[string]any `json:"-"`
	// Expiry is the computed absolute expiry. | Expiry 是计算出的绝对过期时间。
	Expiry time.Time `json:"-"`
}

// Valid reports whether the token has not expired. | Valid 报告令牌是否未过期。
func (t *Token) Valid() bool {
	if t == nil {
		return false
	}
	return t.Expiry.IsZero() || time.Now().Before(t.Expiry)
}

// SetExpiry computes Expiry from ExpiresIn at now. | SetExpiry 在 now 时刻由 ExpiresIn 计算 Expiry。
func (t *Token) SetExpiry(now time.Time) {
	if t != nil && t.ExpiresIn > 0 {
		t.Expiry = now.Add(time.Duration(t.ExpiresIn) * time.Second)
	}
}

// ExchangeOption customizes a token exchange. | ExchangeOption 定制令牌交换。
type ExchangeOption func(*exchangeOptions)

// exchangeOptions collects token request options. | exchangeOptions 汇总令牌请求选项。
type exchangeOptions struct {
	verifier    string
	redirectURL string
	scopes      []string
	params      url.Values
}

// WithExchangeVerifier sets the PKCE verifier for the code exchange. | WithExchangeVerifier 设置授权码交换的 PKCE 校验器。
func WithExchangeVerifier(verifier string) ExchangeOption {
	return func(o *exchangeOptions) { o.verifier = verifier }
}

// WithExchangeRedirectURL overrides the redirect URI for the exchange. | WithExchangeRedirectURL 覆盖交换使用的重定向 URI。
func WithExchangeRedirectURL(redirectURL string) ExchangeOption {
	return func(o *exchangeOptions) { o.redirectURL = redirectURL }
}

// WithExchangeScope narrows the requested scopes. | WithExchangeScope 收窄请求的作用域。
func WithExchangeScope(scopes ...string) ExchangeOption {
	return func(o *exchangeOptions) { o.scopes = scopes }
}

// WithExchangeParam sets an arbitrary token request parameter. | WithExchangeParam 设置任意令牌请求参数。
func WithExchangeParam(key, value string) ExchangeOption {
	return func(o *exchangeOptions) { o.params.Set(key, value) }
}

// Exchange redeems an authorization code. | Exchange 兑换授权码。
func (c *OAuthClient) Exchange(ctx context.Context, code string, opts ...ExchangeOption) (*Token, error) {
	if c.config.Endpoint.TokenURL == "" {
		return nil, errs.Detail(coreoauth2.ErrInvalidConfig, "token endpoint is empty | 令牌端点为为空")
	}
	options := exchangeOptions{params: make(url.Values)}
	for _, opt := range opts {
		opt(&options)
	}
	form := url.Values{
		"grant_type": {coreoauth2.GrantAuthorizationCode},
		"code":       {code},
	}
	if len(options.scopes) > 0 {
		form.Set("scope", coreoauth2.ScopeString(options.scopes))
	}
	redirectURL := c.config.RedirectURL
	if options.redirectURL != "" {
		redirectURL = options.redirectURL
	}
	if redirectURL != "" {
		form.Set("redirect_uri", redirectURL)
	}
	if options.verifier != "" {
		form.Set("code_verifier", options.verifier)
	}
	for key, values := range options.params {
		for _, value := range values {
			form.Add(key, value)
		}
	}
	return c.tokenRequest(ctx, form)
}

// Refresh redeems a refresh token. | Refresh 兑换刷新令牌。
func (c *OAuthClient) Refresh(ctx context.Context, refreshToken string, scopes ...string) (*Token, error) {
	form := url.Values{
		"grant_type":    {coreoauth2.GrantRefreshToken},
		"refresh_token": {refreshToken},
	}
	if len(scopes) > 0 {
		form.Set("scope", coreoauth2.ScopeString(scopes))
	}
	return c.tokenRequest(ctx, form)
}

// ClientCredentials obtains a client-credentials token. | ClientCredentials 获取客户端凭据令牌。
func (c *OAuthClient) ClientCredentials(ctx context.Context, scopes ...string) (*Token, error) {
	form := url.Values{"grant_type": {coreoauth2.GrantClientCredentials}}
	if len(scopes) > 0 {
		form.Set("scope", coreoauth2.ScopeString(scopes))
	}
	return c.tokenRequest(ctx, form)
}

// Password performs the deprecated resource-owner-password grant. | Password 执行已弃用的资源所有者口令授权。
func (c *OAuthClient) Password(ctx context.Context, username, password string, scopes ...string) (*Token, error) {
	form := url.Values{
		"grant_type": {coreoauth2.GrantPassword},
		"username":   {username},
		"password":   {password},
	}
	if len(scopes) > 0 {
		form.Set("scope", coreoauth2.ScopeString(scopes))
	}
	return c.tokenRequest(ctx, form)
}

// JWTBearer performs the RFC 7523 JWT-bearer grant. | JWTBearer 执行 RFC 7523 JWT 承载授权。
func (c *OAuthClient) JWTBearer(ctx context.Context, assertion string, scopes ...string) (*Token, error) {
	form := url.Values{
		"grant_type": {coreoauth2.GrantJWTBearer},
		"assertion":  {assertion},
	}
	if len(scopes) > 0 {
		form.Set("scope", coreoauth2.ScopeString(scopes))
	}
	return c.tokenRequest(ctx, form)
}

// TokenExchangeOption customizes RFC 8693 token exchange. | TokenExchangeOption 定制 RFC 8693 令牌交换。
type TokenExchangeOption func(url.Values)

// WithTokenExchangeActor sets the actor token. | WithTokenExchangeActor 设置行为者令牌。
func WithTokenExchangeActor(token, tokenType string) TokenExchangeOption {
	return func(form url.Values) {
		form.Set("actor_token", token)
		form.Set("actor_token_type", tokenType)
	}
}

// WithTokenExchangeAudience sets the target audience. | WithTokenExchangeAudience 设置目标受众。
func WithTokenExchangeAudience(audience string) TokenExchangeOption {
	return func(form url.Values) { form.Set("audience", audience) }
}

// WithTokenExchangeScope sets the requested scopes. | WithTokenExchangeScope 设置请求作用域。
func WithTokenExchangeScope(scopes ...string) TokenExchangeOption {
	return func(form url.Values) { form.Set("scope", coreoauth2.ScopeString(scopes)) }
}

// WithTokenExchangeRequestedType sets the requested token type. | WithTokenExchangeRequestedType 设置请求令牌类型。
func WithTokenExchangeRequestedType(tokenType string) TokenExchangeOption {
	return func(form url.Values) { form.Set("requested_token_type", tokenType) }
}

// TokenExchange performs RFC 8693 token exchange. | TokenExchange 执行 RFC 8693 令牌交换。
func (c *OAuthClient) TokenExchange(ctx context.Context, subjectToken, subjectTokenType string, opts ...TokenExchangeOption) (*Token, error) {
	form := url.Values{
		"grant_type":         {coreoauth2.GrantTokenExchange},
		"subject_token":      {subjectToken},
		"subject_token_type": {subjectTokenType},
	}
	for _, opt := range opts {
		opt(form)
	}
	return c.tokenRequest(ctx, form)
}

// tokenRequest posts a token form and parses the response. | tokenRequest 提交令牌表单并解析响应。
func (c *OAuthClient) tokenRequest(ctx context.Context, form url.Values) (*Token, error) {
	if c.config.Endpoint.TokenURL == "" {
		return nil, errs.Detail(coreoauth2.ErrInvalidConfig, "token endpoint is empty | 令牌端点为为空")
	}
	status, body, err := c.postForm(ctx, c.config.Endpoint.TokenURL, form, true)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		return nil, parseOAuthError(status, body)
	}
	var token Token
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, errs.Wrap(err, coreoauth2.ErrServerError)
	}
	_ = json.Unmarshal(body, &token.Raw)
	token.SetExpiry(time.Now())
	return &token, nil
}
