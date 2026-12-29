package oauth2

import (
	"context"
	"net/url"

	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/json"
)

// Revoke revokes a token per RFC 7009. | Revoke 按 RFC 7009 撤销令牌。
func (c *OAuthClient) Revoke(ctx context.Context, token, tokenTypeHint string) error {
	if c.config.Endpoint.RevocationURL == "" {
		return errs.Detail(coreoauth2.ErrInvalidConfig, "revocation endpoint is empty | 撤销端点为为空")
	}
	form := url.Values{"token": {token}}
	if tokenTypeHint != "" {
		form.Set("token_type_hint", tokenTypeHint)
	}
	status, body, err := c.postForm(ctx, c.config.Endpoint.RevocationURL, form, true)
	if err != nil {
		return err
	}
	if status >= 400 {
		return parseOAuthError(status, body)
	}
	return nil
}

// Introspection is the RFC 7662 response. | Introspection 是 RFC 7662 响应。
type Introspection struct {
	// Active reports whether the token is currently valid. | Active 报告令牌当前是否有效。
	Active bool `json:"active"`
	// Scope is the space-delimited scope. | Scope 是空格分隔作用域。
	Scope string `json:"scope,omitempty"`
	// ClientID is the client the token was issued to. | ClientID 是令牌的签发对象。
	ClientID string `json:"client_id,omitempty"`
	// Username is the resource-owner login if available. | Username 是可用时的资源所有者登录名。
	Username string `json:"username,omitempty"`
	// TokenType is the token type. | TokenType 是令牌类型。
	TokenType string `json:"token_type,omitempty"`
	// Sub is the subject claim. | Sub 是主体声明。
	Sub string `json:"sub,omitempty"`
	// Aud is the audience claim. | Aud 是受众声明。
	Aud any `json:"aud,omitempty"`
	// Iss is the issuer claim. | Iss 是签发方声明。
	Iss string `json:"iss,omitempty"`
	// JTI is the token identifier claim. | JTI 是令牌标识声明。
	JTI string `json:"jti,omitempty"`
	// Exp is the expiry NumericDate. | Exp 是过期 NumericDate。
	Exp int64 `json:"exp,omitempty"`
	// Iat is the issue NumericDate. | Iat 是签发 NumericDate。
	Iat int64 `json:"iat,omitempty"`
	// Nbf is the not-before NumericDate. | Nbf 是生效前 NumericDate。
	Nbf int64 `json:"nbf,omitempty"`
	// CNF is the confirmation claim. | CNF 是确认声明。
	CNF map[string]any `json:"cnf,omitempty"`
	// Raw holds the whole response. | Raw 保存完整响应。
	Raw map[string]any `json:"-"`
}

// Introspect calls the RFC 7662 endpoint. | Introspect 调用 RFC 7662 端点。
func (c *OAuthClient) Introspect(ctx context.Context, token, tokenTypeHint string) (*Introspection, error) {
	if c.config.Endpoint.IntrospectionURL == "" {
		return nil, errs.Detail(coreoauth2.ErrInvalidConfig, "introspection endpoint is empty | 自省端点为为空")
	}
	form := url.Values{"token": {token}}
	if tokenTypeHint != "" {
		form.Set("token_type_hint", tokenTypeHint)
	}
	status, body, err := c.postForm(ctx, c.config.Endpoint.IntrospectionURL, form, true)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		return nil, parseOAuthError(status, body)
	}
	var out Introspection
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errs.Wrap(err, coreoauth2.ErrServerError)
	}
	_ = json.Unmarshal(body, &out.Raw)
	return &out, nil
}

// DeviceAuthResponse is the RFC 8628 device authorization response. | DeviceAuthResponse 是 RFC 8628 设备授权响应。
type DeviceAuthResponse struct {
	// DeviceCode is the long device code. | DeviceCode 是长设备码。
	DeviceCode string `json:"device_code"`
	// UserCode is the short human code. | UserCode 是短人工码。
	UserCode string `json:"user_code"`
	// VerificationURI is the user-facing verification page. | VerificationURI 是用户验证页。
	VerificationURI string `json:"verification_uri"`
	// VerificationURIComplete includes the user code. | VerificationURIComplete 包含用户码。
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	// ExpiresIn is the device-code lifetime in seconds. | ExpiresIn 是设备码寿命（秒）。
	ExpiresIn int64 `json:"expires_in"`
	// Interval is the minimum polling interval in seconds. | Interval 是最小轮询间隔（秒）。
	Interval int64 `json:"interval,omitempty"`
}

// DeviceAuthorization starts an RFC 8628 flow. | DeviceAuthorization 启动 RFC 8628 流程。
func (c *OAuthClient) DeviceAuthorization(ctx context.Context, scopes ...string) (*DeviceAuthResponse, error) {
	if c.config.Endpoint.DeviceAuthURL == "" {
		return nil, errs.Detail(coreoauth2.ErrInvalidConfig, "device authorization endpoint is empty | 设备授权端点为为空")
	}
	form := url.Values{"client_id": {c.config.ClientID}}
	if len(scopes) > 0 {
		form.Set("scope", coreoauth2.ScopeString(scopes))
	} else if len(c.config.Scopes) > 0 {
		form.Set("scope", coreoauth2.ScopeString(c.config.Scopes))
	}
	status, body, err := c.postForm(ctx, c.config.Endpoint.DeviceAuthURL, form, true)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		return nil, parseOAuthError(status, body)
	}
	var out DeviceAuthResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errs.Wrap(err, coreoauth2.ErrServerError)
	}
	return &out, nil
}

// DeviceToken polls the token endpoint for a device grant. | DeviceToken 轮询设备许可的令牌端点。
func (c *OAuthClient) DeviceToken(ctx context.Context, deviceCode string) (*Token, error) {
	form := url.Values{
		"grant_type":  {coreoauth2.GrantDeviceCode},
		"device_code": {deviceCode},
	}
	return c.tokenRequest(ctx, form)
}

// PARResponse is the RFC 9126 response. | PARResponse 是 RFC 9126 响应。
type PARResponse struct {
	// RequestURI is the urn:ietf:params:oauth:request_uri value. | RequestURI 是 urn:ietf:params:oauth:request_uri 取值。
	RequestURI string `json:"request_uri"`
	// ExpiresIn is the request-URI lifetime in seconds. | ExpiresIn 是请求 URI 寿命（秒）。
	ExpiresIn int64 `json:"expires_in"`
}

// PAR pushes an authorization request. | PAR 推送授权请求。
func (c *OAuthClient) PAR(ctx context.Context, params url.Values) (*PARResponse, error) {
	if c.config.Endpoint.PARURL == "" {
		return nil, errs.Detail(coreoauth2.ErrInvalidConfig, "PAR endpoint is empty | PAR 端点为为空")
	}
	form := cloneValues(params)
	form.Set("client_id", c.config.ClientID)
	if form.Get("response_type") == "" {
		form.Set("response_type", coreoauth2.ResponseCode)
	}
	if form.Get("redirect_uri") == "" && c.config.RedirectURL != "" {
		form.Set("redirect_uri", c.config.RedirectURL)
	}
	if form.Get("scope") == "" && len(c.config.Scopes) > 0 {
		form.Set("scope", coreoauth2.ScopeString(c.config.Scopes))
	}
	status, body, err := c.postForm(ctx, c.config.Endpoint.PARURL, form, true)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		return nil, parseOAuthError(status, body)
	}
	var out PARResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errs.Wrap(err, coreoauth2.ErrServerError)
	}
	return &out, nil
}
