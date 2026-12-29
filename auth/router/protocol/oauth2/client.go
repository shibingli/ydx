// This file implements the OAuth 2.1 HTTP client that performs the authorization code, refresh,
// client credentials, password, JWT bearer, token exchange, device, PAR and introspection flows.
// It lives in the adapter so the protocol core remains free of net/http. | 本文件实现执行授权码、
// 刷新、客户端凭据、口令、JWT 承载、令牌交换、设备、PAR 与自省流程的 OAuth 2.1 HTTP 客户端。它位于
// 适配包，使协议核心不依赖 net/http。
package oauth2

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/errs"
)

// Client auth styles for the client implementation. | 客户端实现的认证风格。
const (
	// AuthStyleAuto uses Basic for confidential clients and form-body for public clients. | AuthStyleAuto 对机密客户端使用 Basic，对公共客户端使用表单体。
	AuthStyleAuto = "auto"
	// AuthStyleBasic always uses HTTP Basic client authentication. | AuthStyleBasic 总是使用 HTTP Basic 客户端认证。
	AuthStyleBasic = "basic"
	// AuthStylePost always uses form-body client authentication. | AuthStylePost 总是使用表单体客户端认证。
	AuthStylePost = "post"
)

// Endpoint groups the OAuth endpoints a client talks to. | Endpoint 汇总客户端访问的 OAuth 端点。
type Endpoint struct {
	// AuthURL is the authorization endpoint. | AuthURL 是授权端点。
	AuthURL string
	// TokenURL is the token endpoint. | TokenURL 是令牌端点。
	TokenURL string
	// DeviceAuthURL is the RFC 8628 device authorization endpoint. | DeviceAuthURL 是 RFC 8628 设备授权端点。
	DeviceAuthURL string
	// IntrospectionURL is the RFC 7662 introspection endpoint. | IntrospectionURL 是 RFC 7662 自省端点。
	IntrospectionURL string
	// RevocationURL is the RFC 7009 revocation endpoint. | RevocationURL 是 RFC 7009 撤销端点。
	RevocationURL string
	// PARURL is the RFC 9126 pushed authorization request endpoint. | PARURL 是 RFC 9126 推送授权请求端点。
	PARURL string
	// JWKSURL is the server key set. | JWKSURL 是服务器密钥集。
	JWKSURL string
}

// ClientConfig configures a Client. | ClientConfig 配置 Client。
type ClientConfig struct {
	// ClientID is the registered client identifier. | ClientID 是已注册客户端标识。
	ClientID string
	// ClientSecret is the registered secret; empty for public clients. | ClientSecret 是已注册密钥；公共客户端为空。
	ClientSecret string
	// RedirectURL is the client redirect URI. | RedirectURL 是客户端重定向 URI。
	RedirectURL string
	// Scopes is the default scope set. | Scopes 是默认作用域集。
	Scopes []string
	// Endpoint groups the server endpoints. | Endpoint 汇总服务器端点。
	Endpoint Endpoint
	// HTTPClient performs requests; nil means a bounded default client. | HTTPClient 执行请求；空值表示
	// 带超时的默认客户端。
	HTTPClient *http.Client
	// AuthStyle selects client authentication. | AuthStyle 选择客户端认证方式。
	AuthStyle string
	// UsePKCE enables PKCE for authorization-code flows. | UsePKCE 为授权码流程启用 PKCE。
	UsePKCE bool
	// DPoPKey is a signer for RFC 9449 proofs; nil disables DPoP. | DPoPKey 是 RFC 9449 证明签名器；空值禁用 DPoP。
	DPoPKey DPoPSigner
	// ExtraParams are appended to authorization requests. | ExtraParams 追加到授权请求。
	ExtraParams url.Values
}

// OAuthClient is an OAuth 2.1 client. | OAuthClient 是 OAuth 2.1 客户端。
type OAuthClient struct {
	config ClientConfig
	http   *http.Client
	// dpopMu guards dpopNonce. | dpopMu 保护 dpopNonce。
	dpopMu sync.Mutex
	// dpopNonce is the most recent DPoP-Nonce supplied by the server. | dpopNonce 是服务器最近提供的
	// DPoP-Nonce。
	dpopNonce string
}

// NewClient returns a Client. | NewClient 返回 Client。
func NewClient(config ClientConfig) (*OAuthClient, error) {
	if config.ClientID == "" {
		return nil, errs.Detail(coreoauth2.ErrInvalidClient, "client id is empty | 客户端标识为空")
	}
	if config.Endpoint.AuthURL == "" && config.Endpoint.TokenURL == "" {
		return nil, errs.Detail(coreoauth2.ErrInvalidConfig, "no endpoint configured | 未配置端点")
	}
	if config.AuthStyle == "" {
		config.AuthStyle = AuthStyleAuto
	}
	switch config.AuthStyle {
	case AuthStyleAuto, AuthStyleBasic, AuthStylePost:
	default:
		return nil, errs.Detail(coreoauth2.ErrInvalidConfig, "unknown auth style %[1]q | 未知认证风格 %[1]q", config.AuthStyle)
	}
	httpClient := config.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &OAuthClient{config: config, http: httpClient}, nil
}

// Config returns a copy of the client configuration. | Config 返回客户端配置副本。
func (c *OAuthClient) Config() ClientConfig { return c.config }

// DPoPNonce returns the most recent DPoP-Nonce value received from the server. | DPoPNonce 返回最近
// 从服务器收到的 DPoP-Nonce 值。
func (c *OAuthClient) DPoPNonce() string {
	if c == nil {
		return ""
	}
	c.dpopMu.Lock()
	defer c.dpopMu.Unlock()
	return c.dpopNonce
}

// rememberDPoPNonce stores a server-supplied nonce. | rememberDPoPNonce 保存服务器提供的 nonce。
func (c *OAuthClient) rememberDPoPNonce(nonce string) {
	if c == nil || nonce == "" {
		return
	}
	c.dpopMu.Lock()
	c.dpopNonce = nonce
	c.dpopMu.Unlock()
}

// AuthCodeOption customizes an authorization URL. | AuthCodeOption 定制授权 URL。
type AuthCodeOption func(*authCodeOptions)

// authCodeOptions collects authorization URL options. | authCodeOptions 汇总授权 URL 选项。
type authCodeOptions struct {
	// verifier is the PKCE verifier generated or supplied by the caller. | verifier 是调用方生成或提供的 PKCE 校验器。
	verifier string
	// nonce is the OpenID Connect nonce. | nonce 是 OpenID Connect nonce。
	nonce string
	// params holds additional query parameters. | params 保存附加查询参数。
	params url.Values
	// pkce forces PKCE on or off; nil uses the client default. | pkce 强制开启或关闭 PKCE；nil 使用客户端默认。
	pkce *bool
}

// WithCodeVerifier sets a caller-supplied PKCE verifier. | WithCodeVerifier 设置调用方提供的 PKCE 校验器。
func WithCodeVerifier(verifier string) AuthCodeOption {
	return func(o *authCodeOptions) { o.verifier = verifier }
}

// WithNonce sets the OpenID Connect nonce. | WithNonce 设置 OpenID Connect nonce。
func WithNonce(nonce string) AuthCodeOption {
	return func(o *authCodeOptions) { o.nonce = nonce }
}

// WithPrompt sets the OpenID Connect prompt parameter. | WithPrompt 设置 OpenID Connect prompt 参数。
func WithPrompt(prompt ...string) AuthCodeOption {
	return func(o *authCodeOptions) { o.params.Set("prompt", strings.Join(prompt, " ")) }
}

// WithLoginHint sets the OpenID Connect login_hint parameter. | WithLoginHint 设置 OpenID Connect login_hint 参数。
func WithLoginHint(hint string) AuthCodeOption {
	return func(o *authCodeOptions) { o.params.Set("login_hint", hint) }
}

// WithMaxAge sets the OpenID Connect max_age parameter. | WithMaxAge 设置 OpenID Connect max_age 参数。
func WithMaxAge(seconds int) AuthCodeOption {
	return func(o *authCodeOptions) { o.params.Set("max_age", itoa(seconds)) }
}

// WithACRValues sets the OpenID Connect acr_values parameter. | WithACRValues 设置 OpenID Connect acr_values 参数。
func WithACRValues(values ...string) AuthCodeOption {
	return func(o *authCodeOptions) { o.params.Set("acr_values", strings.Join(values, " ")) }
}

// WithUILocales sets the OpenID Connect ui_locales parameter. | WithUILocales 设置 OpenID Connect ui_locales 参数。
func WithUILocales(locales ...string) AuthCodeOption {
	return func(o *authCodeOptions) { o.params.Set("ui_locales", strings.Join(locales, " ")) }
}

// WithResource appends RFC 8707 resource indicators. | WithResource 追加 RFC 8707 资源指示器。
func WithResource(resources ...string) AuthCodeOption {
	return func(o *authCodeOptions) {
		for _, resource := range resources {
			o.params.Add("resource", resource)
		}
	}
}

// WithResponseMode sets the response mode. | WithResponseMode 设置响应模式。
func WithResponseMode(mode string) AuthCodeOption {
	return func(o *authCodeOptions) { o.params.Set("response_mode", mode) }
}

// WithAuthParam sets an arbitrary authorization parameter. | WithAuthParam 设置任意授权参数。
func WithAuthParam(key, value string) AuthCodeOption {
	return func(o *authCodeOptions) { o.params.Set(key, value) }
}

// WithPKCE forces PKCE on or off for this request. | WithPKCE 为本次请求强制开启或关闭 PKCE。
func WithPKCE(enabled bool) AuthCodeOption {
	return func(o *authCodeOptions) { o.pkce = &enabled }
}

// AuthCodeURL builds an authorization URL. | AuthCodeURL 构建授权 URL。
//
// When PKCE is enabled a verifier is generated internally and cannot be recovered by the caller;
// use AuthCodeURLWithPKCE when the verifier must be supplied to Exchange. | 启用 PKCE 时内部会生成
// 校验器，调用方无法取回；需要把校验器传给 Exchange 时请使用 AuthCodeURLWithPKCE。
func (c *OAuthClient) AuthCodeURL(state string, opts ...AuthCodeOption) (string, error) {
	raw, _, err := c.AuthCodeURLWithPKCE(state, opts...)
	return raw, err
}

// AuthCodeURLWithPKCE builds an authorization URL and returns the PKCE verifier used, if any. | AuthCodeURLWithPKCE
// 构建授权 URL，并返回使用的 PKCE 校验器（如有）。
func (c *OAuthClient) AuthCodeURLWithPKCE(state string, opts ...AuthCodeOption) (string, string, error) {
	if c.config.Endpoint.AuthURL == "" {
		return "", "", errs.Detail(coreoauth2.ErrInvalidConfig, "authorization endpoint is empty | 授权端点为为空")
	}
	options := authCodeOptions{params: make(url.Values)}
	for key, values := range c.config.ExtraParams {
		for _, value := range values {
			options.params.Add(key, value)
		}
	}
	for _, opt := range opts {
		opt(&options)
	}
	endpoint, err := url.Parse(c.config.Endpoint.AuthURL)
	if err != nil {
		return "", "", errs.Wrap(err, coreoauth2.ErrInvalidConfig)
	}
	query := endpoint.Query()
	query.Set("response_type", coreoauth2.ResponseCode)
	query.Set("client_id", c.config.ClientID)
	if c.config.RedirectURL != "" {
		query.Set("redirect_uri", c.config.RedirectURL)
	}
	if len(c.config.Scopes) > 0 {
		query.Set("scope", coreoauth2.ScopeString(c.config.Scopes))
	}
	if state != "" {
		query.Set("state", state)
	}
	if options.nonce != "" {
		query.Set("nonce", options.nonce)
	}
	usePKCE := c.config.UsePKCE
	if options.pkce != nil {
		usePKCE = *options.pkce
	}
	verifier := options.verifier
	if usePKCE {
		if verifier == "" {
			generated, err := coreoauth2.GenerateCodeVerifier()
			if err != nil {
				return "", "", err
			}
			verifier = generated
		}
		query.Set("code_challenge", coreoauth2.CodeChallengeS256(verifier))
		query.Set("code_challenge_method", coreoauth2.PKCES256)
	}
	for key, values := range options.params {
		if len(values) == 0 {
			continue
		}
		// Option values replace same-named parameters preset on the endpoint URL. Appending would
		// emit duplicates such as prompt=existing&prompt=login, which RFC 6749 forbids and which
		// some authorization servers reject outright. | 选项值替换端点上预设的同名参数；追加会产生
		// prompt=existing&prompt=login 这类 RFC 6749 禁止且部分授权服务器直接拒绝的重复参数。
		query.Del(key)
		for _, value := range values {
			if value == "" {
				continue
			}
			query.Add(key, value)
		}
	}
	endpoint.RawQuery = query.Encode()
	return endpoint.String(), verifier, nil
}
