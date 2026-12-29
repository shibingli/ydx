package oidc

import (
	"context"
	. "github.com/shibingli/ydx/auth/protocol/oidc"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/auth/protocol/oauth2"
	routeroauth2 "github.com/shibingli/ydx/auth/router/protocol/oauth2"
	"github.com/shibingli/ydx/auth/token/jose"
	"github.com/shibingli/ydx/json"
	"github.com/shibingli/ydx/router"
)

// testProvider combines the protocol provider with its HTTP endpoint handlers. | testProvider 组合
// 协议提供方与其 HTTP 端点处理器。
type testProvider struct {
	*Provider
	handler *Handler
}

// UserInfo serves the UserInfo endpoint. | UserInfo 提供 UserInfo 端点。
func (p *testProvider) UserInfo(w http.ResponseWriter, r *http.Request) { p.handler.UserInfo(w, r) }

// Discovery serves the discovery document. | Discovery 提供发现文档。
func (p *testProvider) Discovery(w http.ResponseWriter, r *http.Request) { p.handler.Discovery(w, r) }

// JWKS serves the published key set. | JWKS 提供已发布密钥集。
func (p *testProvider) JWKS(w http.ResponseWriter, r *http.Request) { p.handler.JWKS(w, r) }

// EndSession is the RP-initiated logout endpoint. | EndSession 是 RP 发起登出端点。
func (p *testProvider) EndSession(w http.ResponseWriter, r *http.Request) { p.handler.EndSession(w, r) }

// CheckSession serves the OP iframe. | CheckSession 提供 OP iframe。
func (p *testProvider) CheckSession(w http.ResponseWriter, r *http.Request) {
	p.handler.CheckSession(w, r)
}

// FrontchannelLogout renders the front-channel logout page. | FrontchannelLogout 渲染前端登出页面。
func (p *testProvider) FrontchannelLogout(w http.ResponseWriter, r *http.Request) {
	p.handler.FrontchannelLogout(w, r)
}

// BackchannelLogout receives a back-channel logout token. | BackchannelLogout 接收后端登出令牌。
func (p *testProvider) BackchannelLogout(w http.ResponseWriter, r *http.Request) {
	p.handler.BackchannelLogout(w, r)
}

// RegisterClient handles dynamic registration. | RegisterClient 处理动态注册。
func (p *testProvider) RegisterClient(w http.ResponseWriter, r *http.Request) {
	p.handler.RegisterClient(w, r)
}

// ClientConfiguration handles RFC 7592 management. | ClientConfiguration 处理 RFC 7592 管理。
func (p *testProvider) ClientConfiguration(w http.ResponseWriter, r *http.Request) {
	p.handler.ClientConfiguration(w, r)
}

// HTTPHandler returns the provider mux. | HTTPHandler 返回提供方多路复用器。
func (p *testProvider) HTTPHandler() http.Handler { return p.handler.HTTPHandler() }

// oidcFixture is a running OP with one registered client. | oidcFixture 是带一个已注册客户端的运行中 OP。
type oidcFixture struct {
	server   *httptest.Server
	oauth    *oauth2.Server
	provider *testProvider
	client   *oauth2.Client
}

// newOIDCFixture starts an OP and returns the fixture. Optional configure functions adjust the
// provider configuration before construction. | newOIDCFixture 启动 OP 并返回夹具。可选的 configure
// 函数在构造前调整提供方配置。
func newOIDCFixture(t *testing.T, registration bool, configure ...func(*ProviderConfig)) *oidcFixture {
	t.Helper()
	var handler = http.NotFoundHandler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)

	signingKey, err := jose.GenerateKey("RS256", 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signingKey.Kid = "sig-1"
	signingKey.Alg = "RS256"
	signingKey.Use = "sig"
	keys := &jose.KeySet{}
	if err := keys.Add(signingKey); err != nil {
		t.Fatalf("add key: %v", err)
	}
	client := &oauth2.Client{
		ID:                      "web",
		RedirectURIs:            []string{"https://rp.example/callback"},
		PostLogoutRedirectURIs:  []string{"https://rp.example/logged-out"},
		GrantTypes:              []string{oauth2.GrantAuthorizationCode, oauth2.GrantRefreshToken},
		ResponseTypes:           []string{oauth2.ResponseCode},
		Scopes:                  []string{ScopeOpenID, ScopeProfile, ScopeEmail, ScopeOfflineAccess},
		TokenEndpointAuthMethod: oauth2.ClientSecretBasic,
	}
	client.SetSecret("rp-secret")
	clients := oauth2.NewMemoryClientStore(client)
	authenticator := routeroauth2.AuthenticatorFunc(func(context.Context, http.ResponseWriter, *http.Request, *oauth2.AuthorizationRequest) (*auth.Principal, error) {
		verified := true
		return &auth.Principal{
			Subject:       "user-1",
			Email:         "alice@example.com",
			EmailVerified: verified,
			Username:      "alice",
			DisplayName:   "Alice",
			AuthTime:      time.Now().UTC(),
			AMR:           []string{"pwd"},
		}, nil
	})
	oauthServer, err := oauth2.NewServer(oauth2.ServerConfig{
		Issuer:         ts.URL,
		Clients:        clients,
		Store:          oauth2.NewMemoryStore(),
		Scopes:         oauth2.DefaultScopes(),
		AccessTokenTTL: time.Minute,
	})
	if err != nil {
		t.Fatalf("oauth server: %v", err)
	}
	providerConfig := ProviderConfig{
		OAuth:                      oauthServer,
		Keys:                       keys,
		SigningKey:                 signingKey,
		SigningAlg:                 "RS256",
		EnableRegistration:         registration,
		EnableLogout:               true,
		SessionManagement:          true,
		BackchannelLogoutClientID:  "web",
		FrontchannelLogoutClientID: "web",
	}
	for _, apply := range configure {
		if apply != nil {
			apply(&providerConfig)
		}
	}
	provider, err := NewProvider(providerConfig)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	oauthHandler := routeroauth2.NewHandler(oauthServer, routeroauth2.Options{Authenticator: authenticator})
	providerHandler := NewHandler(provider, Options{})
	r := router.New()
	routeroauth2.Register(r, oauthHandler)
	Register(r, providerHandler)
	handler = r
	return &oidcFixture{
		server:   ts,
		oauth:    oauthServer,
		provider: &testProvider{Provider: provider, handler: providerHandler},
		client:   client,
	}
}

func TestProviderRelyingPartyRoundTrip(t *testing.T) {
	fixture := newOIDCFixture(t, false)
	ctx := context.Background()
	rp, err := NewRelyingParty(ctx, RelyingPartyConfig{
		Issuer:       fixture.server.URL,
		ClientID:     "web",
		ClientSecret: "rp-secret",
		RedirectURL:  "https://rp.example/callback",
		Scopes:       []string{ScopeOpenID, ScopeProfile, ScopeEmail, ScopeOfflineAccess},
		UsePKCE:      true,
	})
	if err != nil {
		t.Fatalf("relying party: %v", err)
	}
	authURL, verifier, err := rp.AuthCodeURL("state-1", "nonce-1")
	if err != nil {
		t.Fatalf("auth code url: %v", err)
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := noRedirect.Get(authURL)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("authorize status = %d body=%s", resp.StatusCode, body)
	}
	location, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("location: %v", err)
	}
	code := location.Query().Get("code")
	if code == "" || location.Query().Get("state") != "state-1" {
		t.Fatalf("redirect = %s", location)
	}
	token, err := rp.Exchange(ctx, code, "nonce-1", verifier)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if token.IDToken == nil {
		t.Fatal("no ID token")
	}
	if token.IDToken.Claims.Subject != "user-1" || token.IDToken.Claims.Email != "alice@example.com" {
		t.Fatalf("ID token claims = %+v", token.IDToken.Claims)
	}
	if err := token.IDToken.ValidateAccessTokenHash(token.AccessToken); err != nil {
		t.Fatalf("at_hash: %v", err)
	}
	claims, err := rp.UserInfo(ctx, token.AccessToken)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	if claims["sub"] != "user-1" || claims["email"] != "alice@example.com" {
		t.Fatalf("userinfo = %v", claims)
	}
	refreshed, err := rp.Refresh(ctx, token.RefreshToken)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if refreshed.IDToken == nil || refreshed.RefreshToken == "" {
		t.Fatalf("refreshed = %+v", refreshed)
	}
	logoutURL := rp.EndSessionURL(token.IDToken.RawToken, "https://rp.example/logged-out", "logout-state")
	resp, err = noRedirect.Get(logoutURL)
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("logout status = %d body=%s", resp.StatusCode, body)
	}
	postLogout, _ := url.Parse(resp.Header.Get("Location"))
	if postLogout.Query().Get("state") != "logout-state" {
		t.Fatalf("logout redirect = %s", postLogout)
	}
}

func TestDiscoveryAndRegistration(t *testing.T) {
	fixture := newOIDCFixture(t, true)
	resp, err := http.Get(fixture.server.URL + DiscoveryPath)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	defer resp.Body.Close()
	var document DiscoveryDocument
	data, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("decode discovery: %v body=%q", err, data)
	}
	if document.Issuer != fixture.server.URL || document.UserInfoEndpoint == "" || document.RegistrationEndpoint == "" {
		t.Fatalf("discovery = %+v", document)
	}
	metadata := map[string]any{
		"redirect_uris":              []string{"https://native.example/callback"},
		"client_name":                "Native App",
		"grant_types":                []string{oauth2.GrantAuthorizationCode},
		"response_types":             []string{oauth2.ResponseCode},
		"scope":                      "openid profile",
		"token_endpoint_auth_method": oauth2.ClientAuthNone,
	}
	body, _ := json.Marshal(metadata)
	resp, err = http.Post(fixture.server.URL+RegistrationPath, "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("register status = %d body=%s", resp.StatusCode, data)
	}
	var registered RegistrationResponse
	data, _ = io.ReadAll(resp.Body)
	if err := json.Unmarshal(data, &registered); err != nil {
		t.Fatalf("decode registration: %v", err)
	}
	if registered.ClientID == "" || registered.RegistrationAccessToken == "" {
		t.Fatalf("registration = %+v", registered)
	}
	req, _ := http.NewRequest(http.MethodGet, registered.RegistrationClientURI, nil)
	req.Header.Set("Authorization", "Bearer "+registered.RegistrationAccessToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("read registration: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("read registration status = %d", resp.StatusCode)
	}
}

func TestIDTokenRejectsWrongNonce(t *testing.T) {
	fixture := newOIDCFixture(t, false)
	ctx := context.Background()
	rp, err := NewRelyingParty(ctx, RelyingPartyConfig{
		Issuer:       fixture.server.URL,
		ClientID:     "web",
		ClientSecret: "rp-secret",
		RedirectURL:  "https://rp.example/callback",
		Scopes:       []string{ScopeOpenID, ScopeEmail},
		UsePKCE:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	authURL, verifier, err := rp.AuthCodeURL("s", "nonce-right")
	if err != nil {
		t.Fatal(err)
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noRedirect.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	location, _ := url.Parse(resp.Header.Get("Location"))
	code := location.Query().Get("code")
	token, err := rp.Exchange(ctx, code, "nonce-right", verifier)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if _, err := rp.ValidateIDToken(ctx, token.IDToken.RawToken, "nonce-wrong", token.AccessToken); err == nil {
		t.Fatal("wrong nonce accepted")
	}
}
