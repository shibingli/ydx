package oidc

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/auth/token/jose"
	"github.com/shibingli/ydx/json"
)

// oidcFixture is a protocol provider with one registered client. | oidcFixture 是带一个已注册客户端的
// 协议提供方。
type oidcFixture struct {
	server   *httptest.Server
	oauth    *oauth2.Server
	provider *Provider
	client   *oauth2.Client
}

// newOIDCFixture builds an OP and returns the fixture. Optional configure functions adjust the
// provider configuration before construction. | newOIDCFixture 构建 OP 并返回夹具。可选的 configure
// 函数在构造前调整提供方配置。
func newOIDCFixture(t *testing.T, registration bool, configure ...func(*ProviderConfig)) *oidcFixture {
	t.Helper()
	issuer := httptest.NewServer(nil)
	t.Cleanup(issuer.Close)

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
	oauthServer, err := oauth2.NewServer(oauth2.ServerConfig{
		Issuer:         issuer.URL,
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
	return &oidcFixture{server: issuer, oauth: oauthServer, provider: provider, client: client}
}

// signLogoutClaims signs an arbitrary logout claim set with the fixture key. The optional typ
// overrides the logout+jwt header. | signLogoutClaims 用夹具密钥签发任意登出声明集；可选的 typ
// 覆盖 logout+jwt 头部。
func signLogoutClaims(t *testing.T, provider *Provider, claims map[string]any, typ ...string) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	headerType := "logout+jwt"
	if len(typ) > 0 {
		headerType = typ[0]
	}
	signed, err := jose.Sign(payload, provider.signingKey, jose.SignOptions{
		Alg: "RS256",
		Kid: provider.signingKey.Kid,
		Typ: headerType,
	})
	if err != nil {
		t.Fatalf("sign logout claims: %v", err)
	}
	return signed
}
