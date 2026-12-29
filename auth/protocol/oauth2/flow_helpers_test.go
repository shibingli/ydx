package oauth2

import (
	"net/url"
	"testing"
	"time"
)

// flowNow is the deterministic clock for authorization-flow tests. | flowNow 是授权流程测试使用的
// 确定性时钟。
var flowNow = time.Unix(1_700_000_000, 0).UTC()

// flowScopes returns the scope registry used by flow tests. | flowScopes 返回流程测试使用的作用域
// 注册表。
func flowScopes() *StaticScopes {
	return NewStaticScopes(
		Scope{Name: ScopeOpenID},
		Scope{Name: ScopeProfile},
		Scope{Name: ScopeOfflineAccess, OfflineAccess: true},
		Scope{Name: "api:read"},
	)
}

// flowClient returns the default confidential web client. | flowClient 返回默认机密 web 客户端。
func flowClient() *Client {
	client := &Client{
		ID:                      "web",
		RedirectURIs:            []string{"https://client.example/callback"},
		GrantTypes:              []string{GrantAuthorizationCode, GrantRefreshToken, GrantClientCredentials},
		ResponseTypes:           []string{ResponseCode},
		Scopes:                  []string{ScopeOpenID, ScopeProfile, ScopeOfflineAccess, "api:read"},
		TokenEndpointAuthMethod: ClientSecretBasic,
	}
	client.SetSecret("super-secret")
	return client
}

// codeAuthorizationValues returns a valid authorization-code request. | codeAuthorizationValues 返回
// 合法的授权码请求参数。
func codeAuthorizationValues(client *Client, verifier string) url.Values {
	return url.Values{
		"response_type":         {ResponseCode},
		"client_id":             {client.ID},
		"redirect_uri":          {client.RedirectURIs[0]},
		"scope":                 {ScopeOpenID + " " + ScopeOfflineAccess},
		"state":                 {"state-1"},
		"code_challenge":        {CodeChallengeS256(verifier)},
		"code_challenge_method": {PKCES256},
	}
}

// pkcePair returns a verifier and its S256 challenge. | pkcePair 返回校验器及其 S256 挑战。
func pkcePair(t *testing.T) (string, string) {
	t.Helper()
	verifier, err := GenerateCodeVerifier()
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	return verifier, CodeChallengeS256(verifier)
}

// cleanupServer builds a protocol server with the flow clock and one client. | cleanupServer 构建
// 带流程时钟与一个客户端的协议服务器。
func cleanupServer(t *testing.T, mutate func(*ServerConfig)) (*Server, *Client) {
	t.Helper()
	client := flowClient()
	config := ServerConfig{
		Issuer:         "https://auth.example",
		Clients:        NewMemoryClientStore(client),
		Store:          NewMemoryStore(),
		Scopes:         flowScopes(),
		AccessTokenTTL: time.Minute,
		Clock:          func() time.Time { return flowNow },
	}
	if mutate != nil {
		mutate(&config)
	}
	server, err := NewServer(config)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return server, client
}
