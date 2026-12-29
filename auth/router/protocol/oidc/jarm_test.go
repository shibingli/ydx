package oidc

import (
	"context"
	. "github.com/shibingli/ydx/auth/protocol/oidc"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/auth/token/jose"
	"github.com/shibingli/ydx/json"
)

// newTestRelyingParty performs discovery against fixture. | newTestRelyingParty 对 fixture 执行发现。
func newTestRelyingParty(t *testing.T, fixture *oidcFixture) *RelyingParty {
	t.Helper()
	rp, err := NewRelyingParty(context.Background(), RelyingPartyConfig{
		Issuer:       fixture.server.URL,
		ClientID:     "web",
		ClientSecret: "rp-secret",
		RedirectURL:  "https://rp.example/callback",
		Scopes:       []string{ScopeOpenID, ScopeProfile, ScopeEmail},
	})
	if err != nil {
		t.Fatalf("relying party: %v", err)
	}
	return rp
}

// oidcAuthorizeRequest performs a JARM authorization request and returns the redirect. |
// oidcAuthorizeRequest 执行 JARM 授权请求并返回重定向。
func oidcAuthorizeRequest(t *testing.T, fixture *oidcFixture, values url.Values) *http.Response {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Get(fixture.server.URL + "/authorize?" + values.Encode())
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	return resp
}

// codeQuery returns a PKCE authorization-code request for the fixture client. | codeQuery 返回 fixture
// 客户端的 PKCE 授权码请求。
func codeQuery(t *testing.T, responseMode string) (url.Values, string) {
	t.Helper()
	verifier, err := oauth2.GenerateCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	return url.Values{
		"response_type":         {oauth2.ResponseCode},
		"client_id":             {"web"},
		"redirect_uri":          {"https://rp.example/callback"},
		"scope":                 {ScopeOpenID + " " + ScopeProfile},
		"state":                 {"state-1"},
		"code_challenge":        {oauth2.CodeChallengeS256(verifier)},
		"code_challenge_method": {oauth2.PKCES256},
		"response_mode":         {responseMode},
	}, verifier
}

// verifyJARMWithProvider verifies a JARM JWT against the provider key set. | verifyJARMWithProvider
// 使用提供方密钥集校验 JARM JWT。
func verifyJARMWithProvider(t *testing.T, fixture *oidcFixture, raw string) map[string]any {
	t.Helper()
	verified, err := jose.VerifyContext(context.Background(), raw, fixture.provider.Keys().Resolver(), jose.VerifyOptions{
		ValidAlgs: []string{"RS256"},
		Now:       time.Now,
	})
	if err != nil {
		t.Fatalf("verify JARM: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(verified.Claims, &claims); err != nil {
		t.Fatalf("decode JARM: %v", err)
	}
	return claims
}

func TestProviderJARMQueryResponseAndRelyingParty(t *testing.T) {
	fixture := newOIDCFixture(t, false)
	values, verifier := codeQuery(t, oauth2.ResponseModeQueryJWT)
	resp := oidcAuthorizeRequest(t, fixture, values)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	location, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	outer := location.Query()
	if len(outer) != 1 || outer.Get("response") == "" || location.Fragment != "" {
		t.Fatalf("outer response = %v fragment=%q", outer, location.Fragment)
	}
	claims := verifyJARMWithProvider(t, fixture, outer.Get("response"))
	if claims["iss"] != fixture.server.URL || claims["aud"] != "web" {
		t.Fatalf("iss/aud = %v/%v", claims["iss"], claims["aud"])
	}
	if claims["state"] != "state-1" || claims["code"] == "" {
		t.Fatalf("claims = %v", claims)
	}
	if _, ok := claims["exp"]; !ok {
		t.Fatal("JARM has no exp")
	}

	rp := newTestRelyingParty(t, fixture)
	parsed, err := rp.ParseAuthorizationResponse(context.Background(), outer)
	if err != nil {
		t.Fatalf("parse authorization response: %v", err)
	}
	if !parsed.Signed || parsed.JWT == "" || parsed.Param("code") != claims["code"] ||
		parsed.Param("state") != "state-1" || parsed.Param("iss") != fixture.server.URL {
		t.Fatalf("parsed = %+v", parsed)
	}
	token, err := rp.Exchange(context.Background(), parsed.Param("code"), "", verifier)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if token.AccessToken == "" || token.IDToken == nil {
		t.Fatalf("token = %+v", token)
	}
}

func TestProviderJARMSignedError(t *testing.T) {
	fixture := newOIDCFixture(t, false)
	values, _ := codeQuery(t, oauth2.ResponseModeFormPostJWT)
	values.Del("code_challenge")
	values.Del("code_challenge_method")
	resp := oidcAuthorizeRequest(t, fixture, values)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if resp.StatusCode != http.StatusOK || strings.Count(text, "<input") != 1 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, text)
	}
	const marker = `name="response" value="`
	index := strings.Index(text, marker)
	if index < 0 {
		t.Fatalf("no response input: %s", text)
	}
	rest := text[index+len(marker):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		t.Fatalf("unterminated response input: %s", text)
	}
	raw := rest[:end]
	claims := verifyJARMWithProvider(t, fixture, raw)
	if claims["error"] != oauth2.ErrorInvalidRequest || claims["state"] != "state-1" {
		t.Fatalf("claims = %v", claims)
	}
	rp := newTestRelyingParty(t, fixture)
	parsed, err := rp.ParseAuthorizationResponse(context.Background(), url.Values{"response": {raw}})
	if err != nil {
		t.Fatalf("parse error response: %v", err)
	}
	if parsed.Param("error") != oauth2.ErrorInvalidRequest || parsed.Param("state") != "state-1" {
		t.Fatalf("parsed = %+v", parsed)
	}
}
