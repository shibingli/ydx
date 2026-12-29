package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	coreoidc "github.com/shibingli/ydx/auth/protocol/oidc"
	"github.com/shibingli/ydx/auth/token/jose"
	"github.com/shibingli/ydx/json"
)

// jarmTestRelyingParty builds a relying party with a local JWKS endpoint and its signing key. |
// jarmTestRelyingParty 构建带本地 JWKS 端点及其签名密钥的依赖方。
func jarmTestRelyingParty(t *testing.T) (*RelyingParty, *jose.Key, string) {
	t.Helper()
	key, err := jose.GenerateKey("RS256", 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	key.Kid = "jarm-test"
	key.Alg = "RS256"
	key.Use = "sig"
	public := &jose.KeySet{}
	if err := public.Add(key.Public()); err != nil {
		t.Fatalf("add public key: %v", err)
	}
	raw, err := json.Marshal(public)
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_, _ = w.Write(raw)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	discovery := &coreoidc.DiscoveryDocument{
		ServerMetadata: &coreoauth2.ServerMetadata{
			Issuer:                                 server.URL,
			JWKSURI:                                server.URL + "/jwks",
			AuthorizationEndpoint:                  server.URL + "/authorize",
			TokenEndpoint:                          server.URL + "/token",
			AuthorizationSigningAlgValuesSupported: []string{"RS256"},
		},
	}
	rp, err := NewRelyingParty(context.Background(), RelyingPartyConfig{
		Issuer:    server.URL,
		ClientID:  "web",
		Discovery: discovery,
	})
	if err != nil {
		t.Fatalf("relying party: %v", err)
	}
	return rp, key, server.URL
}

// signJARM signs JARM claims with key. | signJARM 使用 key 签名 JARM 声明。
func signJARM(t *testing.T, key *jose.Key, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jose.Sign(payload, key, jose.SignOptions{Alg: "RS256", Kid: key.Kid, Typ: "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// jarmClaims returns a valid JARM claim set. | jarmClaims 返回合法 JARM 声明集。
func jarmClaims(issuer string) map[string]any {
	now := time.Now().UTC()
	return map[string]any{
		"iss":   issuer,
		"aud":   "web",
		"exp":   now.Add(5 * time.Minute).Unix(),
		"iat":   now.Unix(),
		"code":  "code-1",
		"state": "state-1",
	}
}

func TestParseAuthorizationResponseValidation(t *testing.T) {
	rp, key, issuer := jarmTestRelyingParty(t)
	ctx := context.Background()

	// Unsigned responses are copied and never marked signed. | 无签名响应被复制且不会标记为已签名。
	unsigned := url.Values{"code": {"code-1"}, "state": {"state-1"}}
	parsed, err := rp.ParseAuthorizationResponse(ctx, unsigned)
	if err != nil || parsed.Signed || parsed.Param("code") != "code-1" {
		t.Fatalf("unsigned = %+v err=%v", parsed, err)
	}
	unsigned.Set("code", "changed")
	if parsed.Param("code") != "code-1" {
		t.Fatal("unsigned response was not copied")
	}
	if _, err := rp.ParseAuthorizationResponse(ctx, nil); !errors.Is(err, coreoidc.ErrInvalidRequest) {
		t.Fatalf("nil response = %v", err)
	}
	var nilResponse *AuthorizationResponse
	if nilResponse.Param("code") != "" {
		t.Fatal("nil response Param returned a value")
	}

	valid := signJARM(t, key, jarmClaims(issuer))
	parsed, err = rp.ParseAuthorizationResponse(ctx, url.Values{"response": {valid}})
	if err != nil || !parsed.Signed || parsed.Param("state") != "state-1" {
		t.Fatalf("signed = %+v err=%v", parsed, err)
	}
	if _, err := rp.ParseAuthorizationResponse(ctx, url.Values{"response": {valid}, "state": {"outer"}}); !errors.Is(err, coreoidc.ErrInvalidRequest) {
		t.Fatalf("outer parameter = %v", err)
	}
	if _, err := rp.ParseAuthorizationResponse(ctx, url.Values{"response": {valid, valid}}); !errors.Is(err, coreoidc.ErrInvalidRequest) {
		t.Fatalf("duplicate response = %v", err)
	}

	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "wrong issuer", mutate: func(claims map[string]any) { claims["iss"] = "https://other.example" }},
		{name: "wrong audience", mutate: func(claims map[string]any) { claims["aud"] = "other" }},
		{name: "expired", mutate: func(claims map[string]any) { claims["exp"] = time.Now().Add(-time.Minute).Unix() }},
		{name: "missing exp", mutate: func(claims map[string]any) { delete(claims, "exp") }},
		{name: "unsupported claim type", mutate: func(claims map[string]any) { claims["bad"] = map[string]any{"nested": true} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := jarmClaims(issuer)
			tc.mutate(claims)
			raw := signJARM(t, key, claims)
			if _, err := rp.ParseAuthorizationResponse(ctx, url.Values{"response": {raw}}); !errors.Is(err, coreoidc.ErrInvalidToken) {
				t.Fatalf("err = %v", err)
			}
		})
	}

	tampered := valid[:len(valid)-2] + "aa"
	if _, err := rp.ParseAuthorizationResponse(ctx, url.Values{"response": {tampered}}); !errors.Is(err, coreoidc.ErrInvalidToken) {
		t.Fatalf("tampered = %v", err)
	}
}

func TestAuthorizationResponseValueShapes(t *testing.T) {
	cases := []struct {
		name  string
		value any
		want  string
		ok    bool
	}{
		{name: "string", value: "value", want: "value", ok: true},
		{name: "float", value: float64(3600), want: "3600", ok: true},
		{name: "number", value: json.Number("42"), want: "42", ok: true},
		{name: "bool", value: true, want: "true", ok: true},
		{name: "array", value: []any{"a", float64(1), true}, want: "a 1 true", ok: true},
		{name: "array with object", value: []any{map[string]any{}}, ok: false},
		{name: "object", value: map[string]any{}, ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := authorizationResponseValue(tc.value)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("value = %q ok=%v want %q/%v", got, ok, tc.want, tc.ok)
			}
		})
	}
}
