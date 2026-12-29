package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	coreoidc "github.com/shibingli/ydx/auth/protocol/oidc"
	"github.com/shibingli/ydx/auth/token/jose"
	"github.com/shibingli/ydx/json"
)

func TestRelyingPartyUserInfoJWT(t *testing.T) {
	rp, key, issuer := jarmTestRelyingParty(t)
	ctx := context.Background()
	discovery := rp.Discovery()
	sign := func(claims map[string]any) string {
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := jose.Sign(payload, key, jose.SignOptions{Alg: "RS256", Kid: key.Kid})
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	now := time.Now()
	raw := sign(map[string]any{
		"iss":   issuer,
		"aud":   "web",
		"sub":   "user-1",
		"email": "alice@example.com",
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
	})
	claims, err := rp.verifyUserInfoJWT(ctx, raw)
	if err != nil || claims["sub"] != "user-1" || claims["email"] != "alice@example.com" {
		t.Fatalf("JWT userinfo = %+v err=%v", claims, err)
	}
	if _, err := rp.verifyUserInfoJWT(ctx, sign(map[string]any{
		"iss": issuer, "aud": "web", "sub": "user-1",
		"iat": now.Add(-10 * time.Minute).Unix(), "exp": now.Add(-5 * time.Minute).Unix(),
	})); !errors.Is(err, coreoidc.ErrInvalidToken) {
		t.Fatalf("expired userinfo = %v", err)
	}
	if _, err := rp.verifyUserInfoJWT(ctx, sign(map[string]any{
		"iss": issuer, "aud": "other", "sub": "user-1",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})); !errors.Is(err, coreoidc.ErrInvalidToken) {
		t.Fatalf("wrong audience userinfo = %v", err)
	}
	if _, err := rp.verifyUserInfoJWT(ctx, sign(map[string]any{"iss": issuer, "aud": "web", "sub": "user-1"})); !errors.Is(err, coreoidc.ErrInvalidToken) {
		t.Fatalf("userinfo without exp = %v", err)
	}
	if _, err := rp.verifyUserInfoJWT(ctx, sign(map[string]any{
		"iss": "https://other.example", "aud": "web", "sub": "user-1",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})); !errors.Is(err, coreoidc.ErrInvalidIssuer) {
		t.Fatalf("issuer mismatch = %v", err)
	}
	if _, err := rp.verifyUserInfoJWT(ctx, "not-a-jwt"); !errors.Is(err, coreoidc.ErrInvalidToken) {
		t.Fatalf("malformed = %v", err)
	}
	if _, err := rp.verifyUserInfoJWT(ctx, "a.b.c.d.e"); !errors.Is(err, coreoidc.ErrInvalidConfig) {
		t.Fatalf("encrypted without key = %v", err)
	}
	noJWKS := &RelyingParty{discovery: &coreoidc.DiscoveryDocument{ServerMetadata: &coreoauth2.ServerMetadata{Issuer: issuer}}}
	if _, err := noJWKS.verifyUserInfoJWT(ctx, raw); !errors.Is(err, coreoidc.ErrInvalidToken) {
		t.Fatalf("no JWKS = %v", err)
	}

	userInfo := func(status int, contentType, body string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer token-1" {
				t.Errorf("authorization = %q", r.Header.Get("Authorization"))
			}
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
	}
	jsonServer := userInfo(http.StatusOK, "application/json", `{"sub":"user-1"}`)
	defer jsonServer.Close()
	discovery.UserInfoEndpoint = jsonServer.URL
	claims, err = rp.UserInfo(ctx, "token-1")
	if err != nil || claims["sub"] != "user-1" {
		t.Fatalf("JSON userinfo = %+v err=%v", claims, err)
	}
	jwtServer := userInfo(http.StatusOK, "application/jwt", raw)
	defer jwtServer.Close()
	discovery.UserInfoEndpoint = jwtServer.URL
	claims, err = rp.UserInfo(ctx, "token-1")
	if err != nil || claims["sub"] != "user-1" {
		t.Fatalf("JWT userinfo endpoint = %+v err=%v", claims, err)
	}
	failServer := userInfo(http.StatusUnauthorized, "application/json", `{"error":"invalid_token"}`)
	defer failServer.Close()
	discovery.UserInfoEndpoint = failServer.URL
	if _, err := rp.UserInfo(ctx, "token-1"); !errors.Is(err, coreoidc.ErrInvalidToken) {
		t.Fatalf("userinfo status = %v", err)
	}
	garbageServer := userInfo(http.StatusOK, "application/json", "not json")
	defer garbageServer.Close()
	discovery.UserInfoEndpoint = garbageServer.URL
	if _, err := rp.UserInfo(ctx, "token-1"); !errors.Is(err, coreoidc.ErrInvalidToken) {
		t.Fatalf("userinfo JSON = %v", err)
	}
	discovery.UserInfoEndpoint = ""
	if _, err := rp.UserInfo(ctx, "token-1"); !errors.Is(err, coreoidc.ErrInvalidConfig) {
		t.Fatalf("no endpoint = %v", err)
	}
}
