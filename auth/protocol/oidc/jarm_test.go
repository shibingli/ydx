package oidc

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/auth/token/jose"
	"github.com/shibingli/ydx/json"
)

// newJARMTestKey returns a fresh ES256 signing key and its key set. | newJARMTestKey 返回新的 ES256
// 签名密钥及其密钥集。
func newJARMTestKey(t *testing.T) (*jose.Key, *jose.KeySet) {
	t.Helper()
	key, err := jose.GenerateKey("ES256", 0)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	key.Kid = "jarm-test"
	key.Use = "sig"
	set := &jose.KeySet{}
	if err := set.Add(key); err != nil {
		t.Fatalf("add key: %v", err)
	}
	return key, set
}

func TestSignAuthorizationResponseDirect(t *testing.T) {
	key, set := newJARMTestKey(t)
	fixed := time.Unix(1_700_000_000, 0).UTC()
	provider := &Provider{
		config:     ProviderConfig{Issuer: "https://op.example"},
		keys:       set,
		signingKey: key,
		signingAlg: "ES256",
		now:        func() time.Time { return fixed },
	}
	ctx := context.Background()
	if _, err := provider.SignAuthorizationResponse(ctx, "https://op.example", nil, url.Values{"code": {"c"}}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil client = %v", err)
	}
	if _, err := provider.SignAuthorizationResponse(ctx, "https://op.example", &oauth2.Client{ID: "web", AuthorizationSignedResponseAlg: "none"}, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("alg none = %v", err)
	}
	if _, err := provider.SignAuthorizationResponse(ctx, "https://op.example", &oauth2.Client{ID: "web", AuthorizationSignedResponseAlg: "RS256"}, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing RS256 key = %v", err)
	}
	raw, err := provider.SignAuthorizationResponse(ctx, "", &oauth2.Client{ID: "web"}, url.Values{
		"code":       {"code-1"},
		"expires_in": {"60"},
		"state":      {"state-1"},
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	verified, err := jose.VerifyContext(ctx, raw, set.Resolver(), jose.VerifyOptions{ValidAlgs: []string{"ES256"}})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(verified.Claims, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["iss"] != "https://op.example" || claims["aud"] != "web" || claims["code"] != "code-1" ||
		claims["state"] != "state-1" {
		t.Fatalf("claims = %v", claims)
	}
	if claims["expires_in"] != float64(60) {
		t.Fatalf("expires_in = %v", claims["expires_in"])
	}
	if claims["exp"] != float64(fixed.Add(jarmResponseTTL).Unix()) || claims["iat"] != float64(fixed.Unix()) {
		t.Fatalf("times = %v/%v", claims["exp"], claims["iat"])
	}

	invalidExpiry := url.Values{"expires_in": {"soon"}}
	raw, err = provider.SignAuthorizationResponse(ctx, "", &oauth2.Client{ID: "web"}, invalidExpiry)
	if err != nil {
		t.Fatalf("invalid expires_in: %v", err)
	}
	verified, err = jose.VerifyContext(ctx, raw, set.Resolver(), jose.VerifyOptions{ValidAlgs: []string{"ES256"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(verified.Claims, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["expires_in"] != "soon" {
		t.Fatalf("expires_in = %v", claims["expires_in"])
	}

	noAlg := &Provider{signingKey: key, keys: set, signingAlg: "none", now: func() time.Time { return fixed }}
	algs := noAlg.AuthorizationSigningAlgValuesSupported()
	if len(algs) != 1 || algs[0] != "ES256" {
		t.Fatalf("JARM algorithms = %v", algs)
	}
}
