package jose

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corejose "github.com/shibingli/ydx/auth/token/jose"
)

// mustGenerate returns a generated key or fails the test. | mustGenerate 返回生成的密钥，失败时终止测试。
func mustGenerate(t *testing.T, alg string) *corejose.Key {
	t.Helper()
	k, err := corejose.GenerateKey(alg, 0)
	if err != nil {
		t.Fatalf("GenerateKey(%q) failed: %v", alg, err)
	}
	return k
}

func TestHandler(t *testing.T) {
	key := mustGenerate(t, "EdDSA").Public()
	key.Kid = "published"
	set := &corejose.KeySet{Keys: []*corejose.Key{key}}
	handler := Handler(set)

	get := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, get)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/jwk-set+json" {
		t.Fatalf("Content-Type = %q", got)
	}
	wantCache := "public, max-age=3600"
	if got := rec.Header().Get("Cache-Control"); got != wantCache {
		t.Fatalf("Cache-Control = %q, want %q", got, wantCache)
	}
	etag := rec.Header().Get("ETag")
	if !strings.HasPrefix(etag, `"`) || !strings.HasSuffix(etag, `"`) {
		t.Fatalf("ETag = %q, want a strong ETag", etag)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing X-Content-Type-Options")
	}
	parsed, err := corejose.ParseKeySet(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("ParseKeySet failed: %v", err)
	}
	if len(parsed.Keys) != 1 || parsed.Keys[0].Kid != "published" {
		t.Fatalf("published keys = %+v", parsed.Keys)
	}

	for _, value := range []string{etag, "W/" + etag, "*"} {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
		req.Header.Set("If-None-Match", value)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotModified {
			t.Fatalf("If-None-Match %q status = %d, want 304", value, rec.Code)
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("304 response has a body: %q", rec.Body.String())
		}
	}

	head := httptest.NewRequest(http.MethodHead, "/.well-known/jwks.json", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, head)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD status = %d, body len = %d", rec.Code, rec.Body.Len())
	}
	if rec.Header().Get("Content-Length") == "" {
		t.Fatal("HEAD response lacks Content-Length")
	}

	post := httptest.NewRequest(http.MethodPost, "/.well-known/jwks.json", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, post)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", rec.Code)
	}
	if rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("Allow = %q", rec.Header().Get("Allow"))
	}

	rec = httptest.NewRecorder()
	HandlerWithMaxAge(set, -time.Second).ServeHTTP(rec, get)
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=0" {
		t.Fatalf("negative max age Cache-Control = %q", got)
	}

	// A nil set publishes an empty JWKS instead of panicking. | nil 集合发布空 JWKS 而不是 panic。
	rec = httptest.NewRecorder()
	Handler(nil).ServeHTTP(rec, get)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"keys":[]}` {
		t.Fatalf("nil set response = %d %q", rec.Code, rec.Body.String())
	}
}

// TestHandlerNeverPublishesPrivateMaterial proves that the JWKS endpoint projects every key to its
// public form even when the set holds private signing keys. | TestHandlerNeverPublishesPrivateMaterial
// 证明即使集合持有私钥签名材料，JWKS 端点仍会把每个密钥投影为公开形式。
func TestHandlerNeverPublishesPrivateMaterial(t *testing.T) {
	rsaKey := mustGenerate(t, "RS256")
	ecKey := mustGenerate(t, "ES256")
	edKey := mustGenerate(t, "EdDSA")
	octKey := mustGenerate(t, "HS256")
	for _, k := range []*corejose.Key{rsaKey, ecKey, edKey, octKey} {
		k.Kid = "private-" + k.Kty
	}
	set := &corejose.KeySet{Keys: []*corejose.Key{rsaKey, ecKey, edKey, octKey}}

	rec := httptest.NewRecorder()
	Handler(set).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, member := range []string{`"d":`, `"p":`, `"q":`, `"dp":`, `"dq":`, `"qi":`, `"oth":`} {
		if strings.Contains(body, member) {
			t.Errorf("JWKS 响应泄露私钥成员 %s: %s", member, body)
		}
	}
	if strings.Contains(body, `"k":`) {
		t.Errorf("JWKS 响应泄露 oct 对称密钥: %s", body)
	}
	parsed, err := corejose.ParseKeySet(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("ParseKeySet failed: %v", err)
	}
	if len(parsed.Keys) != 3 {
		t.Fatalf("published key count = %d, want 3 (oct omitted): %+v", len(parsed.Keys), parsed.Keys)
	}
	for _, k := range parsed.Keys {
		if k.Kty == corejose.KeyTypeOct {
			t.Errorf("JWKS 响应发布了对称密钥 %q", k.Kid)
		}
		if k.D != "" || k.P != "" || k.Q != "" || k.DP != "" || k.DQ != "" || k.QI != "" || len(k.Oth) != 0 {
			t.Errorf("发布的密钥 %q 仍含私钥材料: %+v", k.Kid, k)
		}
	}
	// The projection must not mutate the caller's signing keys. | 该投影不得修改调用方的签名密钥。
	if rsaKey.D == "" || ecKey.D == "" || edKey.D == "" {
		t.Error("处理器修改了集合中的私钥")
	}
}

// TestHandlerSymmetricOptIn proves that symmetric keys stay out of the default publication and
// appear only through the explicit trusted-channel option. | TestHandlerSymmetricOptIn 证明默认
// 发布不包含对称密钥，只有显式开启可信通道选项时才发布。
func TestHandlerSymmetricOptIn(t *testing.T) {
	octKey := mustGenerate(t, "HS256")
	octKey.Kid = "internal-oct"
	edKey := mustGenerate(t, "EdDSA").Public()
	edKey.Kid = "public-ed"
	set := &corejose.KeySet{Keys: []*corejose.Key{edKey, octKey}}

	rec := httptest.NewRecorder()
	HandlerWithOptions(set, HandlerOptions{}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=3600" {
		t.Fatalf("default Cache-Control = %q, want public, max-age=3600", got)
	}
	if body := rec.Body.String(); strings.Contains(body, `"k":`) || strings.Contains(body, "internal-oct") {
		t.Fatalf("默认 HandlerWithOptions 发布了对称密钥: %s", body)
	}

	rec = httptest.NewRecorder()
	HandlerWithOptions(set, HandlerOptions{IncludeSymmetricKeys: true, MaxAge: time.Minute}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/internal/jwks.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=60" {
		t.Fatalf("Cache-Control = %q, want public, max-age=60", got)
	}
	if body := rec.Body.String(); !strings.Contains(body, `"k":`) {
		t.Fatalf("IncludeSymmetricKeys 未发布对称密钥: %s", body)
	}
	parsed, err := corejose.ParseKeySet(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("ParseKeySet failed: %v", err)
	}
	if len(parsed.Keys) != 2 {
		t.Fatalf("published key count = %d, want 2", len(parsed.Keys))
	}
	if octKey.K == "" {
		t.Fatal("handler 修改了调用方的对称密钥")
	}

	// A malformed key with no kty cannot be classified and might carry "k" or private members; the
	// default projection must drop it instead of serializing it. |
	// 没有 kty 的畸形密钥无法分类，且可能携带 "k" 或私钥成员；默认投影必须丢弃它而不是序列化。
	malformed := &corejose.KeySet{Keys: []*corejose.Key{{Kid: "no-kty", K: corejose.EncodeSegment([]byte("0123456789abcdef0123456789abcdef"))}}}
	rec = httptest.NewRecorder()
	Handler(malformed).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if body := rec.Body.String(); strings.Contains(body, `"k":`) || strings.Contains(body, "no-kty") {
		t.Fatalf("默认投影发布了无法分类的密钥: %s", body)
	}
}
