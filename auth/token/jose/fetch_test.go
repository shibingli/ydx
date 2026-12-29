package jose

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testJWKSBody builds a one-key JWKS document. | testJWKSBody 构造只含一个密钥的 JWKS 文档。
func testJWKSBody(t *testing.T, kid string) []byte {
	t.Helper()
	k := mustGenerate(t, "EdDSA").Public()
	k.Kid = kid
	body, err := (&KeySet{Keys: []*Key{k}}).Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	return body
}

func TestFetcherConditionalRequests(t *testing.T) {
	body := testJWKSBody(t, "k1")
	var mu sync.Mutex
	var requests []FetchRequest
	served, notModified := 0, 0
	fetch := func(ctx context.Context, req FetchRequest) (*FetchResponse, error) {
		mu.Lock()
		requests = append(requests, req)
		mu.Unlock()
		if req.ETag == `"v1"` {
			notModified++
			return &FetchResponse{StatusCode: statusNotModified}, nil
		}
		served++
		return &FetchResponse{StatusCode: statusOK, Body: body, ETag: `"v1"`, LastModified: "lm1"}, nil
	}

	now := time.Unix(1700000000, 0)
	f, err := NewFetcher("https://op.example/.well-known/jwks.json", FetcherOptions{
		Fetch:              fetch,
		CacheTTL:           time.Minute,
		MinRefreshInterval: time.Minute,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewFetcher failed: %v", err)
	}
	if f.URL() != "https://op.example/.well-known/jwks.json" || f.Cache() == nil {
		t.Fatalf("URL/Cache = %q/%v", f.URL(), f.Cache())
	}
	ctx := context.Background()

	set, err := f.Fetch(ctx)
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if len(set.Keys) != 1 || set.Keys[0].Kid != "k1" {
		t.Fatalf("fetched set = %+v", set)
	}
	if served != 1 {
		t.Fatalf("served = %d, want 1", served)
	}
	mu.Lock()
	first := requests[0]
	mu.Unlock()
	if first.URL != f.URL() || first.ETag != "" || first.LastModified != "" {
		t.Fatalf("first request = %+v", first)
	}
	if first.MaxBodySize != DefaultJWKSMaxBodySize {
		t.Fatalf("MaxBodySize = %d, want %d", first.MaxBodySize, int64(DefaultJWKSMaxBodySize))
	}

	if _, err := f.Fetch(ctx); err != nil {
		t.Fatalf("cached Fetch failed: %v", err)
	}
	if served != 1 {
		t.Fatalf("fresh cache caused a fetch: served = %d", served)
	}

	now = now.Add(2 * time.Minute)
	set, err = f.Fetch(ctx)
	if err != nil {
		t.Fatalf("revalidating Fetch failed: %v", err)
	}
	if len(set.Keys) != 1 {
		t.Fatalf("revalidated set = %+v", set)
	}
	if notModified != 1 {
		t.Fatalf("notModified = %d, want 1", notModified)
	}
	mu.Lock()
	second := requests[1]
	mu.Unlock()
	if second.ETag != `"v1"` || second.LastModified != "lm1" {
		t.Fatalf("revalidation request = %+v, want cached validators", second)
	}
	if _, err := f.ForceRefresh(ctx); err != nil {
		t.Fatalf("ForceRefresh failed: %v", err)
	}
	if notModified != 2 {
		t.Fatalf("notModified after ForceRefresh = %d, want 2", notModified)
	}

	now = now.Add(10 * time.Minute)
	key, err := f.Key(ctx, "k1")
	if err != nil {
		t.Fatalf("Key(k1) failed: %v", err)
	}
	if key.Kid != "k1" {
		t.Fatalf("key kid = %q", key.Kid)
	}
	if notModified != 3 {
		t.Fatalf("stale known kid did not revalidate: notModified = %d", notModified)
	}
	if _, err := f.Key(ctx, "missing"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("Key(missing) error = %v, want ErrKeyNotFound", err)
	}
	if notModified != 3 {
		t.Fatalf("rate limit did not hold: notModified = %d", notModified)
	}
	now = now.Add(2 * time.Minute)
	if _, err := f.Key(ctx, "missing"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("Key(missing) error = %v, want ErrKeyNotFound", err)
	}
	if notModified != 4 {
		t.Fatalf("unknown kid did not refresh: notModified = %d", notModified)
	}
	if served != 1 {
		t.Fatalf("transport served %d bodies, want 1", served)
	}

	header := Header{"kid": "k1"}
	resolved, err := f.Resolver().ResolveKey(ctx, header)
	if err != nil {
		t.Fatalf("Resolver failed: %v", err)
	}
	if resolved.Kid != "k1" {
		t.Fatalf("resolved kid = %q", resolved.Kid)
	}
}

func TestFetcherRotation(t *testing.T) {
	var mu sync.Mutex
	body := testJWKSBody(t, "old")
	fetch := func(ctx context.Context, req FetchRequest) (*FetchResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		return &FetchResponse{StatusCode: statusOK, Body: body, ETag: `"rotating"`}, nil
	}

	f, err := NewFetcher("https://op.example/jwks", FetcherOptions{Fetch: fetch})
	if err != nil {
		t.Fatalf("NewFetcher failed: %v", err)
	}
	ctx := context.Background()
	if _, err := f.Fetch(ctx); err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if _, err := f.Cache().Get("old"); err != nil {
		t.Fatalf("Get(old) failed: %v", err)
	}
	mu.Lock()
	body = testJWKSBody(t, "new")
	mu.Unlock()
	if _, err := f.ForceRefresh(ctx); err != nil {
		t.Fatalf("ForceRefresh failed: %v", err)
	}
	if _, err := f.Cache().Get("new"); err != nil {
		t.Fatalf("Get(new) failed: %v", err)
	}
	if _, err := f.Cache().Get("old"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("Get(old) after rotation error = %v, want ErrKeyNotFound", err)
	}
}

func TestFetcherErrors(t *testing.T) {
	if _, err := NewFetcher("ftp://example.com/jwks.json", FetcherOptions{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("ftp URL error = %v, want ErrInvalidConfig", err)
	}
	if _, err := NewFetcher("not a url", FetcherOptions{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("relative URL error = %v, want ErrInvalidConfig", err)
	}
	if _, err := NewFetcher("https://op.example/jwks", FetcherOptions{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil transport error = %v, want ErrInvalidConfig", err)
	}

	ok := func(body []byte) FetchFunc {
		return func(context.Context, FetchRequest) (*FetchResponse, error) {
			return &FetchResponse{StatusCode: statusOK, Body: body}, nil
		}
	}

	tooLarge, err := NewFetcher("https://op.example/jwks", FetcherOptions{
		Fetch:       ok([]byte(strings.Repeat("x", 1024))),
		MaxBodySize: 128,
	})
	if err != nil {
		t.Fatalf("NewFetcher failed: %v", err)
	}
	if _, err := tooLarge.Fetch(context.Background()); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversized body error = %v, want ErrResponseTooLarge", err)
	}

	badBody, err := NewFetcher("https://op.example/jwks", FetcherOptions{Fetch: ok([]byte("not json"))})
	if err != nil {
		t.Fatalf("NewFetcher failed: %v", err)
	}
	if _, err := badBody.Fetch(context.Background()); !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("invalid body error = %v, want ErrFetchFailed", err)
	}

	always304, err := NewFetcher("https://op.example/jwks", FetcherOptions{
		Fetch: func(context.Context, FetchRequest) (*FetchResponse, error) {
			return &FetchResponse{StatusCode: statusNotModified}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewFetcher failed: %v", err)
	}
	if _, err := always304.Fetch(context.Background()); !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("304 without cache error = %v, want ErrFetchFailed", err)
	}

	failing, err := NewFetcher("https://op.example/jwks", FetcherOptions{
		Fetch: func(context.Context, FetchRequest) (*FetchResponse, error) {
			return &FetchResponse{StatusCode: 500}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewFetcher failed: %v", err)
	}
	if _, err := failing.Fetch(context.Background()); !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("500 error = %v, want ErrFetchFailed", err)
	}

	empty, err := NewFetcher("https://op.example/jwks", FetcherOptions{
		Fetch: func(context.Context, FetchRequest) (*FetchResponse, error) { return nil, nil },
	})
	if err != nil {
		t.Fatalf("NewFetcher failed: %v", err)
	}
	if _, err := empty.Fetch(context.Background()); !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("nil response error = %v, want ErrFetchFailed", err)
	}

	boom := errors.New("transport down")
	broken, err := NewFetcher("https://op.example/jwks", FetcherOptions{
		Fetch: func(context.Context, FetchRequest) (*FetchResponse, error) { return nil, boom },
	})
	if err != nil {
		t.Fatalf("NewFetcher failed: %v", err)
	}
	if _, err := broken.Fetch(context.Background()); !errors.Is(err, boom) || !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("transport error = %v, want boom and ErrFetchFailed", err)
	}
}

func TestFetcherRefreshFailureKeepsCachedKey(t *testing.T) {
	body := testJWKSBody(t, "k1")
	var fail atomic.Bool
	fetch := func(ctx context.Context, req FetchRequest) (*FetchResponse, error) {
		if fail.Load() {
			return nil, errors.New("outage")
		}
		return &FetchResponse{StatusCode: statusOK, Body: body}, nil
	}
	now := time.Unix(1700000000, 0)
	f, err := NewFetcher("https://op.example/jwks", FetcherOptions{
		Fetch:    fetch,
		CacheTTL: time.Minute,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewFetcher failed: %v", err)
	}
	ctx := context.Background()
	if _, err := f.Fetch(ctx); err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	fail.Store(true)
	now = now.Add(2 * time.Minute)
	key, err := f.Key(ctx, "k1")
	if err != nil {
		t.Fatalf("Key(k1) after refresh failure = %v, want the cached key", err)
	}
	if key.Kid != "k1" {
		t.Fatalf("key kid = %q", key.Kid)
	}
}
