package oauth2

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// requireFetchError asserts an RFC 9101 fetch error code. | requireFetchError 断言 RFC 9101 抓取错误码。
func requireFetchError(t *testing.T, err error, code string) {
	t.Helper()
	var oauthErr *Error
	if !errors.As(err, &oauthErr) || oauthErr.Code != code {
		t.Fatalf("error = %v want code %q", err, code)
	}
}

// fakeURIFetcher serves a fixed request object and counts fetches. | fakeURIFetcher 提供固定请求对象并
// 统计抓取次数。
type fakeURIFetcher struct {
	body        string
	contentType string
	status      int
	err         error
	fetches     int32
}

// Fetch implements Fetcher. | Fetch 实现 Fetcher。
func (f *fakeURIFetcher) Fetch(context.Context, *FetchRequest) (*FetchResult, error) {
	atomic.AddInt32(&f.fetches, 1)
	if f.err != nil {
		return nil, f.err
	}
	header := map[string][]string{}
	if f.contentType != "" {
		header["Content-Type"] = []string{f.contentType}
	}
	return &FetchResult{Status: f.status, Header: header, Body: []byte(f.body)}, nil
}

func TestRequestURIFetchErrors(t *testing.T) {
	key, _ := newTestJWTKey(t)
	verifier, _ := pkcePair(t)
	object := signRequestObject(t, key, requestObjectClaims("web", codeAuthorizationValues(flowClient(), verifier), flowNow))
	cases := []struct {
		name        string
		body        string
		contentType string
		status      int
		maxSize     int64
		want        string
	}{
		{
			name:        "bad content type",
			body:        object,
			contentType: "text/html",
			status:      200,
			want:        ErrorInvalidRequestURI,
		},
		{
			name:        "non 200",
			body:        object,
			contentType: "application/jwt",
			status:      500,
			want:        ErrorInvalidRequestURI,
		},
		{
			name:        "oversized",
			body:        object,
			contentType: "application/jwt",
			status:      200,
			maxSize:     8,
			want:        ErrorInvalidRequestURI,
		},
		{
			name:        "empty",
			body:        "",
			contentType: "application/jwt",
			status:      200,
			want:        ErrorInvalidRequestURI,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fetcher := &fakeURIFetcher{body: tc.body, contentType: tc.contentType, status: tc.status}
			client := flowClient()
			client.RequestURIs = []string{"https://client.example/object"}
			cache := newRequestURICache(RequestURIConfig{
				Enabled:             true,
				RequireRegistration: true,
				MaxSize:             tc.maxSize,
			}, fetcher, func() time.Time { return flowNow })
			_, err := cache.Fetch(context.Background(), client, "https://client.example/object")
			requireFetchError(t, err, tc.want)
		})
	}
}

func TestRequestURIFetchFailure(t *testing.T) {
	fetcher := &fakeURIFetcher{err: errors.New("network down")}
	cache := newRequestURICache(RequestURIConfig{
		Enabled:             true,
		RequireRegistration: true,
	}, fetcher, func() time.Time { return flowNow })
	client := flowClient()
	client.RequestURIs = []string{"https://client.example/object"}
	_, err := cache.Fetch(context.Background(), client, "https://client.example/object")
	requireFetchError(t, err, ErrorInvalidRequestURI)
}

func TestRequestURIMissingFetcher(t *testing.T) {
	cache := newRequestURICache(RequestURIConfig{
		Enabled:             true,
		RequireRegistration: true,
	}, nil, func() time.Time { return flowNow })
	client := flowClient()
	client.RequestURIs = []string{"https://client.example/object"}
	_, err := cache.Fetch(context.Background(), client, "https://client.example/object")
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("error = %v, want ErrInvalidConfig | 错误 = %v，期望 ErrInvalidConfig", err, err)
	}
}

func TestRequestURIValidationRules(t *testing.T) {
	registered := flowClient()
	registered.RequestURIs = []string{
		"https://client.example/object",
		"https://client.example:8443/object",
	}
	caches := map[string]*requestURICache{
		"registration": newRequestURICache(RequestURIConfig{
			Enabled:             true,
			RequireRegistration: true,
		}, nil, func() time.Time { return flowNow }),
		"hosts": newRequestURICache(RequestURIConfig{
			Enabled:      true,
			AllowedHosts: []string{"client.example", "https://api.example:9443"},
		}, nil, func() time.Time { return flowNow }),
		"loopback": newRequestURICache(RequestURIConfig{
			Enabled:       true,
			AllowLoopback: true,
			AllowedHosts:  []string{"127.0.0.1:8080"},
		}, nil, func() time.Time { return flowNow }),
	}
	cases := []struct {
		name    string
		cache   *requestURICache
		client  *Client
		uri     string
		wantErr bool
	}{
		{name: "registered", cache: caches["registration"], client: registered, uri: "https://client.example/object"},
		{name: "registered with port", cache: caches["registration"], client: registered, uri: "https://client.example:8443/object"},
		{name: "unregistered", cache: caches["registration"], client: registered, uri: "https://client.example/other", wantErr: true},
		{name: "unregistered query differs", cache: caches["registration"], client: registered, uri: "https://client.example/object?x=1", wantErr: true},
		{name: "empty", cache: caches["registration"], client: registered, uri: "", wantErr: true},
		{name: "too long", cache: caches["registration"], client: registered, uri: "https://client.example/" + strings.Repeat("a", 2100), wantErr: true},
		{name: "relative", cache: caches["registration"], client: registered, uri: "/object", wantErr: true},
		{name: "userinfo", cache: caches["registration"], client: registered, uri: "https://user@client.example/object", wantErr: true},
		{name: "fragment", cache: caches["registration"], client: registered, uri: "https://client.example/object#frag", wantErr: true},
		{name: "ftp", cache: caches["registration"], client: registered, uri: "ftp://client.example/object", wantErr: true},
		{name: "plain http public", cache: caches["registration"], client: registered, uri: "http://client.example/object", wantErr: true},
		{name: "nil client", cache: caches["registration"], client: nil, uri: "https://client.example/object", wantErr: true},
		{name: "loopback denied", cache: caches["registration"], client: registered, uri: "https://127.0.0.1/object", wantErr: true},
		{name: "private ip", cache: caches["registration"], client: registered, uri: "https://10.1.2.3/object", wantErr: true},
		{name: "loopback allowed", cache: caches["loopback"], client: registered, uri: "http://127.0.0.1:8080/object"},
		{name: "host allowed", cache: caches["hosts"], client: registered, uri: "https://client.example/anything"},
		{name: "host with port allowed", cache: caches["hosts"], client: registered, uri: "https://api.example:9443/anything"},
		{name: "host denied", cache: caches["hosts"], client: registered, uri: "https://evil.example/object", wantErr: true},
		{name: "wrong port denied", cache: caches["hosts"], client: registered, uri: "https://api.example:9444/anything", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.cache.validateURI(tc.client, tc.uri)
			if tc.wantErr {
				requireFetchError(t, err, ErrorInvalidRequestURI)
				return
			}
			if err != nil {
				t.Fatalf("validateURI: %v", err)
			}
		})
	}
}

func TestRequestURICacheAndSingleUse(t *testing.T) {
	fetcher := &fakeURIFetcher{body: "signed-object", contentType: "application/jwt", status: 200}
	objectURI := "https://client.example/object"
	client := flowClient()
	client.RequestURIs = []string{objectURI}

	now := flowNow
	clock := func() time.Time { return now }
	cache := newRequestURICache(RequestURIConfig{
		Enabled:             true,
		RequireRegistration: true,
		CacheTTL:            time.Minute,
	}, fetcher, clock)
	for i := 0; i < 2; i++ {
		got, err := cache.Fetch(context.Background(), client, objectURI)
		if err != nil || got != fetcher.body {
			t.Fatalf("fetch %d = %q err=%v", i, got, err)
		}
	}
	if got := atomic.LoadInt32(&fetcher.fetches); got != 1 {
		t.Fatalf("cached fetches = %d want 1", got)
	}
	now = now.Add(2 * time.Minute)
	if _, err := cache.Fetch(context.Background(), client, objectURI); err != nil {
		t.Fatalf("refetch: %v", err)
	}
	if got := atomic.LoadInt32(&fetcher.fetches); got != 2 {
		t.Fatalf("refetches = %d want 2", got)
	}

	now = flowNow
	single := newRequestURICache(RequestURIConfig{
		Enabled:             true,
		RequireRegistration: true,
		CacheTTL:            time.Minute,
		SingleUse:           true,
	}, fetcher, clock)
	if _, err := single.Fetch(context.Background(), client, objectURI); err != nil {
		t.Fatalf("first single-use fetch: %v", err)
	}
	_, err := single.Fetch(context.Background(), client, objectURI)
	requireFetchError(t, err, ErrorInvalidRequestURI)
	// The single-use record expires together with the cache TTL. | 一次性记录随缓存 TTL 一起过期。
	now = now.Add(2 * time.Minute)
	if _, err := single.Fetch(context.Background(), client, objectURI); err != nil {
		t.Fatalf("fetch after single-use expiry: %v", err)
	}

	noCache := newRequestURICache(RequestURIConfig{
		Enabled:             true,
		RequireRegistration: true,
		CacheTTL:            -1,
	}, fetcher, clock)
	before := atomic.LoadInt32(&fetcher.fetches)
	if _, err := noCache.Fetch(context.Background(), client, objectURI); err != nil {
		t.Fatal(err)
	}
	if _, err := noCache.Fetch(context.Background(), client, objectURI); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&fetcher.fetches); got != before+2 {
		t.Fatalf("no-cache fetches = %d want %d", got, before+2)
	}
}

func TestRequestURICacheCapacity(t *testing.T) {
	cache := newRequestURICache(RequestURIConfig{
		Enabled:      true,
		AllowedHosts: []string{"client.example"},
		CacheTTL:     time.Minute,
	}, nil, func() time.Time { return flowNow })
	for i := 0; i < requestObjectCacheCapacity+8; i++ {
		cache.store("https://client.example/object?i="+strconv.Itoa(i), "body")
	}
	if len(cache.entries) != requestObjectCacheCapacity {
		t.Fatalf("cache size = %d want %d", len(cache.entries), requestObjectCacheCapacity)
	}
}

func TestRequestURISingleUseCapacity(t *testing.T) {
	cache := newRequestURICache(RequestURIConfig{
		Enabled:   true,
		CacheTTL:  time.Minute,
		SingleUse: true,
	}, nil, func() time.Time { return flowNow })
	for i := 0; i < requestURISingleUseCapacity+8; i++ {
		if !cache.beginUse("https://client.example/object?i=" + strconv.Itoa(i)) {
			t.Fatalf("beginUse(%d) reported a duplicate", i)
		}
	}
	if len(cache.used) != requestURISingleUseCapacity {
		t.Fatalf("single-use size = %d want %d", len(cache.used), requestURISingleUseCapacity)
	}
}

func TestRequestURIHelpers(t *testing.T) {
	if !requestObjectContentType("application/oauth-authz-req+jwt; charset=utf-8") {
		t.Fatal("request object media type rejected")
	}
	if !requestObjectContentType("") || !requestObjectContentType("application/octet-stream") {
		t.Fatal("generic media type rejected")
	}
	if requestObjectContentType("application/json") {
		t.Fatal("JSON media type accepted")
	}
	if clientAllowsRequestURI(nil, "https://client.example/object") {
		t.Fatal("nil client allows a request URI")
	}
	parsed, err := url.Parse("https://client.example:8443/object")
	if err != nil {
		t.Fatal(err)
	}
	if requestURIHostAllowed(nil, []string{"client.example"}) {
		t.Fatal("nil URL allowed")
	}
	if !requestURIHostAllowed(parsed, []string{"", "client.example:8443"}) {
		t.Fatal("host:port entry rejected")
	}
	if !requestURIHostAllowed(parsed, []string{"https://client.example"}) {
		t.Fatal("scheme entry rejected")
	}
	if requestURIHostAllowed(parsed, []string{"other.example"}) {
		t.Fatal("wrong host allowed")
	}
}
