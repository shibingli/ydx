package jose

import (
	"context"
	"net/url"
	"sync"
	"time"

	"github.com/shibingli/ydx/errs"
)

// The default JWKS fetch policy. | 默认 JWKS 抓取策略。
const (
	// DefaultJWKSFetchTTL is how long a fetched key set is served without revalidation. | DefaultJWKSFetchTTL 是获取的密钥集在无需重新校验情况下的服务时长。
	DefaultJWKSFetchTTL = 5 * time.Minute
	// DefaultJWKSMinRefreshInterval bounds how often an unknown kid may force a refresh. | DefaultJWKSMinRefreshInterval 限制未知 kid 触发刷新的最低间隔。
	DefaultJWKSMinRefreshInterval = 30 * time.Second
	// DefaultJWKSMaxBodySize is the largest accepted JWKS response body. | DefaultJWKSMaxBodySize 是接受的最大 JWKS 响应体。
	DefaultJWKSMaxBodySize = 1 << 20
)

// JWKS response status codes understood by the fetch state machine. | 抓取状态机识别的 JWKS 响应状态码。
const (
	statusOK          = 200
	statusNotModified = 304
)

// KeySetSource produces a key set, typically from a remote document. | KeySetSource 生成密钥集，通常来自远程文档。
type KeySetSource interface {
	// Fetch returns the current key set. | Fetch 返回当前密钥集。
	Fetch(ctx context.Context) (*KeySet, error)
}

// KeySetSourceFunc adapts a function to KeySetSource. | KeySetSourceFunc 把函数适配为
// KeySetSource。
type KeySetSourceFunc func(ctx context.Context) (*KeySet, error)

// Fetch calls f(ctx). | Fetch 调用 f(ctx)。
func (f KeySetSourceFunc) Fetch(ctx context.Context) (*KeySet, error) {
	if f == nil {
		return nil, errs.Detail(ErrInvalidConfig, "nil key set source | 密钥集来源为 nil")
	}
	return f(ctx)
}

// FetchRequest is one transport-neutral JWKS retrieval request. The net/http transport in
// github.com/shibingli/ydx/auth/router/token/jose fills it from a conditional GET. | FetchRequest
// 是一次与传输无关的 JWKS 获取请求。github.com/shibingli/ydx/auth/router/token/jose 中的
// net/http 传输层用条件 GET 填充它。
type FetchRequest struct {
	// URL is the absolute JWKS endpoint. | URL 是绝对 JWKS 端点。
	URL string
	// ETag is the cached ETag validator, or empty on the first fetch. | ETag 是缓存的 ETag 校验值，
	// 首次获取时为空。
	ETag string
	// LastModified is the cached Last-Modified validator, or empty on the first fetch. | LastModified
	// 是缓存的 Last-Modified 校验值，首次获取时为空。
	LastModified string
	// MaxBodySize is the largest body the transport should return. Reading MaxBodySize+1 bytes lets
	// Fetcher distinguish an oversized body from one at the limit. | MaxBodySize 是传输层应返回的
	// 最大正文。读取 MaxBodySize+1 字节使 Fetcher 能区分超限正文与恰好达到上限的正文。
	MaxBodySize int64
}

// FetchResponse is the transport result of one JWKS GET. | FetchResponse 是一次 JWKS GET 的传输结果。
type FetchResponse struct {
	// ETag is the response ETag validator, or empty when absent. | ETag 是响应 ETag 校验值，缺失时为空。
	ETag string
	// LastModified is the response Last-Modified validator, or empty when absent. | LastModified 是
	// 响应 Last-Modified 校验值，缺失时为空。
	LastModified string
	// Body is the response body; it may be nil for a 304 response. | Body 是响应正文；304 响应时可为 nil。
	Body []byte
	// StatusCode is the HTTP status code. | StatusCode 是 HTTP 状态码。
	StatusCode int
}

// FetchFunc performs one conditional GET and returns its transport result. It must keep the
// request streaming-free (the body is a JWKS document), read at most req.MaxBodySize+1 bytes and
// never rewrite a 304 response into a 200. Transport errors are wrapped by Fetcher with
// ErrFetchFailed. | FetchFunc 执行一次条件 GET 并返回传输结果。它不得对正文做流式特殊处理（正文是
// JWKS 文档），最多读取 req.MaxBodySize+1 字节，且不得把 304 响应改写为 200。传输错误由 Fetcher
// 包装为 ErrFetchFailed。
type FetchFunc func(ctx context.Context, req FetchRequest) (*FetchResponse, error)

// FetcherOptions configures a Fetcher. | FetcherOptions 配置 Fetcher。
type FetcherOptions struct {
	// Fetch performs the transport exchange; it is required. | Fetch 执行传输交换，必填。
	Fetch FetchFunc
	// Cache is the key cache to publish into; nil creates a fresh cache. | Cache 是用于发布的密钥缓存；为空时创建新缓存。
	Cache *Cache
	// Now overrides the clock; nil uses time.Now. | Now 用于替换时钟；为空时使用 time.Now。
	Now func() time.Time
	// CacheTTL is the freshness lifetime; zero uses DefaultJWKSFetchTTL. | CacheTTL 是新鲜度时长；零值使用 DefaultJWKSFetchTTL。
	CacheTTL time.Duration
	// MinRefreshInterval bounds unknown-kid refreshes; zero uses DefaultJWKSMinRefreshInterval. | MinRefreshInterval 限制未知 kid 刷新频率；零值使用 DefaultJWKSMinRefreshInterval。
	MinRefreshInterval time.Duration
	// MaxBodySize caps the response body; zero uses DefaultJWKSMaxBodySize. | MaxBodySize 限制响应体；零值使用 DefaultJWKSMaxBodySize。
	MaxBodySize int64
}

// Fetcher downloads and caches a JWKS document through an injected FetchFunc. | Fetcher 通过注入的
// FetchFunc 下载并缓存 JWKS 文档。
//
// The state machine — TTL caching, ETag and Last-Modified revalidation, a hard body-size limit and
// a forced refresh when a token names an unknown kid — is transport-neutral; the net/http transport
// is supplied by github.com/shibingli/ydx/auth/router/token/jose. A Fetcher is safe for concurrent
// use. | 其状态机（TTL 缓存、ETag 与 Last-Modified 重新校验、硬性正文大小限制，以及令牌引用未知 kid
// 时强制刷新）与传输无关；net/http 传输由 github.com/shibingli/ydx/auth/router/token/jose 提供。
// Fetcher 可安全并发使用。
type Fetcher struct {
	fetchedAt    time.Time
	lastAttempt  time.Time
	fetch        FetchFunc
	cache        *Cache
	now          func() time.Time
	url          string
	etag         string
	lastModified string
	ttl          time.Duration
	minRefresh   time.Duration
	maxBody      int64

	mu        sync.Mutex
	haveCache bool
}

// NewFetcher returns a Fetcher for the absolute HTTP or HTTPS JWKS URL. opts.Fetch is required;
// the net/http transport lives in github.com/shibingli/ydx/auth/router/token/jose. | NewFetcher
// 返回用于绝对 HTTP 或 HTTPS JWKS URL 的 Fetcher。opts.Fetch 必填；net/http 传输位于
// github.com/shibingli/ydx/auth/router/token/jose。
func NewFetcher(rawURL string, opts FetcherOptions) (*Fetcher, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errs.Detail(ErrInvalidConfig, "invalid JWKS URL %[1]q | 非法 JWKS URL %[1]q", rawURL)
	}
	if opts.Fetch == nil {
		return nil, errs.Detail(ErrInvalidConfig, "JWKS fetch transport is required | 需要 JWKS 抓取传输")
	}
	cache := opts.Cache
	if cache == nil {
		cache = NewCache()
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	f := &Fetcher{
		fetch:      opts.Fetch,
		cache:      cache,
		url:        rawURL,
		now:        now,
		ttl:        opts.CacheTTL,
		minRefresh: opts.MinRefreshInterval,
		maxBody:    opts.MaxBodySize,
	}
	if f.ttl <= 0 {
		f.ttl = DefaultJWKSFetchTTL
	}
	if f.minRefresh <= 0 {
		f.minRefresh = DefaultJWKSMinRefreshInterval
	}
	if f.maxBody <= 0 {
		f.maxBody = DefaultJWKSMaxBodySize
	}
	return f, nil
}

// URL returns the configured JWKS endpoint. | URL 返回配置的 JWKS 端点。
func (f *Fetcher) URL() string { return f.url }

// Cache returns the cache the fetcher publishes into. | Cache 返回 Fetcher 发布到的缓存。
func (f *Fetcher) Cache() *Cache { return f.cache }

// Fetch returns the cached set while it is fresh, otherwise revalidates it through FetchFunc. |
// Fetch 在缓存新鲜时返回缓存集合，否则通过 FetchFunc 重新校验。
//
// A 304 response keeps the cached set and refreshes its freshness deadline. | 304 响应保留缓存
// 集合并刷新其新鲜度期限。
func (f *Fetcher) Fetch(ctx context.Context) (*KeySet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetchLocked(ctx, false)
}

// ForceRefresh revalidates the key set through FetchFunc regardless of the cache TTL. | ForceRefresh
// 无视缓存 TTL，通过 FetchFunc 重新校验密钥集。
func (f *Fetcher) ForceRefresh(ctx context.Context) (*KeySet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetchLocked(ctx, true)
}

// Key returns the key named by kid, refreshing once when the kid is unknown. | Key 返回 kid 指定的
// 密钥，在 kid 未知时刷新一次。
//
// A failed refresh still returns a cached key that matches a known kid, so a temporary JWKS
// outage does not invalidate every token. Unknown kids are rate-limited by
// MinRefreshInterval to keep hostile tokens from driving unbounded fetches. | 刷新失败时，若缓存中
// 存在该 kid 指定的密钥，仍返回该密钥，因此短暂的 JWKS 故障不会使所有令牌失效。未知 kid 受
// MinRefreshInterval 限速，避免恶意令牌驱动无界获取。
func (f *Fetcher) Key(ctx context.Context, kid string) (*Key, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	now := f.now()
	if f.haveCache {
		if k, err := f.cache.Get(kid); err == nil {
			if now.Sub(f.fetchedAt) < f.ttl {
				return k, nil
			}
			if _, refreshErr := f.fetchLocked(ctx, true); refreshErr == nil {
				if fresh, err := f.cache.Get(kid); err == nil {
					return fresh, nil
				}
			}
			return k, nil
		}
	}
	if !f.lastAttempt.IsZero() && now.Sub(f.lastAttempt) < f.minRefresh {
		return nil, errs.Detail(ErrKeyNotFound, "kid=%[1]q | kid=%[1]q", kid)
	}
	if _, err := f.fetchLocked(ctx, true); err != nil {
		return nil, err
	}
	return f.cache.Get(kid)
}

// Resolver returns a KeyResolver backed by the fetcher and its unknown-kid refresh. | Resolver
// 返回由 Fetcher 及其未知 kid 刷新支持的 KeyResolver。
func (f *Fetcher) Resolver() KeyResolver {
	return KeyResolverFunc(func(ctx context.Context, header Header) (*Key, error) {
		return f.Key(ctx, header.String("kid"))
	})
}

// fetchLocked performs one conditional fetch. The caller must hold f.mu. | fetchLocked 执行一次条件
// 获取。调用方必须持有 f.mu。
func (f *Fetcher) fetchLocked(ctx context.Context, force bool) (*KeySet, error) {
	now := f.now()
	if !force && f.haveCache && now.Sub(f.fetchedAt) < f.ttl {
		return f.cache.Snapshot(), nil
	}
	req := FetchRequest{URL: f.url, MaxBodySize: f.maxBody}
	if f.haveCache {
		req.ETag = f.etag
		req.LastModified = f.lastModified
	}
	f.lastAttempt = now
	resp, err := f.fetch(ctx, req)
	if err != nil {
		return nil, errs.WrapDetail(err, ErrFetchFailed, "fetch JWKS | 获取 JWKS")
	}
	if resp == nil {
		return nil, errs.Detail(ErrFetchFailed, "fetch transport returned no response | 抓取传输未返回响应")
	}

	switch {
	case resp.StatusCode == statusNotModified:
		if !f.haveCache {
			return nil, errs.Detail(ErrFetchFailed, "304 without cached key set | 304 但无缓存密钥集")
		}
		f.fetchedAt = now
		return f.cache.Snapshot(), nil
	case resp.StatusCode != statusOK:
		return nil, errs.Detail(ErrFetchFailed, "status %[1]d | 状态码 %[1]d", resp.StatusCode)
	}

	if int64(len(resp.Body)) > f.maxBody {
		return nil, errs.Detail(ErrResponseTooLarge, "body exceeds %[1]d bytes | 正文超过 %[1]d 字节", f.maxBody)
	}
	set, err := ParseKeySet(resp.Body)
	if err != nil {
		return nil, errs.WrapDetail(err, ErrFetchFailed, "decode JWKS | 解码 JWKS")
	}
	f.cache.Set(set)
	f.etag = resp.ETag
	f.lastModified = resp.LastModified
	f.fetchedAt = now
	f.haveCache = true
	return set, nil
}
