package jose

import (
	"context"
	"io"
	"net/http"
	"time"

	corejose "github.com/shibingli/ydx/auth/token/jose"
)

// Fetcher is the transport-neutral JWKS fetcher from the core package completed with the net/http
// transport supplied by NewFetcher. | Fetcher 是核心包中与传输无关的 JWKS 抓取器，由 NewFetcher
// 补充 net/http 传输。
type Fetcher = corejose.Fetcher

// FetcherOptions configures a Fetcher. | FetcherOptions 配置 Fetcher。
type FetcherOptions struct {
	// Client is the HTTP client; nil uses a client with DefaultJWKSHTTPTimeout. | Client 是 HTTP
	// 客户端；为空时使用带 DefaultJWKSHTTPTimeout 的客户端。
	Client *http.Client
	// Cache is the key cache to publish into; nil creates a fresh cache. | Cache 是用于发布的密钥缓存；为空时创建新缓存。
	Cache *corejose.Cache
	// Now overrides the clock; nil uses time.Now. | Now 用于替换时钟；为空时使用 time.Now。
	Now func() time.Time
	// CacheTTL is the freshness lifetime; zero uses corejose.DefaultJWKSFetchTTL. | CacheTTL 是
	// 新鲜度时长；零值使用 corejose.DefaultJWKSFetchTTL。
	CacheTTL time.Duration
	// MinRefreshInterval bounds unknown-kid refreshes; zero uses corejose.DefaultJWKSMinRefreshInterval. | MinRefreshInterval 限制未知 kid 刷新频率；零值使用 corejose.DefaultJWKSMinRefreshInterval。
	MinRefreshInterval time.Duration
	// MaxBodySize caps the response body; zero uses corejose.DefaultJWKSMaxBodySize. | MaxBodySize
	// 限制响应体；零值使用 corejose.DefaultJWKSMaxBodySize。
	MaxBodySize int64
}

// NewFetcher returns a Fetcher for the absolute HTTP or HTTPS JWKS URL. | NewFetcher 返回用于绝对
// HTTP 或 HTTPS JWKS URL 的 Fetcher。
//
// The returned fetcher performs conditional GETs through client, supports TTL caching, ETag and
// Last-Modified revalidation, a hard body-size limit and a forced refresh when a token names an
// unknown kid. | 返回的抓取器通过 client 执行条件 GET，支持 TTL 缓存、ETag 与 Last-Modified 重新
// 校验、硬性正文大小限制，以及令牌引用未知 kid 时的强制刷新。
func NewFetcher(rawURL string, opts FetcherOptions) (*Fetcher, error) {
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: DefaultJWKSHTTPTimeout}
	}
	return corejose.NewFetcher(rawURL, corejose.FetcherOptions{
		Fetch:              fetchFunc(client),
		Cache:              opts.Cache,
		CacheTTL:           opts.CacheTTL,
		MinRefreshInterval: opts.MinRefreshInterval,
		MaxBodySize:        opts.MaxBodySize,
		Now:                opts.Now,
	})
}

// fetchFunc adapts an *http.Client to corejose.FetchFunc. | fetchFunc 把 *http.Client 适配为
// corejose.FetchFunc。
func fetchFunc(client *http.Client) corejose.FetchFunc {
	return func(ctx context.Context, req corejose.FetchRequest) (*corejose.FetchResponse, error) {
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, req.URL, nil)
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("Accept", "application/jwk-set+json, application/json")
		if req.ETag != "" {
			httpReq.Header.Set("If-None-Match", req.ETag)
		}
		if req.LastModified != "" {
			httpReq.Header.Set("If-Modified-Since", req.LastModified)
		}
		resp, err := client.Do(httpReq)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()

		out := &corejose.FetchResponse{
			StatusCode:   resp.StatusCode,
			ETag:         resp.Header.Get("ETag"),
			LastModified: resp.Header.Get("Last-Modified"),
		}
		// 304 and non-200 responses are decided by status alone; only a 200 body is parsed. |
		// 304 与非 200 响应仅凭状态判定，只有 200 正文会被解析。
		if resp.StatusCode != http.StatusOK {
			return out, nil
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, req.MaxBodySize+1))
		if err != nil {
			return nil, err
		}
		out.Body = body
		return out, nil
	}
}
