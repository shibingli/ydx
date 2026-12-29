package oauth2

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/errs"
)

// HTTPFetcher retrieves outbound protocol resources over net/http. It refuses redirects and caps
// response bodies. | HTTPFetcher 经 net/http 抓取协议出站资源。它拒绝重定向并限制响应正文。
type HTTPFetcher struct {
	// Client performs requests; nil uses a client with a ten-second timeout. | Client 执行请求；
	// 空值使用带十秒超时的客户端。
	Client *http.Client
	// Timeout bounds each fetch when Client is nil; zero means ten seconds. | Timeout 在 Client
	// 为空时限制每次抓取；零值表示十秒。
	Timeout time.Duration
	// MaxBodyBytes caps the response body; zero means four mebibytes. | MaxBodyBytes 限制响应
	// 正文；零值表示 4 MiB。
	MaxBodyBytes int64
}

// NewHTTPFetcher returns a fetcher over client. | NewHTTPFetcher 返回基于 client 的抓取器。
func NewHTTPFetcher(client *http.Client) *HTTPFetcher {
	return &HTTPFetcher{Client: client}
}

// Fetch performs one outbound request. | Fetch 执行一次出站请求。
func (f *HTTPFetcher) Fetch(ctx context.Context, request *coreoauth2.FetchRequest) (*coreoauth2.FetchResult, error) {
	if request == nil {
		return nil, errs.Detail(coreoauth2.ErrInvalidRequest, "fetch request is nil | 抓取请求为空")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	method := request.Method
	if method == "" {
		method = http.MethodGet
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, request.URL, bytes.NewReader(request.Body))
	if err != nil {
		return nil, errs.Wrap(err, coreoauth2.ErrInvalidRequest)
	}
	for key, values := range request.Header {
		for _, value := range values {
			httpReq.Header.Add(key, value)
		}
	}
	client := f.client(request)
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, errs.Wrap(err, coreoauth2.ErrInvalidRequest)
	}
	defer func() { _ = resp.Body.Close() }()
	limit := f.MaxBodyBytes
	if limit <= 0 {
		limit = 4 << 20
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, errs.Wrap(err, coreoauth2.ErrInvalidRequest)
	}
	if int64(len(body)) > limit {
		return nil, errs.Detail(coreoauth2.ErrInvalidRequest, "response body is too large | 响应正文过大")
	}
	header := make(map[string][]string, len(resp.Header))
	for key, values := range resp.Header {
		header[key] = append([]string(nil), values...)
	}
	return &coreoauth2.FetchResult{Status: resp.StatusCode, Header: header, Body: body}, nil
}

// client returns a no-redirect client, adding a public-address egress guard when requested. | client
// 返回拒绝重定向的客户端，并在请求时添加公网地址出站守卫。
func (f *HTTPFetcher) client(request *coreoauth2.FetchRequest) *http.Client {
	base := f.Client
	if base == nil {
		timeout := f.Timeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		base = &http.Client{Timeout: timeout}
	}
	client := *base
	// A redirect can point at an internal service after the initial URL passed every check, so
	// protocol fetches never follow one. | 重定向可能在初始 URL 通过检查后指向内部服务，因此协议
	// 抓取从不跟随重定向。
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if request.PublicOnly {
		client.Transport = publicOnlyTransport(request.AllowLoopback)
	}
	return &client
}

// publicOnlyTransport returns an egress transport that refuses non-public addresses. |
// publicOnlyTransport 返回拒绝非公网地址的出站传输。
func publicOnlyTransport(allowLoopback bool) *http.Transport {
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			ip := net.ParseIP(strings.Trim(host, "[]"))
			if ip == nil {
				return nil
			}
			if ip.IsLoopback() {
				if allowLoopback {
					return nil
				}
				return errs.Detail(coreoauth2.ErrInvalidRequestURI, "loopback request_uri is not allowed | 不允许回环 request_uri")
			}
			if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
				ip.IsUnspecified() || ip.IsMulticast() {
				return errs.Detail(coreoauth2.ErrInvalidRequestURI, "non-public request_uri address is not allowed | 不允许非公网 request_uri 地址")
			}
			return nil
		},
	}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}
}
