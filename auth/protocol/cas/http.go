package cas

import (
	"context"
	"io"

	"github.com/shibingli/ydx/errs"
)

// ErrHTTPTransport reports an outbound HTTP operation attempted without a configured HTTPDoer. |
// ErrHTTPTransport 表示未配置 HTTPDoer 时尝试的出站 HTTP 操作。
var ErrHTTPTransport = errs.New("cas: HTTP transport is not configured | cas：未配置 HTTP 传输")

// HTTPRequest is a transport-neutral outbound HTTP request. | HTTPRequest 是传输无关的出站 HTTP 请求。
type HTTPRequest struct {
	// Method is the HTTP method. | Method 是 HTTP 方法。
	Method string
	// URL is the absolute request URL. | URL 是绝对请求 URL。
	URL string
	// Header carries single-valued request headers. | Header 携带单值请求头。
	Header map[string]string
	// Body is the request body, nil for bodyless requests. | Body 是请求正文；无正文请求为 nil。
	Body []byte
}

// HTTPResponse is a transport-neutral outbound HTTP response. The caller must close Body. |
// HTTPResponse 是传输无关的出站 HTTP 响应。调用方必须关闭 Body。
type HTTPResponse struct {
	// Body is the response body. | Body 是响应正文。
	Body io.ReadCloser
	// Header carries the response headers. | Header 携带响应头。
	Header map[string][]string
	// StatusCode is the HTTP status code. | StatusCode 是 HTTP 状态码。
	StatusCode int
}

// HTTPDoer performs the outbound HTTP requests used by PGT callbacks and back-channel logout
// delivery. | HTTPDoer 执行 PGT 回调与后端登出投递使用的出站 HTTP 请求。
type HTTPDoer interface {
	// Do performs request and returns its response. | Do 执行 request 并返回其响应。
	Do(ctx context.Context, request *HTTPRequest) (*HTTPResponse, error)
}

// failingHTTPDoer fails every outbound request closed. | failingHTTPDoer 使每个出站请求失败关闭。
type failingHTTPDoer struct{}

// Do implements HTTPDoer. | Do 实现 HTTPDoer。
func (failingHTTPDoer) Do(context.Context, *HTTPRequest) (*HTTPResponse, error) {
	return nil, ErrHTTPTransport
}
