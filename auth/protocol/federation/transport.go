package federation

import (
	"context"
	"strings"
)

// Header is a transport-neutral HTTP header set used by provider requests. | Header 是提供方请求使用的
// 传输无关 HTTP 头集合。
type Header map[string][]string

// Get returns the first value of key under ASCII case folding. | Get 在 ASCII 大小写折叠下返回 key
// 的第一个值。
func (h Header) Get(key string) string {
	if h == nil {
		return ""
	}
	for name, values := range h {
		if strings.EqualFold(name, key) && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

// Set replaces the values of key. | Set 替换 key 的取值。
func (h Header) Set(key, value string) {
	if h == nil {
		return
	}
	for name := range h {
		if strings.EqualFold(name, key) {
			delete(h, name)
		}
	}
	h[key] = []string{value}
}

// Add appends value to key. | Add 把 value 追加到 key。
func (h Header) Add(key, value string) {
	if h == nil {
		return
	}
	for name := range h {
		if strings.EqualFold(name, key) {
			h[name] = append(h[name], value)
			return
		}
	}
	h[key] = []string{value}
}

// HTTPRequest is a transport-neutral outbound provider request. | HTTPRequest 是传输无关的提供方
// 出站请求。
type HTTPRequest struct {
	// Method is the HTTP method. | Method 是 HTTP 方法。
	Method string
	// URL is the absolute request URL. | URL 是绝对请求 URL。
	URL string
	// Header carries request headers. | Header 保存请求头。
	Header Header
	// Body is the request body. | Body 是请求体。
	Body []byte
}

// HTTPResponse is a transport-neutral provider response. | HTTPResponse 是传输无关的提供方响应。
type HTTPResponse struct {
	// StatusCode is the HTTP status code. | StatusCode 是 HTTP 状态码。
	StatusCode int
	// Header carries response headers. | Header 保存响应头。
	Header Header
	// Body is the complete response body. | Body 是完整响应体。
	Body []byte
}

// HTTPClient performs outbound provider requests. Implementations are supplied by the HTTP adapter
// or by applications that integrate another transport. | HTTPClient 执行提供方出站请求。实现由
// HTTP 适配层提供，或由集成其它传输的应用提供。
type HTTPClient interface {
	// Do executes request and returns its response. | Do 执行 request 并返回响应。
	Do(ctx context.Context, request *HTTPRequest) (*HTTPResponse, error)
}

// fallbackHTTPClient is the package-level fallback client. | fallbackHTTPClient 是包级回退客户端。
var fallbackHTTPClient HTTPClient

// SetDefaultHTTPClient installs the fallback client used when neither a Provider nor a Broker
// configures one. The HTTP adapter package sets a net/http implementation at init time. |
// SetDefaultHTTPClient 安装在 Provider 与 Broker 均未配置客户端时使用的回退客户端。HTTP 适配包在
// init 阶段设置 net/http 实现。
func SetDefaultHTTPClient(client HTTPClient) {
	fallbackHTTPClient = client
}

// DefaultHTTPClient returns the installed fallback client, which may be nil. | DefaultHTTPClient
// 返回已安装的回退客户端，可能为 nil。
func DefaultHTTPClient() HTTPClient {
	return fallbackHTTPClient
}

// Transport-neutral HTTP methods and status values used for provider requests. | 提供方请求使用的
// 传输无关 HTTP 方法与状态值。
const (
	methodGet             = "GET"
	methodPost            = "POST"
	statusOK              = 200
	statusMultipleChoices = 300
)

// SameSite selects the browser SameSite mode of the federation binding cookie. | SameSite 选择联合
// 绑定 Cookie 的浏览器 SameSite 模式。
type SameSite int

// The supported SameSite modes. | 支持的 SameSite 模式。
const (
	// SameSiteDefault leaves the browser default. | SameSiteDefault 使用浏览器默认值。
	SameSiteDefault SameSite = iota
	// SameSiteLax sends the cookie on top-level navigations. | SameSiteLax 在顶层导航时发送 Cookie。
	SameSiteLax
	// SameSiteStrict sends the cookie only for same-site requests. | SameSiteStrict 仅在同站请求中发送 Cookie。
	SameSiteStrict
	// SameSiteNone sends the cookie cross-site and requires Secure. | SameSiteNone 跨站发送 Cookie 并要求 Secure。
	SameSiteNone
)
