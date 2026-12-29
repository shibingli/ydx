package cas

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"time"

	corecas "github.com/shibingli/ydx/auth/protocol/cas"
)

// Default HTTP timeouts. | 默认 HTTP 超时。
const defaultHTTPDoerTimeout = 10 * time.Second

// netHTTPDoer implements corecas.HTTPDoer over net/http. | netHTTPDoer 经 net/http 实现
// corecas.HTTPDoer。
type netHTTPDoer struct {
	client *http.Client
}

// NewHTTPDoer returns a net/http backed corecas.HTTPDoer with a 10 second timeout that refuses
// redirects, so an HTTPS callback cannot be downgraded to plain HTTP. | NewHTTPDoer 返回基于
// net/http 的 corecas.HTTPDoer，超时 10 秒且拒绝重定向，避免 HTTPS 回调被降级为明文 HTTP。
func NewHTTPDoer() corecas.HTTPDoer {
	return NewHTTPDoerWithClient(nil)
}

// NewHTTPDoerWithClient returns a corecas.HTTPDoer over client. Nil uses the safe default. |
// NewHTTPDoerWithClient 返回基于 client 的 corecas.HTTPDoer。空值使用安全默认客户端。
func NewHTTPDoerWithClient(client *http.Client) corecas.HTTPDoer {
	if client == nil {
		client = &http.Client{
			Timeout: defaultHTTPDoerTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &netHTTPDoer{client: client}
}

// Do implements corecas.HTTPDoer. | Do 实现 corecas.HTTPDoer。
func (d *netHTTPDoer) Do(ctx context.Context, request *corecas.HTTPRequest) (*corecas.HTTPResponse, error) {
	if request == nil {
		return nil, corecas.ErrHTTPTransport
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var body io.Reader
	if request.Body != nil {
		body = bytes.NewReader(request.Body)
	}
	httpRequest, err := http.NewRequestWithContext(ctx, request.Method, request.URL, body)
	if err != nil {
		return nil, err
	}
	for key, value := range request.Header {
		httpRequest.Header.Set(key, value)
	}
	response, err := d.client.Do(httpRequest)
	if err != nil {
		return nil, err
	}
	return &corecas.HTTPResponse{
		Body:       response.Body,
		Header:     response.Header,
		StatusCode: response.StatusCode,
	}, nil
}

// NewServer builds a core CAS server with the default net/http doer installed when config leaves it
// empty. | NewServer 构建核心 CAS 服务端；config 未设置时安装默认 net/http doer。
func NewServer(config corecas.ServerConfig) (*corecas.Server, error) {
	if config.HTTPDoer == nil {
		config.HTTPDoer = NewHTTPDoer()
	}
	return corecas.NewServer(config)
}

// NewClient builds a core CAS client with the default net/http doer installed when config leaves it
// empty. | NewClient 构建核心 CAS 客户端；config 未设置时安装默认 net/http doer。
func NewClient(config corecas.ClientConfig) (*corecas.Client, error) {
	if config.HTTPDoer == nil {
		config.HTTPDoer = NewHTTPDoer()
	}
	return corecas.NewClient(config)
}

// httpCookie converts a transport-neutral cookie to a net/http cookie. | httpCookie 把传输无关
// Cookie 转换为 net/http Cookie。
func httpCookie(cookie *corecas.Cookie) *http.Cookie {
	if cookie == nil {
		return nil
	}
	return &http.Cookie{
		Name:     cookie.Name,
		Value:    cookie.Value,
		Path:     cookie.Path,
		Domain:   cookie.Domain,
		Expires:  cookie.Expires,
		MaxAge:   cookie.MaxAge,
		HttpOnly: cookie.HttpOnly,
		Secure:   cookie.Secure,
		SameSite: sameSite(cookie.SameSite),
	}
}

// sameSite converts the core SameSite policy. | sameSite 转换核心 SameSite 策略。
func sameSite(value corecas.SameSite) http.SameSite {
	switch value {
	case corecas.SameSiteStrict:
		return http.SameSiteStrictMode
	case corecas.SameSiteNone:
		return http.SameSiteNoneMode
	default:
		return http.SameSiteLaxMode
	}
}
