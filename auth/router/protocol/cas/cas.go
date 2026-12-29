// Package cas adapts the github.com/shibingli/ydx/auth/protocol/cas protocol core to net/http and
// the YD router. The core cas package is transport-agnostic; this package owns request parsing,
// response writing, cookies, redirects, status codes and the net/http handlers, and provides the
// net/http implementation of the core HTTPDoer seam. NewServer and NewHandler install it by default
// so PGT callbacks and back-channel logout have a transport; a core server used without any adapter
// fails those outbound requests closed unless ServerConfig.HTTPDoer is set. | Package cas 把
// github.com/shibingli/ydx/auth/protocol/cas 协议核心适配到 net/http 与 YD 路由。核心 cas 包与传输
// 无关；本包负责请求解析、响应写出、Cookie、重定向、状态码与 net/http 处理器，并提供核心 HTTPDoer
// 接缝的 net/http 实现。NewServer 与 NewHandler 默认安装它，使 PGT 回调与后端登出具有传输层；未经
// 任何适配器使用的核心服务端除非设置 ServerConfig.HTTPDoer，否则这些出站请求失败关闭。
package cas

import (
	"net/http"
	"strings"

	corecas "github.com/shibingli/ydx/auth/protocol/cas"
	"github.com/shibingli/ydx/errs"
	ydxrouter "github.com/shibingli/ydx/router"
)

// CSRFProtector guards the login POST against cross-site request forgery. | CSRFProtector 保护登录
// POST 免受跨站请求伪造。
//
// Token is called while rendering the form; Verify is called before credentials are read. The
// default is nil, which disables the check for deployments that rely on SameSite cookies. | 渲染表单
// 时调用 Token；读取凭据前调用 Verify。默认值为 nil，适用于依赖 SameSite Cookie 的部署。
type CSRFProtector interface {
	// Token returns the token for r. | Token 返回 r 的令牌。
	Token(r *http.Request) string
	// Verify reports whether r carries a valid token. | Verify 报告 r 是否携带有效令牌。
	Verify(r *http.Request) bool
}

// ErrorHandler renders non-protocol failures such as a rejected login form. Protocol endpoints
// (validate, serviceValidate, proxyValidate, proxy and samlValidate) always answer with their
// protocol body instead. Implementations must not write ticket identifiers or credentials. |
// ErrorHandler 渲染登录表单被拒绝等非协议失败。协议端点（validate、serviceValidate、
// proxyValidate、proxy 与 samlValidate）始终以协议正文回答。实现不得写入票据标识或凭据。
type ErrorHandler func(w http.ResponseWriter, r *http.Request, status int, err error)

// LoginPageRenderer renders the login and signed-in pages. | LoginPageRenderer 渲染登录与已登录页面。
type LoginPageRenderer func(w http.ResponseWriter, data *corecas.LoginPageData)

// Options configures the HTTP behavior of the CAS adapter. These settings replace the former
// ServerConfig HTTP fields; register with RegisterWithOptions (or build a Handler) to use them. |
// Options 配置 CAS 适配器的 HTTP 行为。这些设置取代原 ServerConfig 的 HTTP 字段；使用
// RegisterWithOptions（或构建 Handler）启用它们。
type Options struct {
	// ErrorHandler renders non-protocol failures; nil writes a plain-text status. | ErrorHandler 渲染
	// 非协议失败；空值写出纯文本状态。
	ErrorHandler ErrorHandler
	// LoginPageRenderer replaces the built-in login and signed-in pages. | LoginPageRenderer 替换内置
	// 登录与已登录页面。
	LoginPageRenderer LoginPageRenderer
	// CSRFProtector guards the login POST. | CSRFProtector 保护登录 POST。
	CSRFProtector CSRFProtector
}

// Handler serves every CAS protocol endpoint over net/http. | Handler 经 net/http 提供全部 CAS 协议端点。
type Handler struct {
	server  *corecas.Server
	options Options
}

// NewHandler returns a Handler over server. It installs the default net/http doer when the core
// server has none, so PGT callbacks and back-channel logout work after adapter registration. |
// NewHandler 返回基于 server 的 Handler。核心服务端未配置时安装默认 net/http doer，使 PGT 回调与
// 后端登出在适配器注册后可用。
func NewHandler(server *corecas.Server, options Options) *Handler {
	if server != nil {
		server.UseHTTPDoer(NewHTTPDoer())
	}
	return &Handler{server: server, options: options}
}

// Server returns the wrapped protocol server. | Server 返回被封装的协议服务端。
func (h *Handler) Server() *corecas.Server {
	if h == nil {
		return nil
	}
	return h.server
}

// Register mounts every CAS protocol endpoint on r under prefix. The prefix may be empty, "cas" or
// "/cas"; it is normalized to "" or "/cas". | Register 在 prefix 下把全部 CAS 协议端点挂载到 r。
// prefix 可以为空、"cas" 或 "/cas"，会被规范化为 "" 或 "/cas"。
func Register(r *ydxrouter.Router, server *corecas.Server, prefix string) {
	RegisterWithOptions(r, server, prefix, Options{})
}

// RegisterWithOptions mounts every CAS protocol endpoint on r under prefix using options. |
// RegisterWithOptions 使用 options 在 prefix 下把全部 CAS 协议端点挂载到 r。
func RegisterWithOptions(r *ydxrouter.Router, server *corecas.Server, prefix string, options Options) {
	if r == nil || server == nil {
		return
	}
	handler := NewHandler(server, options)
	p := normalizePrefix(prefix)
	r.HandleRaw(http.MethodGet, p+"/login", handler.Login)
	r.HandleRaw(http.MethodPost, p+"/login", handler.Login)
	r.HandleRaw(http.MethodGet, p+"/logout", handler.Logout)
	r.HandleRaw(http.MethodPost, p+"/logout", handler.Logout)
	r.HandleRaw(http.MethodGet, p+"/serviceValidate", handler.ServiceValidate)
	r.HandleRaw(http.MethodGet, p+"/p3/serviceValidate", handler.P3ServiceValidate)
	r.HandleRaw(http.MethodGet, p+"/proxyValidate", handler.ProxyValidate)
	r.HandleRaw(http.MethodGet, p+"/p3/proxyValidate", handler.P3ProxyValidate)
	r.HandleRaw(http.MethodGet, p+"/proxy", handler.Proxy)
	r.HandleRaw(http.MethodGet, p+"/validate", handler.Validate)
	r.HandleRaw(http.MethodGet, p+"/samlValidate", handler.SAMLValidate)
	r.HandleRaw(http.MethodPost, p+"/samlValidate", handler.SAMLValidate)
}

// HTTPHandler returns a net/http multiplexer with every protocol endpoint mounted under prefix. |
// HTTPHandler 返回在 prefix 下挂载全部协议端点的 net/http 多路复用器。
func (h *Handler) HTTPHandler(prefix string) http.Handler {
	mux := http.NewServeMux()
	if h == nil || h.server == nil {
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "cas server is not configured", http.StatusInternalServerError)
		})
		return mux
	}
	p := normalizePrefix(prefix)
	mux.HandleFunc(p+"/login", h.Login)
	mux.HandleFunc(p+"/logout", h.Logout)
	mux.HandleFunc(p+"/serviceValidate", h.ServiceValidate)
	mux.HandleFunc(p+"/p3/serviceValidate", h.P3ServiceValidate)
	mux.HandleFunc(p+"/proxyValidate", h.ProxyValidate)
	mux.HandleFunc(p+"/p3/proxyValidate", h.P3ProxyValidate)
	mux.HandleFunc(p+"/proxy", h.Proxy)
	mux.HandleFunc(p+"/validate", h.Validate)
	mux.HandleFunc(p+"/samlValidate", h.SAMLValidate)
	return mux
}

// fail renders a non-protocol failure through ErrorHandler or the built-in plain-text response. |
// fail 通过 ErrorHandler 或内置纯文本响应渲染非协议失败。
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, status int, err error) {
	if h.options.ErrorHandler != nil {
		h.options.ErrorHandler(w, r, status, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(http.StatusText(status) + "\n"))
}

// methodAllowed reports whether the request method is one of the accepted methods and fails
// otherwise. | methodAllowed 报告请求方法是否为可接受方法之一，否则写失败响应。
func (h *Handler) methodAllowed(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	for _, method := range methods {
		if r.Method == method {
			return true
		}
	}
	if r.Method == http.MethodHead {
		for _, method := range methods {
			if method == http.MethodGet {
				return true
			}
		}
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	h.fail(w, r, http.StatusMethodNotAllowed, errs.Detail(corecas.ErrInvalidRequest, "method %s is not allowed | 方法 %s 不允许", r.Method, r.Method))
	return false
}

// normalizePrefix normalizes a mount prefix. | normalizePrefix 规范化挂载前缀。
func normalizePrefix(prefix string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || prefix == "/" {
		return ""
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	return strings.TrimRight(prefix, "/")
}
