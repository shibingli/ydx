// Package wsfed adapts the github.com/shibingli/ydx/auth/protocol/wsfed protocol core to net/http
// and the YD router. The core wsfed package is transport-agnostic; this package owns request
// parsing, response writing, cookies, redirects, status codes and the net/http handlers. | Package
// wsfed 把 github.com/shibingli/ydx/auth/protocol/wsfed 协议核心适配到 net/http 与 YD 路由。核心
// wsfed 包与传输无关；本包负责请求解析、响应写出、Cookie、重定向、状态码与 net/http 处理器。
package wsfed

import (
	"net/http"
	"strings"

	corewsfed "github.com/shibingli/ydx/auth/protocol/wsfed"
	ydxrouter "github.com/shibingli/ydx/router"
)

// RegisterRP mounts the relying-party reply endpoint on r under prefix. | RegisterRP 在 prefix 下把
// 依赖方的回复端点挂载到 r。
func RegisterRP(r *ydxrouter.Router, rp *corewsfed.RelyingParty, prefix string) {
	RegisterRPWithOptions(r, rp, prefix, ReplyOptions{})
}

// RegisterRPWithOptions mounts the relying-party reply endpoint on r under prefix using options. |
// RegisterRPWithOptions 使用 options 在 prefix 下把依赖方的回复端点挂载到 r。
func RegisterRPWithOptions(r *ydxrouter.Router, rp *corewsfed.RelyingParty, prefix string, options ReplyOptions) {
	if r == nil || rp == nil {
		return
	}
	handler := NewReplyHandler(rp, options)
	path := joinPath(prefix, rp.Config().ReplyPath)
	r.HandleRaw(http.MethodGet, path, handler.Reply)
	r.HandleRaw(http.MethodPost, path, handler.Reply)
}

// RegisterSTS mounts sign-in, sign-out and metadata on r under prefix. | RegisterSTS 在 prefix 下把
// 登录、登出与元数据端点挂载到 r。
func RegisterSTS(r *ydxrouter.Router, sts *corewsfed.SecurityTokenService, prefix string) {
	RegisterSTSWithOptions(r, sts, prefix, HandlerOptions{})
}

// RegisterSTSWithOptions mounts sign-in, sign-out and metadata on r under prefix using options. |
// RegisterSTSWithOptions 使用 options 在 prefix 下把登录、登出与元数据端点挂载到 r。
func RegisterSTSWithOptions(r *ydxrouter.Router, sts *corewsfed.SecurityTokenService, prefix string, options HandlerOptions) {
	if r == nil || sts == nil {
		return
	}
	handler := NewHandler(sts, options)
	config := sts.Config()
	signIn := joinPath(prefix, config.SignInPath)
	signOut := joinPath(prefix, config.SignOutPath)
	metadata := joinPath(prefix, config.MetadataPath)
	r.HandleRaw(http.MethodGet, signIn, handler.HandleSignIn)
	r.HandleRaw(http.MethodPost, signIn, handler.HandleSignIn)
	r.HandleRaw(http.MethodGet, signOut, handler.HandleSignOut)
	r.HandleRaw(http.MethodPost, signOut, handler.HandleSignOut)
	r.HandleRaw(http.MethodGet, metadata, handler.MetadataHandler)
}

// joinPath joins a mount prefix and an endpoint path. | joinPath 连接挂载前缀与端点路径。
func joinPath(prefix, path string) string {
	if prefix == "" {
		return path
	}
	if prefix == "/" {
		if strings.HasPrefix(path, "/") {
			return path
		}
		return "/" + path
	}
	prefix = strings.TrimRight(prefix, "/")
	if path == "" {
		return prefix
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return prefix + path
}
