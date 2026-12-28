// Package wsfed adapts the github.com/shibingli/ydx/auth/protocol/wsfed relying party and security
// token service to the YD router. The core wsfed package keeps its net/http handlers; this package
// owns the YD router registration so the protocol package does not import ydx/router. | Package wsfed
// 把 github.com/shibingli/ydx/auth/protocol/wsfed 的依赖方与安全令牌服务适配到 YD 路由。核心 wsfed
// 包保留 net/http 处理器；本包负责 YD 路由注册，使协议包不再 import ydx/router。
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
	if r == nil || rp == nil {
		return
	}
	path := joinPath(prefix, rp.Config().ReplyPath)
	r.HandleRaw(http.MethodGet, path, rp.ReplyHandler)
	r.HandleRaw(http.MethodPost, path, rp.ReplyHandler)
}

// RegisterSTS mounts sign-in, sign-out and metadata on r under prefix. | RegisterSTS 在 prefix 下把
// 登录、登出与元数据端点挂载到 r。
func RegisterSTS(r *ydxrouter.Router, sts *corewsfed.SecurityTokenService, prefix string) {
	if r == nil || sts == nil {
		return
	}
	config := sts.Config()
	signIn := joinPath(prefix, config.SignInPath)
	signOut := joinPath(prefix, config.SignOutPath)
	metadata := joinPath(prefix, config.MetadataPath)
	r.HandleRaw(http.MethodGet, signIn, sts.HandleSignIn)
	r.HandleRaw(http.MethodPost, signIn, sts.HandleSignIn)
	r.HandleRaw(http.MethodGet, signOut, sts.HandleSignOut)
	r.HandleRaw(http.MethodPost, signOut, sts.HandleSignOut)
	r.HandleRaw(http.MethodGet, metadata, sts.MetadataHandler)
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
