// Package oauth2 adapts the github.com/shibingli/ydx/auth/protocol/oauth2 authorization server to
// the YD router. The core package keeps its net/http handlers; this package owns the YD router
// registration so the protocol package does not import ydx/router. | Package oauth2 把
// github.com/shibingli/ydx/auth/protocol/oauth2 授权服务器适配到 YD 路由。核心包保留 net/http 处理器；
// 本包负责 YD 路由注册，使协议包不再 import ydx/router。
package oauth2

import (
	"net/http"

	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	ydxrouter "github.com/shibingli/ydx/router"
)

// Register mounts every OAuth 2.1 endpoint on r. | Register 把所有 OAuth 2.1 端点挂载到 r。
func Register(r *ydxrouter.Router, server *coreoauth2.Server) {
	if r == nil || server == nil {
		return
	}
	config := server.Config()
	r.HandleRaw(http.MethodGet, server.Path(config.AuthorizationPath), server.Authorize)
	r.HandleRaw(http.MethodPost, server.Path(config.AuthorizationPath), server.Authorize)
	r.HandleRaw(http.MethodPost, server.Path(config.TokenPath), server.Token)
	r.HandleRaw(http.MethodPost, server.Path(config.IntrospectionPath), server.Introspect)
	r.HandleRaw(http.MethodPost, server.Path(config.RevocationPath), server.Revoke)
	r.HandleRaw(http.MethodGet, server.Path(config.MetadataPath), server.Metadata)
	if !config.DisableDeviceFlow {
		r.HandleRaw(http.MethodPost, server.Path(config.DeviceAuthorizationPath), server.DeviceAuthorization)
		r.HandleRaw(http.MethodGet, server.Path(config.DeviceVerificationPath), server.DeviceVerification)
		r.HandleRaw(http.MethodPost, server.Path(config.DeviceVerificationPath), server.DeviceVerification)
	}
	r.HandleRaw(http.MethodPost, server.Path(config.PARPath), server.PAR)
}
