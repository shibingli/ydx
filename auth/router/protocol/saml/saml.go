// Package saml adapts the github.com/shibingli/ydx/auth/protocol/saml identity provider and service
// provider to the YD router. The core package keeps its net/http handlers; this package owns the YD
// router registration so the protocol package does not import ydx/router. | Package saml 把
// github.com/shibingli/ydx/auth/protocol/saml 的 IdP 与 SP 适配到 YD 路由。核心包保留 net/http
// 处理器；本包负责 YD 路由注册，使协议包不再 import ydx/router。
package saml

import (
	"net/http"

	coresaml "github.com/shibingli/ydx/auth/protocol/saml"
	ydxrouter "github.com/shibingli/ydx/router"
)

// RegisterIdP mounts SSO, SLO, artifact resolution and metadata on r under prefix. | RegisterIdP
// 在 prefix 下把 SSO、SLO、工件解析与元数据挂载到 r。
func RegisterIdP(r *ydxrouter.Router, idp *coresaml.IdentityProvider, prefix string) {
	if r == nil || idp == nil {
		return
	}
	config := idp.Config()
	r.HandleRaw(http.MethodGet, prefix+config.SSOPath, idp.HandleSSO)
	r.HandleRaw(http.MethodPost, prefix+config.SSOPath, idp.HandleSSO)
	r.HandleRaw(http.MethodGet, prefix+config.SLOPath, idp.HandleSLO)
	r.HandleRaw(http.MethodPost, prefix+config.SLOPath, idp.HandleSLO)
	r.HandleRaw(http.MethodPost, prefix+config.ARSPath, idp.HandleArtifactResolution)
	r.HandleRaw(http.MethodGet, prefix+config.MetadataPath, idp.MetadataHandler)
}

// RegisterSP mounts ACS, SLO and metadata on r under prefix. | RegisterSP 在 prefix 下把 ACS、SLO
// 与元数据挂载到 r。
func RegisterSP(r *ydxrouter.Router, sp *coresaml.ServiceProvider, prefix string) {
	if r == nil || sp == nil {
		return
	}
	config := sp.Config()
	r.HandleRaw(http.MethodPost, prefix+config.ACSPath, sp.ACS)
	r.HandleRaw(http.MethodGet, prefix+config.ACSPath, sp.ACS)
	r.HandleRaw(http.MethodGet, prefix+config.MetadataPath, sp.MetadataHandler)
	r.HandleRaw(http.MethodGet, prefix+config.SLOPath, sp.HandleSLO)
	r.HandleRaw(http.MethodPost, prefix+config.SLOPath, sp.HandleSLO)
}
