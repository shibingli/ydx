// Package saml adapts the github.com/shibingli/ydx/auth/protocol/saml identity provider and service
// provider to the YD router and to native net/http. The core package stays transport-neutral; this
// package owns HTTP request parsing, response rendering, redirects and net/http handlers. | Package
// saml 把 github.com/shibingli/ydx/auth/protocol/saml 的 IdP 与 SP 适配到 YD 路由与原生 net/http。
// 核心包保持传输无关；本包负责 HTTP 请求解析、响应渲染、重定向与 net/http 处理器。
package saml

import (
	"bytes"
	"context"
	"net/http"

	"github.com/shibingli/ydx/auth"
	coresaml "github.com/shibingli/ydx/auth/protocol/saml"
	ydxrouter "github.com/shibingli/ydx/router"
)

// IdentityProviderOptions configures the HTTP behavior of the IdP adapter. | IdentityProviderOptions
// 配置 IdP 适配器的 HTTP 行为。
type IdentityProviderOptions struct {
	// Authenticate resolves the principal with access to the HTTP request. A nil Authenticate uses
	// the core Authenticator configured on the provider. | Authenticate 在可访问 HTTP 请求的情况下
	// 解析主体。空值使用提供方配置的核心 Authenticator。
	Authenticate func(ctx context.Context, r *http.Request, request *coresaml.AuthnRequest) (*auth.Principal, error)
	// LoginHandler renders a login page instead of redirecting to LoginURL. | LoginHandler 渲染登录页
	// 而无需跳转到 LoginURL。
	LoginHandler http.HandlerFunc
	// ErrorHandler renders IdP failures; nil writes a 400. | ErrorHandler 渲染 IdP 失败；空值写入 400。
	ErrorHandler func(w http.ResponseWriter, r *http.Request, err error)
}

// ServiceProviderOptions configures the HTTP behavior of the SP adapter. | ServiceProviderOptions
// 配置 SP 适配器的 HTTP 行为。
type ServiceProviderOptions struct {
	// SuccessHandler receives a validated assertion; nil writes a small JSON body. | SuccessHandler
	// 接收已校验断言；空值写入小型 JSON 正文。
	SuccessHandler func(w http.ResponseWriter, r *http.Request, result *coresaml.ValidationResult)
	// ErrorHandler renders validation failures; nil writes a 400. | ErrorHandler 渲染校验失败；空值
	// 写入 400。
	ErrorHandler func(w http.ResponseWriter, r *http.Request, err error)
	// ArtifactTransport performs outbound SOAP artifact resolution; nil means HTTPTransport with a
	// client that does not follow redirects. | ArtifactTransport 执行外发 SOAP 工件解析；空值表示使用
	// 不跟随重定向客户端的 HTTPTransport。
	ArtifactTransport coresaml.SOAPTransport
}

// IdentityProvider wraps a core identity provider with HTTP handlers. | IdentityProvider 把核心身份
// 提供方包装为 HTTP 处理器。
type IdentityProvider struct {
	*coresaml.IdentityProvider
	options IdentityProviderOptions
}

// ServiceProvider wraps a core service provider with HTTP handlers. | ServiceProvider 把核心服务提供方
// 包装为 HTTP 处理器。
type ServiceProvider struct {
	*coresaml.ServiceProvider
	options ServiceProviderOptions
}

// NewIdentityProvider returns an HTTP adapter around provider. | NewIdentityProvider 返回 provider 的
// HTTP 适配器。
func NewIdentityProvider(provider *coresaml.IdentityProvider, options IdentityProviderOptions) *IdentityProvider {
	return &IdentityProvider{IdentityProvider: provider, options: options}
}

// NewServiceProvider returns an HTTP adapter around provider. When provider has no artifact
// transport, the adapter reuses provider's configuration with options.ArtifactTransport or
// HTTPTransport so HTTP-Artifact resolution keeps working like the former core default. |
// NewServiceProvider 返回 provider 的 HTTP 适配器。provider 没有工件传输时，适配器以
// options.ArtifactTransport 或 HTTPTransport 复用其配置，使 HTTP-Artifact 解析保持原核心默认行为。
func NewServiceProvider(provider *coresaml.ServiceProvider, options ServiceProviderOptions) *ServiceProvider {
	return &ServiceProvider{ServiceProvider: withArtifactTransport(provider, options.ArtifactTransport), options: options}
}

// withArtifactTransport returns provider with an artifact transport configured. | withArtifactTransport
// 返回已配置工件传输的 provider。
func withArtifactTransport(provider *coresaml.ServiceProvider, transport coresaml.SOAPTransport) *coresaml.ServiceProvider {
	if provider == nil || provider.Config().ArtifactTransport != nil {
		return provider
	}
	if transport == nil {
		transport = HTTPTransport{}
	}
	config := provider.Config()
	config.ArtifactTransport = transport
	configured, err := coresaml.NewServiceProvider(config)
	if err != nil {
		return provider
	}
	return configured
}

// NewIdentityProviderWithConfig builds a core identity provider and wraps it with HTTP handlers. |
// NewIdentityProviderWithConfig 构建核心身份提供方并用 HTTP 处理器包装。
func NewIdentityProviderWithConfig(config coresaml.IdentityProviderConfig, options IdentityProviderOptions) (*IdentityProvider, error) {
	provider, err := coresaml.NewIdentityProvider(config)
	if err != nil {
		return nil, err
	}
	return NewIdentityProvider(provider, options), nil
}

// NewServiceProviderWithConfig builds a core service provider and wraps it with HTTP handlers. The
// configured ArtifactTransport defaults to HTTPTransport. | NewServiceProviderWithConfig 构建核心服务
// 提供方并用 HTTP 处理器包装。已配置的 ArtifactTransport 默认回退到 HTTPTransport。
func NewServiceProviderWithConfig(config coresaml.ServiceProviderConfig, options ServiceProviderOptions) (*ServiceProvider, error) {
	if config.ArtifactTransport == nil {
		config.ArtifactTransport = options.ArtifactTransport
	}
	if config.ArtifactTransport == nil {
		config.ArtifactTransport = HTTPTransport{}
	}
	provider, err := coresaml.NewServiceProvider(config)
	if err != nil {
		return nil, err
	}
	return NewServiceProvider(provider, options), nil
}

// HTTPTransport performs artifact resolution SOAP POSTs with net/http. | HTTPTransport 使用 net/http
// 执行工件解析 SOAP POST。
type HTTPTransport struct {
	// Client overrides the HTTP client. The zero value uses a client that does not follow redirects
	// and relies on the request context for timeouts. | Client 替换 HTTP 客户端。零值使用不跟随重定向
	// 且依赖请求上下文超时的客户端。
	Client *http.Client
}

// PostSOAP sends one SOAP request. | PostSOAP 发送一次 SOAP 请求。
func (t HTTPTransport) PostSOAP(ctx context.Context, request *coresaml.SOAPPostRequest) (*coresaml.SOAPPostResponse, error) {
	if request == nil {
		return nil, coresaml.ErrInvalidRequest
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, request.URL, bytes.NewReader(request.Body))
	if err != nil {
		return nil, err
	}
	for name, value := range request.Header {
		httpRequest.Header.Set(name, value)
	}
	client := t.Client
	if client == nil {
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	response, err := client.Do(httpRequest)
	if err != nil {
		return nil, err
	}
	return &coresaml.SOAPPostResponse{
		StatusCode:  response.StatusCode,
		ContentType: response.Header.Get("Content-Type"),
		Body:        response.Body,
	}, nil
}

// RegisterIdP mounts SSO, SLO, artifact resolution and metadata on r under prefix. | RegisterIdP
// 在 prefix 下把 SSO、SLO、工件解析与元数据挂载到 r。
func RegisterIdP(r *ydxrouter.Router, idp *coresaml.IdentityProvider, prefix string) {
	NewIdentityProvider(idp, IdentityProviderOptions{}).Register(r, prefix)
}

// RegisterSP mounts ACS, SLO and metadata on r under prefix. | RegisterSP 在 prefix 下把 ACS、SLO
// 与元数据挂载到 r。
func RegisterSP(r *ydxrouter.Router, sp *coresaml.ServiceProvider, prefix string) {
	NewServiceProvider(sp, ServiceProviderOptions{}).Register(r, prefix)
}

// Register mounts every IdP endpoint on r under prefix. | Register 在 prefix 下把全部 IdP 端点挂载到 r。
func (h *IdentityProvider) Register(r *ydxrouter.Router, prefix string) {
	if r == nil || h == nil || h.IdentityProvider == nil {
		return
	}
	config := h.Config()
	r.HandleRaw(http.MethodGet, prefix+config.SSOPath, h.HandleSSO)
	r.HandleRaw(http.MethodPost, prefix+config.SSOPath, h.HandleSSO)
	r.HandleRaw(http.MethodGet, prefix+config.SLOPath, h.HandleSLO)
	r.HandleRaw(http.MethodPost, prefix+config.SLOPath, h.HandleSLO)
	r.HandleRaw(http.MethodPost, prefix+config.ARSPath, h.HandleArtifactResolution)
	r.HandleRaw(http.MethodGet, prefix+config.MetadataPath, h.MetadataHandler)
}

// Register mounts every SP endpoint on r under prefix. | Register 在 prefix 下把全部 SP 端点挂载到 r。
func (h *ServiceProvider) Register(r *ydxrouter.Router, prefix string) {
	if r == nil || h == nil || h.ServiceProvider == nil {
		return
	}
	config := h.Config()
	r.HandleRaw(http.MethodPost, prefix+config.ACSPath, h.ACS)
	r.HandleRaw(http.MethodGet, prefix+config.ACSPath, h.ACS)
	r.HandleRaw(http.MethodGet, prefix+config.MetadataPath, h.MetadataHandler)
	r.HandleRaw(http.MethodGet, prefix+config.SLOPath, h.HandleSLO)
	r.HandleRaw(http.MethodPost, prefix+config.SLOPath, h.HandleSLO)
}
