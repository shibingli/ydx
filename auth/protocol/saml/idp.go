package saml

import (
	"context"
	"crypto/x509"
	"net/url"
	"strings"
	"time"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/base64"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/xml"
)

// Authenticator resolves the resource owner at the IdP SSO endpoint. | Authenticator 在 IdP SSO 端点解析资源所有者。
type Authenticator interface {
	// Authenticate returns the current principal or ErrLoginRequired. | Authenticate 返回当前主体或 ErrLoginRequired。
	Authenticate(ctx context.Context, request *AuthnRequest) (*auth.Principal, error)
}

// AuthenticatorFunc adapts a function to Authenticator. | AuthenticatorFunc 把函数适配为 Authenticator。
type AuthenticatorFunc func(ctx context.Context, request *AuthnRequest) (*auth.Principal, error)

// Authenticate calls f. | Authenticate 调用 f。
func (f AuthenticatorFunc) Authenticate(ctx context.Context, request *AuthnRequest) (*auth.Principal, error) {
	return f(ctx, request)
}

// RedirectVerifier verifies an HTTP-Redirect binding signature. rawQuery is the exact URL query
// octet sequence that was signed, preserving provider-specific escaping and parameter order; params
// is its parsed form. Implementations should verify rawQuery, not re-encode params. | RedirectVerifier
// 校验 HTTP-Redirect 绑定签名。rawQuery 是参与签名的精确 URL 查询八位组序列，保留提供方特有转义与
// 参数顺序；params 是解析后的形式。实现应校验 rawQuery，而不是重新编码 params。
type RedirectVerifier func(ctx context.Context, rawQuery string, params url.Values, issuer, relayState string) error

// IdentityProviderConfig configures a SAML IdP. | IdentityProviderConfig 配置 SAML IdP。
type IdentityProviderConfig struct {
	// EntityID is the IdP entity ID. | EntityID 是 IdP 实体标识。
	EntityID string
	// SSOURL is the public IdP single-sign-on endpoint URL. | SSOURL 是公开的 IdP 单点登录端点 URL。
	SSOURL string
	// SLOURL is the public IdP single-logout endpoint URL. | SLOURL 是公开的 IdP 单点登出端点 URL。
	SLOURL string
	// ArtifactResolutionURL is the public SOAP artifact resolution endpoint. When empty it is derived
	// from SSOURL and ARSPath. | ArtifactResolutionURL 是公开的 SOAP 工件解析端点。为空时由 SSOURL 与
	// ARSPath 推导。
	ArtifactResolutionURL string
	// ArtifactTTL is the artifact lifetime; zero means DefaultArtifactTTL. | ArtifactTTL 是工件寿命；
	// 零值表示 DefaultArtifactTTL。
	ArtifactTTL time.Duration
	// ArtifactSourceID pins the 20-byte artifact source identifier. Zero generates a random value;
	// multi-instance deployments must configure the same value on every instance. | ArtifactSourceID
	// 固定 20 字节工件源标识。零值表示随机生成；多实例部署必须在每个实例配置相同取值。
	ArtifactSourceID []byte
	// WantArtifactResolveSigned rejects unsigned SOAP ArtifactResolve messages. | WantArtifactResolveSigned
	// 拒绝未签名的 SOAP ArtifactResolve 消息。
	WantArtifactResolveSigned bool
	// AllowUnsignedArtifactResolve accepts unsigned SOAP ArtifactResolve messages. The zero value
	// fails closed: a request without a verifiable XML signature is rejected, so a deployment must
	// opt in explicitly to the legacy unsigned behavior. | AllowUnsignedArtifactResolve 接受未签名的
	// SOAP ArtifactResolve 消息。零值失败关闭：无可校验 XML 签名的请求会被拒绝，部署必须显式选择
	// 旧的未签名兼容行为。
	AllowUnsignedArtifactResolve bool
	// SignArtifactResponse signs the SOAP ArtifactResponse; it requires Signer. | SignArtifactResponse
	// 签名 SOAP ArtifactResponse；需要 Signer。
	SignArtifactResponse bool
	// LoginURL receives unauthenticated browsers. | LoginURL 接收未认证浏览器。
	LoginURL string
	// Store tracks requests, assertions and sessions. | Store 跟踪请求、断言与会话。
	Store Store
	// SignatureVerifier verifies XML signatures on AuthnRequests and LogoutRequests. | SignatureVerifier
	// 校验 AuthnRequest 与 LogoutRequest 上的 XML 签名。
	SignatureVerifier SignatureVerifier
	// RedirectVerifier verifies HTTP-Redirect signatures over the exact raw query octets. It is
	// required for signed redirect SLO messages; when nil, such messages are rejected. Unsigned
	// redirect messages remain accepted unless WantLogoutRequestsSigned is set. | RedirectVerifier
	// 基于精确原始查询八位组校验 HTTP-Redirect 签名。签名重定向 SLO 消息必须配置它；为空时拒绝这类
	// 消息。未签名重定向消息仍可接受，除非设置 WantLogoutRequestsSigned。
	RedirectVerifier RedirectVerifier
	// Signer signs Responses and Assertions. | Signer 签名 Response 与 Assertion。
	Signer XMLSigner
	// SigningKey signs HTTP-Redirect binding messages. | SigningKey 签名 HTTP-Redirect 绑定消息。
	SigningKey any
	// SigningAlg is the HTTP-Redirect signature algorithm URI; empty uses SigAlgRSASHA256. | SigningAlg
	// 是 HTTP-Redirect 签名算法 URI；为空时使用 SigAlgRSASHA256。
	SigningAlg string
	// SPResolver resolves service-provider metadata. | SPResolver 解析服务提供方元数据。
	SPResolver MetadataResolver
	// AllowUnregisteredACS accepts the AssertionConsumerServiceURL carried by the AuthnRequest
	// when SPResolver is nil. The zero value fails closed: without a resolver the IdP refuses to
	// deliver an assertion to a URL chosen by the requester. | AllowUnregisteredACS 在 SPResolver
	// 为空时接受 AuthnRequest 自带的 AssertionConsumerServiceURL。零值失败关闭：没有解析器时，
	// IdP 拒绝把断言投递到请求方自选的 URL。
	AllowUnregisteredACS bool
	// Authenticator resolves the current user. | Authenticator 解析当前用户。
	Authenticator Authenticator
	// AttributeMapper maps the principal to attributes. | AttributeMapper 把主体映射为属性。
	AttributeMapper AttributeMapper
	// SigningCertificates are the IdP signing certificates for metadata. | SigningCertificates 是用于元数据的 IdP 签名证书。
	SigningCertificates []*x509.Certificate
	// EncryptionCertificates are the IdP encryption certificates for metadata. | EncryptionCertificates 是用于元数据的 IdP 加密证书。
	EncryptionCertificates []*x509.Certificate
	// SignResponse signs the protocol Response element. | SignResponse 签名协议 Response 元素。
	SignResponse bool
	// SignAssertion signs each Assertion element. | SignAssertion 签名每个 Assertion 元素。
	SignAssertion bool
	// WantAuthnRequestsSigned rejects unsigned AuthnRequests. | WantAuthnRequestsSigned 拒绝未签名 AuthnRequest。
	WantAuthnRequestsSigned bool
	// WantLogoutRequestsSigned rejects unsigned LogoutRequests. | WantLogoutRequestsSigned 拒绝未签名
	// LogoutRequest。
	WantLogoutRequestsSigned bool
	// AllowUnsignedLogout accepts unsigned LogoutRequest and LogoutResponse messages at the IdP. The
	// zero value fails closed: a non-redirect message must carry a verifiable XML signature and a
	// redirect message must carry a query signature verifiable by RedirectVerifier. Set it only for
	// legacy peers that cannot sign. | AllowUnsignedLogout 在 IdP 接受未签名的 LogoutRequest 与
	// LogoutResponse。零值失败关闭：非重定向消息必须携带可校验的 XML 签名，重定向消息必须携带可由
	// RedirectVerifier 校验的查询签名。仅应为无法签名的旧对端开启。
	AllowUnsignedLogout bool
	// NameIDFormat is the default NameID format. | NameIDFormat 是默认 NameID 格式。
	NameIDFormat string
	// AllowedNameIDFormats restricts requested NameID formats. | AllowedNameIDFormats 限定请求的 NameID 格式。
	AllowedNameIDFormats []string
	// ResponseTTL is the assertion lifetime; zero means five minutes. | ResponseTTL 是断言寿命；零值表示 5 分钟。
	ResponseTTL time.Duration
	// SessionTTL is the IdP session lifetime; zero means eight hours. | SessionTTL 是 IdP 会话寿命；零值表示 8 小时。
	SessionTTL time.Duration
	// ClockSkew is the tolerated clock difference. | ClockSkew 是容忍的时钟差。
	ClockSkew time.Duration
	// MaxIssueAge rejects requests issued longer ago than this; zero disables the check. |
	// MaxIssueAge 拒绝签发时间早于此时长的请求；零值禁用。
	MaxIssueAge time.Duration
	// Now overrides the clock. | Now 替换时钟。
	Now func() time.Time
	// SSOPath is the local single-sign-on mount path. | SSOPath 是本地单点登录挂载路径。
	SSOPath string
	// SLOPath is the local single-logout mount path. | SLOPath 是本地单点登出挂载路径。
	SLOPath string
	// ARSPath is the local artifact resolution mount path. | ARSPath 是本地工件解析挂载路径。
	ARSPath string
	// MetadataPath is the local metadata mount path. | MetadataPath 是本地元数据挂载路径。
	MetadataPath string
}

// IdentityProvider is a SAML 2.0 identity provider. | IdentityProvider 是 SAML 2.0 身份提供方。
type IdentityProvider struct {
	config           IdentityProviderConfig
	store            Store
	now              func() time.Time
	artifactSourceID [ArtifactSourceIDSize]byte
}

// NewIdentityProvider returns an identity provider. | NewIdentityProvider 返回身份提供方。
func NewIdentityProvider(config IdentityProviderConfig) (*IdentityProvider, error) {
	if config.EntityID == "" || config.SSOURL == "" {
		return nil, errs.Detail(ErrInvalidConfig, "entityID and SSOURL are required | entityID 与 SSOURL 必填")
	}
	if config.Authenticator == nil {
		return nil, errs.Detail(ErrInvalidConfig, "authenticator is required | 需要认证器")
	}
	if config.SignResponse || config.SignAssertion || config.SignArtifactResponse {
		if config.Signer == nil {
			return nil, errs.Detail(ErrInvalidConfig, "signing requested without a signer | 要求签名但未提供签名器")
		}
	}
	if config.SigningKey != nil && config.SigningAlg == "" {
		config.SigningAlg = SigAlgRSASHA256
	}
	if config.NameIDFormat == "" {
		config.NameIDFormat = NameIDUnspecified
	}
	if config.ResponseTTL <= 0 {
		config.ResponseTTL = 5 * time.Minute
	}
	if config.SessionTTL <= 0 {
		config.SessionTTL = 8 * time.Hour
	}
	if config.ClockSkew <= 0 {
		config.ClockSkew = 2 * time.Minute
	}
	if config.SSOPath == "" {
		config.SSOPath = "/saml/sso"
	}
	if config.SLOPath == "" {
		config.SLOPath = "/saml/slo"
	}
	if config.ARSPath == "" {
		config.ARSPath = "/saml/artifact"
	}
	if config.MetadataPath == "" {
		config.MetadataPath = "/saml/metadata"
	}
	if config.ArtifactTTL <= 0 {
		config.ArtifactTTL = DefaultArtifactTTL
	}
	if config.ArtifactResolutionURL == "" {
		config.ArtifactResolutionURL = deriveArtifactResolutionURL(config.SSOURL, config.ARSPath)
	}
	var artifactSourceID [ArtifactSourceIDSize]byte
	if len(config.ArtifactSourceID) > 0 {
		if len(config.ArtifactSourceID) != ArtifactSourceIDSize {
			return nil, errs.Detail(ErrInvalidConfig, "artifact source ID must be %d bytes | 工件源标识必须为 %d 字节", ArtifactSourceIDSize, ArtifactSourceIDSize)
		}
		copy(artifactSourceID[:], config.ArtifactSourceID)
	} else {
		generated, err := NewArtifactSourceID()
		if err != nil {
			return nil, err
		}
		artifactSourceID = generated
	}
	store := config.Store
	if store == nil {
		store = NewMemoryStore()
	}
	provider := &IdentityProvider{config: config, store: store, now: config.Now, artifactSourceID: artifactSourceID}
	if provider.now == nil {
		provider.now = time.Now
	}
	return provider, nil
}

// deriveArtifactResolutionURL derives the public artifact resolution URL from the SSO URL and the
// local artifact resolution path. | deriveArtifactResolutionURL 由 SSO URL 与本地工件解析路径推导
// 公开工件解析 URL。
func deriveArtifactResolutionURL(ssoURL, arsPath string) string {
	parsed, err := url.Parse(ssoURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	parsed.Path = arsPath
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""
	parsed.User = nil
	return parsed.String()
}

// Config returns the configuration. | Config 返回配置。
func (idp *IdentityProvider) Config() IdentityProviderConfig { return idp.config }

// Store returns the correlation store. | Store 返回关联存储。
func (idp *IdentityProvider) Store() Store { return idp.store }

// ArtifactSourceID returns the 20-byte source identifier carried by artifacts this IdP issues. |
// ArtifactSourceID 返回本 IdP 签发工件携带的 20 字节源标识。
func (idp *IdentityProvider) ArtifactSourceID() [ArtifactSourceIDSize]byte {
	return idp.artifactSourceID
}

// ArtifactResolutionURL returns the public SOAP artifact resolution endpoint. | ArtifactResolutionURL
// 返回公开的 SOAP 工件解析端点。
func (idp *IdentityProvider) ArtifactResolutionURL() string { return idp.config.ArtifactResolutionURL }

// Metadata returns the IdP metadata. | Metadata 返回 IdP 元数据。
func (idp *IdentityProvider) Metadata() *EntityDescriptor {
	descriptor := &EntityDescriptor{
		EntityID: idp.config.EntityID,
		IDPSSODescriptor: &IDPSSODescriptor{
			WantAuthnRequestsSigned:    idp.config.WantAuthnRequestsSigned,
			ProtocolSupportEnumeration: NamespaceProtocol,
			SingleSignOnService: []Endpoint{
				{Binding: BindingHTTPRedirect, Location: idp.config.SSOURL},
				{Binding: BindingHTTPPost, Location: idp.config.SSOURL},
			},
		},
	}
	if idp.config.SLOURL != "" {
		descriptor.IDPSSODescriptor.SingleLogoutService = []Endpoint{
			{Binding: BindingHTTPRedirect, Location: idp.config.SLOURL},
			{Binding: BindingHTTPPost, Location: idp.config.SLOURL},
		}
	}
	if idp.config.NameIDFormat != "" {
		descriptor.IDPSSODescriptor.NameIDFormat = []string{idp.config.NameIDFormat}
	}
	if idp.config.ArtifactResolutionURL != "" {
		descriptor.IDPSSODescriptor.ArtifactResolutionService = []IndexedEndpoint{{
			Binding:   BindingSOAP,
			Location:  idp.config.ArtifactResolutionURL,
			Index:     0,
			IsDefault: true,
		}}
	}
	descriptor.IDPSSODescriptor.KeyDescriptor = keyDescriptors(idp.config.SigningCertificates, idp.config.EncryptionCertificates)
	return descriptor
}

// MetadataXML returns marshaled IdP metadata. | MetadataXML 返回序列化的 IdP 元数据。
func (idp *IdentityProvider) MetadataXML() ([]byte, error) { return idp.Metadata().Marshal() }

// EncodeLogoutResponse builds a LogoutResponse. | EncodeLogoutResponse 构建 LogoutResponse。
func EncodeLogoutResponse(issuer, destination, inResponseTo string, now time.Time) ([]byte, error) {
	response := LogoutResponse{
		ID:           auth.NewID("logout"),
		InResponseTo: inResponseTo,
		Version:      Version,
		IssueInstant: FormatTime(now),
		Destination:  destination,
		Issuer:       &Issuer{Value: issuer},
		Status:       &Status{StatusCode: &StatusCode{Value: StatusSuccess}},
	}
	return xml.Marshal(&response)
}

// DecodeLogoutRequest parses a LogoutRequest. | DecodeLogoutRequest 解析 LogoutRequest。
func DecodeLogoutRequest(data []byte) (*LogoutRequest, error) {
	var request LogoutRequest
	if err := xml.Unmarshal(data, &request); err != nil {
		return nil, errs.Wrap(err, ErrInvalidRequest)
	}
	return &request, nil
}

// DecodeLogoutResponse parses a LogoutResponse. | DecodeLogoutResponse 解析 LogoutResponse。
func DecodeLogoutResponse(data []byte) (*LogoutResponse, error) {
	var response LogoutResponse
	if err := xml.Unmarshal(data, &response); err != nil {
		return nil, errs.Wrap(err, ErrInvalidResponse)
	}
	return &response, nil
}

// base64Decode decodes a standard base64 value. | base64Decode 解码标准 base64 值。
func base64Decode(value string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(value))
}
