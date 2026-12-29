package oauth2

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"net/url"
	"strings"

	"github.com/shibingli/ydx/base64"
)

// MaxFormBodyBytes is the recommended limit for form-encoded endpoint bodies. | MaxFormBodyBytes
// 是表单编码端点正文的建议限制。
const MaxFormBodyBytes = 1 << 20

// FetchRequest describes one transport-neutral outbound request issued by a protocol feature. |
// FetchRequest 描述协议特性发起的一次与传输无关的出站请求。
type FetchRequest struct {
	// Method is the request method, normally GET or POST. | Method 是请求方法，通常为 GET 或 POST。
	Method string
	// URL is the absolute target URL. | URL 是绝对目标 URL。
	URL string
	// Header carries request headers. | Header 携带请求头。
	Header map[string][]string
	// Body is the request body. | Body 是请求正文。
	Body []byte
	// PublicOnly refuses private, loopback and link-local destinations when true. | PublicOnly 为
	// true 时拒绝私有、回环与链路本地目标。
	PublicOnly bool
	// AllowLoopback permits loopback destinations when PublicOnly is set. | AllowLoopback 在
	// PublicOnly 为真时允许回环目标。
	AllowLoopback bool
}

// FetchResult is the transport-neutral result of a Fetcher call. | FetchResult 是 Fetcher 调用的
// 与传输无关结果。
type FetchResult struct {
	// Status is the response status code. | Status 是响应状态码。
	Status int
	// Header carries response headers. | Header 携带响应头。
	Header map[string][]string
	// Body is the response body. | Body 是响应正文。
	Body []byte
}

// HeaderValue returns the first value of name. | HeaderValue 返回 name 的第一个取值。
func (r *FetchResult) HeaderValue(name string) string {
	if r == nil {
		return ""
	}
	for key, values := range r.Header {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

// Fetcher retrieves outbound resources for request objects, request_uri values and client key
// sets. Implementations own the HTTP transport and must not follow redirects for security-
// sensitive fetches unless the calling feature explicitly allows it. A nil Fetcher makes those
// features fail closed with ErrInvalidConfig. | Fetcher 为请求对象、request_uri 与客户端密钥集抓取
// 出站资源。实现负责 HTTP 传输；对于安全敏感的抓取，除非调用特性明确允许，否则不得跟随重定向。
// Fetcher 为空时这些特性以 ErrInvalidConfig 失败关闭。
type Fetcher interface {
	// Fetch performs one outbound request. | Fetch 执行一次出站请求。
	Fetch(ctx context.Context, request *FetchRequest) (*FetchResult, error)
}

// ClientAuth is the transport-neutral client authentication input of a token-style endpoint. |
// ClientAuth 是令牌类端点的与传输无关客户端认证输入。
type ClientAuth struct {
	// ClientID is the HTTP Basic username, empty when Basic authentication was not used. |
	// ClientID 是 HTTP Basic 用户名；未使用 Basic 认证时为空。
	ClientID string
	// ClientSecret is the HTTP Basic password. | ClientSecret 是 HTTP Basic 密码。
	ClientSecret string
	// HasBasic reports whether HTTP Basic credentials were presented. | HasBasic 报告是否提交了
	// HTTP Basic 凭据。
	HasBasic bool
	// PeerCertificates are the TLS client certificates presented by the caller. |
	// PeerCertificates 是调用方提交的 TLS 客户端证书。
	PeerCertificates []*x509.Certificate
}

// DPoPRequest is the transport-neutral DPoP proof input of an endpoint call. | DPoPRequest 是端点
// 调用的与传输无关 DPoP 证明输入。
type DPoPRequest struct {
	// Proof is the DPoP header value, empty when absent. | Proof 是 DPoP 头部取值，缺失时为空。
	Proof string
	// Method is the HTTP method bound into the proof. | Method 是绑定进证明的 HTTP 方法。
	Method string
	// Target is the absolute htu target bound into the proof. | Target 是绑定进证明的绝对 htu 目标。
	Target string
}

// grantRequest carries the context and transport metadata shared by token grants. | grantRequest
// 携带令牌授权共享的上下文与传输元数据。
type grantRequest struct {
	ctx              context.Context
	dpop             DPoPRequest
	peerCertificates []*x509.Certificate
}

// context returns the request context, never nil. | context 返回请求上下文，绝不为空。
func (r grantRequest) context() context.Context {
	if r.ctx == nil {
		return context.Background()
	}
	return r.ctx
}

// certThumbprint returns the RFC 8705 x5t#S256 thumbprint of the peer certificate. | certThumbprint
// 返回对端证书的 RFC 8705 x5t#S256 指纹。
func (r grantRequest) certThumbprint() string {
	if len(r.peerCertificates) == 0 {
		return ""
	}
	sum := sha256.Sum256(r.peerCertificates[0].Raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// TokenRequestInput is the transport-neutral input of the token endpoint. | TokenRequestInput 是
// 令牌端点的与传输无关输入。
type TokenRequestInput struct {
	// Form is the parsed application/x-www-form-urlencoded body. | Form 是已解析的
	// application/x-www-form-urlencoded 正文。
	Form url.Values
	// Client carries the client authentication inputs. | Client 携带客户端认证输入。
	Client ClientAuth
	// DPoP carries the DPoP proof inputs. | DPoP 携带 DPoP 证明输入。
	DPoP DPoPRequest
}

// TokenResult is the transport-neutral result of the token endpoint. | TokenResult 是令牌端点的
// 与传输无关结果。
type TokenResult struct {
	// Response is the issued token response. | Response 是签发的令牌响应。
	Response *TokenResponse
	// DPoPNonce is a fresh nonce for the DPoP-Nonce response header, empty when none was issued.
	// | DPoPNonce 是用于 DPoP-Nonce 响应头的新 nonce；未签发时为空。
	DPoPNonce string
}

// ClientRequestInput is the transport-neutral input of client-authenticated endpoints such as
// introspection, revocation and pushed authorization requests. | ClientRequestInput 是自省、撤销
// 与推送授权请求等客户端认证端点的与传输无关输入。
type ClientRequestInput struct {
	// Form is the parsed application/x-www-form-urlencoded body. | Form 是已解析的
	// application/x-www-form-urlencoded 正文。
	Form url.Values
	// Client carries the client authentication inputs. | Client 携带客户端认证输入。
	Client ClientAuth
}

// PARResult is the transport-neutral result of the pushed authorization request endpoint. |
// PARResult 是推送授权请求端点的与传输无关结果。
type PARResult struct {
	// RequestURI is the issued urn:ietf:params:oauth:request_uri value. | RequestURI 是签发的
	// urn:ietf:params:oauth:request_uri 取值。
	RequestURI string
	// ExpiresIn is the request-URI lifetime in seconds. | ExpiresIn 是请求 URI 寿命（秒）。
	ExpiresIn int64
}

// itoa converts a non-negative int to its decimal form without importing strconv at call sites. |
// itoa 把非负整数转换为十进制形式，避免调用点导入 strconv。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// DeviceAuthorizationResult is the transport-neutral result of the device authorization endpoint.
// | DeviceAuthorizationResult 是设备授权端点的与传输无关结果。
type DeviceAuthorizationResult struct {
	// DeviceCode is the long device code. | DeviceCode 是长设备码。
	DeviceCode string
	// UserCode is the short human code. | UserCode 是短人工码。
	UserCode string
	// VerificationURI is the user-facing verification page. | VerificationURI 是用户验证页。
	VerificationURI string
	// VerificationURIComplete includes the user code. | VerificationURIComplete 包含用户码。
	VerificationURIComplete string
	// ExpiresIn is the device-code lifetime in seconds. | ExpiresIn 是设备码寿命（秒）。
	ExpiresIn int64
	// Interval is the minimum polling interval in seconds. | Interval 是最小轮询间隔（秒）。
	Interval int64
}
