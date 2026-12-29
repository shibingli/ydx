package oauth2

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"

	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
)

// VerifyTLSClientRequest checks the RFC 8705 certificate binding of r for an mTLS client. |
// VerifyTLSClientRequest 校验 r 针对 mTLS 客户端的 RFC 8705 证书绑定。
func VerifyTLSClientRequest(r *http.Request, client *coreoauth2.Client, method string) error {
	var certificates []*x509.Certificate
	if r != nil && r.TLS != nil {
		certificates = r.TLS.PeerCertificates
	}
	return coreoauth2.VerifyTLSClient(certificates, client, method)
}

// ValidateAccessTokenRequest validates a token and its sender constraint from an HTTP request. |
// ValidateAccessTokenRequest 校验令牌及其在 HTTP 请求中的发送方约束。
func (h *Handler) ValidateAccessTokenRequest(r *http.Request, raw string) (*coreoauth2.AccessToken, error) {
	if h == nil || h.server == nil {
		return nil, coreoauth2.ErrInvalidConfig
	}
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	return h.server.ValidateAccessTokenProof(ctx, raw, dpopRequestFromRequest(r))
}

// ValidateAccessTokenRequest validates a token and its sender constraint from an HTTP request with
// a standalone protocol server. | ValidateAccessTokenRequest 使用独立协议服务器校验令牌及其在
// HTTP 请求中的发送方约束。
func ValidateAccessTokenRequest(server *coreoauth2.Server, r *http.Request, raw string) (*coreoauth2.AccessToken, error) {
	if server == nil {
		return nil, coreoauth2.ErrInvalidConfig
	}
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	return server.ValidateAccessTokenProof(ctx, raw, dpopRequestFromRequest(r))
}

// WriteDPoPChallenge writes an RFC 9449 challenge for err and reports whether it handled the error.
// | WriteDPoPChallenge 为 err 写出 RFC 9449 挑战并报告是否已处理该错误。
//
// A DPoPNonceRequiredError produces HTTP 401 with a WWW-Authenticate DPoP error="use_dpop_nonce"
// challenge and a fresh DPoP-Nonce header; any other invalid proof produces HTTP 401 with
// error="invalid_dpop_proof". Resource servers should call it instead of writing their own
// challenge, because the nonce must come from the verifier that rejected the proof. Callers must
// only use it for token-authentication failures, never after a response has been written. |
// DPoPNonceRequiredError 生成 HTTP 401、WWW-Authenticate DPoP error="use_dpop_nonce" 挑战与新的
// DPoP-Nonce 响应头；其他无效证明生成 HTTP 401 与 error="invalid_dpop_proof"。资源服务器应调用它
// 而不是自行写挑战，因为 nonce 必须来自拒绝该证明的校验器。调用方只能把它用于令牌认证失败，绝不能
// 在响应已写出后使用。
func WriteDPoPChallenge(w http.ResponseWriter, err error) bool {
	if w == nil || err == nil {
		return false
	}
	var nonceErr *coreoauth2.DPoPNonceRequiredError
	if errors.As(err, &nonceErr) {
		if nonceErr.Nonce != "" {
			w.Header().Set(coreoauth2.DPoPNonceHeader, nonceErr.Nonce)
		}
		w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
		writeJSON(w, http.StatusUnauthorized, coreoauth2.NewError(coreoauth2.ErrorUseDPoPNonce, "a fresh DPoP nonce is required | 需要新的 DPoP nonce"))
		return true
	}
	if errors.Is(err, coreoauth2.ErrInvalidDPoPProof) {
		w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
		writeJSON(w, http.StatusUnauthorized, coreoauth2.NewError(coreoauth2.ErrorInvalidDPoPProof, "invalid DPoP proof | DPoP 证明无效"))
		return true
	}
	return false
}
