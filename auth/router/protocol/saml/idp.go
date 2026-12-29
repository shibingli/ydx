package saml

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"

	"github.com/shibingli/ydx/auth"
	coresaml "github.com/shibingli/ydx/auth/protocol/saml"
	"github.com/shibingli/ydx/errs"
)

// HandleSSO processes an AuthnRequest and delivers the Response to the SP ACS endpoint. | HandleSSO
// 处理 AuthnRequest 并向 SP ACS 端点投递 Response。
func (h *IdentityProvider) HandleSSO(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.IdentityProvider == nil {
		http.Error(w, "saml provider is not configured", http.StatusInternalServerError)
		return
	}
	message := &coresaml.SSORequest{}
	if r != nil && r.Method == http.MethodPost {
		if err := readForm(w, r); err != nil {
			h.fail(w, r, err)
			return
		}
		message.Encoded = r.PostForm.Get("SAMLRequest")
		message.RelayState = r.PostForm.Get("RelayState")
	} else if r != nil {
		query := r.URL.Query()
		message.Encoded = query.Get("SAMLRequest")
		message.RelayState = query.Get("RelayState")
		message.Redirect = true
		message.RawQuery = r.URL.RawQuery
	}
	authenticator := h.Config().Authenticator
	if h.options.Authenticate != nil {
		authenticate := h.options.Authenticate
		authenticator = coresaml.AuthenticatorFunc(func(ctx context.Context, request *coresaml.AuthnRequest) (*auth.Principal, error) {
			return authenticate(ctx, r, request)
		})
	}
	result, err := h.ProcessAuthnRequestWithAuthenticator(requestContext(r), message, authenticator)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	switch result.Action {
	case coresaml.SSOActionLogin:
		h.login(w, r)
	case coresaml.SSOActionArtifact:
		location, err := coresaml.ArtifactRedirectURL(result.ACSURL, result.Artifact, result.RelayState)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		http.Redirect(w, r, location, http.StatusFound)
	case coresaml.SSOActionRespond:
		writePostForm(w, result.ACSURL, "SAMLResponse", coresaml.EncodePost(result.Document), result.RelayState)
	default:
		h.fail(w, r, errs.Detail(coresaml.ErrInvalidResponse, "unknown SSO action | 未知 SSO 动作"))
	}
}

// HandleSLO processes a SAML Single Logout request or response at the IdP. | HandleSLO 在 IdP 处理
// SAML 单点登出请求或响应。
func (h *IdentityProvider) HandleSLO(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.IdentityProvider == nil {
		http.Error(w, "saml provider is not configured", http.StatusInternalServerError)
		return
	}
	message, err := logoutMessageFromRequest(w, r)
	if err != nil {
		http.Error(w, "invalid SAML logout message", http.StatusBadRequest)
		return
	}
	result, err := h.ProcessLogout(requestContext(r), message)
	if err != nil {
		http.Error(w, "invalid SAML logout message", http.StatusBadRequest)
		return
	}
	if result.Complete {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("logged out"))
		return
	}
	config := h.Config()
	if err := writeLogoutResponse(w, r, result, config.SigningKey, config.SigningAlg); err != nil {
		http.Error(w, "logout response error", http.StatusInternalServerError)
	}
}

// HandleArtifactResolution serves the SOAP Artifact Resolution Service. | HandleArtifactResolution
// 提供 SOAP 工件解析服务。
func (h *IdentityProvider) HandleArtifactResolution(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.IdentityProvider == nil {
		http.Error(w, "saml provider is not configured", http.StatusInternalServerError)
		return
	}
	version := coresaml.SOAPVersionFromContentType(headerValue(r, "Content-Type"))
	if version == "" {
		version = coresaml.SOAPVersion11
	}
	if r == nil || r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeSOAPFault(w, version, http.StatusMethodNotAllowed, "soap:Client", "method not allowed")
		return
	}
	if err := coresaml.CheckSOAPAction(headerValue(r, "SOAPAction"), headerValue(r, "Content-Type"), coresaml.SOAPActionArtifactResolve); err != nil {
		writeSOAPFault(w, version, http.StatusBadRequest, "soap:Client", "invalid SOAPAction")
		return
	}
	body, err := readSOAPBody(r)
	if err != nil {
		status := http.StatusBadRequest
		reason := "invalid SOAP request"
		if errors.Is(err, coresaml.ErrLimit) {
			status = http.StatusRequestEntityTooLarge
			reason = "message too large"
		}
		writeSOAPFault(w, version, status, "soap:Client", reason)
		return
	}
	result, err := h.ProcessArtifactResolve(r.Context(), body)
	if err != nil {
		var fault *coresaml.ArtifactResolveError
		if errors.As(err, &fault) {
			faultVersion := fault.Version
			if faultVersion == "" {
				faultVersion = version
			}
			status := http.StatusBadRequest
			if fault.Server {
				status = http.StatusInternalServerError
			}
			writeSOAPFault(w, faultVersion, status, fault.Code, fault.Reason)
			return
		}
		writeSOAPFault(w, version, http.StatusBadRequest, "soap:Client", "invalid SOAP request")
		return
	}
	writeSOAPPayload(w, result.Version, result.Payload)
}

// MetadataHandler serves IdP metadata. | MetadataHandler 提供 IdP 元数据。
func (h *IdentityProvider) MetadataHandler(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.IdentityProvider == nil {
		http.Error(w, "saml provider is not configured", http.StatusInternalServerError)
		return
	}
	if r == nil || r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := h.MetadataXML()
	writeMetadata(w, data, err)
}

// HTTPHandler returns a net/http handler for the IdP endpoints. | HTTPHandler 返回 IdP 端点的 net/http 处理器。
func (h *IdentityProvider) HTTPHandler(prefix string) http.Handler {
	mux := http.NewServeMux()
	if h == nil || h.IdentityProvider == nil {
		return mux
	}
	config := h.Config()
	mux.HandleFunc(prefix+config.SSOPath, h.HandleSSO)
	mux.HandleFunc(prefix+config.SLOPath, h.HandleSLO)
	mux.HandleFunc(prefix+config.ARSPath, h.HandleArtifactResolution)
	mux.HandleFunc(prefix+config.MetadataPath, h.MetadataHandler)
	return mux
}

// fail renders an IdP failure. | fail 渲染 IdP 失败。
func (h *IdentityProvider) fail(w http.ResponseWriter, r *http.Request, err error) {
	if h.options.ErrorHandler != nil {
		h.options.ErrorHandler(w, r, err)
		return
	}
	http.Error(w, "saml request rejected", http.StatusBadRequest)
}

// login redirects to the login page or renders it. | login 跳转到登录页或渲染它。
func (h *IdentityProvider) login(w http.ResponseWriter, r *http.Request) {
	if h.options.LoginHandler != nil {
		h.options.LoginHandler(w, r)
		return
	}
	if h.Config().LoginURL != "" && r != nil {
		location := h.Config().LoginURL + "?return_to=" + url.QueryEscape(r.URL.String())
		http.Redirect(w, r, location, http.StatusFound)
		return
	}
	http.Error(w, "login required", http.StatusUnauthorized)
}

// logoutMessageFromRequest extracts the SLO message carried by an HTTP request. |
// logoutMessageFromRequest 从 HTTP 请求提取 SLO 消息。
func logoutMessageFromRequest(w http.ResponseWriter, r *http.Request) (*coresaml.LogoutMessage, error) {
	if r == nil {
		return nil, errs.Detail(coresaml.ErrInvalidRequest, "request is nil | 请求为空")
	}
	message := &coresaml.LogoutMessage{}
	if r.Method == http.MethodPost {
		if err := readForm(w, r); err != nil {
			return nil, err
		}
		message.Request = r.PostForm.Get("SAMLRequest")
		message.Response = r.PostForm.Get("SAMLResponse")
		message.RelayState = r.PostForm.Get("RelayState")
		return message, nil
	}
	query := r.URL.Query()
	message.Request = query.Get("SAMLRequest")
	message.Response = query.Get("SAMLResponse")
	message.RelayState = query.Get("RelayState")
	message.Redirect = true
	message.RawQuery = r.URL.RawQuery
	return message, nil
}

// writeLogoutResponse delivers a LogoutResponse with the request binding. | writeLogoutResponse 使用
// 请求的绑定投递 LogoutResponse。
func writeLogoutResponse(w http.ResponseWriter, r *http.Request, result *coresaml.LogoutResult, signingKey any, signingAlg string) error {
	if result.Destination == "" {
		writePostForm(w, r.URL.Path, "SAMLResponse", coresaml.EncodePost(result.Document), result.RelayState)
		return nil
	}
	if !result.Redirect {
		writePostForm(w, result.Destination, "SAMLResponse", coresaml.EncodePost(result.Document), result.RelayState)
		return nil
	}
	encoded, err := coresaml.EncodeRedirect(result.Document)
	if err != nil {
		return err
	}
	params := url.Values{"SAMLResponse": {encoded}}
	if result.RelayState != "" {
		params.Set("RelayState", result.RelayState)
	}
	if signingKey != nil {
		if err := coresaml.SignRedirectMessage(params, "SAMLResponse", signingKey, signingAlg, result.RelayState); err != nil {
			return err
		}
	}
	location, err := url.Parse(result.Destination)
	if err != nil {
		return errs.Wrap(err, coresaml.ErrInvalidMetadata)
	}
	query := location.Query()
	for key, values := range params {
		for _, value := range values {
			query.Set(key, value)
		}
	}
	location.RawQuery = query.Encode()
	http.Redirect(w, r, location.String(), http.StatusFound)
	return nil
}

// readSOAPBody reads a SOAP request body bounded by MaxSOAPMessageBytes. | readSOAPBody 读取受
// MaxSOAPMessageBytes 约束的 SOAP 请求正文。
func readSOAPBody(r *http.Request) ([]byte, error) {
	if r == nil || r.Body == nil {
		return nil, errs.Detail(coresaml.ErrInvalidRequest, "SOAP body is missing | 缺少 SOAP 正文")
	}
	if r.ContentLength > coresaml.MaxSOAPMessageBytes {
		return nil, errs.Detail(coresaml.ErrLimit, "SOAP body exceeds %d bytes | SOAP 正文超过 %d 字节", coresaml.MaxSOAPMessageBytes, coresaml.MaxSOAPMessageBytes)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, coresaml.MaxSOAPMessageBytes+1))
	if err != nil {
		return nil, errs.WrapDetail(err, coresaml.ErrInvalidRequest, "SOAP body | SOAP 正文")
	}
	if len(body) > coresaml.MaxSOAPMessageBytes {
		return nil, errs.Detail(coresaml.ErrLimit, "SOAP body exceeds %d bytes | SOAP 正文超过 %d 字节", coresaml.MaxSOAPMessageBytes, coresaml.MaxSOAPMessageBytes)
	}
	return body, nil
}

// writeSOAPPayload writes a SOAP envelope carrying payload. | writeSOAPPayload 写入携带 payload 的
// SOAP 信封。
func writeSOAPPayload(w http.ResponseWriter, version coresaml.SOAPVersion, payload []byte) {
	w.Header().Set("Content-Type", coresaml.SOAPContentTypeFor(version))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(coresaml.BuildSOAPEnvelopeVersion(version, payload))
}

// writeSOAPFault writes a SOAP Fault envelope with status. | writeSOAPFault 以 status 写入 SOAP
// 异常信封。
func writeSOAPFault(w http.ResponseWriter, version coresaml.SOAPVersion, status int, code, reason string) {
	w.Header().Set("Content-Type", coresaml.SOAPContentTypeFor(version))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(coresaml.BuildSOAPFault(version, code, reason))
}

// headerValue returns a request header value or an empty string. | headerValue 返回请求头取值或空串。
func headerValue(r *http.Request, name string) string {
	if r == nil {
		return ""
	}
	return r.Header.Get(name)
}

// requestContext returns the request context or Background. | requestContext 返回请求上下文或
// Background。
func requestContext(r *http.Request) context.Context {
	if r == nil {
		return context.Background()
	}
	return r.Context()
}
