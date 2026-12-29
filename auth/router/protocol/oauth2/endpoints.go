package oauth2

import (
	"errors"
	htmlstd "html"
	"net/http"
	"net/url"
	"strings"

	"github.com/shibingli/ydx/auth"
	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/json"
)

// Token is the token endpoint. | Token 是令牌端点。
func (h *Handler) Token(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.server == nil || r == nil {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		h.writeOAuthError(w, r, errs.Detail(coreoauth2.ErrInvalidRequest, "method %[1]s not allowed | 不允许方法 %[1]s", r.Method))
		return
	}
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.HasPrefix(contentType, "application/x-www-form-urlencoded") {
		h.writeOAuthError(w, r, errs.Detail(coreoauth2.ErrInvalidRequest, "token endpoint requires application/x-www-form-urlencoded | 令牌端点需要 application/x-www-form-urlencoded"))
		return
	}
	limitFormBody(w, r, h.opts.MaxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		h.writeOAuthError(w, r, errs.Wrap(err, coreoauth2.ErrInvalidRequest))
		return
	}
	result, err := h.server.Token(r.Context(), coreoauth2.TokenRequestInput{
		Form:   r.PostForm,
		Client: clientAuthFromRequest(r),
		DPoP:   dpopRequestFromRequest(r),
	})
	if err != nil {
		h.writeOAuthError(w, r, err)
		return
	}
	if result.DPoPNonce != "" {
		w.Header().Set(coreoauth2.DPoPNonceHeader, result.DPoPNonce)
	}
	writeJSON(w, http.StatusOK, result.Response)
}

// Introspect is the RFC 7662 introspection endpoint. | Introspect 是 RFC 7662 自省端点。
func (h *Handler) Introspect(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.server == nil || r == nil {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		h.writeOAuthError(w, r, errs.Detail(coreoauth2.ErrInvalidRequest, "method %[1]s not allowed | 不允许方法 %[1]s", r.Method))
		return
	}
	limitFormBody(w, r, h.opts.MaxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		h.writeOAuthError(w, r, errs.Wrap(err, coreoauth2.ErrInvalidRequest))
		return
	}
	body, err := h.server.Introspect(r.Context(), coreoauth2.ClientRequestInput{
		Form:   r.PostForm,
		Client: clientAuthFromRequest(r),
	})
	if err != nil {
		h.writeOAuthError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, body)
}

// Revoke is the RFC 7009 revocation endpoint. | Revoke 是 RFC 7009 撤销端点。
func (h *Handler) Revoke(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.server == nil || r == nil {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		h.writeOAuthError(w, r, errs.Detail(coreoauth2.ErrInvalidRequest, "method %[1]s not allowed | 不允许方法 %[1]s", r.Method))
		return
	}
	limitFormBody(w, r, h.opts.MaxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		h.writeOAuthError(w, r, errs.Wrap(err, coreoauth2.ErrInvalidRequest))
		return
	}
	if err := h.server.Revoke(r.Context(), coreoauth2.ClientRequestInput{
		Form:   r.PostForm,
		Client: clientAuthFromRequest(r),
	}); err != nil {
		h.writeOAuthError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// Metadata serves the RFC 8414 metadata document. | Metadata 提供 RFC 8414 元数据文档。
func (h *Handler) Metadata(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.server == nil || r == nil {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		h.writeOAuthError(w, r, errs.Detail(coreoauth2.ErrInvalidRequest, "method %[1]s not allowed | 不允许方法 %[1]s", r.Method))
		return
	}
	writeJSON(w, http.StatusOK, h.server.MetadataDocument())
}

// PAR is the RFC 9126 pushed authorization request endpoint. | PAR 是 RFC 9126 推送授权请求端点。
func (h *Handler) PAR(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.server == nil || r == nil {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		h.writeOAuthError(w, r, errs.Detail(coreoauth2.ErrInvalidRequest, "method %[1]s not allowed | 不允许方法 %[1]s", r.Method))
		return
	}
	limitFormBody(w, r, h.opts.MaxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		h.writeOAuthError(w, r, errs.Wrap(err, coreoauth2.ErrInvalidRequest))
		return
	}
	result, err := h.server.PAR(r.Context(), coreoauth2.ClientRequestInput{
		Form:   r.PostForm,
		Client: clientAuthFromRequest(r),
	})
	if err != nil {
		h.writeOAuthError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"request_uri": result.RequestURI,
		"expires_in":  result.ExpiresIn,
	})
}

// DeviceAuthorization is the RFC 8628 device authorization endpoint. | DeviceAuthorization 是
// RFC 8628 设备授权端点。
func (h *Handler) DeviceAuthorization(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.server == nil || r == nil {
		return
	}
	if h.server.Config().DisableDeviceFlow {
		h.writeOAuthError(w, r, errs.Detail(coreoauth2.ErrUnsupportedGrantType, "device flow is disabled | 设备流程已禁用"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		h.writeOAuthError(w, r, errs.Detail(coreoauth2.ErrInvalidRequest, "method %[1]s not allowed | 不允许方法 %[1]s", r.Method))
		return
	}
	limitFormBody(w, r, h.opts.MaxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		h.writeOAuthError(w, r, errs.Wrap(err, coreoauth2.ErrInvalidRequest))
		return
	}
	result, err := h.server.DeviceAuthorization(r.Context(), coreoauth2.ClientRequestInput{
		Form:   r.PostForm,
		Client: clientAuthFromRequest(r),
	})
	if err != nil {
		h.writeOAuthError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code":               result.DeviceCode,
		"user_code":                 result.UserCode,
		"verification_uri":          result.VerificationURI,
		"verification_uri_complete": result.VerificationURIComplete,
		"expires_in":                result.ExpiresIn,
		"interval":                  result.Interval,
	})
}

// DeviceVerification renders and processes the user approval page. | DeviceVerification 渲染并处理
// 用户批准页。
func (h *Handler) DeviceVerification(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.server == nil || r == nil {
		return
	}
	if h.server.Config().DisableDeviceFlow {
		writeHTTPJSONError(w, http.StatusNotFound, "invalid_request", "device flow is disabled | 设备流程已禁用")
		return
	}
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || principal == nil {
		if h.opts.LoginURL != "" {
			location, err := url.Parse(h.opts.LoginURL)
			if err != nil {
				writeHTTPJSONError(w, http.StatusInternalServerError, "server_error", "server error | 服务器错误")
				return
			}
			returnTo := h.server.Endpoint(h.server.Config().DeviceVerificationPath)
			if r.URL.RawQuery != "" {
				returnTo += "?" + r.URL.RawQuery
			}
			query := location.Query()
			query.Set("return_to", returnTo)
			location.RawQuery = query.Encode()
			http.Redirect(w, r, location.String(), http.StatusFound)
			return
		}
		writeHTTPJSONError(w, http.StatusUnauthorized, "login_required", "login is required | 需要登录")
		return
	}
	if r.Method == http.MethodPost {
		limitFormBody(w, r, h.opts.MaxFormBodyBytes)
		if err := r.ParseForm(); err != nil {
			writeHTTPJSONError(w, http.StatusBadRequest, "invalid_request", "invalid form | 表单非法")
			return
		}
		userCode := coreoauth2.NormalizeUserCode(r.PostForm.Get("user_code"))
		if userCode == "" {
			writeHTTPJSONError(w, http.StatusBadRequest, "invalid_request", "invalid user_code | 用户码非法")
			return
		}
		if strings.EqualFold(r.PostForm.Get("action"), "deny") {
			if err := h.server.DenyDevice(r.Context(), userCode); err != nil {
				writeHTTPJSONError(w, http.StatusBadRequest, "invalid_grant", "device code is invalid or expired | 设备码无效或已过期")
				return
			}
			writeDevicePage(w, "Request denied | 请求已拒绝", "The device request was denied. | 设备请求已被拒绝。")
			return
		}
		if err := h.server.ApproveDevice(r.Context(), userCode, principal); err != nil {
			writeHTTPJSONError(w, http.StatusBadRequest, "invalid_grant", "device code is invalid or expired | 设备码无效或已过期")
			return
		}
		writeDevicePage(w, "Device approved | 设备已批准", "You can return to your device. | 可以返回设备继续。")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		writeHTTPJSONError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed | 方法不允许")
		return
	}
	userCode := coreoauth2.NormalizeUserCode(r.URL.Query().Get("user_code"))
	writeDeviceForm(w, userCode)
}

// clientAuthFromRequest projects the client authentication inputs of r. | clientAuthFromRequest 把
// r 的客户端认证输入投影为协议类型。
func clientAuthFromRequest(r *http.Request) coreoauth2.ClientAuth {
	if r == nil {
		return coreoauth2.ClientAuth{}
	}
	clientID, secret, hasBasic := coreoauth2.ParseBasicCredentials(r.Header.Values("Authorization"))
	out := coreoauth2.ClientAuth{ClientID: clientID, ClientSecret: secret, HasBasic: hasBasic}
	if r.TLS != nil {
		out.PeerCertificates = r.TLS.PeerCertificates
	}
	return out
}

// dpopRequestFromRequest projects the DPoP proof inputs of r. | dpopRequestFromRequest 把 r 的
// DPoP 证明输入投影为协议类型。
func dpopRequestFromRequest(r *http.Request) coreoauth2.DPoPRequest {
	if r == nil {
		return coreoauth2.DPoPRequest{}
	}
	return coreoauth2.DPoPRequest{
		Proof:  r.Header.Get("DPoP"),
		Method: r.Method,
		Target: requestTarget(r),
	}
}

// requestTarget returns the normalized htu target of r. | requestTarget 返回 r 的规范化 htu 目标。
func requestTarget(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if forwarded := r.Header.Get("X-Forwarded-Proto"); forwarded != "" {
		scheme = strings.TrimSpace(strings.Split(forwarded, ",")[0])
	}
	return scheme + "://" + r.Host + r.URL.EscapedPath()
}

// limitFormBody caps the request body before ParseForm reads it. | limitFormBody 在 ParseForm 读取
// 之前限制请求正文大小。
func limitFormBody(w http.ResponseWriter, r *http.Request, limit int64) {
	if r == nil || r.Body == nil {
		return
	}
	if limit <= 0 {
		limit = 1 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
}

// writeJSON writes a no-store JSON response. | writeJSON 写入禁止缓存的 JSON 响应。
func writeJSON(w http.ResponseWriter, status int, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"server_error"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// writeHTTPJSONError writes a small JSON error. | writeHTTPJSONError 写入小型 JSON 错误。
func writeHTTPJSONError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

// writeDevicePage writes a minimal result page. | writeDevicePage 写入最小结果页。
func writeDevicePage(w http.ResponseWriter, title, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>" +
		htmlstd.EscapeString(title) + "</title></head><body><h1>" + htmlstd.EscapeString(title) +
		"</h1><p>" + htmlstd.EscapeString(message) + "</p></body></html>"))
}

// writeDeviceForm writes the user-code approval form. | writeDeviceForm 写入用户码批准表单。
func writeDeviceForm(w http.ResponseWriter, userCode string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>Device authorization</title></head><body>" +
		"<h1>Device authorization | 设备授权</h1><form method=\"post\">" +
		"<label>Code | 用户码 <input name=\"user_code\" value=\"" + htmlstd.EscapeString(userCode) + "\" autofocus></label>" +
		"<button name=\"action\" value=\"approve\">Approve | 批准</button>" +
		"<button name=\"action\" value=\"deny\">Deny | 拒绝</button></form></body></html>"))
}

// writeOAuthError renders an OAuth error. | writeOAuthError 渲染 OAuth 错误。
func (h *Handler) writeOAuthError(w http.ResponseWriter, r *http.Request, err error) {
	var nonceErr *coreoauth2.DPoPNonceRequiredError
	if errors.As(err, &nonceErr) {
		if nonceErr.Nonce != "" {
			w.Header().Set(coreoauth2.DPoPNonceHeader, nonceErr.Nonce)
		}
		w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
		writeJSON(w, http.StatusBadRequest, coreoauth2.NewError(coreoauth2.ErrorUseDPoPNonce, "a fresh DPoP nonce is required | 需要新的 DPoP nonce"))
		return
	}
	if h.opts.ErrorHandler != nil && !coreoauth2.IsOAuthError(err) {
		h.opts.ErrorHandler(w, r, err)
		return
	}
	oauthErr := coreoauth2.NormalizeError(err)
	if oauthErr.Code == coreoauth2.ErrorInvalidClient {
		w.Header().Set("WWW-Authenticate", `Basic realm="oauth2"`)
	}
	writeJSON(w, oauthErr.Status, oauthErr)
}
