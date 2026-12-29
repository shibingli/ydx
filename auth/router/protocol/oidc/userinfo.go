package oidc

import (
	"errors"
	"net/http"

	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
)

// UserInfo serves the OpenID Connect UserInfo endpoint. | UserInfo 提供 OpenID Connect UserInfo 端点。
func (h *Handler) UserInfo(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.provider == nil || r == nil {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed | 方法不允许")
		return
	}
	raw, err := bearerToken(r)
	if err != nil {
		unauthorized(w, "bearer token is missing | 缺少承载令牌")
		return
	}
	result, err := h.provider.UserInfoResponse(r.Context(), raw, dpopRequestFromRequest(r))
	if err != nil {
		writeUserInfoError(w, err)
		return
	}
	w.Header().Set("Content-Type", result.ContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(result.Body)
}

// writeUserInfoError renders a UserInfo failure. | writeUserInfoError 渲染 UserInfo 失败。
func writeUserInfoError(w http.ResponseWriter, err error) {
	var oauthErr *coreoauth2.Error
	if errors.As(err, &oauthErr) {
		switch oauthErr.Code {
		case "insufficient_scope":
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="openid"`)
		case "invalid_token":
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		}
		status := oauthErr.Status
		if status == 0 {
			status = http.StatusBadRequest
		}
		writeError(w, status, oauthErr.Code, oauthErr.Description)
		return
	}
	invalidConfig(w, err)
}

// dpopRequestFromRequest projects the DPoP proof inputs of r. | dpopRequestFromRequest 把 r 的 DPoP
// 证明输入投影为协议类型。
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
