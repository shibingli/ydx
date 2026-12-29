package oidc

import (
	"errors"
	"net/http"
	"strings"

	coreoidc "github.com/shibingli/ydx/auth/protocol/oidc"
)

// EndSession is the RP-initiated logout endpoint. | EndSession 是 RP 发起登出端点。
func (h *Handler) EndSession(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.provider == nil || r == nil {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed | 方法不允许")
		return
	}
	if err := r.ParseForm(); err != nil {
		badRequest(w, "invalid form | 表单非法")
		return
	}
	result, err := h.provider.EndSession(r.Context(), coreoidc.EndSessionInput{
		IDTokenHint:           r.Form.Get("id_token_hint"),
		ClientID:              r.Form.Get("client_id"),
		PostLogoutRedirectURI: r.Form.Get("post_logout_redirect_uri"),
		State:                 r.Form.Get("state"),
	})
	if err != nil {
		if errors.Is(err, coreoidc.ErrInvalidRequest) {
			badRequest(w, err.Error())
			return
		}
		invalidConfig(w, err)
		return
	}
	if result.RedirectURI != "" {
		http.Redirect(w, r, result.RedirectURI, http.StatusFound)
		return
	}
	writeLoggedOut(w)
}

// BackchannelLogout receives a back-channel logout token. | BackchannelLogout 接收后端登出令牌。
func (h *Handler) BackchannelLogout(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.provider == nil || r == nil {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed | 方法不允许")
		return
	}
	clientID := strings.TrimSpace(h.provider.Config().BackchannelLogoutClientID)
	if clientID == "" {
		writeError(w, http.StatusInternalServerError, "server_error", "back-channel logout receiver has no client_id | 后端登出接收端未配置 client_id")
		return
	}
	if err := r.ParseForm(); err != nil {
		badRequest(w, "invalid form | 表单非法")
		return
	}
	raw := r.Form.Get("logout_token")
	if raw == "" {
		badRequest(w, "logout_token is required | 必须提供 logout_token")
		return
	}
	if err := h.provider.BackchannelLogout(r.Context(), raw); err != nil {
		if errors.Is(err, coreoidc.ErrInvalidRequest) || errors.Is(err, coreoidc.ErrInvalidToken) ||
			errors.Is(err, coreoidc.ErrInvalidIssuer) || errors.Is(err, coreoidc.ErrInvalidAudience) {
			badRequest(w, "logout_token is invalid | logout_token 无效")
			return
		}
		invalidConfig(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// FrontchannelLogout renders the front-channel logout page for an RP. | FrontchannelLogout 为 RP
// 渲染前端登出页面。
func (h *Handler) FrontchannelLogout(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.provider == nil || r == nil {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed | 方法不允许")
		return
	}
	request, err := h.provider.ValidateFrontchannelLogout(r.URL.Query())
	if err != nil {
		if errors.Is(err, coreoidc.ErrInvalidRequest) {
			badRequest(w, err.Error())
			return
		}
		invalidConfig(w, err)
		return
	}
	if err := h.provider.ApplyFrontchannelLogout(r.Context(), request); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "front-channel logout failed | 前端登出失败")
		return
	}
	writeLoggedOutHTML(w, request.Issuer, request.SID, request.Subject)
}
