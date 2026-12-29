package oidc

import (
	"net/http"

	coreoidc "github.com/shibingli/ydx/auth/protocol/oidc"
)

// CheckSession serves the OP iframe and its polling endpoint. | CheckSession 提供 OP iframe 及其
// 轮询端点。
//
// A request carrying session_state returns "unchanged" or "changed" as text/plain. A request
// without it returns the iframe HTML that listens for the RP's postMessage. | 带 session_state 的请求
// 以 text/plain 返回 "unchanged" 或 "changed"；不带时返回监听 RP postMessage 的 iframe HTML。
func (h *Handler) CheckSession(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.provider == nil || r == nil {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed | 方法不允许")
		return
	}
	state := r.URL.Query().Get("session_state")
	if state == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(checkSessionHTML))
		return
	}
	clientID := r.URL.Query().Get("client_id")
	result := "changed"
	config := h.provider.Config()
	if config.Sessions != nil && clientID != "" {
		if session, err := validateSessionRequest(config.Sessions, r); err == nil {
			if coreoidc.SessionStateMatches(clientID, session.ID, state) {
				result = "unchanged"
			}
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(result))
}
