package oidc

import (
	"html"
	"net/http"
	"strings"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/json"
)

// writeJSON writes a no-store JSON response. | writeJSON 写入禁止缓存的 JSON 响应。
func writeJSON(w http.ResponseWriter, status int, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// writeError writes an OAuth-style JSON error. | writeError 写入 OAuth 风格 JSON 错误。
func writeError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

// badRequest writes a 400 invalid_request. | badRequest 写入 400 invalid_request。
func badRequest(w http.ResponseWriter, description string) {
	writeError(w, http.StatusBadRequest, "invalid_request", description)
}

// unauthorized writes a 401 invalid_token. | unauthorized 写入 401 invalid_token。
func unauthorized(w http.ResponseWriter, description string) {
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	writeError(w, http.StatusUnauthorized, "invalid_token", description)
}

// invalidConfig converts a configuration error into a server_error response. | invalidConfig 把配置
// 错误转换为 server_error 响应。
func invalidConfig(w http.ResponseWriter, _ error) {
	writeError(w, http.StatusInternalServerError, "server_error", "server error | 服务器错误")
}

// bearerToken extracts an RFC 6750 bearer token from the Authorization header. | bearerToken 从
// Authorization 头提取 RFC 6750 承载令牌。
func bearerToken(r *http.Request) (string, error) {
	if r == nil {
		return "", auth.ErrUnauthorized
	}
	header := r.Header.Get("Authorization")
	if len(header) < 7 || !strings.EqualFold(header[:7], "Bearer ") {
		return "", auth.ErrUnauthorized
	}
	token := strings.TrimSpace(header[7:])
	if token == "" {
		return "", auth.ErrUnauthorized
	}
	return token, nil
}

// validateSessionRequest validates the session cookie of r. | validateSessionRequest 校验 r 的会话 Cookie。
func validateSessionRequest(manager *auth.SessionManager, r *http.Request) (*auth.Session, error) {
	if r == nil {
		return nil, auth.ErrSessionNotFound
	}
	cookie, err := r.Cookie(manager.Config().CookieName)
	if err != nil || cookie.Value == "" {
		return nil, auth.ErrSessionNotFound
	}
	return manager.Validate(r.Context(), cookie.Value)
}

// quoteJS quotes a string for a JavaScript literal. | quoteJS 把字符串引用为 JavaScript 字面量。
func quoteJS(value string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range value {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '<', '>', '&':
			// Escaping these characters keeps </script> from terminating the surrounding
			// element. | 转义这些字符可防止 </script> 提前结束所在元素。
			b.WriteByte('\\')
			b.WriteRune(r)
		case 0x2028, 0x2029:
			// Line and paragraph separators terminate JavaScript string literals. | 行分隔符与
			// 段分隔符会终止 JavaScript 字符串字面量。
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// writeLoggedOut writes a minimal logged-out page. | writeLoggedOut 写入最小登出页面。
func writeLoggedOut(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>Logged out</title></head><body><p>Logged out | 已登出</p></body></html>"))
}

// writeLoggedOutHTML writes the front-channel logout page. | writeLoggedOutHTML 写入前端登出页面。
func writeLoggedOutHTML(w http.ResponseWriter, issuer, sid, sub string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>Logout</title></head><body>" +
		"<p>Logged out | 已登出</p><script>window.location.replace(" +
		quoteJS(issuer) + ");</script><p>iss=" + html.EscapeString(issuer) +
		" sid=" + html.EscapeString(sid) +
		" sub=" + html.EscapeString(sub) + "</p></body></html>"))
}

// checkSessionHTML is the minimal OP iframe. | checkSessionHTML 是最小 OP iframe。
const checkSessionHTML = `<!doctype html><html><head><meta charset="utf-8"><title>OP session</title></head><body><script>
window.addEventListener("message", function (event) {
  var parts = String(event.data || "").split(" ");
  if (parts.length < 2) { return; }
  var url = location.pathname + "?client_id=" + encodeURIComponent(parts[0]) +
    "&session_state=" + encodeURIComponent(parts[1]);
  fetch(url, { credentials: "include", cache: "no-store" }).then(function (r) { return r.text(); })
    .then(function (text) { event.source.postMessage(text, event.origin); })
    .catch(function () { event.source.postMessage("changed", event.origin); });
});
</script></body></html>`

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

// ifNoneMatch reports whether an If-None-Match header names etag. | ifNoneMatch 报告
// If-None-Match 头部是否命中 etag。
func ifNoneMatch(header, etag string) bool {
	if header == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "*" || part == etag || strings.TrimPrefix(part, "W/") == etag {
			return true
		}
	}
	return false
}
