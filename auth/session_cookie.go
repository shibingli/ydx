package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"time"
)

// CSRFToken returns the synchronizer token of session. | CSRFToken 返回 session 的同步器令牌。
func (m *SessionManager) CSRFToken(session *Session) string {
	if session == nil {
		return ""
	}
	return session.CSRFSecret
}

// Cookie returns the transport-neutral session cookie for session. A nil session returns the
// deletion cookie. | Cookie 返回 session 的与传输无关的会话 Cookie。会话为空时返回删除 Cookie。
func (m *SessionManager) Cookie(session *Session) *SessionCookie {
	if session == nil {
		return m.ClearCookie()
	}
	// A zero ExpiresAt means the session has no absolute deadline (see Session.Active); such a
	// session must stay a browser-session cookie instead of being deleted by MaxAge -1. | ExpiresAt
	// 为零表示会话没有绝对期限（见 Session.Active）；此类会话必须保持浏览器会话 Cookie，不能被
	// MaxAge -1 删除。
	maxAge := 0
	if !session.ExpiresAt.IsZero() {
		maxAge = int(session.ExpiresAt.Sub(m.now()).Seconds())
		if maxAge <= 0 {
			maxAge = -1
		}
	}
	return &SessionCookie{
		Name:     m.config.CookieName,
		Value:    session.ID,
		Path:     m.config.Path,
		Domain:   m.config.Domain,
		Expires:  session.ExpiresAt,
		MaxAge:   maxAge,
		HTTPOnly: m.config.HTTPOnly,
		Secure:   m.config.Secure,
		SameSite: m.config.SameSite,
	}
}

// ClearCookie returns the transport-neutral cookie that removes the session from the client. | ClearCookie
// 返回使客户端删除会话的与传输无关的 Cookie。
func (m *SessionManager) ClearCookie() *SessionCookie {
	return &SessionCookie{
		Name:     m.config.CookieName,
		Value:    "",
		Path:     m.config.Path,
		Domain:   m.config.Domain,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0).UTC(),
		HTTPOnly: m.config.HTTPOnly,
		Secure:   m.config.Secure,
		SameSite: m.config.SameSite,
	}
}

// VerifyCSRF reports whether token matches the session CSRF secret in constant time. | VerifyCSRF 以常量时间报告 token 是否匹配会话 CSRF 密钥。
func (m *SessionManager) VerifyCSRF(session *Session, token string) bool {
	if session == nil || session.CSRFSecret == "" || token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(session.CSRFSecret), []byte(token)) == 1
}

// CSRFHash returns a stable HMAC of value under key; it is useful for binding CSRF tokens to a
// session without storing the raw secret in cookies. | CSRFHash 返回 key 下 value 的稳定 HMAC；
// 用于在不把原始密钥写入 Cookie 的前提下把 CSRF 令牌绑定到会话。
func CSRFHash(key, value string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(value))
	return hexLower(mac.Sum(nil))
}

// hexLower encodes b as lowercase hexadecimal without importing encoding/hex callers might not
// expect. | hexLower 把 b 编码为小写十六进制。
func hexLower(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}
