package oidc

import (
	"crypto/sha256"
	"crypto/subtle"
	"strings"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/base64"
)

// SessionState returns an OpenID Connect session_state value. | SessionState 返回 OpenID Connect
// session_state 取值。
//
// The value is "<hash>.<salt>"; the OP iframe recomputes the hash from the current browser session
// and the carried salt. | 取值为 "<hash>.<salt>"；OP iframe 用当前浏览器会话与携带的盐重新计算哈希。
func (p *Provider) SessionState(clientID, sessionID string) string {
	salt, err := auth.RandomToken(8)
	if err != nil {
		return ""
	}
	return sessionStateHash(clientID, sessionID, salt) + "." + salt
}

// sessionStateHash computes the session_state hash. | sessionStateHash 计算 session_state 哈希。
func sessionStateHash(clientID, sessionID, salt string) string {
	sum := sha256.Sum256([]byte(clientID + " " + sessionID + " " + salt))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// SessionStateHash computes the session_state hash for clientID, sessionID and salt. |
// SessionStateHash 计算 clientID、sessionID 与 salt 的 session_state 哈希。
func SessionStateHash(clientID, sessionID, salt string) string {
	return sessionStateHash(clientID, sessionID, salt)
}

// SessionStateMatches reports whether state is a valid session_state value for clientID and
// sessionID. | SessionStateMatches 报告 state 是否为 clientID 与 sessionID 的合法 session_state
// 取值。
func SessionStateMatches(clientID, sessionID, state string) bool {
	if clientID == "" || sessionID == "" || state == "" {
		return false
	}
	hash, salt, ok := strings.Cut(state, ".")
	if !ok || salt == "" {
		return false
	}
	want := sessionStateHash(clientID, sessionID, salt)
	return subtle.ConstantTimeCompare([]byte(hash), []byte(want)) == 1
}
