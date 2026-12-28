package auth

import (
	"context"
)

// Principal returns the principal for a validated session. | Principal 返回已校验会话的主体。
func (m *SessionManager) Principal(ctx context.Context, session *Session) (*Principal, error) {
	user, err := m.users.GetUser(ctx, session.UserID)
	if err != nil {
		return nil, err
	}
	if err := user.CanLogin(m.now()); err != nil {
		return nil, err
	}
	if m.buildPrincipal != nil {
		return m.buildPrincipal(ctx, user, session)
	}
	return DefaultPrincipal(user, session), nil
}

// DefaultPrincipal projects user and session into a principal. | DefaultPrincipal 把用户与会话投影为主体。
func DefaultPrincipal(user *User, session *Session) *Principal {
	if user == nil {
		return nil
	}
	p := &Principal{
		Subject:       user.ID,
		Email:         user.Email,
		EmailVerified: user.EmailVerified,
		Username:      user.Username,
		DisplayName:   user.DisplayName,
	}
	if session != nil {
		authTime := session.AuthenticatedAt
		if authTime.IsZero() {
			authTime = session.CreatedAt
		}
		p.AuthTime = authTime
		p.SessionID = session.ID
		p.AMR = append([]string(nil), session.AMR...)
		p.ACR = session.ACR
		p.ClientID = session.ClientID
		p.ExpiresAt = session.ExpiresAt
		p.IssuedAt = session.CreatedAt
	}
	return p
}

// sessionKey is the context key of ContextWithSession. | sessionKey 是 ContextWithSession 的上下文键。
type sessionKey struct{}

// ContextWithSession returns a child context carrying session. | ContextWithSession 返回携带 session 的子上下文。
//
// It is the router-neutral seam used by ydx/auth/router middlewares so handlers keep access to the
// validated session in any HTTP framework. | 它是 ydx/auth/router 中间件使用的路由无关接缝，使处理器
// 在任意 HTTP 框架中都能访问已校验会话。
func ContextWithSession(ctx context.Context, session *Session) context.Context {
	return context.WithValue(ctx, sessionKey{}, session)
}

// SessionFromContext returns the session stored by ContextWithSession. | SessionFromContext 返回 ContextWithSession 存储的会话。
func SessionFromContext(ctx context.Context) (*Session, bool) {
	session, ok := ctx.Value(sessionKey{}).(*Session)
	return session, ok && session != nil
}
