package auth

import (
	"context"
	"time"

	"github.com/shibingli/ydx/errs"
)

// Rotate replaces oldID with a fresh session identifier, preserving the user and attributes. | Rotate
// 用新的会话标识替换 oldID，保留用户与属性。
//
// Callers must set the returned cookie; the old identifier is revoked immediately. Explicit rotation
// also issues a fresh CSRF secret. Automatic rotation performed by the middleware preserves the
// secret so CSRF tokens already handed to the client stay valid for the rest of the request. | 调用方
// 必须设置返回的 Cookie；旧标识立即被撤销。显式轮换还会生成新的 CSRF 密钥。中间件执行的自动轮换
// 保留原密钥，使已下发给客户端的 CSRF 令牌在本次请求余下流程中继续有效。
func (m *SessionManager) Rotate(ctx context.Context, oldID string) (*Session, error) {
	return m.rotate(ctx, oldID, false)
}

// rotate replaces oldID; preserveCSRF keeps the existing CSRF secret. It serializes per session so
// concurrent requests cannot create two replacement sessions. | rotate 替换 oldID；preserveCSRF 保留
// 既有 CSRF 密钥。它按会话串行化，避免并发请求创建两个替代会话。
func (m *SessionManager) rotate(ctx context.Context, oldID string, preserveCSRF bool) (*Session, error) {
	if oldID == "" {
		return nil, errs.Detail(ErrSessionNotFound, "session id is empty | 会话 ID 为空")
	}
	probe, err := m.store.GetSession(ctx, oldID)
	if err != nil {
		return nil, err
	}
	unlockUser := m.lockUser(probe.UserID)
	defer unlockUser()
	unlock := m.lockSession(oldID)
	defer unlock()
	now := m.now()
	old, err := m.store.GetSession(ctx, oldID)
	if err != nil {
		return nil, err
	}
	if old.RevokedAt != nil || !old.Active(now) {
		return nil, ErrSessionExpired
	}
	authTime := old.AuthenticatedAt
	if authTime.IsZero() {
		authTime = old.CreatedAt
	}
	newID, err := RandomToken(32)
	if err != nil {
		return nil, err
	}
	csrf := old.CSRFSecret
	if !preserveCSRF {
		csrf, err = RandomToken(32)
		if err != nil {
			return nil, err
		}
	}
	revoked := now
	old.RevokedAt = &revoked
	old.RevokeReason = "rotated"
	old.UpdatedAt = now
	if err := m.store.UpdateSession(ctx, old); err != nil {
		return nil, err
	}
	rotated := old.Clone()
	rotated.ID = newID
	rotated.CSRFSecret = csrf
	rotated.CreatedAt = now
	rotated.AuthenticatedAt = authTime
	rotated.UpdatedAt = now
	rotated.LastSeenAt = now
	rotated.RevokedAt = nil
	rotated.RevokeReason = ""
	rotated.ExpiresAt = now.Add(m.config.AbsoluteTimeout)
	if m.config.IdleTimeout > 0 {
		rotated.IdleExpiresAt = now.Add(m.config.IdleTimeout)
	}
	if err := m.store.CreateSession(ctx, rotated); err != nil {
		return nil, err
	}
	return rotated, nil
}

// RotateIfDue rotates session when it is old enough, reports failures to onError, and reports
// whether a replacement session was issued. A failed rotation leaves the validated session in use;
// callers must write the returned session's cookie when rotated is true. | RotateIfDue 在会话足够旧时
// 轮换，把失败上报给 onError，并报告是否签发了替代会话。轮换失败时继续使用已校验会话；rotated 为
// true 时调用方必须写回返回会话的 Cookie。
//
// It is the transport-neutral seam used by the ydx/auth/router middlewares and by custom router
// adapters. | 它是 ydx/auth/router 中间件与自定义路由适配器使用的与传输无关的接缝。
func (m *SessionManager) RotateIfDue(ctx context.Context, session *Session, onError func(error)) (*Session, bool) {
	if !m.rotationDue(session, m.now()) {
		return session, false
	}
	rotated, err := m.rotate(ctx, session.ID, true)
	if err != nil {
		// A concurrent request already rotated or revoked the session; that is not an operational
		// failure and the validated session remains authoritative for this request. | 并发请求已完成
		// 轮换或撤销；这不是运行故障，本次请求继续使用已校验会话。
		if !errorsIsSessionExpired(err) && onError != nil {
			onError(err)
		}
		return session, false
	}
	return rotated, true
}

// rotationDue reports whether session exceeded the configured rotation age. | rotationDue 报告会话是否
// 已超过配置的轮换年龄。
func (m *SessionManager) rotationDue(session *Session, now time.Time) bool {
	if session == nil || m.config.RotateAfter <= 0 || session.CreatedAt.IsZero() {
		return false
	}
	return now.Sub(session.CreatedAt) >= m.config.RotateAfter
}
