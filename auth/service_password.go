package auth

import (
	"context"
	"time"
)

// ChangePassword verifies the current password and replaces it. | ChangePassword 校验当前口令并替换。
func (s *Service) ChangePassword(ctx context.Context, userID, oldPassword, newPassword string) error {
	user, err := s.stores.Users.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	unlock := s.lockUser(user.ID)
	defer unlock()
	if user, err = s.stores.Users.GetUser(ctx, user.ID); err != nil {
		return err
	}
	ok, err := s.hash.Verify(oldPassword, user.PasswordHash)
	if err != nil || !ok {
		return ErrInvalidCredentials
	}
	if err := s.policy.Validate(ctx, newPassword, user); err != nil {
		return err
	}
	if err := checkPasswordReuse(ctx, s.hash, newPassword, user.PasswordHash, user.PasswordHistory); err != nil {
		return err
	}
	encoded, err := s.hash.Hash(newPassword)
	if err != nil {
		return err
	}
	now := s.nowTime()
	user.PasswordHistory = pushPasswordHistory(user.PasswordHash, user.PasswordHistory, s.policy.History)
	user.PasswordHash = encoded
	user.PasswordChangedAt = now
	user.UpdatedAt = now
	if err := s.stores.Users.UpdateUser(ctx, user); err != nil {
		return err
	}
	s.audit(ctx, &AuditEvent{Type: "password.changed", ActorID: user.ID, UserID: user.ID, Outcome: "success"})
	return nil
}

// RequestPasswordReset creates a single-use reset token. | RequestPasswordReset 创建单次重置令牌。
//
// The caller must deliver the raw token out of band and must not reveal whether the login exists
// to an untrusted user. | 调用方必须带外投递原始令牌，且不得向不可信用户泄露登录标识是否存在。
func (s *Service) RequestPasswordReset(ctx context.Context, login string) (string, *User, error) {
	user, err := s.findByLogin(ctx, login)
	if err != nil {
		return "", nil, err
	}
	raw, err := RandomToken(32)
	if err != nil {
		return "", nil, err
	}
	now := s.nowTime()
	token := &OneTimeToken{
		Hash:      HashToken(raw),
		UserID:    user.ID,
		Purpose:   PurposeResetPassword,
		CreatedAt: now,
		ExpiresAt: now.Add(s.config.ResetTokenTTL),
	}
	if _, err := s.stores.Tokens.DeleteTokensByUser(ctx, user.ID, PurposeResetPassword); err != nil {
		return "", nil, err
	}
	if err := s.stores.Tokens.CreateToken(ctx, token); err != nil {
		return "", nil, err
	}
	s.audit(ctx, &AuditEvent{Type: "password.reset_requested", ActorID: user.ID, UserID: user.ID, Outcome: "success"})
	return raw, user, nil
}

// ResetPassword consumes a reset token and replaces the password. | ResetPassword 消费重置令牌并替换口令。
func (s *Service) ResetPassword(ctx context.Context, rawToken, newPassword string) error {
	now := s.nowTime()
	hash := HashToken(rawToken)
	token, err := s.stores.Tokens.PeekToken(ctx, hash, PurposeResetPassword, now)
	if err != nil {
		return err
	}
	user, err := s.stores.Users.GetUser(ctx, token.UserID)
	if err != nil {
		return err
	}
	unlock := s.lockUser(user.ID)
	defer unlock()
	if user, err = s.stores.Users.GetUser(ctx, user.ID); err != nil {
		return err
	}
	if err := s.policy.Validate(ctx, newPassword, user); err != nil {
		return err
	}
	if err := checkPasswordReuse(ctx, s.hash, newPassword, user.PasswordHash, user.PasswordHistory); err != nil {
		return err
	}
	encoded, err := s.hash.Hash(newPassword)
	if err != nil {
		return err
	}
	// Consume only after every validation passed, so a weak or reused password does not burn the
	// user's only reset token. | 只有全部校验通过后才消费令牌，弱口令或重复口令不会烧掉用户唯一的重置令牌。
	if _, err := s.stores.Tokens.ConsumeToken(ctx, hash, PurposeResetPassword, now); err != nil {
		return err
	}
	user.PasswordHistory = pushPasswordHistory(user.PasswordHash, user.PasswordHistory, s.policy.History)
	user.PasswordHash = encoded
	user.PasswordChangedAt = now
	user.FailedLoginAttempts = 0
	if user.Status != UserLocked {
		// Preserve an explicit administrative lock; only clear the lockout deadline of an otherwise
		// usable account. | 保留显式管理锁定；仅清除本可使用账号的锁定截止时间。
		user.LockedUntil = time.Time{}
	}
	user.UpdatedAt = now
	if err := s.stores.Users.UpdateUser(ctx, user); err != nil {
		return err
	}
	if _, err := s.sessions.RevokeUser(ctx, user.ID, "password_reset"); err != nil {
		return err
	}
	s.audit(ctx, &AuditEvent{Type: "password.reset", ActorID: user.ID, UserID: user.ID, Outcome: "success"})
	return nil
}

// checkPasswordReuse rejects a password equal to the current one or any history entry. | checkPasswordReuse
// 拒绝与当前口令或任一历史口令相同的口令。
func checkPasswordReuse(ctx context.Context, hasher PasswordHasher, password, current string, history []string) error {
	if current != "" && hasher != nil {
		if ok, err := hasher.Verify(password, current); err == nil && ok {
			return ErrPasswordReused
		}
	}
	return CheckHistory(ctx, hasher, password, history)
}

// pushPasswordHistory prepends old and trims the history to limit. | pushPasswordHistory 前插 old 并把历史裁剪到 limit。
func pushPasswordHistory(old string, history []string, limit int) []string {
	if old == "" || limit <= 0 {
		return history
	}
	out := make([]string, 0, minInt(limit, len(history)+1))
	out = append(out, old)
	for _, encoded := range history {
		if len(out) >= limit {
			break
		}
		if encoded != old {
			out = append(out, encoded)
		}
	}
	return out
}
