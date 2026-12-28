package auth

import (
	"context"

	"github.com/shibingli/ydx/errs"
)

// RequestEmailVerification creates a single-use email-verification token. | RequestEmailVerification 创建单次邮箱验证令牌。
func (s *Service) RequestEmailVerification(ctx context.Context, userID string) (string, error) {
	user, err := s.stores.Users.GetUser(ctx, userID)
	if err != nil {
		return "", err
	}
	if user.Email == "" {
		return "", errs.Detail(ErrInvalidRequest, "user has no email | 用户没有邮箱")
	}
	if user.EmailVerified {
		return "", errs.Detail(ErrInvalidRequest, "email already verified | 邮箱已验证")
	}
	raw, err := RandomToken(32)
	if err != nil {
		return "", err
	}
	now := s.nowTime()
	if _, err := s.stores.Tokens.DeleteTokensByUser(ctx, user.ID, PurposeVerifyEmail); err != nil {
		return "", err
	}
	token := &OneTimeToken{
		Hash:      HashToken(raw),
		UserID:    user.ID,
		Purpose:   PurposeVerifyEmail,
		CreatedAt: now,
		ExpiresAt: now.Add(s.config.VerifyTokenTTL),
	}
	if err := s.stores.Tokens.CreateToken(ctx, token); err != nil {
		return "", err
	}
	s.audit(ctx, &AuditEvent{Type: "email.verification_requested", ActorID: user.ID, UserID: user.ID, Outcome: "success"})
	return raw, nil
}

// VerifyEmail consumes an email-verification token. | VerifyEmail 消费邮箱验证令牌。
func (s *Service) VerifyEmail(ctx context.Context, rawToken string) (*User, error) {
	now := s.nowTime()
	token, err := s.stores.Tokens.ConsumeToken(ctx, HashToken(rawToken), PurposeVerifyEmail, now)
	if err != nil {
		return nil, err
	}
	user, err := s.stores.Users.GetUser(ctx, token.UserID)
	if err != nil {
		return nil, err
	}
	unlock := s.lockUser(user.ID)
	defer unlock()
	user, err = s.stores.Users.GetUser(ctx, token.UserID)
	if err != nil {
		return nil, err
	}
	user.EmailVerified = true
	if user.Status == UserPending {
		user.Status = UserActive
	}
	user.UpdatedAt = now
	if err := s.stores.Users.UpdateUser(ctx, user); err != nil {
		return nil, err
	}
	s.audit(ctx, &AuditEvent{Type: "email.verified", ActorID: user.ID, UserID: user.ID, Outcome: "success"})
	return user, nil
}
