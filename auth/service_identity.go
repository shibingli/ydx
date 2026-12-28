package auth

import (
	"context"
	"errors"

	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/log"
)

// LinkIdentity attaches an external identity to a user. | LinkIdentity 把外部身份关联到用户。
func (s *Service) LinkIdentity(ctx context.Context, userID string, identity *Identity) (*Identity, error) {
	if identity == nil || identity.Provider == "" || identity.Subject == "" {
		return nil, errs.Detail(ErrInvalidRequest, "identity fields are empty | 身份字段为空")
	}
	if _, err := s.stores.Users.GetUser(ctx, userID); err != nil {
		return nil, err
	}
	now := s.nowTime()
	stored := identity.Clone()
	stored.UserID = userID
	if stored.CreatedAt.IsZero() {
		stored.CreatedAt = now
	}
	stored.UpdatedAt = now
	if err := s.stores.Identities.CreateIdentity(ctx, stored); err != nil {
		return nil, err
	}
	s.audit(ctx, &AuditEvent{
		Type: "identity.linked", ActorID: userID, UserID: userID, Outcome: "success",
		Detail: map[string]string{"provider": stored.Provider},
	})
	return stored, nil
}

// UnlinkIdentity removes an external identity link. | UnlinkIdentity 删除外部身份关联。
func (s *Service) UnlinkIdentity(ctx context.Context, provider, subject string) error {
	identity, err := s.stores.Identities.GetIdentity(ctx, provider, subject)
	if err != nil {
		return err
	}
	if err := s.stores.Identities.DeleteIdentity(ctx, provider, subject); err != nil {
		return err
	}
	s.audit(ctx, &AuditEvent{
		Type: "identity.unlinked", ActorID: identity.UserID, UserID: identity.UserID, Outcome: "success",
		Detail: map[string]string{"provider": provider},
	})
	return nil
}

// UserByIdentity returns the user linked to an external identity. | UserByIdentity 返回与外部身份关联的用户。
func (s *Service) UserByIdentity(ctx context.Context, provider, subject string) (*User, error) {
	identity, err := s.stores.Identities.GetIdentity(ctx, provider, subject)
	if err != nil {
		return nil, err
	}
	return s.stores.Users.GetUser(ctx, identity.UserID)
}

// EnsureUserFromIdentity returns the linked user or provisions a new account. | EnsureUserFromIdentity 返回已关联用户或预配新账号。
//
// Account linking by verified email is opt-in through linkByEmail. Without it a new account is
// created, which avoids an account-takeover path through an unverified upstream claim. When
// RequireEmailVerification is enabled, a new account whose upstream email is non-empty but
// unverified is provisioned as UserPending; identities without an email and already linked
// accounts are returned unchanged so existing users are not locked out. | 通过已验证邮箱自动关联需
// 显式开启 linkByEmail；未开启时创建新账号，避免经由未验证上游声明接管账号。启用
// RequireEmailVerification 时，上游邮箱非空但未验证的新账号会以 UserPending 预配；没有邮箱的身份
// 与已关联账号原样返回，避免锁死既有用户。
func (s *Service) EnsureUserFromIdentity(ctx context.Context, identity *Identity, linkByEmail bool) (*User, error) {
	if identity == nil || identity.Provider == "" || identity.Subject == "" {
		return nil, errs.Detail(ErrInvalidRequest, "identity fields are empty | 身份字段为空")
	}
	if user, err := s.UserByIdentity(ctx, identity.Provider, identity.Subject); err == nil {
		return user, nil
	} else if !errors.Is(err, ErrIdentityNotFound) {
		return nil, err
	}
	if linkByEmail && identity.Email != "" && identity.EmailVerified {
		if user, err := s.stores.Users.GetUserByEmail(ctx, identity.Email); err == nil {
			if _, err := s.LinkIdentity(ctx, user.ID, identity); err != nil {
				return nil, err
			}
			return user, nil
		} else if !errors.Is(err, ErrUserNotFound) {
			return nil, err
		}
	}
	now := s.nowTime()
	username := identity.Username
	if username == "" {
		username = identity.Provider + "_" + sanitizeUsername(identity.Subject)
	}
	status := UserActive
	if s.config.RequireEmailVerification && identity.Email != "" && !identity.EmailVerified {
		// An unverified upstream email cannot prove ownership; keep the new account pending until
		// the user completes email verification locally. Identities without an email stay active
		// because there is nothing to verify. | 未验证的上游邮箱无法证明归属；新账号保持待定，直到
		// 用户在本地完成邮箱验证。没有邮箱的身份保持活跃，因为没有可验证对象。
		status = UserPending
	}
	user := &User{
		ID:            NewID("usr"),
		Username:      username,
		Email:         identity.Email,
		EmailVerified: identity.EmailVerified,
		DisplayName:   identity.Name,
		Status:        status,
		CreatedAt:     now,
		UpdatedAt:     now,
		Metadata:      cloneStrings(identity.Raw),
	}
	if err := s.stores.Users.CreateUser(ctx, user); err != nil {
		return nil, err
	}
	if _, err := s.LinkIdentity(ctx, user.ID, identity); err != nil {
		// Do not leave an orphan account behind when the link cannot be written. | 关联写入失败时不要
		// 留下孤儿账号。
		if cleanupErr := s.stores.Users.DeleteUser(ctx, user.ID); cleanupErr != nil && s.logger != nil {
			s.logger.Warn("auth: failed to roll back provisioned user | auth：回滚预配用户失败", log.Err(cleanupErr))
		}
		return nil, err
	}
	s.audit(ctx, &AuditEvent{Type: "user.provisioned", ActorID: user.ID, UserID: user.ID, Outcome: "success"})
	return user, nil
}

// sanitizeUsername converts a subject into a safe login fragment. | sanitizeUsername 把 subject 转换为安全的登录片段。
func sanitizeUsername(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(out) < 32; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return NewID("u")
	}
	return string(out)
}
