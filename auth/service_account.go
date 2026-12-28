package auth

import (
	"context"
	"time"
)

// LockUser locks an account until the given time. | LockUser 把账号锁定到给定时间。
func (s *Service) LockUser(ctx context.Context, userID string, until time.Time) error {
	unlock := s.lockUser(userID)
	defer unlock()
	user, err := s.stores.Users.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	user.Status = UserLocked
	user.LockedUntil = until
	user.UpdatedAt = s.nowTime()
	if err := s.stores.Users.UpdateUser(ctx, user); err != nil {
		return err
	}
	if _, err := s.sessions.RevokeUser(ctx, userID, "account_locked"); err != nil {
		return err
	}
	s.audit(ctx, &AuditEvent{Type: "user.locked", ActorID: userID, UserID: userID, Outcome: "success"})
	return nil
}

// UnlockUser removes a lock and resets failed attempts. | UnlockUser 解除锁定并重置失败次数。
func (s *Service) UnlockUser(ctx context.Context, userID string) error {
	unlock := s.lockUser(userID)
	defer unlock()
	user, err := s.stores.Users.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	if user.Status == UserLocked {
		user.Status = UserActive
	}
	user.LockedUntil = time.Time{}
	user.FailedLoginAttempts = 0
	user.UpdatedAt = s.nowTime()
	if err := s.stores.Users.UpdateUser(ctx, user); err != nil {
		return err
	}
	s.audit(ctx, &AuditEvent{Type: "user.unlocked", ActorID: userID, UserID: userID, Outcome: "success"})
	return nil
}

// DisableUser disables an account and revokes its sessions. | DisableUser 禁用账号并撤销其会话。
func (s *Service) DisableUser(ctx context.Context, userID string) error {
	unlock := s.lockUser(userID)
	defer unlock()
	user, err := s.stores.Users.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	user.Status = UserDisabled
	user.UpdatedAt = s.nowTime()
	if err := s.stores.Users.UpdateUser(ctx, user); err != nil {
		return err
	}
	if _, err := s.sessions.RevokeUser(ctx, userID, "account_disabled"); err != nil {
		return err
	}
	s.audit(ctx, &AuditEvent{Type: "user.disabled", ActorID: userID, UserID: userID, Outcome: "success"})
	return nil
}

// EnableUser re-enables a disabled account and clears any temporary lockout. | EnableUser 重新启用被禁用的账号并清除临时锁定。
func (s *Service) EnableUser(ctx context.Context, userID string) error {
	unlock := s.lockUser(userID)
	defer unlock()
	user, err := s.stores.Users.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	user.Status = UserActive
	// An operator re-enabling an account expects the login to work; a lock left over from before a
	// disable would otherwise keep rejecting the account until its deadline. | 运维重新启用账号后应能
	// 登录；禁用前遗留的锁定否则会持续拒绝该账号直到期限结束。
	user.LockedUntil = time.Time{}
	user.FailedLoginAttempts = 0
	user.UpdatedAt = s.nowTime()
	if err := s.stores.Users.UpdateUser(ctx, user); err != nil {
		return err
	}
	s.audit(ctx, &AuditEvent{Type: "user.enabled", ActorID: userID, UserID: userID, Outcome: "success"})
	return nil
}

// DeleteUser removes an account and its sessions, identities, credentials and tokens. | DeleteUser 删除账号及其会话、身份、凭据与令牌。
func (s *Service) DeleteUser(ctx context.Context, userID string) error {
	unlock := s.lockUser(userID)
	defer unlock()
	if _, err := s.stores.Users.GetUser(ctx, userID); err != nil {
		return err
	}
	if _, err := s.sessions.RevokeUser(ctx, userID, "account_deleted"); err != nil {
		return err
	}
	if _, err := s.stores.Sessions.DeleteSessionsByUser(ctx, userID); err != nil {
		return err
	}
	identities, err := s.stores.Identities.ListIdentitiesByUser(ctx, userID)
	if err != nil {
		return err
	}
	for _, identity := range identities {
		if err := s.stores.Identities.DeleteIdentity(ctx, identity.Provider, identity.Subject); err != nil {
			return err
		}
	}
	credentials, err := s.stores.Credentials.ListCredentialsByUser(ctx, userID)
	if err != nil {
		return err
	}
	for _, credential := range credentials {
		if err := s.stores.Credentials.DeleteCredential(ctx, credential.ID); err != nil {
			return err
		}
	}
	for _, purpose := range []string{PurposeResetPassword, PurposeVerifyEmail, PurposeInvite, PurposeMFARecovery, PurposeMFALogin} {
		if _, err := s.stores.Tokens.DeleteTokensByUser(ctx, userID, purpose); err != nil {
			return err
		}
	}
	if err := s.stores.Users.DeleteUser(ctx, userID); err != nil {
		return err
	}
	s.audit(ctx, &AuditEvent{Type: "user.deleted", ActorID: userID, UserID: userID, Outcome: "success"})
	return nil
}

// PrincipalForUser builds a principal from a stored user. | PrincipalForUser 从已存用户构建主体。
func (s *Service) PrincipalForUser(user *User) *Principal {
	return DefaultPrincipal(user, nil)
}
