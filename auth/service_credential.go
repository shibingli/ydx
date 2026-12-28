package auth

import (
	"context"

	"github.com/shibingli/ydx/errs"
)

// RegisterCredential stores a new enrolled factor. | RegisterCredential 保存新的已登记因素。
func (s *Service) RegisterCredential(ctx context.Context, credential *Credential) (*Credential, error) {
	if credential == nil || credential.UserID == "" || credential.Type == "" {
		return nil, errs.Detail(ErrInvalidRequest, "credential, user id or type is empty | 凭据、用户 ID 或类型为空")
	}
	user, err := s.stores.Users.GetUser(ctx, credential.UserID)
	if err != nil {
		return nil, err
	}
	unlock := s.lockUser(user.ID)
	defer unlock()
	if user, err = s.stores.Users.GetUser(ctx, user.ID); err != nil {
		return nil, err
	}
	now := s.nowTime()
	stored := credential.Clone()
	stored.ID = NewID("cred")
	stored.CreatedAt = now
	stored.UpdatedAt = now
	if err := s.stores.Credentials.CreateCredential(ctx, stored); err != nil {
		return nil, err
	}
	if credential.Type != CredentialPassword && !credential.Disabled {
		user.MFAEnabled = true
		user.UpdatedAt = now
		if err := s.stores.Users.UpdateUser(ctx, user); err != nil {
			return nil, err
		}
	}
	s.audit(ctx, &AuditEvent{
		Type: "credential.registered", ActorID: user.ID, UserID: user.ID, Outcome: "success",
		Detail: map[string]string{"type": string(stored.Type)},
	})
	return stored, nil
}

// ListCredentials returns the factors of a user without secrets. | ListCredentials 返回用户的可见因素，不含密钥。
func (s *Service) ListCredentials(ctx context.Context, userID string) ([]*Credential, error) {
	credentials, err := s.stores.Credentials.ListCredentialsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	for i, credential := range credentials {
		if credential == nil {
			continue
		}
		// The store needs the secret for verification, but listing must not hand it back to callers
		// that only render account settings. | 存储需要密钥用于校验，但列表不得把它交还给仅渲染账号
		// 设置的调用方。
		sanitized := credential.Clone()
		sanitized.Secret = ""
		credentials[i] = sanitized
	}
	return credentials, nil
}

// RemoveCredential deletes a factor and clears MFAEnabled when no factor remains. | RemoveCredential 删除因素，并在无剩余因素时清除 MFAEnabled。
func (s *Service) RemoveCredential(ctx context.Context, userID, credentialID string) error {
	unlock := s.lockUser(userID)
	defer unlock()
	credential, err := s.stores.Credentials.GetCredential(ctx, credentialID)
	if err != nil {
		return err
	}
	if credential.UserID != userID {
		return errs.Detail(ErrCredentialNotFound, "credential does not belong to user | 凭据不属于该用户")
	}
	if err := s.stores.Credentials.DeleteCredential(ctx, credentialID); err != nil {
		return err
	}
	remaining, err := s.stores.Credentials.ListCredentialsByUser(ctx, userID)
	if err != nil {
		return err
	}
	enabled := false
	for _, credential := range remaining {
		if credential.Type != CredentialPassword && !credential.Disabled {
			enabled = true
			break
		}
	}
	if user, err := s.stores.Users.GetUser(ctx, userID); err == nil {
		user.MFAEnabled = enabled
		user.UpdatedAt = s.nowTime()
		if err := s.stores.Users.UpdateUser(ctx, user); err != nil {
			return err
		}
	}
	s.audit(ctx, &AuditEvent{Type: "credential.removed", ActorID: userID, UserID: userID, Outcome: "success"})
	return nil
}
