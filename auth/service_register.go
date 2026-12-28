package auth

import (
	"context"
	"strings"

	"github.com/shibingli/ydx/errs"
)

// RegisterInput is the input of Service.Register. | RegisterInput 是 Service.Register 的输入。
type RegisterInput struct {
	// Username is the unique login name. | Username 是唯一登录名。
	Username string
	// Email is the primary email address. | Email 是主邮箱地址。
	Email string
	// Phone is the primary phone number. | Phone 是主手机号。
	Phone string
	// Password is the plaintext password; it is hashed before storage. | Password 是明文口令；存储前会哈希。
	Password string
	// DisplayName is the human-readable name. | DisplayName 是展示名称。
	DisplayName string
	// Metadata holds application-defined scalar attributes. | Metadata 保存应用自定义标量属性。
	Metadata map[string]string
	// Active overrides the pending state when email verification is required. | Active 在要求邮箱验证时覆盖待激活状态。
	Active bool
	// ExternalID links the account to an upstream directory identifier. | ExternalID 把账号关联到上级目录标识。
	ExternalID string
}

// Register creates a user account. | Register 创建用户账号。
func (s *Service) Register(ctx context.Context, input RegisterInput) (*User, error) {
	username := strings.TrimSpace(input.Username)
	email := strings.TrimSpace(input.Email)
	phone := strings.TrimSpace(input.Phone)
	if username == "" && email == "" && phone == "" {
		return nil, errs.Detail(ErrInvalidRequest, "username, email or phone is required | 用户名、邮箱或手机号至少需要一个")
	}
	if input.Password == "" {
		return nil, errs.Detail(ErrInvalidRequest, "password is required | 口令必填")
	}
	now := s.nowTime()
	user := &User{
		ID:          NewID("usr"),
		Username:    username,
		Email:       email,
		Phone:       phone,
		DisplayName: strings.TrimSpace(input.DisplayName),
		Status:      UserActive,
		CreatedAt:   now,
		UpdatedAt:   now,
		ExternalID:  input.ExternalID,
		Metadata:    cloneStrings(input.Metadata),
	}
	if s.config.RequireEmailVerification && !input.Active {
		user.Status = UserPending
	}
	if err := s.policy.Validate(ctx, input.Password, user); err != nil {
		return nil, err
	}
	encoded, err := s.hash.Hash(input.Password)
	if err != nil {
		return nil, err
	}
	user.PasswordHash = encoded
	user.PasswordChangedAt = now
	if s.config.Hooks.BeforeRegister != nil {
		if err := s.config.Hooks.BeforeRegister(ctx, user); err != nil {
			return nil, err
		}
	}
	if err := s.stores.Users.CreateUser(ctx, user); err != nil {
		return nil, err
	}
	s.audit(ctx, &AuditEvent{
		Type: "user.registered", ActorID: user.ID, UserID: user.ID, Outcome: "success",
	})
	if s.config.Hooks.AfterRegister != nil {
		if err := s.config.Hooks.AfterRegister(ctx, user); err != nil {
			return nil, err
		}
	}
	return user, nil
}
