package auth

import (
	"context"
	"time"

	"github.com/shibingli/ydx/errs"
)

// issueMFAChallenge stores and returns a single-use password-phase MFA challenge. | issueMFAChallenge
// 保存并返回单次口令阶段 MFA 挑战。
func (s *Service) issueMFAChallenge(ctx context.Context, userID string, now time.Time) (string, error) {
	raw, err := RandomToken(32)
	if err != nil {
		return "", err
	}
	// Only the challenge of the latest password phase may complete; older challenges would otherwise
	// stay valid until their TTL and accumulate in the token store. | 只允许最近一次口令阶段的挑战
	// 完成登录；否则旧挑战会在 TTL 内继续有效并在令牌存储中累积。
	if _, err := s.stores.Tokens.DeleteTokensByUser(ctx, userID, PurposeMFALogin); err != nil {
		return "", err
	}
	token := &OneTimeToken{
		Hash:      HashToken(raw),
		UserID:    userID,
		Purpose:   PurposeMFALogin,
		CreatedAt: now,
		ExpiresAt: now.Add(s.mfaTokenTTL),
	}
	if err := s.stores.Tokens.CreateToken(ctx, token); err != nil {
		return "", err
	}
	return raw, nil
}

// peekMFAChallenge validates a password-phase challenge for userID without consuming it. | peekMFAChallenge
// 校验 userID 的口令阶段挑战但不消费。
func (s *Service) peekMFAChallenge(ctx context.Context, raw, userID string, now time.Time) error {
	if raw == "" {
		return nil
	}
	token, err := s.stores.Tokens.PeekToken(ctx, HashToken(raw), PurposeMFALogin, now)
	if err != nil {
		return err
	}
	if token.UserID != userID {
		return errs.Detail(ErrTokenInvalid, "MFA challenge belongs to another user | MFA 挑战属于其他用户")
	}
	return nil
}

// consumeMFAChallenge burns a validated password-phase challenge. | consumeMFAChallenge 烧掉已校验的口令阶段挑战。
func (s *Service) consumeMFAChallenge(ctx context.Context, raw string, now time.Time) error {
	if raw == "" {
		return nil
	}
	_, err := s.stores.Tokens.ConsumeToken(ctx, HashToken(raw), PurposeMFALogin, now)
	return err
}

// CompleteMFA finishes authentication with a second factor. | CompleteMFA 用第二因素完成认证。
//
// When Authenticate returned a non-empty MFAToken the caller must pass it back; the token binds the
// completion to the password phase, expires quickly and is consumed on success. Failed attempts
// share the password lockout counter so the factor cannot be brute forced without limit. Unless
// Config.AllowLegacyMFAFlow is set, an empty MFAToken is rejected, closing the legacy flow that
// trusts a caller-supplied UserID; Config.RequireMFAToken always rejects it. An account counts as
// having a second factor when either User.MFAEnabled is set or an enabled non-password credential
// is stored, so factors persisted by an adapter without updating the user flag still require MFA. |
// 当 Authenticate 返回非空 MFAToken 时调用方必须回传；该令牌把完成动作绑定到口令阶段、快速过期
// 并在成功时消费。失败尝试与口令锁定计数共享，因素无法被无限暴力尝试。除非设置
// Config.AllowLegacyMFAFlow，否则空的 MFAToken 会被拒绝，从而关闭信任调用方 UserID 的旧流程；
// Config.RequireMFAToken 始终拒绝空令牌。只要 User.MFAEnabled 已设置或存有已启用的非口令凭据，
// 账号即视为具备第二因素，因此适配器未更新用户标志时仍会要求 MFA。
func (s *Service) CompleteMFA(ctx context.Context, input CompleteMFAInput) (*AuthenticateResult, error) {
	if input.UserID == "" {
		return nil, errs.Detail(ErrInvalidRequest, "user id is empty | 用户 ID 为空")
	}
	if input.MFAToken == "" && (s.config.RequireMFAToken || !s.config.AllowLegacyMFAFlow) {
		return nil, errs.Detail(ErrInvalidRequest, "MFA token is required | 必须提供 MFA 令牌")
	}
	now := s.nowTime()
	user, err := s.stores.Users.GetUser(ctx, input.UserID)
	if err != nil {
		return nil, err
	}
	unlock := s.lockUser(user.ID)
	defer unlock()
	if user, err = s.stores.Users.GetUser(ctx, user.ID); err != nil {
		return nil, err
	}
	if err := user.CanLogin(now); err != nil {
		return nil, err
	}
	credentials, err := s.stores.Credentials.ListCredentialsByUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if !user.MFAEnabled && !hasEnabledSecondFactor(credentials) {
		return nil, errs.Detail(ErrMFAInvalid, "account has no enabled second factor | 账号没有启用的第二因素")
	}
	if err := s.peekMFAChallenge(ctx, input.MFAToken, user.ID, now); err != nil {
		return nil, err
	}
	verified := false
	var used *Credential
	for _, credential := range credentials {
		if credential == nil || credential.Disabled || credential.Type == CredentialPassword {
			continue
		}
		if input.CredentialID != "" && credential.ID != input.CredentialID {
			continue
		}
		verifier := s.mfaVerifier(credential.Type)
		if verifier == nil {
			continue
		}
		ok, err := verifier.Verify(ctx, user, credential, input.Response)
		if err != nil {
			continue
		}
		if ok {
			verified = true
			used = credential
			break
		}
	}
	if !verified {
		s.recordFailureAs(ctx, user, now, input.Client, "mfa.failed")
		return nil, ErrMFAInvalid
	}
	if err := s.consumeMFAChallenge(ctx, input.MFAToken, now); err != nil {
		return nil, err
	}
	used.LastUsedAt = now
	used.UpdatedAt = now
	if err := s.stores.Credentials.UpdateCredential(ctx, used); err != nil {
		return nil, err
	}
	user.FailedLoginAttempts = 0
	user.LockedUntil = time.Time{}
	user.UpdatedAt = now
	if s.config.LoginSnapshot {
		user.LastLoginAt = now
		user.LastLoginIP = clientIP(input.Client)
	}
	if err := s.stores.Users.UpdateUser(ctx, user); err != nil {
		return nil, err
	}
	amr := append([]string{"pwd"}, string(used.Type))
	session, err := s.sessions.Create(ctx, user.ID, input.ClientID, input.Client, amr, input.ACR)
	if err != nil {
		return nil, err
	}
	s.audit(ctx, &AuditEvent{
		Type: "login.succeeded", ActorID: user.ID, UserID: user.ID, SessionID: session.ID,
		ClientID: input.ClientID, IP: clientIP(input.Client), UserAgent: clientUserAgent(input.Client),
		Outcome: "success", Detail: map[string]string{"amr": string(used.Type)},
	})
	if s.config.Hooks.AfterLogin != nil {
		if err := s.config.Hooks.AfterLogin(ctx, user, session); err != nil {
			return nil, err
		}
	}
	return &AuthenticateResult{User: user, Session: session}, nil
}

// hasEnabledSecondFactor reports whether credentials contain an enabled non-password factor. |
// hasEnabledSecondFactor 报告 credentials 中是否存在已启用的非口令因素。
func hasEnabledSecondFactor(credentials []*Credential) bool {
	for _, credential := range credentials {
		if credential == nil || credential.Disabled || credential.Type == CredentialPassword {
			continue
		}
		if credential.Type != "" {
			return true
		}
	}
	return false
}

// userHasSecondFactor reports whether user has an enrolled second factor in the credential store.
// The MFAEnabled flag alone is not authoritative because adapters such as the WebAuthn credential
// store persist factors directly. | userHasSecondFactor 报告用户在凭据存储中是否已登记第二因素。
// 仅凭 MFAEnabled 标志并不可靠，因为 WebAuthn 凭据存储等适配器会直接持久化因素。
func (s *Service) userHasSecondFactor(ctx context.Context, user *User) (bool, error) {
	if user == nil {
		return false, nil
	}
	if user.MFAEnabled {
		return true, nil
	}
	credentials, err := s.stores.Credentials.ListCredentialsByUser(ctx, user.ID)
	if err != nil {
		return false, err
	}
	return hasEnabledSecondFactor(credentials), nil
}

// CompleteMFAInput is the input of Service.CompleteMFA. | CompleteMFAInput 是 Service.CompleteMFA 的输入。
type CompleteMFAInput struct {
	// UserID is the account that passed the password phase. | UserID 是通过口令阶段的账号。
	UserID string
	// CredentialID optionally selects one enrolled factor. | CredentialID 可选地选择一个已登记因素。
	CredentialID string
	// Response is the factor-specific proof, such as a TOTP code. | Response 是因素相关的证明，例如 TOTP 验证码。
	Response string
	// MFAToken is the hidden challenge returned by Authenticate when MFARequired is true. When set,
	// it must match the user and a still-valid password phase and is consumed on success. It is
	// required unless Config.AllowLegacyMFAFlow is set. | MFAToken 是 Authenticate 在 MFARequired
	// 为 true 时返回的隐藏挑战。设置后必须与用户及仍有效的口令阶段匹配，并在成功时消费。除非设置
	// Config.AllowLegacyMFAFlow，否则必须提供。
	MFAToken string
	// ClientID identifies the application or OAuth client. | ClientID 标识应用或 OAuth 客户端。
	ClientID string
	// Client supplies session metadata and is optional. | Client 提供会话元数据，可为空。
	Client *ClientInfo
	// ACR is the authentication context class reference. | ACR 是认证上下文类引用。
	ACR string
}
