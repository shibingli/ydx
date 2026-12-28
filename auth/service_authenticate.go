package auth

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/shibingli/ydx/log"
)

// AuthenticateInput is the input of Service.Authenticate. | AuthenticateInput 是 Service.Authenticate 的输入。
type AuthenticateInput struct {
	// Login is a username, email address or phone number. | Login 是用户名、邮箱地址或手机号。
	Login string
	// Password is the plaintext password. | Password 是明文口令。
	Password string
	// ClientID identifies the application or OAuth client. | ClientID 标识应用或 OAuth 客户端。
	ClientID string
	// Client supplies session metadata and is optional. | Client 提供会话元数据，可为空。
	Client *ClientInfo
	// AMR records the authentication methods; it defaults to ["pwd"]. | AMR 记录认证方法；默认 ["pwd"]。
	AMR []string
	// ACR is the authentication context class reference. | ACR 是认证上下文类引用。
	ACR string
	// SkipMFA completes the login without a second factor; only trusted callers should set it. | SkipMFA 跳过第二因素完成登录；仅可信调用方应设置。
	SkipMFA bool
}

// AuthenticateResult is the outcome of a successful password phase. | AuthenticateResult 是口令阶段成功后的结果。
type AuthenticateResult struct {
	// User is the authenticated account. | User 是已认证账号。
	User *User
	// Session is nil when MFA is still required. | Session 在仍需多因素时为空。
	Session *Session
	// MFARequired reports that CompleteMFA must be called. | MFARequired 表示必须调用 CompleteMFA。
	MFARequired bool
	// MFAToken is a short-lived, single-use challenge binding CompleteMFA to this password phase.
	// Clients should return it unchanged; CompleteMFA accepts an empty value only when
	// Config.AllowLegacyMFAFlow is set. | MFAToken 是短期单次挑战，把 CompleteMFA 绑定到本次
	// 口令阶段。客户端应原样返回；仅当设置 Config.AllowLegacyMFAFlow 时 CompleteMFA 才接受空值。
	MFAToken string
	// PasswordExpired reports that the password exceeded the policy age. | PasswordExpired 表示口令超过策略有效期。
	PasswordExpired bool
	// Rehashed reports that the stored hash was upgraded during this login. | Rehashed 表示本次登录升级了存储哈希。
	Rehashed bool
}

// Authenticate verifies a password and, when no second factor is enrolled, creates a session. | Authenticate
// 校验口令，并在未登记第二因素时创建会话。
//
// An unknown account and a wrong password both return ErrInvalidCredentials. A known locked or
// disabled account returns the specific sentinel so the application can show the right message. | 未知
// 账号与错误口令都返回 ErrInvalidCredentials；已知的锁定或禁用账号返回具体哨兵，便于应用展示正确提示。
func (s *Service) Authenticate(ctx context.Context, input AuthenticateInput) (*AuthenticateResult, error) {
	now := s.nowTime()
	user, err := s.findByLogin(ctx, input.Login)
	if err != nil {
		if !errors.Is(err, ErrUserNotFound) {
			return nil, err
		}
		// Spend the same hash work as a known account so response timing does not disclose whether
		// the login exists. | 对未知账号执行同样的哈希开销，避免响应时间泄露登录标识是否存在。
		s.verifyDummyPassword(input.Password)
		s.audit(ctx, &AuditEvent{
			Type: "login.failed", IP: clientIP(input.Client), UserAgent: clientUserAgent(input.Client),
			Outcome: "failure", Detail: map[string]string{"reason": "unknown_login"},
		})
		return nil, ErrInvalidCredentials
	}
	unlock := s.lockUser(user.ID)
	defer unlock()
	current, err := s.stores.Users.GetUser(ctx, user.ID)
	if err != nil {
		if !errors.Is(err, ErrUserNotFound) {
			return nil, err
		}
		s.verifyDummyPassword(input.Password)
		s.audit(ctx, &AuditEvent{
			Type: "login.failed", IP: clientIP(input.Client), UserAgent: clientUserAgent(input.Client),
			Outcome: "failure", Detail: map[string]string{"reason": "unknown_login"},
		})
		return nil, ErrInvalidCredentials
	}
	user = current
	if err := user.CanLogin(now); err != nil {
		s.audit(ctx, &AuditEvent{
			Type: "login.denied", UserID: user.ID, IP: clientIP(input.Client), UserAgent: clientUserAgent(input.Client),
			Outcome: "denied", Detail: map[string]string{"reason": err.Error()},
		})
		return nil, err
	}
	ok, err := s.hash.Verify(input.Password, user.PasswordHash)
	if err != nil || !ok {
		s.recordFailure(ctx, user, now, input.Client)
		return nil, ErrInvalidCredentials
	}
	if err := user.CanLogin(now); err != nil {
		return nil, err
	}
	if user.Status == UserLocked && !user.LockedUntil.IsZero() && !now.Before(user.LockedUntil) {
		// A temporary administrative lock expired: restore the account instead of leaving it in a
		// state where the next login sees UserLocked with a zero deadline. | 临时管理锁定已过期：
		// 恢复账号，避免下次登录看到 UserLocked 且期限为零而永久拒登。
		user.Status = UserActive
	}
	mfaEnrolled := user.MFAEnabled
	if !input.SkipMFA && !mfaEnrolled {
		// WebAuthn and other adapters can persist second factors directly instead of going through
		// RegisterCredential, which is the only writer of User.MFAEnabled. Treat any enabled
		// non-password credential as an enrolled factor so a stale flag cannot bypass MFA. |
		// WebAuthn 等适配器可以绕过 RegisterCredential 直接持久化第二因素，而 RegisterCredential 是
		// User.MFAEnabled 的唯一写入点。任何已启用的非口令凭据都视为已登记因素，避免过期标志绕过 MFA。
		mfaEnrolled, err = s.userHasSecondFactor(ctx, user)
		if err != nil {
			return nil, err
		}
	}
	mfaPending := mfaEnrolled && !input.SkipMFA
	if !mfaPending {
		// A successful password phase alone must not clear the shared lockout counter while a second
		// factor is still pending, otherwise wrong factors can be retried without limit. | 第二因素
		// 仍需验证时，仅口令阶段成功不得清除共享锁定计数，否则错误的因素可被无限重试。
		user.FailedLoginAttempts = 0
		user.LockedUntil = time.Time{}
	}
	rehashed := false
	if s.hash.NeedsRehash(user.PasswordHash) {
		if upgraded, err := s.hash.Hash(input.Password); err == nil {
			user.PasswordHistory = pushPasswordHistory(user.PasswordHash, user.PasswordHistory, s.policy.History)
			user.PasswordHash = upgraded
			// A hash upgrade does not change the password, so it must not extend the maximum
			// password age. | 哈希升级没有改变口令，因此不得延长口令最长有效期。
			rehashed = true
		}
	}
	user.UpdatedAt = now
	passwordExpired := s.policy.Expired(user, now)
	if s.config.LoginSnapshot {
		user.LastLoginAt = now
		user.LastLoginIP = clientIP(input.Client)
	}
	if err := s.stores.Users.UpdateUser(ctx, user); err != nil {
		return nil, err
	}
	if s.config.Hooks.BeforeLogin != nil {
		if err := s.config.Hooks.BeforeLogin(ctx, user); err != nil {
			return nil, err
		}
	}
	if mfaPending {
		challenge, err := s.issueMFAChallenge(ctx, user.ID, now)
		if err != nil {
			return nil, err
		}
		s.audit(ctx, &AuditEvent{
			Type: "login.mfa_required", UserID: user.ID, IP: clientIP(input.Client),
			UserAgent: clientUserAgent(input.Client), Outcome: "success",
		})
		return &AuthenticateResult{
			User: user, MFARequired: true, MFAToken: challenge,
			PasswordExpired: passwordExpired, Rehashed: rehashed,
		}, nil
	}
	amr := input.AMR
	if len(amr) == 0 {
		amr = []string{"pwd"}
	}
	session, err := s.sessions.Create(ctx, user.ID, input.ClientID, input.Client, amr, input.ACR)
	if err != nil {
		return nil, err
	}
	s.audit(ctx, &AuditEvent{
		Type: "login.succeeded", ActorID: user.ID, UserID: user.ID, SessionID: session.ID,
		ClientID: input.ClientID, IP: clientIP(input.Client), UserAgent: clientUserAgent(input.Client), Outcome: "success",
	})
	if s.config.Hooks.AfterLogin != nil {
		if err := s.config.Hooks.AfterLogin(ctx, user, session); err != nil {
			return nil, err
		}
	}
	return &AuthenticateResult{User: user, Session: session, PasswordExpired: passwordExpired, Rehashed: rehashed}, nil
}

// recordFailure increments the failure counter and applies lockout. | recordFailure 增加失败计数并应用锁定。
func (s *Service) recordFailure(ctx context.Context, user *User, now time.Time, client *ClientInfo) {
	s.recordFailureAs(ctx, user, now, client, "login.failed")
}

// recordFailureAs records one failed authentication attempt under eventType. | recordFailureAs 在
// eventType 事件下记录一次认证失败。
func (s *Service) recordFailureAs(ctx context.Context, user *User, now time.Time, client *ClientInfo, eventType string) {
	user.FailedLoginAttempts++
	if user.FailedLoginAttempts >= s.lockout.MaxAttempts {
		user.LockedUntil = now.Add(s.lockout.lockDuration(user.FailedLoginAttempts))
	}
	user.UpdatedAt = now
	if err := s.stores.Users.UpdateUser(ctx, user); err != nil && s.logger != nil {
		s.logger.Warn("auth: failed to record authentication failure | auth：记录认证失败失败", log.Err(err))
	}
	s.audit(ctx, &AuditEvent{
		Type: eventType, UserID: user.ID, IP: clientIP(client), UserAgent: clientUserAgent(client),
		Outcome: "failure", Detail: map[string]string{"attempts": strconv.Itoa(user.FailedLoginAttempts)},
	})
}

// verifyDummyPassword performs one hash verification against a generated throwaway hash. | verifyDummyPassword
// 对一个生成的临时哈希执行一次校验。
func (s *Service) verifyDummyPassword(password string) {
	s.dummyOnce.Do(func() {
		s.dummyHash, _ = s.hash.Hash("ydx-auth-dummy-password")
	})
	if s.dummyHash != "" {
		_, _ = s.hash.Verify(password, s.dummyHash)
	}
}

// findByLogin resolves a login identifier. | findByLogin 解析登录标识。
func (s *Service) findByLogin(ctx context.Context, login string) (*User, error) {
	login = strings.TrimSpace(login)
	if login == "" {
		return nil, ErrUserNotFound
	}
	if strings.Contains(login, "@") {
		user, err := s.stores.Users.GetUserByEmail(ctx, login)
		if err == nil {
			return user, nil
		}
		if !errors.Is(err, ErrUserNotFound) {
			return nil, err
		}
	}
	if looksLikePhone(login) {
		user, err := s.stores.Users.GetUserByPhone(ctx, login)
		if err == nil {
			return user, nil
		}
		if !errors.Is(err, ErrUserNotFound) {
			return nil, err
		}
	}
	return s.stores.Users.GetUserByUsername(ctx, login)
}

// looksLikePhone reports whether s can be normalized to a phone lookup key. | looksLikePhone 报告 s 能否规范化为手机号查询键。
//
// It accepts the same separators and country-code forms as normalizePhone, so a login written as
// "+86 138-0013-8000" or "0086 13800138000" reaches the phone index. | 它接受与 normalizePhone 相同的
// 分隔符与国家码形式，因此写成 "+86 138-0013-8000" 或 "0086 13800138000" 的登录名会进入手机号索引。
func looksLikePhone(s string) bool {
	_, ok := normalizePhone(s)
	return ok
}
