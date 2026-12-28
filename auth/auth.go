package auth

import (
	"time"

	"github.com/shibingli/ydx/errs"
)

// The declared sentinels of the core package. | 核心包的哨兵错误声明。
//
// Every failure path returns one of them directly or through errs.Detail / errs.Wrap, so callers can
// classify errors with errors.Is instead of matching text. | 所有失败路径都直接返回其中之一，或经由
// errs.Detail / errs.Wrap 包装，因此调用方可用 errors.Is 分类错误而无需匹配文案。
var (
	// ErrInvalidConfig reports a missing or contradictory service configuration. | ErrInvalidConfig 表示服务配置缺失或互相矛盾。
	ErrInvalidConfig = errs.New("auth: invalid configuration | auth：配置非法")
	// ErrInvalidRequest reports malformed caller input. | ErrInvalidRequest 表示调用方输入非法。
	ErrInvalidRequest = errs.New("auth: invalid request | auth：请求非法")
	// ErrUnauthorized reports a missing or invalid authentication context. | ErrUnauthorized 表示缺少或无效的认证上下文。
	ErrUnauthorized = errs.New("auth: unauthorized | auth：未认证")
	// ErrForbidden reports an authenticated principal without the required permission. | ErrForbidden 表示主体已认证但缺少所需权限。
	ErrForbidden = errs.New("auth: forbidden | auth：禁止访问")
	// ErrUserNotFound reports an unknown user. | ErrUserNotFound 表示用户不存在。
	ErrUserNotFound = errs.New("auth: user not found | auth：用户不存在")
	// ErrUserExists reports a duplicate username, email or phone. | ErrUserExists 表示用户名、邮箱或手机号重复。
	ErrUserExists = errs.New("auth: user already exists | auth：用户已存在")
	// ErrInvalidCredentials reports a failed password or credential check. | ErrInvalidCredentials 表示口令或凭据校验失败。
	ErrInvalidCredentials = errs.New("auth: invalid credentials | auth：凭据无效")
	// ErrAccountLocked reports a temporarily locked account. | ErrAccountLocked 表示账号被临时锁定。
	ErrAccountLocked = errs.New("auth: account locked | auth：账号已锁定")
	// ErrAccountDisabled reports an administratively disabled account. | ErrAccountDisabled 表示账号已被管理员禁用。
	ErrAccountDisabled = errs.New("auth: account disabled | auth：账号已禁用")
	// ErrAccountPending reports an account that has not completed activation. | ErrAccountPending 表示账号尚未完成激活。
	ErrAccountPending = errs.New("auth: account pending | auth：账号待激活")
	// ErrEmailNotVerified reports a policy that requires a verified email address. | ErrEmailNotVerified 表示策略要求邮箱已验证。
	ErrEmailNotVerified = errs.New("auth: email not verified | auth：邮箱未验证")
	// ErrPasswordExpired reports a password older than the configured maximum age. | ErrPasswordExpired 表示口令超过配置的最长有效期。
	ErrPasswordExpired = errs.New("auth: password expired | auth：口令已过期")
	// ErrPasswordPolicy reports a password that violates the configured policy. | ErrPasswordPolicy 表示口令违反配置的策略。
	ErrPasswordPolicy = errs.New("auth: password policy violation | auth：口令不符合策略")
	// ErrPasswordReused reports a password found in the configured history. | ErrPasswordReused 表示口令出现在历史记录中。
	ErrPasswordReused = errs.New("auth: password reused | auth：口令重复使用")
	// ErrSessionNotFound reports an unknown session identifier. | ErrSessionNotFound 表示会话标识不存在。
	ErrSessionNotFound = errs.New("auth: session not found | auth：会话不存在")
	// ErrSessionExpired reports a session past its idle or absolute deadline. | ErrSessionExpired 表示会话超过空闲或绝对期限。
	ErrSessionExpired = errs.New("auth: session expired | auth：会话已过期")
	// ErrSessionRevoked reports a session revoked explicitly. | ErrSessionRevoked 表示会话已被显式撤销。
	ErrSessionRevoked = errs.New("auth: session revoked | auth：会话已撤销")
	// ErrMFARequired reports that a second factor is required to finish authentication. | ErrMFARequired 表示需要第二因素才能完成认证。
	ErrMFARequired = errs.New("auth: MFA required | auth：需要多因素认证")
	// ErrMFAInvalid reports a failed second-factor challenge. | ErrMFAInvalid 表示第二因素挑战失败。
	ErrMFAInvalid = errs.New("auth: invalid MFA response | auth：多因素响应无效")
	// ErrMFAAlreadyEnabled reports enabling MFA when a factor already exists. | ErrMFAAlreadyEnabled 表示已存在第二因素时再次启用。
	ErrMFAAlreadyEnabled = errs.New("auth: MFA already enabled | auth：多因素认证已启用")
	// ErrMFANotEnabled reports a second-factor operation without an enrolled factor. | ErrMFANotEnabled 表示未登记第二因素却执行相关操作。
	ErrMFANotEnabled = errs.New("auth: MFA not enabled | auth：多因素认证未启用")
	// ErrCredentialNotFound reports an unknown credential. | ErrCredentialNotFound 表示凭据不存在。
	ErrCredentialNotFound = errs.New("auth: credential not found | auth：凭据不存在")
	// ErrCredentialExists reports a duplicate credential identifier. | ErrCredentialExists 表示凭据标识重复。
	ErrCredentialExists = errs.New("auth: credential already exists | auth：凭据已存在")
	// ErrIdentityNotFound reports an unknown external identity link. | ErrIdentityNotFound 表示外部身份关联不存在。
	ErrIdentityNotFound = errs.New("auth: identity not found | auth：身份关联不存在")
	// ErrIdentityExists reports a duplicate external identity link. | ErrIdentityExists 表示外部身份关联重复。
	ErrIdentityExists = errs.New("auth: identity already linked | auth：身份关联已存在")
	// ErrTokenInvalid reports an invalid one-time token. | ErrTokenInvalid 表示一次性令牌无效。
	ErrTokenInvalid = errs.New("auth: invalid token | auth：令牌无效")
	// ErrTokenExpired reports an expired one-time token. | ErrTokenExpired 表示一次性令牌已过期。
	ErrTokenExpired = errs.New("auth: token expired | auth：令牌已过期")
	// ErrTokenUsed reports an already consumed one-time token. | ErrTokenUsed 表示一次性令牌已被使用。
	ErrTokenUsed = errs.New("auth: token already used | auth：令牌已被使用")
	// ErrTooManyAttempts reports a rate or attempt limit. | ErrTooManyAttempts 表示超过速率或尝试次数限制。
	ErrTooManyAttempts = errs.New("auth: too many attempts | auth：尝试次数过多")
	// ErrStoreUnavailable reports a store backend failure. | ErrStoreUnavailable 表示存储后端故障。
	ErrStoreUnavailable = errs.New("auth: store unavailable | auth：存储不可用")
	// ErrConflict reports an optimistic-concurrency conflict. | ErrConflict 表示乐观并发冲突。
	ErrConflict = errs.New("auth: conflict | auth：冲突")
	// ErrNotSupported reports an operation the active backend does not implement. | ErrNotSupported 表示当前后端不支持该操作。
	ErrNotSupported = errs.New("auth: not supported | auth：不支持")
)

// Now returns the UTC time from clock, or time.Now when clock is nil. | Now 返回 clock 提供的 UTC 时间；clock 为空时返回 time.Now。
func Now(clock func() time.Time) time.Time {
	if clock == nil {
		return time.Now().UTC()
	}
	return clock().UTC()
}

// errDetailConfig attaches context to ErrInvalidConfig. | errDetailConfig 为 ErrInvalidConfig 附加上下文。
func errDetailConfig(format string, args ...any) error {
	return errs.Detail(ErrInvalidConfig, format, args...)
}
