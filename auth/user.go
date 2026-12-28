package auth

import (
	"time"
)

// UserStatus is the lifecycle state of a user account. | UserStatus 是用户账号的生命周期状态。
type UserStatus string

const (
	// UserPending is an account created but not yet activated. | UserPending 表示账号已创建但尚未激活。
	UserPending UserStatus = "pending"
	// UserActive is a normally usable account. | UserActive 表示正常可用的账号。
	UserActive UserStatus = "active"
	// UserLocked is a temporarily locked account. | UserLocked 表示被临时锁定的账号。
	UserLocked UserStatus = "locked"
	// UserDisabled is an administratively disabled account. | UserDisabled 表示被管理员禁用的账号。
	UserDisabled UserStatus = "disabled"
)

// User is the canonical account record shared by every protocol module. | User 是各协议模块共享的规范账号记录。
type User struct {
	// ID is the immutable internal identifier. | ID 是不可变的内部标识。
	ID string `json:"id"`
	// Username is the unique login name. | Username 是唯一登录名。
	Username string `json:"username,omitempty"`
	// Email is the primary email address. | Email 是主邮箱地址。
	Email string `json:"email,omitempty"`
	// EmailVerified reports a completed email verification. | EmailVerified 表示邮箱验证已完成。
	EmailVerified bool `json:"emailVerified,omitempty"`
	// Phone is the primary phone number in E.164 form when possible. | Phone 是主手机号，尽量使用 E.164 形式。
	Phone string `json:"phone,omitempty"`
	// PhoneVerified reports a completed phone verification. | PhoneVerified 表示手机号验证已完成。
	PhoneVerified bool `json:"phoneVerified,omitempty"`
	// DisplayName is the human-readable name. | DisplayName 是展示名称。
	DisplayName string `json:"displayName,omitempty"`
	// GivenName and FamilyName follow the OIDC profile claim names. | GivenName 与 FamilyName 对应 OIDC profile 声明。
	GivenName string `json:"givenName,omitempty"`
	// FamilyName is the family name. | FamilyName 是姓氏。
	FamilyName string `json:"familyName,omitempty"`
	// MiddleName, Nickname, Profile, Picture, Website, Gender, Birthdate, Zoneinfo and Locale are
	// optional OIDC profile attributes. | MiddleName、Nickname、Profile、Picture、Website、Gender、
	// Birthdate、Zoneinfo 与 Locale 是可选的 OIDC profile 属性。
	MiddleName string `json:"middleName,omitempty"`
	// Nickname is the casual name. | Nickname 是常用昵称。
	Nickname string `json:"nickname,omitempty"`
	// Profile is the URL of the profile page. | Profile 是个人资料页 URL。
	Profile string `json:"profile,omitempty"`
	// Picture is the URL of the profile picture. | Picture 是头像 URL。
	Picture string `json:"picture,omitempty"`
	// Website is the URL of the user's web page. | Website 是用户网页 URL。
	Website string `json:"website,omitempty"`
	// Gender is the OIDC gender claim. | Gender 是 OIDC gender 声明。
	Gender string `json:"gender,omitempty"`
	// Birthdate is the OIDC birthdate claim in ISO 8601 form. | Birthdate 是 ISO 8601 形式的 OIDC birthdate 声明。
	Birthdate string `json:"birthdate,omitempty"`
	// Zoneinfo is the time zone name. | Zoneinfo 是时区名称。
	Zoneinfo string `json:"zoneinfo,omitempty"`
	// Locale is the BCP 47 locale tag. | Locale 是 BCP 47 语言区域标签。
	Locale string `json:"locale,omitempty"`
	// Address is the OIDC address claim in its JSON form. | Address 是 JSON 形式的 OIDC address 声明。
	Address map[string]string `json:"address,omitempty"`
	// Status is the lifecycle state. | Status 是生命周期状态。
	Status UserStatus `json:"status"`
	// PasswordHash is the encoded password hash; an empty value means password login is disabled. | PasswordHash 是编码后的口令哈希；空值表示禁用口令登录。
	PasswordHash string `json:"-"`
	// PasswordChangedAt is the time the password was last changed. | PasswordChangedAt 是口令最后修改时间。
	PasswordChangedAt time.Time `json:"passwordChangedAt,omitempty"`
	// PasswordHistory holds previous encoded hashes used for reuse prevention. | PasswordHistory 保存用于防止复用的历史编码哈希。
	PasswordHistory []string `json:"-"`
	// MFAEnabled reports whether at least one enabled second factor exists. | MFAEnabled 表示至少存在一个已启用的第二因素。
	MFAEnabled bool `json:"mfaEnabled,omitempty"`
	// FailedLoginAttempts counts consecutive failures since the last success. | FailedLoginAttempts 是上次成功以来的连续失败次数。
	FailedLoginAttempts int `json:"-"`
	// LockedUntil is the end of a temporary lockout. | LockedUntil 是临时锁定的结束时间。
	LockedUntil time.Time `json:"lockedUntil,omitempty"`
	// LastLoginAt is the last successful authentication time. | LastLoginAt 是最后一次成功认证时间。
	LastLoginAt time.Time `json:"lastLoginAt,omitempty"`
	// LastLoginIP is the last successful authentication source address. | LastLoginIP 是最后一次成功认证来源地址。
	LastLoginIP string `json:"lastLoginIp,omitempty"`
	// CreatedAt is the creation time. | CreatedAt 是创建时间。
	CreatedAt time.Time `json:"createdAt"`
	// UpdatedAt is the last modification time. | UpdatedAt 是最后修改时间。
	UpdatedAt time.Time `json:"updatedAt"`
	// ExternalID is an optional provisioning identifier from an upstream directory. | ExternalID 是可选的上级目录预配标识。
	ExternalID string `json:"externalId,omitempty"`
	// Metadata holds application-defined scalar attributes. | Metadata 保存应用自定义的标量属性。
	Metadata map[string]string `json:"metadata,omitempty"`
}

// Clone returns a deep copy of u. | Clone 返回 u 的深拷贝。
func (u *User) Clone() *User {
	if u == nil {
		return nil
	}
	c := *u
	if len(u.PasswordHistory) > 0 {
		c.PasswordHistory = append([]string(nil), u.PasswordHistory...)
	}
	if len(u.Address) > 0 {
		c.Address = make(map[string]string, len(u.Address))
		for k, v := range u.Address {
			c.Address[k] = v
		}
	}
	if len(u.Metadata) > 0 {
		c.Metadata = make(map[string]string, len(u.Metadata))
		for k, v := range u.Metadata {
			c.Metadata[k] = v
		}
	}
	return &c
}

// DisplayNameOrUsername returns DisplayName, falling back to Username then Email. | DisplayNameOrUsername 返回 DisplayName，缺失时回退到 Username 再回退到 Email。
func (u *User) DisplayNameOrUsername() string {
	if u == nil {
		return ""
	}
	if u.DisplayName != "" {
		return u.DisplayName
	}
	if u.Username != "" {
		return u.Username
	}
	return u.Email
}

// CanLogin reports whether the account may start an interactive login at now. | CanLogin 报告账号在 now 时刻是否可开始交互式登录。
func (u *User) CanLogin(now time.Time) error {
	if u == nil {
		return ErrUserNotFound
	}
	switch u.Status {
	case UserActive:
	case UserDisabled:
		return ErrAccountDisabled
	case UserPending:
		return ErrAccountPending
	case UserLocked:
		if u.LockedUntil.IsZero() || now.Before(u.LockedUntil) {
			return ErrAccountLocked
		}
	default:
		return ErrAccountDisabled
	}
	if !u.LockedUntil.IsZero() && now.Before(u.LockedUntil) {
		return ErrAccountLocked
	}
	return nil
}

// UserQuery filters user listings. | UserQuery 过滤用户列表。
type UserQuery struct {
	// Query is a case-insensitive prefix substring applied to username, email and display name. | Query 是应用于用户名、邮箱与展示名的大小写不敏感子串。
	Query string
	// Status filters by lifecycle state. | Status 按生命周期状态过滤。
	Status UserStatus
	// Offset and Limit paginate the result. | Offset 与 Limit 分页。
	Offset int
	// Limit is the maximum page size; 0 means the store default. | Limit 是最大页大小；0 表示存储默认值。
	Limit int
}
