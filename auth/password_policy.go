package auth

import (
	"context"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shibingli/ydx/errs"
)

// PasswordPolicy configures password strength and lifecycle rules. | PasswordPolicy 配置口令强度与生命周期规则。
//
// When used as Config.Policy, unset length fields and a nil CommonPasswords are filled per field
// from DefaultPasswordPolicy, so a partially specified policy still gets sane bounds. Boolean rules
// are literal: false means disabled and is never replaced by a default. Start from
// DefaultPasswordPolicy when overriding one field but keeping its DisallowUsername and
// DisallowEmail rules. | 作为 Config.Policy 使用时，未设置的长度字段与 nil 的 CommonPasswords 会
// 逐字段从 DefaultPasswordPolicy 补齐，因此部分配置仍获得合理边界。布尔规则按字面值生效：false
// 表示禁用，绝不会被默认值替换。若只覆盖单个字段又希望保留默认的 DisallowUsername 与
// DisallowEmail 规则，请从 DefaultPasswordPolicy 出发。
type PasswordPolicy struct {
	// MinLength is the minimum Unicode code point count. Zero or negative defaults to 8; use 1 for
	// single-character passwords, because there is no unlimited mode. | MinLength 是最小 Unicode 码点数。
	// 零或负数默认 8；如需允许单字符口令请设为 1，不存在无限模式。
	MinLength int
	// MaxLength is the maximum byte count. Zero or negative defaults to 1024. | MaxLength 是最大字节数。
	// 零或负数默认 1024。
	MaxLength int
	// RequireUppercase, RequireLowercase, RequireDigit and RequireSymbol add composition rules. | RequireUppercase、RequireLowercase、RequireDigit 与 RequireSymbol 增加组成规则。
	RequireUppercase bool
	// RequireLowercase requires at least one lowercase letter. | RequireLowercase 要求至少一个小写字母。
	RequireLowercase bool
	// RequireDigit requires at least one digit. | RequireDigit 要求至少一个数字。
	RequireDigit bool
	// RequireSymbol requires at least one non-letter, non-digit character. | RequireSymbol 要求至少一个非字母、非数字字符。
	RequireSymbol bool
	// DisallowWhitespace rejects any Unicode whitespace. | DisallowWhitespace 拒绝任何 Unicode 空白。
	DisallowWhitespace bool
	// DisallowUsername and DisallowEmail reject passwords containing those identifiers. | DisallowUsername 与 DisallowEmail 拒绝包含这些标识的口令。
	DisallowUsername bool
	// DisallowEmail rejects a password containing the user's email address. | DisallowEmail 拒绝包含用户邮箱地址的口令。
	DisallowEmail bool
	// MaxAge is the maximum password age; zero disables expiry. | MaxAge 是口令最长有效期；零值禁用过期。
	MaxAge time.Duration
	// History is the number of previous hashes checked for reuse; zero disables the check. | History 是检查复用的历史哈希数；零值禁用检查。
	History int
	// CommonPasswords is an additional case-insensitive deny list. A nil map gets the built-in
	// DefaultCommonPasswords; a non-nil empty map disables the built-in list while keeping any
	// explicitly supplied entries. | CommonPasswords 是额外的大小写不敏感拒绝列表。nil 映射使用内置
	// DefaultCommonPasswords；非 nil 的空映射禁用内置列表，同时保留显式提供的条目。
	CommonPasswords map[string]struct{}
	// BreachCheck optionally checks a password against an external breach corpus. | BreachCheck 可选地对外部泄露语料库检查口令。
	BreachCheck func(ctx context.Context, password string) (bool, error)
}

// DefaultPasswordPolicy returns a NIST SP 800-63B aligned policy. | DefaultPasswordPolicy 返回对齐 NIST SP 800-63B 的策略。
//
// Length is favoured over composition rules, and well-known passwords are rejected. | 该策略偏好长度而非组成规则，并拒绝常见口令。
func DefaultPasswordPolicy() PasswordPolicy {
	return PasswordPolicy{
		MinLength:          8,
		MaxLength:          1024,
		DisallowUsername:   true,
		DisallowEmail:      true,
		CommonPasswords:    DefaultCommonPasswords(),
		DisallowWhitespace: false,
	}
}

// empty reports whether no field of p is set. | empty 报告 p 是否没有任何字段被设置。
func (p PasswordPolicy) empty() bool {
	return p.MinLength == 0 && p.MaxLength == 0 &&
		!p.RequireUppercase && !p.RequireLowercase && !p.RequireDigit && !p.RequireSymbol &&
		!p.DisallowWhitespace && !p.DisallowUsername && !p.DisallowEmail &&
		p.MaxAge == 0 && p.History == 0 && p.CommonPasswords == nil && p.BreachCheck == nil
}

// withDefaults returns DefaultPasswordPolicy for an entirely unset policy. A partially specified
// policy gets unset bounds and a nil deny list per field from DefaultPasswordPolicy, while boolean
// and lifecycle fields keep their explicit values. | withDefaults 对完全未设置的策略返回
// DefaultPasswordPolicy。部分配置的策略按字段从 DefaultPasswordPolicy 补齐未设置的边界与 nil 拒绝
// 列表，布尔与生命周期字段保留显式值。
func (p PasswordPolicy) withDefaults() PasswordPolicy {
	if p.empty() {
		return DefaultPasswordPolicy()
	}
	def := DefaultPasswordPolicy()
	if p.MinLength <= 0 {
		p.MinLength = def.MinLength
	}
	if p.MaxLength <= 0 {
		p.MaxLength = def.MaxLength
	}
	if p.CommonPasswords == nil {
		p.CommonPasswords = def.CommonPasswords
	}
	return p
}

// Validate checks password against the policy for user. | Validate 按策略针对 user 检查 password。
func (p PasswordPolicy) Validate(ctx context.Context, password string, user *User) error {
	if password == "" {
		return errs.Detail(ErrPasswordPolicy, "password is empty | 口令为空")
	}
	if len(password) > p.maxLength() {
		return errs.Detail(ErrPasswordPolicy, "password exceeds %[1]d bytes | 口令超过 %[1]d 字节", p.maxLength())
	}
	if utf8.RuneCountInString(password) < p.minLength() {
		return errs.Detail(ErrPasswordPolicy, "password shorter than %[1]d characters | 口令短于 %[1]d 个字符", p.minLength())
	}
	if p.DisallowWhitespace && strings.IndexFunc(password, unicode.IsSpace) >= 0 {
		return errs.Detail(ErrPasswordPolicy, "password contains whitespace | 口令包含空白")
	}
	var upper, lower, digit, symbol bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsDigit(r):
			digit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			symbol = true
		}
	}
	if p.RequireUppercase && !upper {
		return errs.Detail(ErrPasswordPolicy, "password needs an uppercase letter | 口令需要大写字母")
	}
	if p.RequireLowercase && !lower {
		return errs.Detail(ErrPasswordPolicy, "password needs a lowercase letter | 口令需要小写字母")
	}
	if p.RequireDigit && !digit {
		return errs.Detail(ErrPasswordPolicy, "password needs a digit | 口令需要数字")
	}
	if p.RequireSymbol && !symbol {
		return errs.Detail(ErrPasswordPolicy, "password needs a symbol | 口令需要符号")
	}
	if user != nil {
		lowerPassword := strings.ToLower(password)
		if p.DisallowUsername && user.Username != "" && strings.Contains(lowerPassword, strings.ToLower(user.Username)) {
			return errs.Detail(ErrPasswordPolicy, "password contains the username | 口令包含用户名")
		}
		if p.DisallowEmail && user.Email != "" {
			local, _, _ := strings.Cut(strings.ToLower(user.Email), "@")
			if local != "" && strings.Contains(lowerPassword, local) {
				return errs.Detail(ErrPasswordPolicy, "password contains the email local part | 口令包含邮箱本地部分")
			}
		}
	}
	if p.CommonPasswords != nil {
		if _, bad := p.CommonPasswords[strings.ToLower(password)]; bad {
			return errs.Detail(ErrPasswordPolicy, "password is commonly used | 口令过于常见")
		}
	}
	if p.BreachCheck != nil {
		breached, err := p.BreachCheck(ctx, password)
		if err != nil {
			return errs.Wrap(err, ErrPasswordPolicy)
		}
		if breached {
			return errs.Detail(ErrPasswordPolicy, "password appears in a breach corpus | 口令出现在泄露语料库中")
		}
	}
	return nil
}

// minLength returns the effective minimum length. | minLength 返回有效最小长度。
func (p PasswordPolicy) minLength() int {
	if p.MinLength <= 0 {
		return 8
	}
	return p.MinLength
}

// maxLength returns the effective maximum length. | maxLength 返回有效最大长度。
func (p PasswordPolicy) maxLength() int {
	if p.MaxLength <= 0 {
		return 1024
	}
	return p.MaxLength
}

// Expired reports whether user's password exceeded MaxAge at now. | Expired 报告用户口令在 now 时刻是否超过 MaxAge。
func (p PasswordPolicy) Expired(user *User, now time.Time) bool {
	if p.MaxAge <= 0 || user == nil || user.PasswordChangedAt.IsZero() {
		return false
	}
	return !now.Before(user.PasswordChangedAt.Add(p.MaxAge))
}

// CheckHistory reports ErrPasswordReused when password matches one of the previous hashes. | CheckHistory 在 password 匹配历史哈希之一时返回 ErrPasswordReused。
func CheckHistory(_ context.Context, hasher PasswordHasher, password string, history []string) error {
	if hasher == nil {
		return nil
	}
	for _, encoded := range history {
		if encoded == "" {
			continue
		}
		ok, err := hasher.Verify(password, encoded)
		if err != nil {
			continue
		}
		if ok {
			return ErrPasswordReused
		}
	}
	return nil
}

// DefaultCommonPasswords returns a small built-in deny list of widely used passwords. | DefaultCommonPasswords 返回内置的常见口令拒绝列表。
//
// The list is intentionally short: a production deployment should also configure BreachCheck or a
// larger deny list. | 该列表刻意很短：生产部署还应配置 BreachCheck 或更大的拒绝列表。
func DefaultCommonPasswords() map[string]struct{} {
	words := []string{
		"password", "password1", "password123", "123456", "12345678", "123456789",
		"qwerty", "qwerty123", "abc123", "letmein", "welcome", "admin", "administrator",
		"iloveyou", "monkey", "dragon", "sunshine", "princess", "football", "baseball",
		"master", "shadow", "superman", "michael", "jennifer", "trustno1", "passw0rd",
		"p@ssw0rd", "changeme", "secret", "login", "root", "toor", "test", "guest",
		"111111", "000000", "654321", "666666", "888888", "123123", "1q2w3e4r",
	}
	out := make(map[string]struct{}, len(words))
	for _, word := range words {
		out[word] = struct{}{}
	}
	return out
}
