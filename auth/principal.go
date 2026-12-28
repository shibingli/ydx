package auth

import (
	"context"
	"strings"
	"time"
)

// Principal is an authenticated subject as seen by a resource server. | Principal 是资源服务器看到的已认证主体。
//
// The field names follow the JWT and OIDC registered claims so a principal can be projected into a
// token or a SCIM resource without a lossy intermediate model. | 字段名沿用 JWT 与 OIDC 登记声明，
// 因此主体可以直接投影为令牌或 SCIM 资源，无需经过有损的中间模型。
type Principal struct {
	// Subject is the stable identifier of the authenticated subject. | Subject 是已认证主体的稳定标识。
	Subject string `json:"sub"`
	// Issuer identifies the authority that authenticated the subject. | Issuer 标识认证该主体的签发方。
	Issuer string `json:"iss,omitempty"`
	// Audience lists the intended resource servers. | Audience 列出目标资源服务器。
	Audience []string `json:"aud,omitempty"`
	// ClientID identifies the OAuth client or relying party. | ClientID 标识 OAuth 客户端或依赖方。
	ClientID string `json:"client_id,omitempty"`
	// Scopes are the granted OAuth scopes. | Scopes 是已授予的 OAuth 作用域。
	Scopes []string `json:"scope,omitempty"`
	// Roles are the granted RBAC roles. | Roles 是已授予的 RBAC 角色。
	Roles []string `json:"roles,omitempty"`
	// Permissions are the effective permissions when the authority resolves them eagerly. | Permissions 是签发方提前解析后的有效权限。
	Permissions []string `json:"permissions,omitempty"`
	// Groups are directory group identifiers. | Groups 是目录组标识。
	Groups []string `json:"groups,omitempty"`
	// Attributes carry protocol-specific scalar claims. | Attributes 保存协议相关的标量声明。
	Attributes map[string]string `json:"attributes,omitempty"`
	// AuthTime is the time the end user actually authenticated. | AuthTime 是最终用户实际完成认证的时间。
	AuthTime time.Time `json:"auth_time,omitempty"`
	// ACR is the authentication context class reference. | ACR 是认证上下文类引用。
	ACR string `json:"acr,omitempty"`
	// AMR lists the authentication methods used. | AMR 列出使用的认证方法。
	AMR []string `json:"amr,omitempty"`
	// SessionID links the principal to a server-side session. | SessionID 把主体关联到服务端会话。
	SessionID string `json:"sid,omitempty"`
	// ExpiresAt is the credential expiry; the zero value means no expiry. | ExpiresAt 是凭据过期时间；零值表示不过期。
	ExpiresAt time.Time `json:"exp,omitempty"`
	// IssuedAt is the credential issue time. | IssuedAt 是凭据签发时间。
	IssuedAt time.Time `json:"iat,omitempty"`
	// Email and EmailVerified mirror the OIDC email claims. | Email 与 EmailVerified 对应 OIDC email 声明。
	Email string `json:"email,omitempty"`
	// EmailVerified reports a verified email address. | EmailVerified 表示邮箱地址已验证。
	EmailVerified bool `json:"email_verified,omitempty"`
	// Username is the login name when one exists. | Username 是登录名（存在时）。
	Username string `json:"preferred_username,omitempty"`
	// DisplayName is the human-readable name. | DisplayName 是展示名称。
	DisplayName string `json:"name,omitempty"`
}

// Clone returns a deep copy of p. | Clone 返回 p 的深拷贝。
func (p *Principal) Clone() *Principal {
	if p == nil {
		return nil
	}
	c := *p
	c.Audience = append([]string(nil), p.Audience...)
	c.Scopes = append([]string(nil), p.Scopes...)
	c.Roles = append([]string(nil), p.Roles...)
	c.Permissions = append([]string(nil), p.Permissions...)
	c.Groups = append([]string(nil), p.Groups...)
	c.AMR = append([]string(nil), p.AMR...)
	if len(p.Attributes) > 0 {
		c.Attributes = make(map[string]string, len(p.Attributes))
		for k, v := range p.Attributes {
			c.Attributes[k] = v
		}
	}
	return &c
}

// HasScope reports whether want is present in Scopes. | HasScope 报告 want 是否存在于 Scopes。
func (p *Principal) HasScope(want string) bool {
	if p == nil {
		return false
	}
	for _, s := range p.Scopes {
		if s == want {
			return true
		}
	}
	return false
}

// HasRole reports whether want is present in Roles. | HasRole 报告 want 是否存在于 Roles。
func (p *Principal) HasRole(want string) bool {
	if p == nil {
		return false
	}
	for _, r := range p.Roles {
		if r == want {
			return true
		}
	}
	return false
}

// HasPermission reports whether the principal holds permission, honouring "*", "prefix:*" and
// generic trailing "*" wildcards. | HasPermission 报告主体是否持有 permission，支持 "*"、"prefix:*"
// 与通用尾部 "*" 通配。
func (p *Principal) HasPermission(permission string) bool {
	if p == nil {
		return false
	}
	for _, held := range p.Permissions {
		if MatchPermission(held, permission) {
			return true
		}
	}
	return false
}

// Expired reports whether the principal credential expired at now. | Expired 报告主体凭据在 now 时刻是否已过期。
func (p *Principal) Expired(now time.Time) bool {
	return p == nil || (!p.ExpiresAt.IsZero() && !now.Before(p.ExpiresAt))
}

// MatchPermission reports whether held grants want. A held value of "*" grants every permission;
// a held value ending in ":*" grants every permission in that namespace; any other trailing "*"
// grants every permission with the preceding prefix. | MatchPermission 报告 held 是否授予 want。
// held 为 "*" 时授予全部权限；以 ":*" 结尾时授予该命名空间下的全部权限；其它尾部 "*" 授予以
// 其前缀开头的全部权限。
func MatchPermission(held, want string) bool {
	if held == "" || want == "" {
		return false
	}
	if held == want || held == "*" {
		return true
	}
	if strings.HasSuffix(held, ":*") {
		prefix := strings.TrimSuffix(held, "*")
		return strings.HasPrefix(want, prefix)
	}
	if strings.HasSuffix(held, "*") {
		return strings.HasPrefix(want, strings.TrimSuffix(held, "*"))
	}
	return false
}

type principalKey struct{}

// ContextWithPrincipal returns a child context carrying p. | ContextWithPrincipal 返回携带 p 的子上下文。
func ContextWithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFromContext returns the principal stored by ContextWithPrincipal. | PrincipalFromContext 返回 ContextWithPrincipal 存储的主体。
func PrincipalFromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(*Principal)
	return p, ok && p != nil
}
