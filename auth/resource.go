package auth

import "github.com/shibingli/ydx/errs"

// ErrInvalidAccessToken is returned by resource-server helpers when a token is malformed or expired. | ErrInvalidAccessToken 在令牌格式非法或过期时由资源服务器辅助函数返回。
var ErrInvalidAccessToken = errs.New("auth: invalid access token | auth：访问令牌无效")

// IntrospectedToken is the minimal resource-server view of a token. | IntrospectedToken 是资源服务器看到的令牌最小视图。
type IntrospectedToken struct {
	// Active reports whether the token is currently valid. | Active 报告令牌当前是否有效。
	Active bool `json:"active"`
	// Scope is the space-delimited scope string. | Scope 是空格分隔的作用域字符串。
	Scope string `json:"scope,omitempty"`
	// ClientID, Username, TokenType, Sub, Aud, Iss, JTI mirror RFC 7662 fields. | ClientID、Username、
	// TokenType、Sub、Aud、Iss、JTI 对应 RFC 7662 字段。
	ClientID string `json:"client_id,omitempty"`
	// Username is the resource owner login name. | Username 是资源所有者登录名。
	Username string `json:"username,omitempty"`
	// TokenType is the token type such as "Bearer". | TokenType 是令牌类型，例如 "Bearer"。
	TokenType string `json:"token_type,omitempty"`
	// Sub is the subject identifier. | Sub 是主体标识。
	Sub string `json:"sub,omitempty"`
	// Aud is the audience value or array. | Aud 是受众值或数组。
	Aud any `json:"aud,omitempty"`
	// Iss is the issuer identifier. | Iss 是签发方标识。
	Iss string `json:"iss,omitempty"`
	// JTI is the token identifier. | JTI 是令牌标识。
	JTI string `json:"jti,omitempty"`
	// Exp is the expiration NumericDate. | Exp 是过期 NumericDate。
	Exp int64 `json:"exp,omitempty"`
	// Iat is the issue NumericDate. | Iat 是签发 NumericDate。
	Iat int64 `json:"iat,omitempty"`
	// Nbf is the not-before NumericDate. | Nbf 是生效前 NumericDate。
	Nbf int64 `json:"nbf,omitempty"`
	// CNF is the confirmation claim, for example {"jkt": "..."} for DPoP. | CNF 是确认声明，例如 DPoP 的 {"jkt": "..."}。
	CNF map[string]any `json:"cnf,omitempty"`
}
