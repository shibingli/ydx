package auth

import (
	"context"
	"time"
)

// CredentialType names an authentication factor. | CredentialType 命名一种认证因素。
type CredentialType string

const (
	// CredentialPassword is a password record. | CredentialPassword 是口令记录。
	CredentialPassword CredentialType = "password"
	// CredentialTOTP is an RFC 6238 time-based one-time password. | CredentialTOTP 是 RFC 6238 基于时间的一次性口令。
	CredentialTOTP CredentialType = "totp"
	// CredentialHOTP is an RFC 4226 counter-based one-time password. | CredentialHOTP 是 RFC 4226 基于计数器的一次性口令。
	CredentialHOTP CredentialType = "hotp"
	// CredentialWebAuthn is a WebAuthn public-key credential. | CredentialWebAuthn 是 WebAuthn 公钥凭据。
	CredentialWebAuthn CredentialType = "webauthn"
	// CredentialRecoveryCode is a single-use recovery code. | CredentialRecoveryCode 是单次恢复码。
	CredentialRecoveryCode CredentialType = "recovery_code"
	// CredentialOIDC is a federated OpenID Connect identity. | CredentialOIDC 是联邦 OpenID Connect 身份。
	CredentialOIDC CredentialType = "oidc"
	// CredentialSAML is a federated SAML identity. | CredentialSAML 是联邦 SAML 身份。
	CredentialSAML CredentialType = "saml"
)

// Credential is an enrolled authentication factor. | Credential 是已登记的认证因素。
type Credential struct {
	// ID is the immutable credential identifier. | ID 是不可变凭据标识。
	ID string `json:"id"`
	// UserID is the owning user. | UserID 是所属用户。
	UserID string `json:"userId"`
	// Type is the factor type. | Type 是因素类型。
	Type CredentialType `json:"type"`
	// Name is a user-visible label. | Name 是用户可见的标签。
	Name string `json:"name,omitempty"`
	// Secret is the encoded secret or public-key record. | Secret 是编码后的密钥或公钥记录。
	Secret string `json:"-"`
	// Data holds factor-specific scalar attributes. | Data 保存因素相关的标量属性。
	Data map[string]string `json:"data,omitempty"`
	// Disabled excludes the factor from authentication. | Disabled 表示该因素不参与认证。
	Disabled bool `json:"disabled,omitempty"`
	// CreatedAt is the creation time. | CreatedAt 是创建时间。
	CreatedAt time.Time `json:"createdAt"`
	// UpdatedAt is the last modification time. | UpdatedAt 是最后修改时间。
	UpdatedAt time.Time `json:"updatedAt"`
	// LastUsedAt is the last successful verification time. | LastUsedAt 是最后一次成功校验时间。
	LastUsedAt time.Time `json:"lastUsedAt,omitempty"`
}

// Clone returns a deep copy of c. | Clone 返回 c 的深拷贝。
func (c *Credential) Clone() *Credential {
	if c == nil {
		return nil
	}
	out := *c
	if len(c.Data) > 0 {
		out.Data = make(map[string]string, len(c.Data))
		for k, v := range c.Data {
			out.Data[k] = v
		}
	}
	return &out
}

// MFAVerifier verifies one enrolled second factor. | MFAVerifier 校验一个已登记的第二因素。
//
// Implementations are provided by the otp and webauthn subpackages and registered on Service with
// RegisterMFAVerifier. | 实现由 otp 与 webauthn 子包提供，并通 Service.RegisterMFAVerifier 注册。
type MFAVerifier interface {
	// Verify reports whether response proves possession of credential for user. | Verify 报告 response 是否证明 user 持有 credential。
	Verify(ctx context.Context, user *User, credential *Credential, response string) (bool, error)
}
