package auth

import (
	"time"
)

// Identity is an external account linked to a local user. | Identity 是关联到本地用户的外部账号。
type Identity struct {
	// Provider is the provider key, for example "google" or "azuread". | Provider 是提供方键，例如 "google" 或 "azuread"。
	Provider string `json:"provider"`
	// Subject is the provider's stable identifier for the account. | Subject 是提供方对该账号的稳定标识。
	Subject string `json:"subject"`
	// UserID is the local user identifier. | UserID 是本地用户标识。
	UserID string `json:"userId"`
	// Email and EmailVerified mirror the provider's claim when available. | Email 与 EmailVerified 在可用时镜像提供方声明。
	Email string `json:"email,omitempty"`
	// EmailVerified reports whether the provider verified the email address. | EmailVerified 表示提供方是否已验证邮箱地址。
	EmailVerified bool `json:"emailVerified,omitempty"`
	// Username, Name and AvatarURL are display attributes. | Username、Name 与 AvatarURL 是展示属性。
	Username string `json:"username,omitempty"`
	// Name is the provider display name. | Name 是提供方展示名称。
	Name string `json:"name,omitempty"`
	// AvatarURL is the provider avatar URL. | AvatarURL 是提供方头像 URL。
	AvatarURL string `json:"avatarUrl,omitempty"`
	// Raw holds provider-specific scalar attributes. | Raw 保存提供方相关的标量属性。
	Raw map[string]string `json:"raw,omitempty"`
	// CreatedAt is the creation time. | CreatedAt 是创建时间。
	CreatedAt time.Time `json:"createdAt"`
	// UpdatedAt is the last modification time. | UpdatedAt 是最后修改时间。
	UpdatedAt time.Time `json:"updatedAt"`
}

// Clone returns a deep copy of i. | Clone 返回 i 的深拷贝。
func (i *Identity) Clone() *Identity {
	if i == nil {
		return nil
	}
	c := *i
	if len(i.Raw) > 0 {
		c.Raw = make(map[string]string, len(i.Raw))
		for k, v := range i.Raw {
			c.Raw[k] = v
		}
	}
	return &c
}
