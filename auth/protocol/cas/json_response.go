package cas

import (
	"bytes"

	"github.com/shibingli/ydx/json"
)

// jsonAttributes is the CAS 3.0 JSON attributes object. It accepts both the protocol form, where
// every attribute maps to an array of strings, and the scalar form emitted by some CAS servers. |
// jsonAttributes 是 CAS 3.0 JSON 属性对象。它同时接受每个属性映射到字符串数组的协议形式，以及部分
// CAS 服务端发出的标量形式。
type jsonAttributes map[string][]string

// UnmarshalJSON implements json.Unmarshaler. | UnmarshalJSON 实现 json.Unmarshaler。
func (a *jsonAttributes) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*a = nil
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	attributes := make(jsonAttributes, len(raw))
	for key, value := range raw {
		var list []string
		if err := json.Unmarshal(value, &list); err == nil {
			attributes[key] = list
			continue
		}
		var single string
		if err := json.Unmarshal(value, &single); err != nil {
			return err
		}
		attributes[key] = []string{single}
	}
	*a = attributes
	return nil
}

// jsonAuthenticationSuccess is the CAS 3.0 authenticationSuccess object. | jsonAuthenticationSuccess
// 是 CAS 3.0 authenticationSuccess 对象。
type jsonAuthenticationSuccess struct {
	// User is the protocol user identifier. | User 是协议用户标识。
	User string `json:"user"`
	// Attributes are the released user attributes. | Attributes 是发布的用户属性。
	Attributes jsonAttributes `json:"attributes,omitempty"`
	// ProxyGrantingTicket is the PGT identifier sent to the service, if any. | ProxyGrantingTicket
	// 是发送给服务的 PGT 标识（如有）。
	ProxyGrantingTicket string `json:"proxyGrantingTicket,omitempty"`
	// Proxies lists the pgtUrl of every proxy traversed by the ticket. | Proxies 列出票据经过的每个
	// 代理 pgtUrl。
	Proxies []string `json:"proxies,omitempty"`
}

// jsonAuthenticationFailure is the CAS 3.0 authenticationFailure object. | jsonAuthenticationFailure
// 是 CAS 3.0 authenticationFailure 对象。
type jsonAuthenticationFailure struct {
	// Code is the CAS protocol error code. | Code 是 CAS 协议错误码。
	Code string `json:"code"`
	// Description is the human-readable failure description. | Description 是人类可读的失败描述。
	Description string `json:"description"`
}

// jsonValidationEnvelope is the root object of a CAS 3.0 JSON validation response. | jsonValidationEnvelope
// 是 CAS 3.0 JSON 校验响应的根对象。
type jsonValidationEnvelope struct {
	// AuthenticationSuccess is set on success. | AuthenticationSuccess 在成功时设置。
	AuthenticationSuccess *jsonAuthenticationSuccess `json:"authenticationSuccess,omitempty"`
	// AuthenticationFailure is set on failure. | AuthenticationFailure 在失败时设置。
	AuthenticationFailure *jsonAuthenticationFailure `json:"authenticationFailure,omitempty"`
}
