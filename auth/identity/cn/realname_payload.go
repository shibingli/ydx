package cn

import (
	"strings"

	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/json"
)

// EncodeRealNameRequest validates req and encodes the default real-name request envelope
// {"name":...,"idNumber":...,"mobile":...}. Name and IDNumber are trimmed and must be non-empty;
// an empty value fails with ErrInvalidRequest. The HTTP transport lives in
// github.com/shibingli/ydx/auth/router/identity/cn. | EncodeRealNameRequest 校验 req 并编码默认
// 实名认证请求报文 {"name":...,"idNumber":...,"mobile":...}。姓名与身份证号会被去除首尾空白且必须
// 非空，空值返回 ErrInvalidRequest。HTTP 传输位于 github.com/shibingli/ydx/auth/router/identity/cn。
func EncodeRealNameRequest(req RealNameRequest) ([]byte, error) {
	name := strings.TrimSpace(req.Name)
	idNumber := strings.TrimSpace(req.IDNumber)
	if name == "" || idNumber == "" {
		return nil, errs.Detail(ErrInvalidRequest, "name and ID number are required | 姓名与身份证号必填")
	}
	payload, err := json.Marshal(realNameHTTPPayload{Name: name, IDNumber: idNumber, Mobile: strings.TrimSpace(req.Mobile)})
	if err != nil {
		return nil, errs.Wrap(err, ErrInvalidRequest)
	}
	return payload, nil
}

// DecodeRealNameResponse decodes the default real-name response envelope
// {"verified":bool,"requestId":...,"message":...,"provider":...}. A non-2xx statusCode fails with
// ErrProviderResponse and ErrRealNameProvider; a malformed body or an oversized field fails with
// ErrProviderResponse. Decoder errors never echo provider bytes, so identity values cannot reach
// logs or caller errors. | DecodeRealNameResponse 解码默认实名认证响应报文
// {"verified":bool,"requestId":...,"message":...,"provider":...}。非 2xx 的 statusCode 同时返回
// ErrProviderResponse 与 ErrRealNameProvider；正文非法或字段超限返回 ErrProviderResponse。解码错误
// 不会回显服务方字节，因此身份原文不会进入日志或调用方错误。
func DecodeRealNameResponse(statusCode int, body []byte) (*RealNameResult, error) {
	if err := providerStatusError(statusCode); err != nil {
		return nil, errs.Wrap(err, ErrRealNameProvider)
	}
	var payload realNameHTTPResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		// The decoder error may quote bytes from the provider body; replace it with a fixed message
		// so PII or response content cannot reach logs or caller errors. | 解码错误可能引用响应体
		// 字节；用固定消息替换，避免个人信息或响应内容进入日志或调用方错误。
		return nil, errs.Detail(ErrProviderResponse, "decode response | 解码响应")
	}
	if err := checkProviderField("requestId", payload.RequestID, maxProviderRequestIDLength); err != nil {
		return nil, err
	}
	if err := checkProviderField("message", payload.Message, maxProviderMessageLength); err != nil {
		return nil, err
	}
	if err := checkProviderField("provider", payload.Provider, maxProviderNameLength); err != nil {
		return nil, err
	}
	return &RealNameResult{
		Verified:  payload.Verified,
		Provider:  payload.Provider,
		RequestID: payload.RequestID,
		Message:   payload.Message,
	}, nil
}

// realNameHTTPPayload is the default request envelope. | realNameHTTPPayload 是默认请求报文。
type realNameHTTPPayload struct {
	// Name is the real name to verify. | Name 是待核验的真实姓名。
	Name string `json:"name"`
	// IDNumber is the identity card number. | IDNumber 是身份证号码。
	IDNumber string `json:"idNumber"`
	// Mobile is the optional bound phone number. | Mobile 是可选绑定手机号。
	Mobile string `json:"mobile,omitempty"`
}

// realNameHTTPResponse is the default response envelope. | realNameHTTPResponse 是默认响应报文。
type realNameHTTPResponse struct {
	// RequestID is the provider request identifier. | RequestID 是服务方请求标识。
	RequestID string `json:"requestId"`
	// Message is the provider result message. | Message 是服务方结果消息。
	Message string `json:"message"`
	// Provider is the provider name returned by the response. | Provider 是响应返回的服务方名称。
	Provider string `json:"provider"`
	// Verified reports whether the name and ID number match. | Verified 表示姓名与身份证号是否匹配。
	Verified bool `json:"verified"`
}
