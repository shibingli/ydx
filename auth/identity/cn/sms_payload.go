package cn

import (
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/json"
)

// EncodeSMSRequest encodes the default SMS request envelope
// {"mobile":...,"templateId":...,"params":{...}}. The HTTP transport lives in
// github.com/shibingli/ydx/auth/router/identity/cn. | EncodeSMSRequest 编码默认短信请求报文
// {"mobile":...,"templateId":...,"params":{...}}。HTTP 传输位于
// github.com/shibingli/ydx/auth/router/identity/cn。
func EncodeSMSRequest(mobile, templateID string, params map[string]string) ([]byte, error) {
	body, err := json.Marshal(smsHTTPPayload{Mobile: mobile, TemplateID: templateID, Params: params})
	if err != nil {
		return nil, errs.Wrap(err, ErrInvalidRequest)
	}
	return body, nil
}

// DecodeSMSResponse decodes the default SMS response envelope {"requestId":"..."} and also accepts
// the alternative "messageId" field. A non-2xx statusCode fails with ErrProviderResponse and
// ErrSMSSend; a malformed body or an oversized identifier fails with ErrProviderResponse. Decoder
// errors never echo provider bytes. | DecodeSMSResponse 解码默认短信响应报文 {"requestId":"..."}，
// 也接受备用的 "messageId" 字段。非 2xx 的 statusCode 同时返回 ErrProviderResponse 与 ErrSMSSend；
// 正文非法或标识超限返回 ErrProviderResponse。解码错误不会回显服务方字节。
func DecodeSMSResponse(statusCode int, body []byte) (string, error) {
	if err := providerStatusError(statusCode); err != nil {
		return "", errs.Wrap(err, ErrSMSSend)
	}
	var payload smsHTTPResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		// The decoder error may quote bytes from the provider body; replace it with a fixed message
		// so response content cannot reach logs or caller errors. | 解码错误可能引用响应体字节；
		// 用固定消息替换，避免响应内容进入日志或调用方错误。
		return "", errs.Detail(ErrProviderResponse, "decode response | 解码响应")
	}
	if payload.RequestID != "" {
		if err := checkProviderField("requestId", payload.RequestID, maxProviderRequestIDLength); err != nil {
			return "", err
		}
		return payload.RequestID, nil
	}
	if err := checkProviderField("messageId", payload.MessageID, maxProviderRequestIDLength); err != nil {
		return "", err
	}
	return payload.MessageID, nil
}

// smsHTTPPayload is the default request envelope. | smsHTTPPayload 是默认请求报文。
type smsHTTPPayload struct {
	// Params are the template parameters. | Params 是模板参数。
	Params map[string]string `json:"params,omitempty"`
	// Mobile is the recipient phone number. | Mobile 是接收方手机号。
	Mobile string `json:"mobile"`
	// TemplateID is the provider template identifier. | TemplateID 是服务方模板标识。
	TemplateID string `json:"templateId"`
}

// smsHTTPResponse is the default response envelope. | smsHTTPResponse 是默认响应报文。
type smsHTTPResponse struct {
	// RequestID is the provider request identifier. | RequestID 是服务方请求标识。
	RequestID string `json:"requestId"`
	// MessageID is the provider message identifier. | MessageID 是服务方消息标识。
	MessageID string `json:"messageId"`
}
