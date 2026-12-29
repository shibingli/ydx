package cn

import (
	"github.com/shibingli/ydx/errs"
)

// ErrProviderResponse reports a malformed, oversized or non-successful provider response. | ErrProviderResponse 表示 HTTP 响应格式非法、过大或状态非成功。
var ErrProviderResponse = errs.New("cn: invalid provider response | cn：服务方响应非法")

// Provider response field caps. Oversized values are rejected instead of truncated so a provider
// cannot force unbounded result strings into downstream storage. | 服务方响应字段上限。超限值会被
// 拒绝而不是截断，避免服务方把无界结果字符串推入下游存储。
const (
	// maxProviderRequestIDLength caps requestId and messageId. | maxProviderRequestIDLength 限制
	// requestId 与 messageId。
	maxProviderRequestIDLength = 256
	// maxProviderMessageLength caps human-readable provider messages. | maxProviderMessageLength
	// 限制服务方人类可读消息。
	maxProviderMessageLength = 1024
	// maxProviderNameLength caps provider names. | maxProviderNameLength 限制服务方名称。
	maxProviderNameLength = 128
)

// providerStatusError reports a non-2xx provider status. | providerStatusError 报告非 2xx 的服务方状态。
func providerStatusError(statusCode int) error {
	if statusCode >= 200 && statusCode < 300 {
		return nil
	}
	return errs.Detail(ErrProviderResponse, "provider returned HTTP %d | 服务方返回 HTTP %d", statusCode, statusCode)
}

// checkProviderField rejects an oversized provider field without echoing its value. | checkProviderField
// 拒绝超限的服务方字段，且不回显其值。
func checkProviderField(field, value string, limit int) error {
	if len(value) > limit {
		return errs.Detail(ErrProviderResponse, "%s exceeds %d bytes | %s 超过 %d 字节", field, limit, field, limit)
	}
	return nil
}
