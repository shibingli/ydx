package cn

import (
	"io"
	"net/http"

	corecn "github.com/shibingli/ydx/auth/identity/cn"
	"github.com/shibingli/ydx/errs"
)

// applyHTTPHeaders sets each configured header on req. | applyHTTPHeaders 在 req 上设置每个配置的请求头。
func applyHTTPHeaders(req *http.Request, headers map[string]string) {
	for key, value := range headers {
		req.Header.Set(key, value)
	}
}

// readHTTPBody reads a provider response with a hard size cap. | readHTTPBody 在硬性大小上限内读取服务方响应。
func readHTTPBody(resp *http.Response) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, errs.Detail(corecn.ErrProviderResponse, "empty response body | 响应体为空")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		return nil, errs.Wrap(err, corecn.ErrProviderResponse)
	}
	if len(body) > maxHTTPResponseBytes {
		return nil, errs.Detail(corecn.ErrProviderResponse, "response exceeds %d bytes | 响应超过 %d 字节", maxHTTPResponseBytes, maxHTTPResponseBytes)
	}
	return body, nil
}
