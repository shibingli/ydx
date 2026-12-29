package oauth2

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"

	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/base64"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/json"
)

// formResponse is one form POST response used for DPoP nonce handling. | formResponse 是用于 DPoP
// nonce 处理的一次表单 POST 响应。
type formResponse struct {
	// status is the HTTP status code. | status 是 HTTP 状态码。
	status int
	// body is the response body. | body 是响应正文。
	body []byte
	// nonce is the DPoP-Nonce response header. | nonce 是 DPoP-Nonce 响应头。
	nonce string
	// nonceChallenge reports an RFC 9449 use_dpop_nonce response. | nonceChallenge 表示 RFC 9449
	// use_dpop_nonce 响应。
	nonceChallenge bool
}

// postForm sends a form-encoded request with client authentication. | postForm 发送带客户端认证的表单请求。
//
// When the server answers use_dpop_nonce and supplies a new nonce, a DPoP signer that implements
// DPoPNonceSigner retries the request exactly once with that nonce. | 当服务器返回 use_dpop_nonce
// 并提供新 nonce 时，实现 DPoPNonceSigner 的 DPoP 签名器会使用该 nonce 恰好重试一次。
func (c *OAuthClient) postForm(ctx context.Context, endpoint string, form url.Values, authenticate bool) (int, []byte, error) {
	response, err := c.postFormOnce(ctx, endpoint, form, authenticate)
	if err != nil {
		return 0, nil, err
	}
	c.rememberDPoPNonce(response.nonce)
	if response.nonceChallenge && response.nonce != "" && c.supportsDPoPNonce() {
		retry, err := c.postFormOnce(ctx, endpoint, form, authenticate)
		if err != nil {
			return 0, nil, err
		}
		c.rememberDPoPNonce(retry.nonce)
		response = retry
	}
	return response.status, response.body, nil
}

// postFormOnce performs exactly one form POST. | postFormOnce 恰好执行一次表单 POST。
func (c *OAuthClient) postFormOnce(ctx context.Context, endpoint string, form url.Values, authenticate bool) (formResponse, error) {
	var out formResponse
	body := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return out, errs.Wrap(err, coreoauth2.ErrInvalidRequest)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if authenticate {
		if err := c.applyClientAuth(req, form); err != nil {
			return out, err
		}
	}
	if c.config.DPoPKey != nil {
		if err := c.applyDPoP(req); err != nil {
			return out, err
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return out, errs.Wrap(err, coreoauth2.ErrServerError)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return out, errs.Wrap(err, coreoauth2.ErrServerError)
	}
	out.status = resp.StatusCode
	out.body = data
	out.nonce = resp.Header.Get(coreoauth2.DPoPNonceHeader)
	out.nonceChallenge = isUseDPoPNonceResponse(resp.StatusCode, resp.Header.Get("WWW-Authenticate"), data)
	return out, nil
}

// supportsDPoPNonce reports whether the configured signer can embed a server nonce. |
// supportsDPoPNonce 报告配置的签名器能否嵌入服务器 nonce。
func (c *OAuthClient) supportsDPoPNonce() bool {
	if c == nil || c.config.DPoPKey == nil {
		return false
	}
	_, ok := c.config.DPoPKey.(DPoPNonceSigner)
	return ok
}

// applyClientAuth attaches client authentication to req. | applyClientAuth 把客户端认证附加到 req。
func (c *OAuthClient) applyClientAuth(req *http.Request, form url.Values) error {
	style := c.config.AuthStyle
	if style == AuthStyleAuto {
		if c.config.ClientSecret == "" || req.URL == nil {
			style = AuthStylePost
		} else {
			style = AuthStyleBasic
		}
	}
	switch style {
	case AuthStyleBasic:
		if c.config.ClientSecret == "" {
			form.Set("client_id", c.config.ClientID)
			encoded := form.Encode()
			req.Body = io.NopCloser(strings.NewReader(encoded))
			req.ContentLength = int64(len(encoded))
			return nil
		}
		credentials := url.QueryEscape(c.config.ClientID) + ":" + url.QueryEscape(c.config.ClientSecret)
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credentials)))
		return nil
	case AuthStylePost:
		form.Set("client_id", c.config.ClientID)
		if c.config.ClientSecret != "" {
			form.Set("client_secret", c.config.ClientSecret)
		}
		encoded := form.Encode()
		req.Body = io.NopCloser(strings.NewReader(encoded))
		req.ContentLength = int64(len(encoded))
		return nil
	default:
		return errs.Detail(coreoauth2.ErrInvalidConfig, "unknown auth style %[1]q | 未知认证风格 %[1]q", style)
	}
}

// parseOAuthError converts a non-success response into *coreoauth2.Error. | parseOAuthError 把非成功响应
// 转换为 *coreoauth2.Error。
func parseOAuthError(status int, body []byte) error {
	var payload struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
		URI         string `json:"error_uri"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Error == "" {
		return errs.Detail(coreoauth2.ErrServerError, "HTTP %[1]d | HTTP %[1]d", status)
	}
	out := coreoauth2.NewError(payload.Error, payload.Description)
	out.URI = payload.URI
	out.Status = status
	return out
}

// isUseDPoPNonceResponse reports whether an HTTP response carries the RFC 9449 use_dpop_nonce
// challenge in a JSON error body or a WWW-Authenticate header. | isUseDPoPNonceResponse 报告 HTTP
// 响应是否在 JSON 错误正文或 WWW-Authenticate 头中携带 RFC 9449 use_dpop_nonce 挑战。
func isUseDPoPNonceResponse(status int, challenge string, body []byte) bool {
	if status != http.StatusBadRequest && status != http.StatusUnauthorized {
		return false
	}
	if strings.Contains(strings.ToLower(challenge), `error="use_dpop_nonce"`) {
		return true
	}
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &payload); err == nil && payload.Error == coreoauth2.ErrorUseDPoPNonce {
		return true
	}
	return false
}

// cloneValues copies url.Values. | cloneValues 复制 url.Values。
func cloneValues(values url.Values) url.Values {
	out := make(url.Values, len(values))
	for key, items := range values {
		out[key] = append([]string(nil), items...)
	}
	return out
}

// itoa converts a non-negative int to its decimal form without importing strconv at call sites. |
// itoa 把非负整数转换为十进制形式，避免调用点导入 strconv。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
