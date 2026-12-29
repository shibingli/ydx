package cas

import (
	"context"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/errs"
)

// pgtCallbackTimeout bounds a single pgtUrl callback. | pgtCallbackTimeout 限定单次 pgtUrl 回调。
const pgtCallbackTimeout = 10 * time.Second

// ValidationOptions selects the dialect and accepted ticket types of a validation endpoint. |
// ValidationOptions 选择校验端点的方言与可接受票据类型。
type ValidationOptions struct {
	// Proxy accepts PT in addition to ST. | Proxy 除 ST 外还接受 PT。
	Proxy bool
	// CAS3 renders attributes in the CAS 3.0 name/value form. | CAS3 以 CAS 3.0 名称/值形式渲染属性。
	CAS3 bool
	// CAS1 answers with the CAS 1.0 plain-text protocol. | CAS1 以 CAS 1.0 纯文本协议回答。
	CAS1 bool
}

// accepts reports whether t may be validated by the endpoint. | accepts 报告端点是否可校验 t。
func (o ValidationOptions) accepts(t TicketType) bool {
	if o.CAS1 || !o.Proxy {
		return t == TicketST
	}
	return t == TicketST || t == TicketPT
}

// ValidationResult is the outcome of a ticket validation. Success reports a successful validation;
// otherwise Code and Message describe the protocol failure. | ValidationResult 是票据校验的结果。
// Success 表示校验成功；否则 Code 与 Message 描述协议失败。
type ValidationResult struct {
	// Attributes are the released user attributes. | Attributes 是发布的用户属性。
	Attributes map[string][]string
	// User is the protocol user identifier. | User 是协议用户标识。
	User string
	// ProxyGrantingTicket is the PGT identifier sent to the service, if any. | ProxyGrantingTicket 是
	// 发送给服务的 PGT 标识（如有）。
	ProxyGrantingTicket string
	// Code is the CAS protocol error code, empty on success. | Code 是 CAS 协议错误码，成功时为空。
	Code string
	// Message is the human-readable failure message, empty on success. | Message 是人类可读的失败
	// 消息，成功时为空。
	Message string
	// Proxies lists the pgtUrl of every proxy traversed by the ticket. | Proxies 列出票据经过的每个
	// 代理 pgtUrl。
	Proxies []string
	// Success reports a successful validation. | Success 表示校验成功。
	Success bool
}

// Validate implements every validation endpoint over already-decoded protocol values. Protocol
// failures are carried in the result; the returned error is reserved for programming errors. |
// Validate 从已解码的协议值实现全部校验端点。协议失败由结果承载；返回的 error 仅用于编程错误。
func (s *Server) Validate(ctx context.Context, opts ValidationOptions, values url.Values) *ValidationResult {
	if ctx == nil {
		ctx = context.Background()
	}
	ticketID := strings.TrimSpace(values.Get("ticket"))
	service := strings.TrimSpace(values.Get("service"))
	renew := parseBoolParam(values.Get("renew"))
	pgtURL := strings.TrimSpace(values.Get("pgtUrl"))

	if ticketID == "" {
		return validationFailure(ErrorCodeInvalidRequest, "The ticket parameter is required | 缺少 ticket 参数")
	}
	if service == "" {
		return validationFailure(ErrorCodeInvalidRequest, "The service parameter is required | 缺少 service 参数")
	}
	if !s.allowsService(ctx, service) {
		return validationFailure(ErrorCodeInvalidService, "The service is not registered | 服务未注册")
	}
	ticket, err := s.store.Get(ctx, ticketID)
	if err != nil {
		return validationFailure(validationCode(err), validationMessage(err))
	}
	if !opts.accepts(ticket.Type) {
		return validationFailure(ErrorCodeInvalidTicket, "The ticket type is not accepted here | 此端点不接受该票据类型")
	}
	if !ticket.ActiveWithSkew(s.expiryNow(), 0) {
		// A consumed ticket is reported exactly like an expired one so replay attempts reveal
		// nothing about prior use. | 已消费票据与过期票据报告一致，使重放尝试无法推断先前的使用。
		return validationFailure(ErrorCodeInvalidTicket, "The ticket is not valid | 票据无效")
	}
	if renew && !ticket.Renewal {
		// CAS 1.0 also defines renew: a ticket from a reused session must not satisfy it. | CAS 1.0
		// 同样定义了 renew：来自复用会话的票据不能满足该要求。
		return validationFailure(ErrorCodeInvalidTicket, "The ticket was not issued by a fresh authentication | 票据并非来自重新认证")
	}
	if !s.servicesMatch(ticket.Service, service) {
		return validationFailure(ErrorCodeInvalidService, "The service does not match the ticket | 服务与票据不匹配")
	}
	consumed, err := s.store.Consume(ctx, ticket.ID, ticket.Type, s.expiryNow())
	if err != nil {
		return validationFailure(validationCode(err), validationMessage(err))
	}
	principal, err := s.principalFor(ctx, consumed)
	if err != nil {
		s.logWarn("cas: principal refresh failed | cas：主体刷新失败", err)
		return validationFailure(ErrorCodeInternalError, "The authentication principal is unavailable | 认证主体不可用")
	}
	result := &ValidationResult{
		User:       userIdentifier(principal),
		Attributes: attributeValues(principal.Attributes),
		Proxies:    append([]string(nil), consumed.ProxyChain...),
		Success:    true,
	}
	if pgtURL != "" && !opts.CAS1 {
		pgt, _, err := s.issueProxyGrantingTicket(ctx, consumed, pgtURL)
		if err != nil {
			return validationFailure(validationCode(err), validationMessage(err))
		}
		result.ProxyGrantingTicket = pgt.ID
	}
	return result
}

// validationFailure returns a failed protocol result. | validationFailure 返回协议失败结果。
func validationFailure(code, message string) *ValidationResult {
	return &ValidationResult{Code: code, Message: message}
}

// validationCode maps a store or protocol error to a CAS error code. | validationCode 把存储或协议
// 错误映射为 CAS 错误码。
func validationCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrTicketNotFound), errors.Is(err, ErrTicketUsed),
		errors.Is(err, ErrTicketExpired), errors.Is(err, ErrTicketTypeMismatch):
		return ErrorCodeInvalidTicket
	case errors.Is(err, ErrInvalidService), errors.Is(err, ErrServiceNotRegistered):
		return ErrorCodeInvalidService
	case errors.Is(err, ErrInvalidProxyCallback), errors.Is(err, ErrInsecureProxyCallback):
		return ErrorCodeInvalidProxyCallback
	case errors.Is(err, ErrInvalidRequest), errors.Is(err, ErrInvalidConfig):
		return ErrorCodeInvalidRequest
	default:
		return ErrorCodeInternalError
	}
}

// validationMessage returns the protocol message of a store or protocol error. The wording is
// intentionally coarse so ticket state is not disclosed. | validationMessage 返回存储或协议错误的协议
// 消息。措辞刻意笼统，避免泄露票据状态。
func validationMessage(err error) string {
	switch validationCode(err) {
	case ErrorCodeInvalidTicket:
		return "The ticket is not valid | 票据无效"
	case ErrorCodeInvalidService:
		return "The service is not valid | 服务无效"
	case ErrorCodeInvalidProxyCallback:
		return "The proxy callback could not be verified | 代理回调无法校验"
	case ErrorCodeInvalidRequest:
		return "The validation request is invalid | 校验请求非法"
	default:
		return "The ticket could not be validated | 票据无法校验"
	}
}

// sameOrigin reports whether a and b share scheme, host and effective port. An empty explicit port
// is normalized to the scheme default so that https://example.com and https://example.com:443
// compare equal. | sameOrigin 报告 a 与 b 是否同源（scheme、主机与有效端口一致）。显式端口为空时
// 归一化为协议默认端口，因此 https://example.com 与 https://example.com:443 视为相同。
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) || !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectivePort(a) == effectivePort(b)
}

// effectivePort returns the explicit port or the scheme default. | effectivePort 返回显式端口或协议默认端口。
func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

// issueProxyGrantingTicket validates pgtURL, issues a PGT, and performs the pgtUrl callback that
// hands the PGT identifier and a one-time IOU to the proxy. A callback failure removes the PGT. |
// issueProxyGrantingTicket 校验 pgtURL、签发 PGT，并执行把 PGT 标识与一次性 IOU 交给代理的 pgtUrl
// 回调。回调失败会删除该 PGT。
func (s *Server) issueProxyGrantingTicket(ctx context.Context, parent *Ticket, pgtURL string) (*Ticket, string, error) {
	parsed, err := url.Parse(pgtURL)
	if err != nil {
		return nil, "", errs.WrapDetail(err, ErrInvalidProxyCallback, "pgtUrl %[1]q cannot be parsed | pgtUrl %[1]q 无法解析", pgtURL)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if parsed.Host == "" || (scheme != "https" && scheme != "http") {
		return nil, "", errs.Detail(ErrInvalidProxyCallback, "pgtUrl %[1]q is not an absolute http(s) URL | pgtUrl %[1]q 不是绝对 http(s) URL", pgtURL)
	}
	if scheme != "https" && !s.config.AllowInsecurePGTCallback {
		return nil, "", errs.Detail(ErrInsecureProxyCallback, "pgtUrl %[1]q must use https | pgtUrl %[1]q 必须使用 https", pgtURL)
	}
	if parent == nil || parent.Service == "" {
		return nil, "", errs.Detail(ErrInvalidProxyCallback, "pgtUrl %[1]q has no bound service | pgtUrl %[1]q 没有绑定的服务", pgtURL)
	}
	serviceURL, err := url.Parse(parent.Service)
	if err != nil {
		return nil, "", errs.WrapDetail(err, ErrInvalidProxyCallback, "service %[1]q cannot be parsed | 服务 %[1]q 无法解析", parent.Service)
	}
	if serviceURL.Host == "" {
		return nil, "", errs.Detail(ErrInvalidProxyCallback, "service %[1]q is not an absolute URL | 服务 %[1]q 不是绝对 URL", parent.Service)
	}
	if !sameOrigin(parsed, serviceURL) {
		// A pgtUrl on another origin would let a validated service direct a credential callback at
		// an arbitrary host (SSRF) and bind a PGT to a party unrelated to the ticket. |
		// 其它源的 pgtUrl 会让已校验服务把凭据回调指向任意主机（SSRF），并把 PGT 绑定到与票据无关的一方。
		return nil, "", errs.Detail(ErrInvalidProxyCallback,
			"pgtUrl %[1]q must share the scheme, host and port of service %[2]q | pgtUrl %[1]q 必须与 service %[2]q 的 scheme、主机与端口一致",
			pgtURL, parent.Service)
	}
	if s.config.ServiceRegistry != nil && !s.config.ServiceRegistry.Allows(ctx, pgtURL) {
		return nil, "", errs.Detail(ErrInvalidProxyCallback, "pgtUrl is not registered | pgtUrl 未注册")
	}
	pgt, err := s.issueTicket(ctx, TicketPGT, parent.Principal, parent.UserID, pgtURL, parent, s.config.ProxyGrantingTicketTimeout, parent.Renewal, parent.RememberMe)
	if err != nil {
		return nil, "", err
	}
	iou, err := newProxyGrantingTicketIOU()
	if err != nil {
		s.deleteQuietly(ctx, pgt.ID)
		return nil, "", err
	}
	if err := s.callbackProxyGrantingTicket(ctx, pgtURL, pgt.ID, iou); err != nil {
		s.deleteQuietly(ctx, pgt.ID)
		return nil, "", err
	}
	return pgt, iou, nil
}

// newProxyGrantingTicketIOU returns a fresh PGTIOU identifier. | newProxyGrantingTicketIOU 返回新的 PGTIOU 标识。
func newProxyGrantingTicketIOU() (string, error) {
	token, err := auth.RandomToken(24)
	if err != nil {
		return "", errs.Wrap(err, ErrTicketGeneration)
	}
	return TicketPrefixPGTIOU + token, nil
}

// callbackProxyGrantingTicket calls pgtUrl with pgtId and pgtIou. Any non-2xx answer fails. | callbackProxyGrantingTicket
// 携带 pgtId 与 pgtIou 调用 pgtUrl。任何非 2xx 应答都视为失败。
func (s *Server) callbackProxyGrantingTicket(ctx context.Context, pgtURL, pgtID, iou string) error {
	parsed, err := url.Parse(pgtURL)
	if err != nil {
		return errs.WrapDetail(err, ErrInvalidProxyCallback, "cannot parse pgtUrl | 无法解析 pgtUrl")
	}
	query := parsed.Query()
	query.Set("pgtId", pgtID)
	query.Set("pgtIou", iou)
	parsed.RawQuery = query.Encode()
	callbackCtx, cancel := context.WithTimeout(ctx, pgtCallbackTimeout)
	defer cancel()
	request := &HTTPRequest{Method: "GET", URL: parsed.String()}
	response, err := s.httpDoer.Do(callbackCtx, request)
	if err != nil {
		return errs.Wrap(err, ErrInvalidProxyCallback)
	}
	if response == nil {
		return errs.Detail(ErrInvalidProxyCallback, "pgtUrl returned no response | pgtUrl 未返回响应")
	}
	if response.Body != nil {
		defer func() {
			_ = response.Body.Close()
		}()
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return errs.Detail(ErrInvalidProxyCallback, "pgtUrl answered with status %[1]d | pgtUrl 返回状态 %[1]d", response.StatusCode)
	}
	return nil
}

// deleteQuietly removes id and logs a failure without the identifier. | deleteQuietly 删除 id，并在
// 失败时记录不含标识的告警。
func (s *Server) deleteQuietly(ctx context.Context, id string) {
	if err := s.store.Delete(ctx, id); err != nil {
		s.logWarn("cas: ticket cleanup failed | cas：票据清理失败", err)
	}
}
