package cas

import (
	"context"
	"strings"
)

// ProxyResult is the outcome of a proxy ticket request. A non-empty Code reports a protocol
// failure; Ticket is set on success. | ProxyResult 是代理票据请求的结果。Code 非空表示协议失败；
// 成功时设置 Ticket。
type ProxyResult struct {
	// Ticket is the issued proxy ticket. | Ticket 是已签发的代理票据。
	Ticket string
	// Code is the CAS protocol error code, empty on success. | Code 是 CAS 协议错误码，成功时为空。
	Code string
	// Message is the human-readable failure message, empty on success. | Message 是人类可读的失败
	// 消息，成功时为空。
	Message string
}

// Proxy exchanges a PGT for a PT. The pgt parameter names a proxy granting ticket previously handed
// to a pgtUrl callback and targetService is the service the proxy wants to call. The PGT is reusable
// until it expires; each call mints a fresh single-use PT whose proxy chain records the callback URL
// of this proxy. | Proxy 把 PGT 兑换为 PT。pgt 参数是此前交给 pgtUrl 回调的代理授予票据，
// targetService 是代理希望调用的服务。PGT 在过期前可重复使用；每次调用都会签发新的、一次性 PT，其
// 代理链记录本代理的回调 URL。
func (s *Server) Proxy(ctx context.Context, pgtID, targetService string) *ProxyResult {
	if ctx == nil {
		ctx = context.Background()
	}
	pgtID = strings.TrimSpace(pgtID)
	targetService = strings.TrimSpace(targetService)
	if pgtID == "" {
		return &ProxyResult{Code: ErrorCodeInvalidRequest, Message: "The pgt parameter is required | 缺少 pgt 参数"}
	}
	if targetService == "" {
		return &ProxyResult{Code: ErrorCodeInvalidRequest, Message: "The targetService parameter is required | 缺少 targetService 参数"}
	}
	if !s.allowsService(ctx, targetService) {
		return &ProxyResult{Code: ErrorCodeInvalidService, Message: "The target service is not registered | 目标服务未注册"}
	}
	pgt, err := s.store.Get(ctx, pgtID)
	if err != nil || pgt.Type != TicketPGT {
		return &ProxyResult{Code: ErrorCodeInvalidTicket, Message: "The proxy granting ticket is not valid | 代理授予票据无效"}
	}
	if !pgt.ActiveWithSkew(s.expiryNow(), 0) {
		return &ProxyResult{Code: ErrorCodeInvalidTicket, Message: "The proxy granting ticket is not valid | 代理授予票据无效"}
	}
	pt, err := s.issueTicket(ctx, TicketPT, pgt.Principal, pgt.UserID, targetService, pgt, s.config.ProxyTicketTimeout, pgt.Renewal, pgt.RememberMe)
	if err != nil {
		s.logWarn("cas: proxy ticket issuance failed | cas：代理票据签发失败", err)
		return &ProxyResult{Code: ErrorCodeInternalError, Message: "The proxy ticket could not be issued | 代理票据无法签发"}
	}
	if pgt.Service != "" {
		pt.ProxyChain = append(pt.ProxyChain, pgt.Service)
		if err := s.store.Save(ctx, pt); err != nil {
			s.deleteQuietly(ctx, pt.ID)
			s.logWarn("cas: proxy ticket save failed | cas：代理票据保存失败", err)
			return &ProxyResult{Code: ErrorCodeInternalError, Message: "The proxy ticket could not be issued | 代理票据无法签发"}
		}
	}
	return &ProxyResult{Ticket: pt.ID}
}
