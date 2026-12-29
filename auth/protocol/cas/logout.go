package cas

import (
	"context"
	"net/url"
	"strings"

	"github.com/shibingli/ydx/errs"
)

// LogoutOutcome is the transport-neutral result of a browser logout. | LogoutOutcome 是浏览器登出的
// 传输无关结果。
type LogoutOutcome struct {
	// Cookie removes the TGC from the browser. | Cookie 从浏览器删除 TGC。
	Cookie *Cookie
	// RedirectURL is the registered service to return to, empty when none applies. | RedirectURL 是要
	// 返回的已注册服务；不适用时为空。
	RedirectURL string
	// ContinueURL is the logout target shown after the front-channel frames load. | ContinueURL 是前端
	// 框架加载后展示的登出目标。
	ContinueURL string
	// FrontChannelTargets are the registered front-channel logout URLs. | FrontChannelTargets 是已注册
	// 的前端登出 URL。
	FrontChannelTargets []string
}

// Logout destroys the TGT family carried by tgtID, every ticket derived from it, and every recorded
// service session, then returns the cookie that expires the TGC. When target names a registered
// service it is returned as the redirect target; front-channel targets are resolved from the
// registry. | Logout 销毁 tgtID 携带的 TGT 族、由它派生的全部票据以及全部已记录的服务会话，然后返回
// 使 TGC 过期的 Cookie。target 指向已注册服务时作为重定向目标返回；前端登出目标从注册表解析。
func (s *Server) Logout(ctx context.Context, tgtID, target string) (*LogoutOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var sessions []*ServiceSession
	if tgt, ok := s.TicketFromTGT(ctx, tgtID); ok {
		sessions = s.destroyTGT(ctx, tgt.ID)
	}
	outcome := &LogoutOutcome{Cookie: s.ClearTGCCookie()}
	_ = s.DeliverLogoutRequests(ctx, sessions, "")
	outcome.FrontChannelTargets = s.frontChannelLogoutURLs(ctx, sessions)
	outcome.ContinueURL = target
	outcome.RedirectURL = target
	return outcome, nil
}

// LogoutTarget returns the registered service a browser logout asked to return to, or an empty
// string when the parameter is absent or not registered. Query values win over form values, which
// keeps the following redirect from becoming an open redirect. | LogoutTarget 返回浏览器登出要求
// 返回的已注册服务；参数缺失或未注册时返回空串。查询值优先于表单值，避免后续重定向变成开放重定向。
func (s *Server) LogoutTarget(ctx context.Context, query, form url.Values) string {
	if ctx == nil {
		ctx = context.Background()
	}
	target := strings.TrimSpace(query.Get("service"))
	if target == "" {
		target = strings.TrimSpace(query.Get("url"))
	}
	if target == "" && form != nil {
		target = strings.TrimSpace(form.Get("service"))
	}
	if target == "" && form != nil {
		target = strings.TrimSpace(form.Get("url"))
	}
	if target == "" || !s.allowsService(ctx, target) {
		return ""
	}
	return target
}

// ProcessLogoutRequest processes a SAML logout request carried by the logoutRequest parameter. A
// syntactically valid and accepted request succeeds, even when its session was already revoked, so
// retries and replays are harmless. Malformed, oversized, unsigned-when-required and badly-signed
// requests are rejected before any state changes. | ProcessLogoutRequest 处理 logoutRequest 参数携带
// 的 SAML 登出请求。语法合法且被接受的请求成功，即使其会话已被撤销，因此重试与重放无害。格式错误、
// 超大、在要求签名时未签名以及签名错误的请求会在任何状态变更之前被拒绝。
func (s *Server) ProcessLogoutRequest(ctx context.Context, value string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(value) > MaxProtocolBody {
		return errs.Detail(ErrInvalidLogoutRequest, "logoutRequest is too large | logoutRequest 过大")
	}
	// Decode once and parse the XML bytes directly so signature verification and parsing observe the
	// same document; re-decoding could otherwise disagree with the exact signed octets. | 只解码一次并
	// 直接解析 XML 字节，使签名校验与解析看到同一文档；重复解码可能与实际签名字节不一致。
	document, err := decodeLogoutRequestValue(value)
	if err != nil {
		return err
	}
	request, err := ParseLogoutRequest(string(document))
	if err != nil {
		return err
	}
	if err := s.verifyLogoutRequestSignature(ctx, document, request); err != nil {
		return err
	}
	sessions := s.revokeForLogoutRequest(ctx, request)
	_ = s.DeliverLogoutRequests(ctx, sessions, request.SessionIndex)
	return nil
}
