package cas

import (
	"context"
	"net/url"
	"strings"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/errs"
)

// LoginParams holds the protocol parameters of a login request. | LoginParams 保存登录请求的协议参数。
type LoginParams struct {
	// Service is the target service URL. | Service 是目标服务 URL。
	Service string
	// Username is the submitted login name. | Username 是提交的登录名。
	Username string
	// Password is the submitted plaintext password. | Password 是提交的明文口令。
	Password string
	// Renew reports a forced re-authentication. | Renew 表示强制重新认证。
	Renew bool
	// Gateway reports a gateway request. | Gateway 表示 gateway 请求。
	Gateway bool
	// Warn reports the CAS 1.0 warn parameter. | Warn 表示 CAS 1.0 的 warn 参数。
	Warn bool
	// RememberMe reports a persistent login request. | RememberMe 表示持久登录请求。
	RememberMe bool
}

// ParseLoginParams reads the login parameters from already-decoded protocol values. | ParseLoginParams
// 从已解码的协议值读取登录参数。
func ParseLoginParams(values url.Values) LoginParams {
	return LoginParams{
		Service:    strings.TrimSpace(values.Get("service")),
		Renew:      parseBoolParam(values.Get("renew")),
		Gateway:    parseBoolParam(values.Get("gateway")),
		Warn:       parseBoolParam(values.Get("warn")),
		RememberMe: parseBoolParam(values.Get("rememberMe")),
		Username:   strings.TrimSpace(values.Get("username")),
		Password:   values.Get("password"),
	}
}

// LoginInput carries the transport-neutral inputs of a login request. | LoginInput 携带登录请求的
// 传输无关输入。
type LoginInput struct {
	// Client is the transport metadata of the originating request. | Client 是原始请求的传输元数据。
	Client *auth.ClientInfo
	// TGTID is the TGC cookie value presented by the browser. | TGTID 是浏览器提交的 TGC Cookie 值。
	TGTID string
	// RequestPath is the login endpoint path used for service-less redirects. | RequestPath 是用于无服务
	// 重定向的登录端点路径。
	RequestPath string
	// Params are the decoded protocol parameters. | Params 是已解码的协议参数。
	Params LoginParams
}

// LoginOutcome is the transport-neutral result of a login request. Exactly one of Page and
// RedirectURL is meaningful. | LoginOutcome 是登录请求的传输无关结果。Page 与 RedirectURL 之一有意义。
type LoginOutcome struct {
	// Page is the page the adapter must render. | Page 是适配器必须渲染的页面。
	Page *LoginPageData
	// Cookie is the TGC cookie to set, if any. | Cookie 是要设置的 TGC Cookie（如有）。
	Cookie *Cookie
	// RedirectURL is the redirect target, empty when Page is set. | RedirectURL 是重定向目标；Page 设置时为空。
	RedirectURL string
}

// Login handles GET /login. It renders the login form, or redirects with a fresh service ticket
// when a valid TGT is present. gateway=true returns to the service without a ticket when no valid
// TGT exists; renew=true forces re-authentication. | Login 处理 GET /login。它渲染登录表单，或在存在
// 有效 TGT 时携带新的服务票据重定向。gateway=true 在没有有效 TGT 时返回服务而不带票据；renew=true
// 强制重新认证。
func (s *Server) Login(ctx context.Context, input LoginInput) (*LoginOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	params := input.Params
	if params.Service != "" && !s.allowsService(ctx, params.Service) {
		return nil, errs.Detail(ErrServiceNotRegistered, "service is not registered | 服务未注册")
	}
	tgt, hasTGT := s.TicketFromTGT(ctx, input.TGTID)
	if hasTGT && !params.Renew {
		if params.Service == "" {
			return &LoginOutcome{Page: &LoginPageData{
				Status:    200,
				LoggedIn:  true,
				Principal: tgt.Principal.Clone(),
				Issuer:    s.config.Issuer,
				Service:   params.Service,
			}}, nil
		}
		// The ticket comes from the existing SSO session, never from a credential presentation,
		// so it must not inherit the TGT's renewal marker. | 该票据来自既有单点登录会话而非凭据提交，
		// 因此不得继承 TGT 的重新认证标记。
		st, err := s.issueTicket(ctx, TicketST, tgt.Principal, tgt.UserID, params.Service, tgt, s.config.ServiceTicketTimeout, false, tgt.RememberMe)
		if err != nil {
			return nil, errs.Wrap(err, ErrTicketGeneration)
		}
		target, err := withTicket(params.Service, st.ID)
		if err != nil {
			return nil, err
		}
		return &LoginOutcome{RedirectURL: target}, nil
	}
	// A gateway request never prompts: without a reusable SSO session (including a forced renewal)
	// the service is told that no ticket was issued. | 网关请求从不提示：没有可复用的单点登录会话
	// （包括被强制重新认证）时告知服务未签发票据。
	if params.Gateway && params.Service != "" && (!hasTGT || params.Renew) {
		return &LoginOutcome{RedirectURL: params.Service}, nil
	}
	return &LoginOutcome{Page: s.loginPageData(params, input.RequestPath, nil, "", 200)}, nil
}

// LoginSubmit handles POST /login. It verifies the submitted credentials, rotates the TGT, and
// returns the TGC cookie plus a redirect to the service with a ticket parameter. Recoverable
// authentication failures return a login page with status 401. | LoginSubmit 处理 POST /login。它
// 校验提交的凭据、轮换 TGT，并返回 TGC Cookie 及携带 ticket 参数的服务重定向。可恢复的认证失败返回
// 状态 401 的登录页面。
func (s *Server) LoginSubmit(ctx context.Context, input LoginInput) (*LoginOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	params := input.Params
	if params.Service != "" && !s.allowsService(ctx, params.Service) {
		return nil, errs.Detail(ErrServiceNotRegistered, "service is not registered | 服务未注册")
	}
	if params.Username == "" || params.Password == "" {
		return &LoginOutcome{Page: s.loginPageData(params, input.RequestPath, nil, LoginErrorMessage(ErrInvalidCredentials), 401)}, nil
	}
	// A forced re-authentication must not silently reuse the previous SSO session. | 强制重新认证不得
	// 静默复用之前的单点登录会话。
	previous, hadPrevious := s.TicketFromTGT(ctx, input.TGTID)
	principal, err := s.config.Authenticator.Authenticate(ctx, &LoginRequest{
		Client:     input.Client,
		Username:   params.Username,
		Password:   params.Password,
		Service:    params.Service,
		Renew:      params.Renew,
		Gateway:    params.Gateway,
		RememberMe: params.RememberMe,
		Warn:       params.Warn,
	})
	if err != nil {
		if IsAuthFailure(err) {
			return &LoginOutcome{Page: s.loginPageData(params, input.RequestPath, nil, LoginErrorMessage(err), 401)}, nil
		}
		s.logWarn("cas: login failed | cas：登录失败", err)
		return nil, errs.Wrap(err, ErrInvalidCredentials)
	}
	userID := principalUserID(principal)
	if principal == nil || userID == "" {
		return nil, errs.Detail(ErrPrincipalMissing, "authenticator returned no principal | 认证器未返回主体")
	}
	// Rotate the ticket family after a successful login so a planted TGC cannot survive
	// authentication. Service sessions of the old family are notified through back-channel logout. |
	// 登录成功后轮换票据族，使预先植入的 TGC 无法在认证后继续存在。旧票据族的服务会话通过后端登出
	// 得到通知。
	if hadPrevious {
		previousSessions := s.destroyTGT(ctx, previous.ID)
		_ = s.DeliverLogoutRequests(ctx, previousSessions, "")
	}
	tgt, err := s.issueTicket(ctx, TicketTGT, principal, userID, "", nil, s.config.TGTTimeout, params.Renew, params.RememberMe)
	if err != nil {
		return nil, errs.Wrap(err, ErrTicketGeneration)
	}
	outcome := &LoginOutcome{Cookie: s.TGCCookie(tgt, params.RememberMe)}
	if params.Service == "" {
		outcome.RedirectURL = input.RequestPath
		return outcome, nil
	}
	// The ST reflects the login request: only an explicit renew makes it satisfy renew validation. |
	// ST 反映登录请求：只有显式 renew 才使其满足 renew 校验。
	st, err := s.issueTicket(ctx, TicketST, principal, userID, params.Service, tgt, s.config.ServiceTicketTimeout, params.Renew, tgt.RememberMe)
	if err != nil {
		s.destroyTGT(ctx, tgt.ID)
		return nil, errs.Wrap(err, ErrTicketGeneration)
	}
	target, err := withTicket(params.Service, st.ID)
	if err != nil {
		return nil, err
	}
	outcome.RedirectURL = target
	return outcome, nil
}

// loginPageData builds the login view model. Adapters add CSRF tokens and rendering metadata. |
// loginPageData 构建登录视图模型。适配器补充 CSRF 令牌与渲染元数据。
func (s *Server) loginPageData(params LoginParams, requestPath string, principal *auth.Principal, message string, status int) *LoginPageData {
	action := s.config.LoginURL
	if action == "" {
		action = requestPath
	}
	return &LoginPageData{
		Status:     status,
		Action:     action,
		Service:    params.Service,
		Renew:      params.Renew,
		Gateway:    params.Gateway,
		Warn:       params.Warn,
		RememberMe: params.RememberMe,
		Username:   params.Username,
		Error:      message,
		Issuer:     s.config.Issuer,
		Principal:  principal,
	}
}

// principalUserID returns the ticket owner identifier of p. | principalUserID 返回 p 的票据属主标识。
func principalUserID(p *auth.Principal) string {
	if p == nil {
		return ""
	}
	if p.Subject != "" {
		return p.Subject
	}
	return p.Username
}
