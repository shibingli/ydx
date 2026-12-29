package oauth2

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/errs"
)

// AuthorizationResponse is the protocol result of an authorization request. The transport adapter
// delivers Params to RedirectURI using ResponseMode (query, fragment or form_post). |
// AuthorizationResponse 是授权请求的协议结果。传输适配包按 ResponseMode（query、fragment 或
// form_post）把 Params 投递到 RedirectURI。
type AuthorizationResponse struct {
	// RedirectURI is the client redirect URI. | RedirectURI 是客户端重定向 URI。
	RedirectURI string
	// ResponseMode is the normalized delivery encoding. | ResponseMode 是规范化后的投递编码。
	ResponseMode string
	// Params are the response parameters. | Params 是响应参数。
	Params url.Values
}

// LoadAuthorizationRequest reads direct or pushed authorization parameters. | LoadAuthorizationRequest
// 读取直接或推送的授权参数。
func (s *Server) LoadAuthorizationRequest(ctx context.Context, raw url.Values) (*AuthorizationRequest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// RFC 9101 request objects are verified before any outer parameter is trusted; the returned
	// set contains only the signed parameters. | 在任何外层参数被信任之前先校验 RFC 9101 请求对象；
	// 返回集合只包含已签名参数。
	resolved, err := s.resolveRequestObjectValues(ctx, raw)
	if err != nil {
		return nil, err
	}
	raw = resolved
	requestURI := strings.TrimSpace(raw.Get("request_uri"))
	if requestURI == "" {
		return parseAuthorizationValues(ctx, raw, s.config.Clients, s.config.Scopes)
	}
	clientID := strings.TrimSpace(raw.Get("client_id"))
	if clientID == "" {
		return nil, errs.Detail(ErrInvalidRequest, "client_id is required with request_uri | 使用 request_uri 时必须提供 client_id")
	}
	pushed, err := s.config.Store.ConsumePAR(ctx, requestURI, s.Now())
	if err != nil {
		return nil, err
	}
	if pushed.ClientID != clientID {
		return nil, errs.Detail(ErrInvalidRequest, "request_uri belongs to another client | request_uri 属于其他客户端")
	}
	params := cloneValues(pushed.Params)
	params.Set("client_id", clientID)
	// A PAR record may itself contain a signed request object when it was stored by another
	// implementation; verify it instead of silently rejecting the consumption. | 其他实现保存的
	// PAR 记录本身可能包含已签名请求对象；此处校验它而不是在消费后静默拒绝。
	params, err = s.resolveRequestObjectValues(ctx, params)
	if err != nil {
		return nil, err
	}
	return parseAuthorizationValues(ctx, params, s.config.Clients, s.config.Scopes)
}

// ValidateAuthorizationRequest applies server policy to a parsed request. | ValidateAuthorizationRequest
// 对已解析请求应用服务器策略。
func (s *Server) ValidateAuthorizationRequest(req *AuthorizationRequest) error {
	client := req.Client
	if client == nil {
		return ErrInvalidClient
	}
	if responseTypeHas(req.ResponseType, ResponseCode) && len(client.GrantTypes) > 0 && !client.AllowsGrant(GrantAuthorizationCode) {
		return ErrUnauthorizedClient
	}
	if responseTypeHas(req.ResponseType, ResponseToken) && !s.config.AllowImplicit {
		return errs.Detail(ErrUnsupportedResponseType, "implicit flow is disabled | 隐式流程已禁用")
	}
	if responseTypeHas(req.ResponseType, ResponseIDToken) && s.config.AuthorizationEnricher == nil {
		return errs.Detail(ErrUnsupportedResponseType, "id_token responses need an authorization enricher | id_token 响应需要授权增强器")
	}
	if responseTypeHas(req.ResponseType, ResponseCode) {
		needsPKCE := !s.config.DisablePKCEEnforcement
		if needsPKCE && req.CodeChallenge == "" {
			return errs.Detail(ErrInvalidRequest, "PKCE is required | 必须使用 PKCE")
		}
		if req.CodeChallenge != "" && req.CodeChallengeMethod == PKCEPlain && !s.config.AllowPKCEPlain {
			return errs.Detail(ErrInvalidRequest, "plain PKCE is disabled | 明文 PKCE 已禁用")
		}
	}
	if _, jarm := jarmBaseMode(req.ResponseMode, req.ResponseType); jarm && s.config.AuthorizationResponseSigner == nil {
		return errs.Detail(ErrUnsupportedResponseType, "JARM response modes need an authorization response signer | JARM 响应模式需要授权响应签名器")
	}
	if len(s.config.AllowedResources) > 0 && len(req.Resource) > 0 {
		allowed := make(map[string]bool, len(s.config.AllowedResources))
		for _, resource := range s.config.AllowedResources {
			allowed[resource] = true
		}
		for _, resource := range req.Resource {
			if !allowed[resource] {
				return ErrInvalidTarget
			}
		}
	}
	if _, err := s.dpopForAuthorization(req); err != nil {
		return err
	}
	return nil
}

// RequireRecentLogin reports ErrLoginRequired when principal is older than the request's max_age.
// | RequireRecentLogin 在主体早于请求的 max_age 时报告 ErrLoginRequired。
func (s *Server) RequireRecentLogin(req *AuthorizationRequest, principal *auth.Principal) error {
	if req == nil || principal == nil || req.MaxAge == nil || principal.AuthTime.IsZero() {
		return nil
	}
	if s.Now().After(principal.AuthTime.Add(time.Duration(*req.MaxAge) * time.Second)) {
		return ErrLoginRequired
	}
	return nil
}

// ConsentScopes applies the consent decision to the requested scopes. A nil granted slice lets the
// adapter keep the requested scopes; an empty non-nil slice denies the request. | ConsentScopes 把
// 同意决定应用到请求作用域。granted 为 nil 时适配包保留请求作用域；非空空切片拒绝请求。
func (s *Server) ConsentScopes(req *AuthorizationRequest, granted []string) ([]string, error) {
	if req == nil {
		return nil, ErrInvalidRequest
	}
	if granted == nil || (req.Client != nil && req.Client.SkipConsent) {
		return req.Scopes, nil
	}
	if len(granted) == 0 {
		return nil, ErrAccessDenied
	}
	intersection := IntersectScopes(granted, req.Scopes)
	if len(intersection) != len(granted) {
		return nil, errs.Detail(ErrInvalidScope, "consent granted a scope that was not requested | 同意授予了未请求的作用域")
	}
	return intersection, nil
}

// CompleteAuthorization issues the code, token or none response and enriches it. | CompleteAuthorization
// 签发授权码、令牌或 none 响应并进行增强。
func (s *Server) CompleteAuthorization(ctx context.Context, req *AuthorizationRequest, principal *auth.Principal, scopes []string, certThumbprint string) (*AuthorizationResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if req == nil {
		return nil, ErrInvalidRequest
	}
	req.Scopes = scopes
	grant := s.newGrant(req, principal, certThumbprint)
	params := make(url.Values)
	if responseTypeHas(req.ResponseType, ResponseCode) {
		rawCode, err := auth.RandomToken(32)
		if err != nil {
			return nil, err
		}
		code := &AuthorizationCode{
			CodeHash:            auth.HashToken(rawCode),
			ClientID:            req.Client.ID,
			RedirectURI:         req.RedirectURI,
			RedirectURIProvided: strings.TrimSpace(req.Raw.Get("redirect_uri")) != "",
			Scopes:              req.Scopes,
			UserID:              grant.UserID,
			Subject:             grant.Subject,
			Nonce:               req.Nonce,
			CodeChallenge:       req.CodeChallenge,
			CodeChallengeMethod: req.CodeChallengeMethod,
			AuthTime:            grant.AuthTime,
			ACR:                 grant.ACR,
			AMR:                 grant.AMR,
			SessionID:           grant.SessionID,
			Resource:            grant.Audience,
			Claims:              req.Claims,
			Principal:           principal.Clone(),
			DPoPJKT:             grant.DPoPJKT,
			CertThumbprint:      grant.CertThumbprint,
			CreatedAt:           s.Now(),
			ExpiresAt:           s.Now().Add(s.codeTTL(req.Client)),
		}
		if err := s.config.Store.SaveAuthorizationCode(ctx, code); err != nil {
			return nil, err
		}
		params.Set("code", rawCode)
	}
	if responseTypeHas(req.ResponseType, ResponseToken) {
		response, err := s.issueTokens(ctx, grant, s.shouldIssueRefresh(grant))
		if err != nil {
			return nil, err
		}
		params.Set("access_token", response.AccessToken)
		params.Set("token_type", response.TokenType)
		if response.ExpiresIn > 0 {
			params.Set("expires_in", itoa(int(response.ExpiresIn)))
		}
		if response.Scope != "" {
			params.Set("scope", response.Scope)
		}
		if response.IDToken != "" {
			params.Set("id_token", response.IDToken)
		}
	}
	if req.State != "" {
		params.Set("state", req.State)
	}
	if s.config.AuthorizationEnricher != nil {
		if err := s.config.AuthorizationEnricher.EnrichAuthorization(ctx, grant, params); err != nil {
			return nil, err
		}
	}
	// The authorization enricher normally supplies id_token, including c_hash for hybrid flows.
	// Fall back to the token enricher only when it did not, so a generic enricher still supports
	// id_token response types without double signing. | 授权增强器通常提供 id_token（混合流程还包含
	// c_hash）。仅当它未提供时才回退到令牌增强器，使通用增强器也能支持 id_token 响应类型且不会
	// 重复签名。
	if responseTypeHas(req.ResponseType, ResponseIDToken) && params.Get("id_token") == "" {
		if s.config.TokenEnricher == nil {
			return nil, errs.Detail(ErrUnsupportedResponseType, "id_token response is not configured | 未配置 id_token 响应")
		}
		response := &TokenResponse{}
		if err := s.config.TokenEnricher.EnrichToken(ctx, grant, response); err != nil {
			return nil, err
		}
		if response.IDToken == "" {
			return nil, errs.Detail(ErrServerError, "enricher produced no id_token | 增强器未生成 id_token")
		}
		params.Set("id_token", response.IDToken)
	}
	return s.authorizationResponse(ctx, req, params)
}

// AuthorizationErrorResponse builds the redirectable error response when the client and redirect
// URI are trustworthy. The second result is false when the error must be rendered directly. |
// AuthorizationErrorResponse 在客户端与重定向 URI 可信时构建可重定向的错误响应。第二个结果在错误
// 必须直接渲染时为 false。
func (s *Server) AuthorizationErrorResponse(ctx context.Context, req *AuthorizationRequest, err error) (*AuthorizationResponse, bool) {
	if req == nil || req.Client == nil || req.RedirectURI == "" || !req.Client.AllowsRedirect(req.RedirectURI) {
		return nil, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	oauthErr := NormalizeError(err)
	params := make(url.Values)
	params.Set("error", oauthErr.Code)
	if oauthErr.Description != "" {
		params.Set("error_description", oauthErr.Description)
	}
	if oauthErr.URI != "" {
		params.Set("error_uri", oauthErr.URI)
	}
	if req.State != "" {
		params.Set("state", req.State)
	}
	response, responseErr := s.authorizationResponse(ctx, req, params)
	if responseErr != nil {
		return nil, false
	}
	return response, true
}

// newGrant builds the normalized grant from an authorization request. | newGrant 从授权请求构建规范化许可。
func (s *Server) newGrant(req *AuthorizationRequest, principal *auth.Principal, certThumbprint string) *Grant {
	now := s.Now()
	authTime := principal.AuthTime
	if authTime.IsZero() {
		authTime = now
	}
	audience := append([]string(nil), req.Resource...)
	if len(audience) == 0 {
		audience = append([]string(nil), s.config.DefaultAudience...)
	}
	jkt := strings.TrimSpace(req.Raw.Get("dpop_jkt"))
	if jkt == "" && principal.Attributes != nil {
		jkt = principal.Attributes["dpop_jkt"]
	}
	return &Grant{
		Client:         req.Client,
		Principal:      principal,
		UserID:         principal.Subject,
		Subject:        principal.Subject,
		Scopes:         append([]string(nil), req.Scopes...),
		Audience:       audience,
		AuthTime:       authTime,
		ACR:            principal.ACR,
		AMR:            append([]string(nil), principal.AMR...),
		SessionID:      principal.SessionID,
		Nonce:          req.Nonce,
		ResponseType:   req.ResponseType,
		DPoPJKT:        jkt,
		CertThumbprint: certThumbprint,
		GrantID:        auth.NewID("grant"),
		IssuedAt:       now,
		Claims:         req.Claims,
	}
}

// codeTTL returns the authorization-code lifetime for client. | codeTTL 返回 client 的授权码寿命。
func (s *Server) codeTTL(client *Client) time.Duration {
	if client != nil && client.AuthorizationCodeTTL > 0 {
		return client.AuthorizationCodeTTL
	}
	return s.config.AuthorizationCodeTTL
}

// shouldIssueRefresh reports whether the grant should carry a refresh token. | shouldIssueRefresh 报告许可是否应携带刷新令牌。
func (s *Server) shouldIssueRefresh(grant *Grant) bool {
	if grant == nil || grant.Client == nil {
		return false
	}
	if len(grant.Client.GrantTypes) > 0 && !grant.Client.AllowsGrant(GrantRefreshToken) {
		return false
	}
	if HasScope(grant.Scopes, ScopeOpenID) && !HasOfflineAccess(grant.Scopes, s.config.Scopes) {
		return false
	}
	return true
}

// authorizationResponse applies the issuer parameter and JARM signing and reports the delivery
// mode. | authorizationResponse 应用签发方参数与 JARM 签名并报告投递模式。
func (s *Server) authorizationResponse(ctx context.Context, req *AuthorizationRequest, params url.Values) (*AuthorizationResponse, error) {
	if !s.config.DisableIssuerParameter {
		params.Set("iss", s.Issuer())
	}
	mode, jarm := jarmBaseMode(req.ResponseMode, req.ResponseType)
	if jarm {
		if s.config.AuthorizationResponseSigner == nil {
			return nil, errs.Detail(ErrUnsupportedResponseType, "JARM response modes need an authorization response signer | JARM 响应模式需要授权响应签名器")
		}
		jwt, err := s.config.AuthorizationResponseSigner.SignAuthorizationResponse(ctx, s.Issuer(), req.Client, params)
		if err != nil {
			return nil, err
		}
		if jwt == "" {
			return nil, errs.Detail(ErrServerError, "authorization response signer returned an empty JWT | 授权响应签名器返回空 JWT")
		}
		// Every original parameter travels inside the signed JWT; the outer encoding carries only
		// the response parameter. | 所有原始参数都在已签名 JWT 内传输；外层编码只携带 response 参数。
		params = url.Values{"response": []string{jwt}}
	}
	return &AuthorizationResponse{RedirectURI: req.RedirectURI, ResponseMode: mode, Params: params}, nil
}
