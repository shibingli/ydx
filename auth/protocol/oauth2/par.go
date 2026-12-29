package oauth2

import (
	"context"
	"time"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/errs"
)

// PARRequestURIPrefix is the RFC 9126 request URI prefix. | PARRequestURIPrefix 是 RFC 9126 请求 URI 前缀。
const PARRequestURIPrefix = "urn:ietf:params:oauth:request_uri:"

// PAR performs the RFC 9126 pushed authorization request endpoint on transport-neutral input. | PAR
// 对与传输无关的输入执行 RFC 9126 推送授权请求端点。
func (s *Server) PAR(ctx context.Context, input ClientRequestInput) (*PARResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	form := input.Form
	if form.Get("request_uri") != "" {
		return nil, errs.Detail(ErrInvalidRequest, "request_uri is not allowed in PAR | PAR 中不允许 request_uri")
	}
	client, err := s.authenticateClient(ctx, input.Client, form, s.config.PARPath)
	if err != nil {
		return nil, err
	}
	params := cloneValues(form)
	params.Set("client_id", client.ID)
	// RFC 9101 permits a signed request object inside a pushed authorization request; verify it
	// now so the stored parameters are exactly the signed set. | RFC 9101 允许在推送授权请求中携带
	// 已签名请求对象；此时立即校验，使保存的参数恰好是已签名集合。
	params, err = s.resolveRequestObjectValues(ctx, params)
	if err != nil {
		return nil, err
	}
	req, err := parseAuthorizationValues(ctx, params, s.config.Clients, s.config.Scopes)
	if err != nil {
		return nil, err
	}
	if req.Client.ID != client.ID {
		return nil, errs.Detail(ErrInvalidClient, "client_id does not match the authenticated client | client_id 与已认证客户端不匹配")
	}
	if err := s.ValidateAuthorizationRequest(req); err != nil {
		return nil, err
	}
	// Persist the normalized parameters so the later authorization request cannot smuggle a
	// different redirect URI or scope through the request_uri. Client credentials are never
	// persisted: the authorization endpoint does not need them and the store must not hold
	// secrets at rest. | 保存规范化参数，使后续授权请求无法通过 request_uri 夹带不同的重定向
	// URI 或作用域。客户端凭据绝不持久化：授权端点不需要它们，存储也不应保存明文密钥。
	stored := cloneValues(params)
	stored.Del("client_secret")
	stored.Del("client_assertion")
	stored.Del("client_assertion_type")
	stored.Set("client_id", req.ClientID)
	stored.Set("redirect_uri", req.RedirectURI)
	stored.Set("response_type", req.ResponseType)
	if len(req.Scopes) > 0 {
		stored.Set("scope", req.ScopeString())
	}
	if req.State != "" {
		stored.Set("state", req.State)
	}
	if req.Nonce != "" {
		stored.Set("nonce", req.Nonce)
	}
	if req.CodeChallenge != "" {
		stored.Set("code_challenge", req.CodeChallenge)
		stored.Set("code_challenge_method", req.CodeChallengeMethod)
	}
	if req.ResponseMode != "" {
		stored.Set("response_mode", req.ResponseMode)
	}
	requestURIValue, err := auth.RandomToken(32)
	if err != nil {
		return nil, errs.Wrap(err, ErrServerError)
	}
	requestURI := PARRequestURIPrefix + requestURIValue
	now := s.Now()
	record := &PARRequest{
		RequestURI: requestURI,
		ClientID:   client.ID,
		Params:     stored,
		CreatedAt:  now,
		ExpiresAt:  now.Add(s.config.PARTTL),
	}
	if err := s.config.Store.SavePAR(ctx, record); err != nil {
		return nil, err
	}
	return &PARResult{
		RequestURI: requestURI,
		ExpiresIn:  int64(s.config.PARTTL / time.Second),
	}, nil
}
