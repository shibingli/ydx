package oauth2

import (
	"context"
	"strings"

	"github.com/shibingli/ydx/errs"
)

// Token performs the token endpoint on transport-neutral input. | Token 对与传输无关的输入执行令牌
// 端点。
func (s *Server) Token(ctx context.Context, input TokenRequestInput) (*TokenResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	form := input.Form
	client, err := s.authenticateClient(ctx, input.Client, form, s.config.TokenPath)
	if err != nil {
		return nil, err
	}
	grantType := strings.TrimSpace(form.Get("grant_type"))
	if grantType == "" {
		return nil, errs.Detail(ErrInvalidRequest, "grant_type is required | grant_type 必填")
	}
	// Verify DPoP before a grant consumes its single-use code or polls a device grant, so the
	// use_dpop_nonce retry required by RFC 9449 still has state to redeem. | 在授权消费一次性授权码
	// 或轮询设备许可之前校验 DPoP，使 RFC 9449 要求的 use_dpop_nonce 重试仍有状态可兑换。
	verifiedCtx, err := s.preverifyTokenDPoP(ctx, input.DPoP)
	if err != nil {
		return nil, err
	}
	request := grantRequest{ctx: verifiedCtx, dpop: input.DPoP, peerCertificates: input.Client.PeerCertificates}
	var response *TokenResponse
	switch grantType {
	case GrantAuthorizationCode:
		response, err = s.grantAuthorizationCode(request, client, form)
	case GrantRefreshToken:
		response, err = s.grantRefreshToken(request, client, form)
	case GrantClientCredentials:
		response, err = s.grantClientCredentials(request, client, form)
	case GrantPassword:
		response, err = s.grantPassword(request, client, form)
	case GrantDeviceCode:
		response, err = s.grantDeviceCode(request, client, form)
	case GrantTokenExchange:
		response, err = s.grantTokenExchange(request, client, form)
	case GrantJWTBearer:
		response, err = s.grantJWTBearer(request, client, form)
	default:
		err = errs.Detail(ErrUnsupportedGrantType, "grant_type %[1]q | grant_type %[1]q", grantType)
	}
	if err != nil {
		return nil, err
	}
	result := &TokenResult{Response: response}
	if response != nil && response.TokenType == TokenTypeDPoP {
		result.DPoPNonce = s.issueDPoPNonce(ctx)
	}
	return result, nil
}

// grantScopes validates a token-endpoint scope request. | grantScopes 校验令牌端点作用域请求。
func (s *Server) grantScopes(client *Client, requested []string) ([]string, error) {
	if len(requested) == 0 {
		return nil, nil
	}
	if s.config.Scopes != nil {
		return s.config.Scopes.Validate(requested, client)
	}
	for _, scope := range requested {
		if !client.AllowsScope(scope) {
			return nil, errs.Detail(ErrInvalidScope, "scope %[1]q is not allowed | 不允许作用域 %[1]q", scope)
		}
	}
	return requested, nil
}

// grantAudience resolves and validates resource indicators for a token request. | grantAudience
// 解析并校验令牌请求的资源指示器。
func (s *Server) grantAudience(values []string, fallback []string) ([]string, error) {
	resources, err := parseResources(values)
	if err != nil {
		return nil, err
	}
	if len(resources) == 0 {
		return append([]string(nil), fallback...), nil
	}
	if len(s.config.AllowedResources) > 0 {
		allowed := make(map[string]bool, len(s.config.AllowedResources))
		for _, resource := range s.config.AllowedResources {
			allowed[resource] = true
		}
		for _, resource := range resources {
			if !allowed[resource] {
				return nil, ErrInvalidTarget
			}
		}
	}
	return resources, nil
}
