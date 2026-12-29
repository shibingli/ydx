package oauth2

import (
	"context"
	"strings"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/errs"
)

// Introspect performs the RFC 7662 introspection endpoint on transport-neutral input. The
// token_type_hint value is only a preference: when the hinted token type does not contain the
// token, the other supported type is still searched as the RFC requires. | Introspect 对与传输
// 无关的输入执行 RFC 7662 自省端点。token_type_hint 仅表示偏好：提示的令牌类型中不存在该令牌时，
// 仍按 RFC 要求搜索另一种受支持类型。
func (s *Server) Introspect(ctx context.Context, input ClientRequestInput) (map[string]any, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	form := input.Form
	client, err := s.authenticateClient(ctx, input.Client, form, s.config.IntrospectionPath)
	if err != nil {
		return nil, err
	}
	raw := form.Get("token")
	if raw == "" {
		return nil, errs.Detail(ErrInvalidRequest, "token is required | token 必填")
	}
	hint := strings.TrimSpace(form.Get("token_type_hint"))
	introspectAccess := func() (map[string]any, bool) {
		access, err := s.ValidateAccessToken(ctx, raw)
		if err != nil || access == nil {
			return nil, false
		}
		if !s.config.AllowCrossClientIntrospection && access.ClientID != client.ID {
			return nil, false
		}
		return s.accessIntrospection(access), true
	}
	introspectRefresh := func() (map[string]any, bool) {
		refresh, err := s.config.Store.GetRefreshToken(ctx, auth.HashToken(raw))
		if err != nil || refresh == nil {
			return nil, false
		}
		if !s.config.AllowCrossClientIntrospection && refresh.ClientID != client.ID {
			return nil, false
		}
		return s.refreshIntrospection(refresh), true
	}
	if hint == "refresh_token" {
		if body, ok := introspectRefresh(); ok {
			return body, nil
		}
		if body, ok := introspectAccess(); ok {
			return body, nil
		}
	} else {
		if body, ok := introspectAccess(); ok {
			return body, nil
		}
		if body, ok := introspectRefresh(); ok {
			return body, nil
		}
	}
	return map[string]any{"active": false}, nil
}

// accessIntrospection renders an access token per RFC 7662. | accessIntrospection 按 RFC 7662 渲染访问令牌。
func (s *Server) accessIntrospection(access *AccessToken) map[string]any {
	out := make(map[string]any, 16)
	active := !access.Revoked && (access.ExpiresAt.IsZero() || s.Now().Before(access.ExpiresAt))
	out["active"] = active
	if !active {
		return out
	}
	if len(access.Scopes) > 0 {
		out["scope"] = ScopeString(access.Scopes)
	}
	if access.ClientID != "" {
		out["client_id"] = access.ClientID
	}
	if access.Subject != "" {
		out["sub"] = access.Subject
		out["username"] = access.Subject
	}
	tokenType := TokenTypeBearer
	if access.DPoPJKT != "" || access.CertThumbprint != "" {
		tokenType = TokenTypeDPoP
	}
	out["token_type"] = tokenType
	if len(access.Audience) > 0 {
		out["aud"] = append([]string(nil), access.Audience...)
	}
	out["iss"] = s.Issuer()
	if !access.IssuedAt.IsZero() {
		out["iat"] = access.IssuedAt.Unix()
	}
	if !access.ExpiresAt.IsZero() {
		out["exp"] = access.ExpiresAt.Unix()
	}
	if access.JTI != "" {
		out["jti"] = access.JTI
	}
	if cnf := confirmationClaim(&Grant{DPoPJKT: access.DPoPJKT, CertThumbprint: access.CertThumbprint}); cnf != nil {
		out["cnf"] = cnf
	}
	if access.ACR != "" {
		out["acr"] = access.ACR
	}
	if len(access.AMR) > 0 {
		out["amr"] = append([]string(nil), access.AMR...)
	}
	if !access.AuthTime.IsZero() {
		out["auth_time"] = access.AuthTime.Unix()
	}
	return out
}

// refreshIntrospection renders a refresh token per RFC 7662. | refreshIntrospection 按 RFC 7662 渲染刷新令牌。
func (s *Server) refreshIntrospection(refresh *RefreshToken) map[string]any {
	out := make(map[string]any, 16)
	active := !refresh.Revoked && !refresh.Used && (refresh.ExpiresAt.IsZero() || s.Now().Before(refresh.ExpiresAt))
	out["active"] = active
	if !active {
		return out
	}
	out["token_type"] = "refresh_token"
	if len(refresh.Scopes) > 0 {
		out["scope"] = ScopeString(refresh.Scopes)
	}
	if refresh.ClientID != "" {
		out["client_id"] = refresh.ClientID
	}
	if refresh.Subject != "" {
		out["sub"] = refresh.Subject
		out["username"] = refresh.Subject
	}
	if len(refresh.Audience) > 0 {
		out["aud"] = append([]string(nil), refresh.Audience...)
	}
	out["iss"] = s.Issuer()
	if !refresh.CreatedAt.IsZero() {
		out["iat"] = refresh.CreatedAt.Unix()
	}
	if !refresh.ExpiresAt.IsZero() {
		out["exp"] = refresh.ExpiresAt.Unix()
	}
	if cnf := confirmationClaim(&Grant{DPoPJKT: refresh.DPoPJKT, CertThumbprint: refresh.CertThumbprint}); cnf != nil {
		out["cnf"] = cnf
	}
	if refresh.ACR != "" {
		out["acr"] = refresh.ACR
	}
	if len(refresh.AMR) > 0 {
		out["amr"] = append([]string(nil), refresh.AMR...)
	}
	if !refresh.AuthTime.IsZero() {
		out["auth_time"] = refresh.AuthTime.Unix()
	}
	return out
}
