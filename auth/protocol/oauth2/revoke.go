package oauth2

import (
	"context"
	"strings"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/errs"
)

// Revoke performs the RFC 7009 revocation endpoint on transport-neutral input. | Revoke 对与传输
// 无关的输入执行 RFC 7009 撤销端点。
//
// A token that belongs to another client is silently ignored so the endpoint does not become an
// existence oracle. token_type_hint is only a preference: when the hinted type does not contain
// the token, the other supported type is still searched. | 属于其他客户端的令牌被静默忽略，使端点
// 不会成为存在性预言机。token_type_hint 仅表示偏好：提示的类型中不存在该令牌时，仍搜索另一种
// 受支持类型。
func (s *Server) Revoke(ctx context.Context, input ClientRequestInput) error {
	if ctx == nil {
		ctx = context.Background()
	}
	form := input.Form
	client, err := s.authenticateClient(ctx, input.Client, form, s.config.RevocationPath)
	if err != nil {
		return err
	}
	raw := form.Get("token")
	if raw == "" {
		return errs.Detail(ErrInvalidRequest, "token is required | token 必填")
	}
	hint := strings.TrimSpace(form.Get("token_type_hint"))
	hash := auth.HashToken(raw)
	revokeRefresh := func() {
		if refresh, err := s.config.Store.GetRefreshToken(ctx, hash); err == nil && refresh != nil && refresh.ClientID == client.ID {
			_ = s.config.Store.RevokeRefreshToken(ctx, hash, true)
		}
	}
	revokeAccess := func() {
		if access, err := s.config.Store.GetAccessToken(ctx, hash); err == nil && access != nil && access.ClientID == client.ID {
			_ = s.config.Store.RevokeAccessToken(ctx, hash)
		}
	}
	if hint == "refresh_token" {
		revokeRefresh()
		revokeAccess()
	} else {
		revokeAccess()
		revokeRefresh()
	}
	return nil
}
