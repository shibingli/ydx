package oidc

import (
	"context"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/auth/token/jose"
	"github.com/shibingli/ydx/json"
)

// UserInfoResult is the transport-neutral result of the UserInfo endpoint. | UserInfoResult 是
// UserInfo 端点的与传输无关结果。
type UserInfoResult struct {
	// Body is the response body. | Body 是响应正文。
	Body []byte
	// ContentType is application/json or application/jwt. | ContentType 为 application/json 或
	// application/jwt。
	ContentType string
}

// UserInfoResponse builds the OpenID Connect UserInfo response for an access token. proof carries
// the DPoP sender constraint. | UserInfoResponse 为访问令牌构建 OpenID Connect UserInfo 响应。
// proof 携带 DPoP 发送方约束。
func (p *Provider) UserInfoResponse(ctx context.Context, accessToken string, proof oauth2.DPoPRequest) (*UserInfoResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	access, err := p.oauth.ValidateAccessTokenProof(ctx, accessToken, proof)
	if err != nil {
		invalid := oauth2.NewError("invalid_token", "access token is invalid | 访问令牌无效")
		invalid.Status = 401
		return nil, invalid
	}
	if !oauth2.HasScope(access.Scopes, ScopeOpenID) {
		// UserInfo is an OpenID Connect endpoint: only access tokens issued for the openid
		// scope may call it (RFC 6750 section 3.3 insufficient_scope). | UserInfo 是 OpenID
		// Connect 端点：只有为 openid 作用域签发的访问令牌可以调用（RFC 6750 第 3.3 节
		// insufficient_scope）。
		insufficient := oauth2.NewError("insufficient_scope", "openid scope is required | 需要 openid 作用域")
		insufficient.Status = 403
		return nil, insufficient
	}
	client, err := p.oauth.Config().Clients.GetClient(ctx, access.ClientID)
	if err != nil {
		invalid := oauth2.NewError("invalid_token", "access token client is unknown | 访问令牌客户端未知")
		invalid.Status = 401
		return nil, invalid
	}
	principal := access.Principal.Clone()
	if principal == nil {
		principal = &auth.Principal{
			Subject:   access.Subject,
			ClientID:  access.ClientID,
			Scopes:    append([]string(nil), access.Scopes...),
			AuthTime:  access.AuthTime,
			ACR:       access.ACR,
			AMR:       append([]string(nil), access.AMR...),
			SessionID: access.SessionID,
			ExpiresAt: access.ExpiresAt,
			IssuedAt:  access.IssuedAt,
		}
	}
	principal.ClientID = access.ClientID
	claims, err := p.claims.UserInfoClaims(ctx, principal, access.Scopes)
	if err != nil {
		return nil, oauth2.NewError(oauth2.ErrorServerError, "server error | 服务器错误")
	}
	if claims == nil {
		claims = make(map[string]any)
	}
	claims["sub"] = p.subjectForClient(client, access.Subject)
	if client.UserInfoSignedResponseAlg == "" {
		body, err := json.Marshal(claims)
		if err != nil {
			return nil, oauth2.NewError(oauth2.ErrorServerError, "server error | 服务器错误")
		}
		return &UserInfoResult{Body: body, ContentType: "application/json; charset=utf-8"}, nil
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return nil, oauth2.NewError(oauth2.ErrorServerError, "server error | 服务器错误")
	}
	signingKey, err := p.signingKeyFor(client.UserInfoSignedResponseAlg)
	if err != nil {
		return nil, oauth2.NewError(oauth2.ErrorServerError, "server error | 服务器错误")
	}
	signed, err := jose.Sign(payload, signingKey, jose.SignOptions{
		Alg: client.UserInfoSignedResponseAlg,
		Kid: signingKey.Kid,
		Typ: "JWT",
	})
	if err != nil {
		return nil, oauth2.NewError(oauth2.ErrorServerError, "server error | 服务器错误")
	}
	body := []byte(signed)
	if client.UserInfoEncryptedResponseAlg == "" {
		return &UserInfoResult{Body: body, ContentType: "application/jwt"}, nil
	}
	enc := client.UserInfoEncryptedResponseEnc
	if enc == "" {
		enc = "A256GCM"
	}
	key, err := p.clientEncryptionKey(ctx, client)
	if err != nil {
		return nil, oauth2.NewError(oauth2.ErrorServerError, "server error | 服务器错误")
	}
	encrypted, err := jose.Encrypt(body, key, jose.EncryptOptions{
		Alg: client.UserInfoEncryptedResponseAlg,
		Enc: enc,
		Typ: "JWT",
		Cty: "JWT",
	})
	if err != nil {
		return nil, oauth2.NewError(oauth2.ErrorServerError, "server error | 服务器错误")
	}
	return &UserInfoResult{Body: []byte(encrypted), ContentType: "application/jwt"}, nil
}
