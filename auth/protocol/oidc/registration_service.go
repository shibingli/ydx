package oidc

import (
	"context"
	"net/url"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/auth/protocol/oauth2"
)

// registrationError returns an error suitable for adapter status mapping. | registrationError 返回
// 适配包可用于状态映射的错误。
func registrationError(status int, code, description string) error {
	out := oauth2.NewError(code, description)
	out.Status = status
	return out
}

// RegisterClientMetadata performs RFC 7591 dynamic client registration for a decoded metadata
// document. The adapter authenticates the initial access token and decodes the JSON body. |
// RegisterClientMetadata 对已解码元数据文档执行 RFC 7591 动态客户端注册。适配包认证初始访问令牌并
// 解码 JSON 正文。
func (p *Provider) RegisterClientMetadata(ctx context.Context, metadata *ClientMetadata) (*RegistrationResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !p.config.EnableRegistration {
		return nil, registrationError(404, "invalid_request", "registration is disabled | 注册已禁用")
	}
	if metadata == nil {
		return nil, registrationError(400, "invalid_client_metadata", "metadata is not valid JSON | 元数据不是合法 JSON")
	}
	if err := validateClientMetadataFor(metadata, p.oauth); err != nil {
		return nil, registrationError(400, "invalid_client_metadata", err.Error())
	}
	client := &oauth2.Client{
		ID:        auth.NewID("client"),
		CreatedAt: p.Now(),
		UpdatedAt: p.Now(),
	}
	secret, err := applyClientMetadata(client, metadata, true)
	if err != nil {
		return nil, registrationError(400, "invalid_client_metadata", err.Error())
	}
	registrationToken, err := auth.RandomToken(32)
	if err != nil {
		return nil, registrationError(500, "server_error", "server error | 服务器错误")
	}
	client.RegistrationAccessTokenHash = auth.HashToken(registrationToken)
	client.RegistrationClientURI = p.Endpoint(p.config.RegistrationPath) + "/" + url.PathEscape(client.ID)
	if err := p.oauth.Config().Clients.CreateClient(ctx, client); err != nil {
		return nil, registrationError(500, "server_error", "server error | 服务器错误")
	}
	if secret != "" && client.TokenEndpointAuthMethod == oauth2.ClientSecretJWT {
		if err := p.oauth.RegisterClientSecret(ctx, client.ID, secret); err != nil {
			// The client row is useless without a resolver-visible secret, so undo it instead of
			// leaving a registration that can never authenticate. | 缺少解析器可见密钥的客户端记录
			// 无法认证，因此回滚，而不是留下一条永远无法认证的注册。
			_ = p.oauth.Config().Clients.DeleteClient(ctx, client.ID)
			return nil, registrationError(500, "server_error", "server error | 服务器错误")
		}
	}
	return &RegistrationResponse{
		ClientID:                client.ID,
		ClientSecret:            secret,
		ClientIDIssuedAt:        client.CreatedAt.Unix(),
		ClientSecretExpiresAt:   0,
		RegistrationAccessToken: registrationToken,
		RegistrationClientURI:   client.RegistrationClientURI,
		ClientMetadata:          metadataFromClient(client),
	}, nil
}

// ClientConfigurationGet reads an RFC 7592 client configuration after validating its registration
// access token. | ClientConfigurationGet 在校验注册访问令牌后读取 RFC 7592 客户端配置。
func (p *Provider) ClientConfigurationGet(ctx context.Context, clientID, accessToken string) (*RegistrationResponse, error) {
	client, err := p.clientConfiguration(ctx, clientID, accessToken)
	if err != nil {
		return nil, err
	}
	return &RegistrationResponse{
		ClientID:              client.ID,
		ClientIDIssuedAt:      client.CreatedAt.Unix(),
		RegistrationClientURI: client.RegistrationClientURI,
		ClientMetadata:        metadataFromClient(client),
	}, nil
}

// ClientConfigurationUpdate replaces an RFC 7592 client configuration after validating its
// registration access token. | ClientConfigurationUpdate 在校验注册访问令牌后替换 RFC 7592 客户端配置。
func (p *Provider) ClientConfigurationUpdate(ctx context.Context, clientID string, metadata *ClientMetadata, accessToken string) (*RegistrationResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	client, err := p.clientConfiguration(ctx, clientID, accessToken)
	if err != nil {
		return nil, err
	}
	if metadata == nil {
		return nil, registrationError(400, "invalid_client_metadata", "metadata is not valid JSON | 元数据不是合法 JSON")
	}
	if metadata.ClientID == "" {
		return nil, registrationError(400, "invalid_client_metadata", "client_id is required | client_id 必填")
	}
	if metadata.ClientID != clientID {
		return nil, registrationError(400, "invalid_client_metadata", "client_id does not match the path | client_id 与路径不匹配")
	}
	if err := validateClientMetadataFor(metadata, p.oauth); err != nil {
		return nil, registrationError(400, "invalid_client_metadata", err.Error())
	}
	updated := cloneOIDCClient(client)
	updated.UpdatedAt = p.Now()
	method := metadata.TokenEndpointAuthMethod
	if method == "" {
		method = oauth2.ClientSecretBasic
	}
	// Switching to client_secret_jwt needs a fresh registrar-persisted secret because a
	// previously issued shared secret may be unknown to the deployment resolver. | 切换到
	// client_secret_jwt 需要新的、由注册器保存的密钥，因为部署解析器可能不知道此前签发的共享密钥。
	issueSecret := method == oauth2.ClientSecretJWT && (client.TokenEndpointAuthMethod != oauth2.ClientSecretJWT || client.SecretHash == "")
	secret, err := applyClientMetadata(updated, metadata, issueSecret)
	if err != nil {
		return nil, registrationError(400, "invalid_client_metadata", err.Error())
	}
	updated.RegistrationAccessTokenHash = client.RegistrationAccessTokenHash
	updated.RegistrationClientURI = client.RegistrationClientURI
	if err := p.oauth.Config().Clients.UpdateClient(ctx, updated); err != nil {
		return nil, registrationError(500, "server_error", "server error | 服务器错误")
	}
	if secret != "" && updated.TokenEndpointAuthMethod == oauth2.ClientSecretJWT {
		if err := p.oauth.RegisterClientSecret(ctx, updated.ID, secret); err != nil {
			_ = p.oauth.Config().Clients.UpdateClient(ctx, client)
			return nil, registrationError(500, "server_error", "server error | 服务器错误")
		}
	}
	return &RegistrationResponse{
		ClientID:              updated.ID,
		ClientSecret:          secret,
		ClientIDIssuedAt:      updated.CreatedAt.Unix(),
		RegistrationClientURI: updated.RegistrationClientURI,
		ClientMetadata:        metadataFromClient(updated),
	}, nil
}

// ClientConfigurationDelete deletes an RFC 7592 client configuration after validating its
// registration access token. | ClientConfigurationDelete 在校验注册访问令牌后删除 RFC 7592 客户端配置。
func (p *Provider) ClientConfigurationDelete(ctx context.Context, clientID, accessToken string) error {
	client, err := p.clientConfiguration(ctx, clientID, accessToken)
	if err != nil {
		return err
	}
	if err := p.oauth.Config().Clients.DeleteClient(ctx, client.ID); err != nil {
		return registrationError(500, "server_error", "server error | 服务器错误")
	}
	return nil
}

// clientConfiguration resolves a client and validates the registration access token. |
// clientConfiguration 解析客户端并校验注册访问令牌。
func (p *Provider) clientConfiguration(ctx context.Context, clientID, accessToken string) (*oauth2.Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !p.config.EnableRegistration {
		return nil, registrationError(404, "invalid_request", "registration is disabled | 注册已禁用")
	}
	if clientID == "" {
		return nil, registrationError(400, "invalid_request", "client_id is missing | 缺少 client_id")
	}
	client, err := p.oauth.Config().Clients.GetClient(ctx, clientID)
	if err != nil {
		return nil, registrationError(401, "invalid_token", "client is unknown | 客户端未知")
	}
	if accessToken == "" || client.RegistrationAccessTokenHash == "" || !auth.TokenHashMatches(client.RegistrationAccessTokenHash, accessToken) {
		return nil, registrationError(401, "invalid_token", "registration access token is invalid | 注册访问令牌无效")
	}
	return client, nil
}
