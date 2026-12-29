package saml

import (
	"context"
	"time"

	"github.com/shibingli/ydx/errs"
)

// ProcessLogout handles a SAML Single Logout request or response at the IdP. | ProcessLogout 在 IdP
// 处理 SAML 单点登出请求或响应。
func (idp *IdentityProvider) ProcessLogout(ctx context.Context, message *LogoutMessage) (*LogoutResult, error) {
	raw, isRequest, err := decodeLogoutMessage(message)
	if err != nil {
		return nil, err
	}
	if !isRequest {
		response, err := DecodeLogoutResponse(raw)
		if err != nil {
			return nil, err
		}
		if message.Redirect {
			if err := verifySLORedirect(ctx, message.RawQuery, "SAMLResponse", issuerString(response.Issuer), message.RelayState, idp.config.RedirectVerifier, idpLogoutSignatureRequired(idp.config)); err != nil {
				return nil, err
			}
		}
		if err := idp.handleLogoutResponse(ctx, raw, message.RelayState, message.Redirect); err != nil {
			return nil, err
		}
		return &LogoutResult{Complete: true, RelayState: message.RelayState}, nil
	}
	request, err := DecodeLogoutRequest(raw)
	if err != nil {
		return nil, err
	}
	if message.Redirect {
		if err := verifySLORedirect(ctx, message.RawQuery, "SAMLRequest", issuerString(request.Issuer), message.RelayState, idp.config.RedirectVerifier, idpLogoutSignatureRequired(idp.config)); err != nil {
			return nil, err
		}
	}
	partial, destination, err := idp.validateLogoutRequest(ctx, raw, request, message.Redirect)
	if err != nil {
		return nil, err
	}
	status := StatusSuccess
	if partial {
		status = StatusPartialLogout
	}
	document, err := encodeLogoutResponse(idp.config.EntityID, destination, request.ID, Now(idp.now), status)
	if err != nil {
		return nil, err
	}
	if !message.Redirect && idp.config.Signer != nil {
		signed, signErr := idp.config.Signer.SignElement(document, logoutResponseID(document))
		if signErr != nil {
			return nil, errs.Wrap(signErr, ErrInvalidSignature)
		}
		document = signed
	}
	return &LogoutResult{
		Destination: destination,
		Document:    document,
		RelayState:  message.RelayState,
		Redirect:    message.Redirect,
		Partial:     partial,
	}, nil
}

// handleLogoutResponse validates a LogoutResponse sent to the IdP. A redirect message has already
// satisfied the signed-only policy through its query signature; a non-redirect message must carry
// an XML signature unless AllowUnsignedLogout is set. | handleLogoutResponse 校验发送给 IdP 的
// LogoutResponse。重定向消息已通过查询签名满足仅签名策略；除非设置 AllowUnsignedLogout，非重定向
// 消息必须携带 XML 签名。
func (idp *IdentityProvider) handleLogoutResponse(ctx context.Context, raw []byte, relayState string, redirect bool) error {
	response, err := DecodeLogoutResponse(raw)
	if err != nil {
		return err
	}
	now := Now(idp.now)
	skew := idp.config.ClockSkew
	if skew <= 0 {
		skew = 2 * time.Minute
	}
	if response.Version != Version || response.ID == "" {
		return errs.Detail(ErrInvalidResponse, "invalid logout response | 登出响应非法")
	}
	if err := validateProtocolInstant("logout response", response.IssueInstant, now, skew, idp.config.MaxIssueAge, ErrInvalidResponse); err != nil {
		return err
	}
	if response.Issuer == nil || response.Issuer.Value == "" {
		return errs.Detail(ErrInvalidIssuer, "logout response issuer is missing | 缺少登出响应签发方")
	}
	if idp.config.SPResolver != nil {
		if _, err := idp.config.SPResolver.Resolve(ctx, response.Issuer.Value); err != nil {
			return errs.Wrap(err, ErrInvalidIssuer)
		}
	}
	if response.Destination != "" && idp.config.SLOURL != "" && response.Destination != idp.config.SLOURL {
		return errs.Detail(ErrInvalidRecipient, "logout response destination mismatch | 登出响应目标不匹配")
	}
	if !logoutStatusAcceptable(response.Status) {
		return errs.Detail(ErrStatusFailure, "logout status is not successful | 登出状态非成功")
	}
	if err := verifyLogoutSignature(ctx, raw, response.ID, response.Signature, idp.config.SignatureVerifier, idpLogoutSignatureRequired(idp.config) && !redirect, response.Destination); err != nil {
		return err
	}
	if response.InResponseTo != "" {
		if idp.store == nil {
			return errs.Detail(ErrInvalidConfig, "logout correlation requires a Store | 登出关联需要 Store")
		}
		state, err := idp.store.ConsumeRequest(ctx, response.InResponseTo, now)
		if err != nil {
			return err
		}
		if relayState != "" && state.RelayState != "" && relayState != state.RelayState {
			return errs.Detail(ErrInvalidRequest, "logout RelayState mismatch | 登出 RelayState 不匹配")
		}
	}
	return nil
}

// validateLogoutRequest validates an SP-initiated LogoutRequest, deletes the target sessions and
// returns the SP response destination. A redirect message has already satisfied the signed-only
// policy through its query signature; a non-redirect message must carry an XML signature unless
// AllowUnsignedLogout is set. | validateLogoutRequest 校验 SP 发起的 LogoutRequest、删除目标会话并
// 返回 SP 响应目标。重定向消息已通过查询签名满足仅签名策略；除非设置 AllowUnsignedLogout，非重定向
// 消息必须携带 XML 签名。
func (idp *IdentityProvider) validateLogoutRequest(ctx context.Context, raw []byte, request *LogoutRequest, redirect bool) (bool, string, error) {
	if request == nil {
		return false, "", errs.Detail(ErrInvalidRequest, "logout request is nil | 登出请求为空")
	}
	now := Now(idp.now)
	skew := idp.config.ClockSkew
	if skew <= 0 {
		skew = 2 * time.Minute
	}
	if request.Version != Version || request.ID == "" {
		return false, "", errs.Detail(ErrInvalidRequest, "invalid logout request | 登出请求非法")
	}
	if err := validateProtocolInstant("logout request", request.IssueInstant, now, skew, idp.config.MaxIssueAge, ErrInvalidRequest); err != nil {
		return false, "", err
	}
	if request.Issuer == nil || request.Issuer.Value == "" {
		return false, "", errs.Detail(ErrInvalidIssuer, "logout request issuer is missing | 缺少登出请求签发方")
	}
	if request.NameID == nil || request.NameID.Value == "" {
		return false, "", errs.Detail(ErrInvalidRequest, "logout NameID is missing | 缺少登出 NameID")
	}
	if request.Destination != "" && idp.config.SLOURL != "" && request.Destination != idp.config.SLOURL {
		return false, "", errs.Detail(ErrInvalidRecipient, "logout destination mismatch | 登出目标不匹配")
	}
	expiresAt, err := logoutExpiry(request.NotOnOrAfter, now, skew)
	if err != nil {
		return false, "", err
	}
	if err := verifyLogoutSignature(ctx, raw, request.ID, request.Signature, idp.config.SignatureVerifier, idpLogoutSignatureRequired(idp.config) && !redirect, request.Destination); err != nil {
		return false, "", err
	}
	if idp.store != nil {
		fresh, err := idp.store.SaveAssertion(ctx, "logout:"+request.ID, expiresAt, now)
		if err != nil {
			return false, "", err
		}
		if !fresh {
			return false, "", ErrReplay
		}
	}
	destination := ""
	if idp.config.SPResolver != nil {
		metadata, err := idp.config.SPResolver.Resolve(ctx, request.Issuer.Value)
		if err != nil {
			return false, "", errs.Wrap(err, ErrInvalidIssuer)
		}
		destination = metadata.SLOURL(BindingHTTPPost)
		if destination == "" {
			destination = metadata.SLOURL("")
		}
	}
	if destination == "" {
		return false, "", errs.Detail(ErrInvalidMetadata, "SP has no SLO endpoint | SP 没有 SLO 端点")
	}
	partial, err := terminateStoreSessions(ctx, idp.store, request.NameID.Value, request.Issuer.Value, request.SessionIndex)
	if err != nil {
		return false, "", err
	}
	return partial, destination, nil
}
