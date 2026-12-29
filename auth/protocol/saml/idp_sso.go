package saml

import (
	"context"
	"errors"
	"net/url"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/xml"
)

// SSOAction identifies how a transport delivers an IdP single-sign-on outcome. | SSOAction 标识传输层
// 如何投递 IdP 单点登录结果。
type SSOAction string

// SSO delivery actions. | SSO 投递动作。
const (
	// SSOActionRespond posts the SAML Response to the assertion consumer URL. | SSOActionRespond 把
	// SAML Response 以 POST 表单投递到断言消费 URL。
	SSOActionRespond SSOAction = "respond"
	// SSOActionArtifact redirects the browser to the assertion consumer URL with a SAMLart. |
	// SSOActionArtifact 携带 SAMLart 重定向浏览器到断言消费 URL。
	SSOActionArtifact SSOAction = "artifact"
	// SSOActionLogin requires the transport to send the browser to the login endpoint. |
	// SSOActionLogin 要求传输层把浏览器送到登录端点。
	SSOActionLogin SSOAction = "login"
)

// SSORequest is one encoded AuthnRequest received through an HTTP binding. | SSORequest 是经 HTTP
// 绑定收到的一个已编码 AuthnRequest。
type SSORequest struct {
	// Encoded is the SAMLRequest value exactly as carried by the binding. | Encoded 是绑定携带的
	// SAMLRequest 原始取值。
	Encoded string
	// RelayState is the relay state carried by the binding. | RelayState 是绑定携带的转发状态。
	RelayState string
	// Redirect reports the HTTP-Redirect binding; false means HTTP-POST. | Redirect 表示 HTTP-Redirect
	// 绑定；false 表示 HTTP-POST。
	Redirect bool
	// RawQuery is the exact raw query of a redirect request. | RawQuery 是重定向请求的精确原始查询串。
	RawQuery string
}

// SSOResult is the transport-neutral outcome of an AuthnRequest. | SSOResult 是 AuthnRequest 的
// 传输无关结果。
type SSOResult struct {
	// Action tells the transport how to deliver the result. | Action 告诉传输层如何投递结果。
	Action SSOAction
	// ACSURL is the assertion consumer URL receiving the response. | ACSURL 是接收响应的断言消费 URL。
	ACSURL string
	// Document is the SAML Response XML; it is set for SSOActionRespond and SSOActionArtifact. |
	// Document 是 SAML Response XML；SSOActionRespond 与 SSOActionArtifact 时会设置。
	Document []byte
	// Artifact is the SAMLart to redirect; it is set for SSOActionArtifact. | Artifact 是重定向携带的
	// SAMLart；SSOActionArtifact 时会设置。
	Artifact string
	// RelayState is echoed to the assertion consumer URL. | RelayState 会回传到断言消费 URL。
	RelayState string
}

// ProcessAuthnRequest parses, authenticates and answers an AuthnRequest without writing HTTP. |
// ProcessAuthnRequest 解析、认证并应答 AuthnRequest，不写出 HTTP。
func (idp *IdentityProvider) ProcessAuthnRequest(ctx context.Context, message *SSORequest) (*SSOResult, error) {
	return idp.processAuthnRequest(ctx, message, idp.config.Authenticator)
}

// ProcessAuthnRequestWithAuthenticator answers an AuthnRequest with an explicit authenticator. A
// transport adapter uses it to resolve the principal with access to its own request state. A nil
// authenticator falls back to the configured Authenticator. | ProcessAuthnRequestWithAuthenticator
// 使用显式认证器应答 AuthnRequest。传输适配器用它访问自身请求状态解析主体。空认证器回退到已配置的
// Authenticator。
func (idp *IdentityProvider) ProcessAuthnRequestWithAuthenticator(ctx context.Context, message *SSORequest, authenticator Authenticator) (*SSOResult, error) {
	if authenticator == nil {
		authenticator = idp.config.Authenticator
	}
	return idp.processAuthnRequest(ctx, message, authenticator)
}

// processAuthnRequest parses, authenticates and answers an AuthnRequest. | processAuthnRequest 解析、
// 认证并应答 AuthnRequest。
func (idp *IdentityProvider) processAuthnRequest(ctx context.Context, message *SSORequest, authenticator Authenticator) (*SSOResult, error) {
	request, relayState, err := idp.ParseAuthnRequestMessage(ctx, message)
	if err != nil {
		return nil, err
	}
	if request.ProtocolBinding != "" && request.ProtocolBinding != BindingHTTPPost && request.ProtocolBinding != BindingHTTPArtifact {
		return idp.statusResult(ctx, request, relayState, StatusRequestUnsupported)
	}
	acsURL, err := idp.resolveACS(ctx, request)
	if err != nil {
		return nil, err
	}
	if authenticator == nil {
		return nil, errs.Detail(ErrInvalidConfig, "authenticator is required | 需要认证器")
	}
	principal, err := authenticator.Authenticate(ctx, request)
	if err != nil {
		if errors.Is(err, ErrLoginRequired) {
			if request.IsPassive {
				return idp.statusResult(ctx, request, relayState, StatusNoPassive)
			}
			return &SSOResult{Action: SSOActionLogin, RelayState: relayState}, nil
		}
		return nil, err
	}
	if principal == nil {
		if request.IsPassive {
			return idp.statusResult(ctx, request, relayState, StatusNoPassive)
		}
		return &SSOResult{Action: SSOActionLogin, RelayState: relayState}, nil
	}
	if !satisfiesAuthnContext(request.RequestedAuthnContext, principal) {
		return idp.statusResult(ctx, request, relayState, StatusNoAuthnContext)
	}
	document, err := idp.buildAuthnResponse(ctx, request, principal, acsURL)
	if err != nil {
		return nil, err
	}
	return idp.deliverResponse(ctx, request, relayState, acsURL, document)
}

// buildAuthnResponse builds, signs and records the Response for principal. | buildAuthnResponse 构建、
// 签名并记录 principal 的 Response。
func (idp *IdentityProvider) buildAuthnResponse(ctx context.Context, request *AuthnRequest, principal *auth.Principal, acsURL string) ([]byte, error) {
	now := Now(idp.now)
	sessionIndex := auth.NewID("sess")
	nameIDFormat := idp.config.NameIDFormat
	if request.NameIDPolicy != nil && request.NameIDPolicy.Format != "" {
		if len(idp.config.AllowedNameIDFormats) > 0 && !containsString(idp.config.AllowedNameIDFormats, request.NameIDPolicy.Format) {
			return nil, errs.Detail(ErrInvalidRequest, "NameID format is not allowed | 不允许 NameID 格式")
		}
		nameIDFormat = request.NameIDPolicy.Format
	}
	nameID, err := NameIDForPrincipal(principal, nameIDFormat)
	if err != nil {
		return nil, err
	}
	if nameID == nil || nameID.Value == "" {
		return nil, errs.Detail(ErrInvalidRequest, "NameID value is empty | NameID 取值为空")
	}
	attributes, err := idp.attributes(ctx, principal)
	if err != nil {
		return nil, err
	}
	expiresAt := now.Add(idp.config.ResponseTTL)
	assertion := Assertion{
		ID:           auth.NewID("assertion"),
		IssueInstant: FormatTime(now),
		Version:      Version,
		Issuer:       &Issuer{Value: idp.config.EntityID},
		Subject: &Subject{
			NameID: nameID,
			SubjectConfirmation: []SubjectConfirmation{{
				Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
				SubjectConfirmationData: &SubjectConfirmationData{
					Recipient:    acsURL,
					InResponseTo: request.ID,
					NotOnOrAfter: FormatTime(expiresAt),
				},
			}},
		},
		Conditions: &Conditions{
			NotBefore:    FormatTime(now.Add(-idp.config.ClockSkew)),
			NotOnOrAfter: FormatTime(expiresAt),
			AudienceRestriction: []AudienceRestriction{{
				Audience: []string{request.Issuer.Value},
			}},
		},
		AuthnStatement: []AuthnStatement{{
			AuthnInstant: FormatTime(now),
			SessionIndex: sessionIndex,
			AuthnContext: &AuthnContext{AuthnContextClassRef: authnContext(principal)},
		}},
		AttributeStatement: []AttributeStatement{{Attribute: attributes}},
	}
	response := Response{
		ID:           auth.NewID("response"),
		InResponseTo: request.ID,
		Version:      Version,
		IssueInstant: FormatTime(now),
		Destination:  acsURL,
		Issuer:       &Issuer{Value: idp.config.EntityID},
		Status:       &Status{StatusCode: &StatusCode{Value: StatusSuccess}},
		Assertion:    []Assertion{assertion},
	}
	document, err := xml.Marshal(&response)
	if err != nil {
		return nil, errs.Wrap(err, ErrInvalidResponse)
	}
	document, err = idp.sign(document, &response, &assertion)
	if err != nil {
		return nil, err
	}
	if err := idp.store.SaveSession(ctx, &Session{
		ID:          sessionIndex,
		NameID:      nameID.Value,
		SPEntityID:  request.Issuer.Value,
		IDPEntityID: idp.config.EntityID,
		CreatedAt:   now,
		ExpiresAt:   now.Add(idp.config.SessionTTL),
		Attributes:  attributesToMap(attributes),
	}); err != nil {
		return nil, err
	}
	return document, nil
}

// statusResult builds a failure Response and delivers it through the requested binding. |
// statusResult 构建失败 Response 并按请求的绑定投递。
func (idp *IdentityProvider) statusResult(ctx context.Context, request *AuthnRequest, relayState, code string) (*SSOResult, error) {
	acsURL, err := idp.resolveACS(ctx, request)
	if err != nil {
		return nil, err
	}
	now := Now(idp.now)
	response := Response{
		ID:           auth.NewID("response"),
		InResponseTo: request.ID,
		Version:      Version,
		IssueInstant: FormatTime(now),
		Destination:  acsURL,
		Issuer:       &Issuer{Value: idp.config.EntityID},
		Status:       statusFor(code),
	}
	document, err := xml.Marshal(&response)
	if err != nil {
		return nil, errs.Wrap(err, ErrInvalidResponse)
	}
	if idp.config.Signer != nil && idp.config.SignResponse {
		document, err = idp.config.Signer.SignElement(document, response.ID)
		if err != nil {
			return nil, errs.Wrap(err, ErrInvalidSignature)
		}
	}
	return idp.deliverResponse(ctx, request, relayState, acsURL, document)
}

// deliverResponse selects the transport action for a built Response. | deliverResponse 为已构建的
// Response 选择传输动作。
func (idp *IdentityProvider) deliverResponse(ctx context.Context, request *AuthnRequest, relayState, acsURL string, document []byte) (*SSOResult, error) {
	if request.ProtocolBinding != BindingHTTPArtifact {
		return &SSOResult{Action: SSOActionRespond, ACSURL: acsURL, Document: document, RelayState: relayState}, nil
	}
	if idp.config.ArtifactResolutionURL == "" {
		return nil, errs.Detail(ErrInvalidConfig, "artifact resolution URL is missing | 缺少工件解析 URL")
	}
	store, err := artifactStoreOf(idp.store)
	if err != nil {
		return nil, err
	}
	now := Now(idp.now)
	artifact, err := NewArtifact(0, idp.artifactSourceID)
	if err != nil {
		return nil, err
	}
	record := &ArtifactRecord{
		Artifact:    *artifact,
		Message:     append([]byte(nil), document...),
		SPEntityID:  request.Issuer.Value,
		IDPEntityID: idp.config.EntityID,
		IssuedAt:    now,
		ExpiresAt:   now.Add(idp.config.ArtifactTTL),
	}
	if err := store.SaveArtifact(ctx, record, now); err != nil {
		return nil, err
	}
	return &SSOResult{Action: SSOActionArtifact, ACSURL: acsURL, Document: document, Artifact: artifact.String(), RelayState: relayState}, nil
}

// ArtifactRedirectURL builds the ACS redirect that carries an artifact and RelayState. |
// ArtifactRedirectURL 构建携带工件与 RelayState 的 ACS 重定向 URL。
func ArtifactRedirectURL(acsURL, artifact, relayState string) (string, error) {
	location, err := url.Parse(acsURL)
	if err != nil {
		return "", errs.WrapDetail(err, ErrInvalidRecipient, "ACS URL is invalid | ACS URL 非法")
	}
	query := location.Query()
	query.Set(ArtifactParameter, artifact)
	if relayState != "" {
		query.Set("RelayState", relayState)
	}
	location.RawQuery = query.Encode()
	return location.String(), nil
}

// resolveACS returns the registered assertion consumer URL for a request. A configured resolver is
// authoritative: the request-supplied URL is only used when no resolver is configured. |
// resolveACS 返回请求已注册的断言消费 URL。配置解析器时以其为准；仅未配置解析器时才使用请求自带的
// URL。
func (idp *IdentityProvider) resolveACS(ctx context.Context, request *AuthnRequest) (string, error) {
	if request == nil {
		return "", errs.Detail(ErrInvalidRequest, "request is nil | 请求为空")
	}
	acsURL := ""
	if idp.config.SPResolver != nil {
		metadata, err := idp.config.SPResolver.Resolve(ctx, request.Issuer.Value)
		if err != nil {
			return "", errs.Wrap(err, ErrInvalidIssuer)
		}
		acsURL = metadata.ACSURL(request.ProtocolBinding)
	} else if idp.config.AllowUnregisteredACS {
		acsURL = request.AssertionConsumerServiceURL
	} else {
		return "", errs.Detail(ErrInvalidRequest, "SPResolver is required to validate the ACS URL | 需要 SPResolver 校验 ACS URL")
	}
	if acsURL == "" {
		return "", errs.Detail(ErrInvalidRequest, "ACS URL is missing | 缺少 ACS URL")
	}
	if err := validateACSURL(acsURL); err != nil {
		return "", err
	}
	return acsURL, nil
}

// validateACSURL rejects malformed and credential-bearing ACS URLs. | validateACSURL 拒绝非法与
// 携带凭据的 ACS URL。
func validateACSURL(value string) error {
	parsed, err := url.Parse(value)
	if err != nil {
		return errs.WrapDetail(err, ErrInvalidRecipient, "ACS URL is invalid | ACS URL 非法")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return errs.Detail(ErrInvalidRecipient, "ACS URL scheme %[1]q | ACS URL 协议 %[1]q", parsed.Scheme)
	}
	if parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return errs.Detail(ErrInvalidRecipient, "ACS URL is not acceptable | ACS URL 不可接受")
	}
	return nil
}

// satisfiesAuthnContext reports whether the principal satisfies the requested context. | satisfiesAuthnContext
// 报告主体是否满足请求的认证上下文。
func satisfiesAuthnContext(requested *RequestedAuthnContext, principal *auth.Principal) bool {
	if requested == nil || len(requested.AuthnContextClassRef) == 0 {
		return true
	}
	if len(requested.AuthnContextDeclRef) > 0 {
		return false
	}
	actual := authnContext(principal)
	if principal != nil && principal.ACR != "" {
		actual = principal.ACR
	}
	return containsString(requested.AuthnContextClassRef, actual)
}

// ParseAuthnRequestMessage extracts and validates an AuthnRequest from an encoded binding message. |
// ParseAuthnRequestMessage 从已编码的绑定消息提取并校验 AuthnRequest。
func (idp *IdentityProvider) ParseAuthnRequestMessage(ctx context.Context, message *SSORequest) (*AuthnRequest, string, error) {
	if message == nil || message.Encoded == "" {
		return nil, "", errs.Detail(ErrInvalidRequest, "SAMLRequest is missing | 缺少 SAMLRequest")
	}
	var raw []byte
	var err error
	if message.Redirect {
		raw, err = DecodeRedirect(message.Encoded)
	} else {
		raw, err = DecodePost(message.Encoded)
	}
	if err != nil {
		return nil, "", err
	}
	request, err := ParseAuthnRequest(raw)
	if err != nil {
		return nil, "", err
	}
	if request.Signature != nil {
		if idp.config.SignatureVerifier == nil {
			return nil, "", errs.Detail(ErrInvalidSignature, "no signature verifier configured | 未配置签名校验器")
		}
		if err := idp.config.SignatureVerifier.VerifySignature(ctx, raw, request.ID); err != nil {
			return nil, "", errs.Wrap(err, ErrInvalidSignature)
		}
	}
	if message.Redirect {
		params, err := url.ParseQuery(message.RawQuery)
		if err != nil {
			return nil, "", errs.WrapDetail(err, ErrInvalidBinding, "redirect query is invalid | 重定向查询非法")
		}
		signed := params.Get("Signature") != "" || params.Get("SigAlg") != ""
		if signed || idp.config.WantAuthnRequestsSigned {
			if idp.config.RedirectVerifier == nil {
				return nil, "", errs.Detail(ErrInvalidSignature, "redirect verifier is not configured | 未配置重定向签名校验器")
			}
			if err := idp.config.RedirectVerifier(ctx, message.RawQuery, params, request.Issuer.Value, message.RelayState); err != nil {
				return nil, "", errs.Wrap(err, ErrInvalidSignature)
			}
		}
	} else if idp.config.WantAuthnRequestsSigned && request.Signature == nil {
		return nil, "", errs.Detail(ErrInvalidSignature, "AuthnRequest is not signed | AuthnRequest 未签名")
	}
	if err := ValidateAuthnRequest(ctx, request, AuthnRequestValidationOptions{
		IDPEntityID: idp.config.EntityID,
		SSOURL:      idp.config.SSOURL,
		SPResolver:  idp.config.SPResolver,
		ClockSkew:   idp.config.ClockSkew,
		MaxIssueAge: idp.config.MaxIssueAge,
		Now:         idp.now,
	}); err != nil {
		return nil, "", err
	}
	return request, message.RelayState, nil
}

// statusFor builds a Status with the correct top-level and second-level codes. | statusFor 构建
// 具有正确顶层与第二层状态码的 Status。
func statusFor(code string) *Status {
	if code == StatusSuccess {
		return &Status{StatusCode: &StatusCode{Value: StatusSuccess}}
	}
	top := StatusResponder
	switch code {
	case StatusRequestUnsupported, StatusInvalidNameIDPolicy:
		top = StatusRequester
	}
	return &Status{StatusCode: &StatusCode{Value: top, StatusCode: &StatusCode{Value: code}}}
}

// sign applies assertion and response signatures. | sign 应用断言与响应签名。
func (idp *IdentityProvider) sign(document []byte, response *Response, assertion *Assertion) ([]byte, error) {
	if idp.config.Signer == nil {
		return document, nil
	}
	var err error
	if idp.config.SignAssertion {
		document, err = idp.config.Signer.SignElement(document, assertion.ID)
		if err != nil {
			return nil, errs.Wrap(err, ErrInvalidSignature)
		}
	}
	if idp.config.SignResponse {
		document, err = idp.config.Signer.SignElement(document, response.ID)
		if err != nil {
			return nil, errs.Wrap(err, ErrInvalidSignature)
		}
	}
	return document, nil
}

// attributes maps the principal through the configured mapper. | attributes 通过配置的映射器映射主体。
func (idp *IdentityProvider) attributes(ctx context.Context, principal *auth.Principal) ([]Attribute, error) {
	mapper := idp.config.AttributeMapper
	if mapper == nil {
		mapper = DefaultAttributeMapper{}
	}
	return mapper.MapAttributes(ctx, principal)
}

// attributesToMap converts attributes to a multi-value map. | attributesToMap 把属性转换为多值映射。
func attributesToMap(attributes []Attribute) map[string][]string {
	out := make(map[string][]string, len(attributes))
	for _, attribute := range attributes {
		out[attribute.Name] = append(out[attribute.Name], AttributeValues(attribute)...)
	}
	return out
}

// authnContext returns the authentication context class for a principal. | authnContext 返回主体的认证上下文类。
func authnContext(principal *auth.Principal) string {
	if principal != nil && principal.ACR != "" {
		return principal.ACR
	}
	return AuthnContextPasswordProtectedTransport
}
