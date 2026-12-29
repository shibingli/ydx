package saml

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/xml"
)

// ArtifactResolveResult is the SOAP response produced for an ArtifactResolve. | ArtifactResolveResult
// 是 ArtifactResolve 产生的 SOAP 响应。
type ArtifactResolveResult struct {
	// Version is the SOAP envelope version of the response. | Version 是响应的 SOAP 信封版本。
	Version SOAPVersion
	// Payload is the ArtifactResponse protocol element. | Payload 是 ArtifactResponse 协议元素。
	Payload []byte
}

// ArtifactResolveError is a SOAP fault outcome for a failed ArtifactResolve. A transport renders it
// as a fault with the given version and a server or client status. | ArtifactResolveError 是失败
// ArtifactResolve 的 SOAP 异常结果。传输层按给定版本与服务器/客户端状态渲染为异常。
type ArtifactResolveError struct {
	// Version is the SOAP envelope version for the fault; empty means the transport default. |
	// Version 是异常的 SOAP 信封版本；空值表示传输层默认版本。
	Version SOAPVersion
	// Code is the SOAP 1.1 fault code. | Code 是 SOAP 1.1 异常码。
	Code string
	// Reason is the fault reason. | Reason 是异常原因。
	Reason string
	// Server reports a server-side failure instead of a client error. | Server 表示服务器端失败而非
	// 客户端错误。
	Server bool
	// Err is the underlying failure. | Err 是底层失败。
	Err error
}

// Error returns the fault description. | Error 返回异常描述。
func (e *ArtifactResolveError) Error() string {
	if e == nil {
		return ErrSOAPFault.Error()
	}
	if e.Err != nil {
		return e.Reason + ": " + e.Err.Error()
	}
	return e.Reason
}

// Unwrap returns the underlying failure. | Unwrap 返回底层失败。
func (e *ArtifactResolveError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// clientFault returns a client-side ArtifactResolveError. | clientFault 返回客户端
// ArtifactResolveError。
func clientFault(version SOAPVersion, reason string, err error) *ArtifactResolveError {
	return &ArtifactResolveError{Version: version, Code: "soap:Client", Reason: reason, Err: err}
}

// serverFault returns a server-side ArtifactResolveError. | serverFault 返回服务器端
// ArtifactResolveError。
func serverFault(version SOAPVersion, reason string) *ArtifactResolveError {
	return &ArtifactResolveError{Version: version, Code: "soap:Server", Reason: reason, Server: true}
}

// ProcessArtifactResolve handles one SOAP ArtifactResolve envelope. It accepts a SOAP 1.1 or SOAP
// 1.2 ArtifactResolve, verifies its XML signature unless AllowUnsignedArtifactResolve opts out,
// resolves an artifact issued by this IdP exactly once and returns an ArtifactResponse in the request
// envelope version carrying the original protocol Response. | ProcessArtifactResolve 处理一个 SOAP
// ArtifactResolve 信封。它接受 SOAP 1.1 或 SOAP 1.2 ArtifactResolve，在校验其 XML 签名后（除非
// AllowUnsignedArtifactResolve 选择退出），对本 IdP 签发的工件只解析一次，并以请求的信封版本返回
// 携带原始协议 Response 的 ArtifactResponse。
func (idp *IdentityProvider) ProcessArtifactResolve(ctx context.Context, body []byte) (*ArtifactResolveResult, error) {
	envelope, err := parseSOAPEnvelope(body)
	if err != nil {
		return nil, clientFault("", "invalid SOAP request", err)
	}
	version := envelope.version
	payload, err := envelope.payload()
	if err != nil {
		var fault *SOAPFault
		if errors.As(err, &fault) {
			return nil, clientFault(version, fault.Error(), err)
		}
		return nil, clientFault(version, "invalid SOAP request", err)
	}
	if payload.Name.Local != "ArtifactResolve" || payload.Name.Space != NamespaceProtocol {
		return nil, clientFault(version, "unexpected SOAP payload", nil)
	}
	request, err := parseArtifactResolveNode(payload)
	if err != nil {
		return nil, clientFault(version, "invalid ArtifactResolve", err)
	}
	now := Now(idp.now)
	if err := idp.validateArtifactResolve(ctx, body, payload, request, now); err != nil {
		return nil, clientFault(version, "invalid SOAP request", err)
	}
	store, err := artifactStoreOf(idp.store)
	if err != nil {
		return nil, serverFault(version, "artifact store unavailable")
	}
	artifact, err := DecodeArtifact(request.Artifact)
	if err != nil {
		return idp.artifactStatusResult(version, request, now, ErrArtifactInvalid)
	}
	if artifact.EndpointIndex != 0 || !artifact.SameSource(Artifact{SourceID: idp.artifactSourceID}) {
		return idp.artifactStatusResult(version, request, now, ErrArtifactInvalid)
	}
	record, err := store.TakeArtifact(ctx, *artifact, now)
	if err != nil {
		switch {
		case errors.Is(err, ErrArtifactInvalid), errors.Is(err, ErrResponseExpired), errors.Is(err, ErrReplay):
			return idp.artifactStatusResult(version, request, now, err)
		default:
			return nil, serverFault(version, "artifact resolution failed")
		}
	}
	if record.Artifact.EndpointIndex != artifact.EndpointIndex || record.Artifact.Type != artifact.Type ||
		!record.Artifact.sameMessage(*artifact) {
		return idp.artifactStatusResult(version, request, now, ErrArtifactInvalid)
	}
	if record.SPEntityID != "" && record.SPEntityID != request.Issuer.Value {
		return idp.artifactStatusResult(version, request, now, ErrArtifactInvalid)
	}
	if record.IDPEntityID != "" && record.IDPEntityID != idp.config.EntityID {
		return idp.artifactStatusResult(version, request, now, ErrArtifactInvalid)
	}
	document := idp.buildArtifactResponse(request.ID, time.Time{}, statusFor(StatusSuccess), record.Message)
	document, err = idp.signArtifactResponse(document)
	if err != nil {
		return nil, serverFault(version, "artifact response signing failed")
	}
	return &ArtifactResolveResult{Version: version, Payload: document}, nil
}

// validateArtifactResolve validates the protocol attributes and signature of an ArtifactResolve.
// By default the request must carry an XML signature verifiable by SignatureVerifier; only
// IdentityProviderConfig.AllowUnsignedArtifactResolve accepts an unsigned message. |
// validateArtifactResolve 校验 ArtifactResolve 的协议属性与签名。默认请求必须携带由
// SignatureVerifier 可校验的 XML 签名；仅 IdentityProviderConfig.AllowUnsignedArtifactResolve 接受
// 未签名消息。
func (idp *IdentityProvider) validateArtifactResolve(ctx context.Context, body []byte, payload *xml.Node, request *ArtifactResolve, now time.Time) error {
	if request.ID == "" {
		return errs.Detail(ErrInvalidRequest, "ArtifactResolve ID is missing | 缺少 ArtifactResolve ID")
	}
	if request.Version != Version {
		return errs.Detail(ErrInvalidRequest, "unsupported ArtifactResolve version %[1]q | 不支持的 ArtifactResolve 版本 %[1]q", request.Version)
	}
	if err := validateProtocolInstant("ArtifactResolve", request.IssueInstant, now, idp.config.ClockSkew, idp.config.MaxIssueAge, ErrInvalidRequest); err != nil {
		return err
	}
	if request.Destination != "" && idp.config.ArtifactResolutionURL != "" && request.Destination != idp.config.ArtifactResolutionURL {
		return errs.Detail(ErrInvalidRecipient, "ArtifactResolve destination %[1]q | ArtifactResolve 目标 %[1]q", request.Destination)
	}
	if request.Issuer == nil || request.Issuer.Value == "" {
		return errs.Detail(ErrInvalidIssuer, "ArtifactResolve issuer is missing | 缺少 ArtifactResolve 签发方")
	}
	if request.Artifact == "" {
		return errs.Detail(ErrArtifactInvalid, "ArtifactResolve artifact is missing | 缺少 ArtifactResolve 工件")
	}
	if request.Signature != nil {
		if idp.config.SignatureVerifier == nil {
			return errs.Detail(ErrInvalidSignature, "no signature verifier configured | 未配置签名校验器")
		}
		if err := verifyEmbeddedSignature(ctx, idp.config.SignatureVerifier, body, payload, request.ID); err != nil {
			return err
		}
	} else if !idp.config.AllowUnsignedArtifactResolve || idp.config.WantArtifactResolveSigned {
		// The zero value fails closed: an ArtifactResolve must prove its origin with an XML
		// signature unless the deployment explicitly opts in to unsigned compatibility mode. |
		// 零值失败关闭：除非部署显式选择未签名兼容模式，ArtifactResolve 必须以 XML 签名证明来源。
		return errs.Detail(ErrInvalidSignature, "ArtifactResolve is not signed | ArtifactResolve 未签名")
	}
	return nil
}

// parseArtifactResolveNode reads an ArtifactResolve from its DOM node. | parseArtifactResolveNode
// 从其 DOM 节点读取 ArtifactResolve。
func parseArtifactResolveNode(node *xml.Node) (*ArtifactResolve, error) {
	request := &ArtifactResolve{
		ID:           nodeAttr(node, "ID"),
		Version:      nodeAttr(node, "Version"),
		IssueInstant: nodeAttr(node, "IssueInstant"),
		Destination:  nodeAttr(node, "Destination"),
		Consent:      nodeAttr(node, "Consent"),
	}
	if issuer := node.FirstChild("Issuer"); issuer != nil && issuer.Name.Space == NamespaceAssertion {
		request.Issuer = &Issuer{
			Format:          nodeAttr(issuer, "Format"),
			NameQualifier:   nodeAttr(issuer, "NameQualifier"),
			SPNameQualifier: nodeAttr(issuer, "SPNameQualifier"),
			Value:           strings.TrimSpace(issuer.Text()),
		}
	}
	if artifact := node.FirstChild("Artifact"); artifact != nil && artifact.Name.Space == NamespaceProtocol {
		request.Artifact = strings.TrimSpace(artifact.Text())
	}
	if signature := node.FirstChild("Signature"); signature != nil && signature.Name.Space == NamespaceXMLDSig {
		request.Signature = &SignatureMarker{}
	}
	return request, nil
}

// buildArtifactResponse builds an ArtifactResponse with an optional embedded protocol payload.
// The payload bytes are embedded verbatim so signatures over them remain valid. | buildArtifactResponse
// 构建可嵌入协议载荷的 ArtifactResponse。载荷字节原样嵌入，以保证其上的签名继续有效。
func (idp *IdentityProvider) buildArtifactResponse(inResponseTo string, issueInstant time.Time, status *Status, embedded []byte) []byte {
	now := issueInstant
	if now.IsZero() {
		now = Now(idp.now)
	}
	id := auth.NewID("artifact-response")
	var b []byte
	b = append(b, (`<samlp:ArtifactResponse xmlns:samlp="` + NamespaceProtocol + `" xmlns:saml="` + NamespaceAssertion +
		`" ID="` + htmlEscape(id) + `" Version="` + Version + `" IssueInstant="` + FormatTime(now) + `"`)...)
	if inResponseTo != "" {
		b = append(b, ` InResponseTo="`+htmlEscape(inResponseTo)+`"`...)
	}
	b = append(b, `><saml:Issuer>`+htmlEscape(idp.config.EntityID)+`</saml:Issuer>`...)
	b = appendStatusXML(b, status)
	b = append(b, embedded...)
	b = append(b, `</samlp:ArtifactResponse>`...)
	return b
}

// signArtifactResponse applies the configured ArtifactResponse signature. | signArtifactResponse
// 应用配置的 ArtifactResponse 签名。
func (idp *IdentityProvider) signArtifactResponse(document []byte) ([]byte, error) {
	if !idp.config.SignArtifactResponse || idp.config.Signer == nil {
		return document, nil
	}
	envelope, err := xml.Parse(document)
	if err != nil {
		return nil, errs.Wrap(err, ErrInvalidResponse)
	}
	root := envelope.Root
	if root == nil {
		return nil, errs.Detail(ErrInvalidResponse, "ArtifactResponse is empty | ArtifactResponse 为空")
	}
	id := nodeAttr(root, "ID")
	if id == "" {
		return nil, errs.Detail(ErrInvalidResponse, "ArtifactResponse ID is missing | 缺少 ArtifactResponse ID")
	}
	signed, err := idp.config.Signer.SignElement(document, id)
	if err != nil {
		return nil, errs.Wrap(err, ErrInvalidSignature)
	}
	return signed, nil
}

// artifactStatusResult builds an ArtifactResponse in version that carries a requester error status. |
// artifactStatusResult 构建 version 版本、携带请求方错误状态的 ArtifactResponse。
func (idp *IdentityProvider) artifactStatusResult(version SOAPVersion, request *ArtifactResolve, now time.Time, cause error) (*ArtifactResolveResult, error) {
	status := &Status{
		StatusCode:    &StatusCode{Value: StatusRequester},
		StatusMessage: &StatusMessage{Value: artifactStatusMessage(cause)},
	}
	document := idp.buildArtifactResponse(request.ID, now, status, nil)
	document, err := idp.signArtifactResponse(document)
	if err != nil {
		return nil, serverFault(version, "artifact response signing failed")
	}
	return &ArtifactResolveResult{Version: version, Payload: document}, nil
}

// artifactStatusMessage maps an artifact error to a non-sensitive status message. | artifactStatusMessage
// 把工件错误映射为不泄露细节的状态消息。
func artifactStatusMessage(err error) string {
	switch {
	case errors.Is(err, ErrResponseExpired):
		return "artifact expired"
	case errors.Is(err, ErrReplay):
		return "artifact already resolved"
	default:
		return "invalid artifact"
	}
}

// appendStatusXML appends a Status element. | appendStatusXML 追加 Status 元素。
func appendStatusXML(dst []byte, status *Status) []byte {
	if status == nil || status.StatusCode == nil {
		return dst
	}
	dst = append(dst, `<samlp:Status>`...)
	dst = appendStatusCodeXML(dst, status.StatusCode)
	if status.StatusMessage != nil {
		dst = append(dst, `<samlp:StatusMessage>`+htmlEscape(status.StatusMessage.Value)+`</samlp:StatusMessage>`...)
	}
	return append(dst, `</samlp:Status>`...)
}

// appendStatusCodeXML appends a nested StatusCode element. | appendStatusCodeXML 追加嵌套 StatusCode
// 元素。
func appendStatusCodeXML(dst []byte, code *StatusCode) []byte {
	if code == nil {
		return dst
	}
	dst = append(dst, (`<samlp:StatusCode Value="` + htmlEscape(code.Value) + `"`)...)
	if code.StatusCode == nil {
		return append(dst, `/>`...)
	}
	dst = append(dst, `>`...)
	dst = appendStatusCodeXML(dst, code.StatusCode)
	return append(dst, `</samlp:StatusCode>`...)
}

// nodeAttr returns an unqualified attribute value. | nodeAttr 返回无前缀属性值。
func nodeAttr(node *xml.Node, local string) string {
	if node == nil {
		return ""
	}
	value, _ := node.Attr(local)
	return strings.TrimSpace(value)
}

// verifyEmbeddedSignature verifies elementID against the embedded element bytes first and the whole
// SOAP message second, tolerating namespace declarations inherited from the envelope. | verifyEmbeddedSignature
// 先基于嵌入元素字节、再基于完整 SOAP 消息校验 elementID，以容忍从信封继承的命名空间声明。
func verifyEmbeddedSignature(ctx context.Context, verifier SignatureVerifier, message []byte, payload *xml.Node, elementID string) error {
	candidates := make([][]byte, 0, 2)
	if outer := payload.OuterXML(); len(outer) > 0 {
		candidates = append(candidates, outer)
	}
	candidates = append(candidates, message)
	var lastErr error
	for _, candidate := range candidates {
		if err := verifier.VerifySignature(ctx, candidate, elementID); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	return errs.Wrap(lastErr, ErrInvalidSignature)
}
