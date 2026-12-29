package cas

import (
	"context"
	"errors"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/base64"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/xml"
)

// SAML 1.1 protocol constants. | SAML 1.1 协议常量。
const (
	// samlProtocolNamespace is the SAML 1.1 protocol namespace. | samlProtocolNamespace 是 SAML 1.1 协议命名空间。
	samlProtocolNamespace = "urn:oasis:names:tc:SAML:1.0:protocol"
	// samlAssertionNamespace is the SAML 1.1 assertion namespace. | samlAssertionNamespace 是 SAML 1.1 断言命名空间。
	samlAssertionNamespace = "urn:oasis:names:tc:SAML:1.0:assertion"
	// samlSOAPNamespace is the SOAP 1.1 envelope namespace. | samlSOAPNamespace 是 SOAP 1.1 信封命名空间。
	samlSOAPNamespace = "http://schemas.xmlsoap.org/soap/envelope/"
	// samlAuthenticationMethod is the password authentication method URI. | samlAuthenticationMethod 是口令认证方法 URI。
	samlAuthenticationMethod = "urn:oasis:names:tc:SAML:1.0:am:password"
	// samlClockSkew widens the assertion validity window. | samlClockSkew 扩展断言有效期窗口。
	samlClockSkew = time.Minute
	// samlValidity is the default assertion lifetime. | samlValidity 是默认断言寿命。
	samlValidity = 5 * time.Minute
)

// SAMLValidation carries the validated ticket and principal to a SAMLResponseBuilder. |
// SAMLValidation 把已校验的票据与主体传给 SAMLResponseBuilder。
type SAMLValidation struct {
	// IssueInstant is the assertion issue time. | IssueInstant 是断言签发时间。
	IssueInstant time.Time
	// Ticket is the consumed service or proxy ticket. | Ticket 是已消费的服务票据或代理票据。
	Ticket *Ticket
	// Principal is the authenticated principal. | Principal 是已认证主体。
	Principal *auth.Principal
	// Attributes are the released user attributes. | Attributes 是发布的用户属性。
	Attributes map[string][]string
	// Service is the TARGET service URL. | Service 是 TARGET 服务 URL。
	Service string
	// User is the protocol user identifier. | User 是协议用户标识。
	User string
	// Issuer is the configured CAS issuer. | Issuer 是配置的 CAS 签发方。
	Issuer string
}

// SAMLResponseBuilder builds a complete SOAP-wrapped SAML 1.1 response. It is the place to add an
// XML signature; the default implementation returns an unsigned assertion. | SAMLResponseBuilder
// 构建完整的、以 SOAP 包装的 SAML 1.1 响应。它是添加 XML 签名的地方；默认实现返回未签名断言。
type SAMLResponseBuilder func(ctx context.Context, validation *SAMLValidation) ([]byte, error)

// SAMLValidate implements the SAML 1.1 artifact profile. samlRequest is the base64 SAMLRequest
// whose AssertionArtifact is an ST or PT, and target is the TARGET service URL. On success it
// returns the SOAP response body; otherwise it returns the SOAP fault message for the adapter to
// render. | SAMLValidate 实现 SAML 1.1 制品配置。samlRequest 是其 AssertionArtifact 为 ST 或 PT 的
// base64 SAMLRequest，target 是 TARGET 服务 URL。成功时返回 SOAP 响应正文；否则返回供适配器渲染的
// SOAP 错误消息。
func (s *Server) SAMLValidate(ctx context.Context, target, samlRequest string) ([]byte, string) {
	if ctx == nil {
		ctx = context.Background()
	}
	target = strings.TrimSpace(target)
	samlRequest = strings.TrimSpace(samlRequest)
	if samlRequest == "" {
		return nil, "The SAMLRequest parameter is required | 缺少 SAMLRequest 参数"
	}
	decoded, err := base64.StdEncoding.DecodeString(samlRequest)
	if err != nil {
		return nil, "The SAMLRequest is not valid base64 | SAMLRequest 不是合法的 base64"
	}
	artifact, err := extractAssertionArtifact(decoded)
	if err != nil {
		return nil, "The SAMLRequest has no assertion artifact | SAMLRequest 缺少断言制品"
	}
	if target == "" {
		return nil, "The TARGET parameter is required | 缺少 TARGET 参数"
	}
	if !s.allowsService(ctx, target) {
		return nil, "The target service is not registered | 目标服务未注册"
	}
	ticket, err := s.store.Get(ctx, artifact)
	if err != nil || (ticket.Type != TicketST && ticket.Type != TicketPT) || !ticket.ActiveWithSkew(s.expiryNow(), 0) {
		return nil, "The assertion artifact is not valid | 断言制品无效"
	}
	if !s.servicesMatch(ticket.Service, target) {
		return nil, "The target service does not match the ticket | 目标服务与票据不匹配"
	}
	consumed, err := s.store.Consume(ctx, ticket.ID, ticket.Type, s.expiryNow())
	if err != nil {
		return nil, "The assertion artifact is not valid | 断言制品无效"
	}
	principal, err := s.principalFor(ctx, consumed)
	if err != nil {
		s.logWarn("cas: principal refresh failed | cas：主体刷新失败", err)
		return nil, "The authentication principal is unavailable | 认证主体不可用"
	}
	validation := &SAMLValidation{
		Service:      target,
		Ticket:       consumed,
		Principal:    principal,
		User:         userIdentifier(principal),
		Attributes:   attributeValues(principal.Attributes),
		Issuer:       s.config.Issuer,
		IssueInstant: s.nowTime(),
	}
	if s.config.SAMLResponseBuilder != nil {
		body, err := s.config.SAMLResponseBuilder(ctx, validation)
		if err != nil {
			s.logWarn("cas: SAML response builder failed | cas：SAML 响应构建失败", err)
			return nil, "The SAML response could not be built | SAML 响应无法构建"
		}
		return body, ""
	}
	return defaultSAMLResponse(validation), ""
}

// extractAssertionArtifact returns the AssertionArtifact text of a decoded SAML request. Name space
// prefixes are ignored and only the local name is matched. | extractAssertionArtifact 返回解码后
// SAML 请求中的 AssertionArtifact 文本。忽略命名空间前缀，只匹配本地名。
func extractAssertionArtifact(data []byte) (string, error) {
	decoder := xml.NewDecoderBytes(data)
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", errs.WrapDetail(err, ErrInvalidRequest, "cannot decode SAMLRequest | 无法解码 SAMLRequest")
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "AssertionArtifact" {
			continue
		}
		var value string
		if err := decoder.DecodeElement(&value, &start); err != nil {
			return "", errs.WrapDetail(err, ErrInvalidRequest, "cannot decode AssertionArtifact | 无法解码 AssertionArtifact")
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return "", errs.Detail(ErrInvalidRequest, "AssertionArtifact is empty | AssertionArtifact 为空")
		}
		return value, nil
	}
	return "", errs.Detail(ErrInvalidRequest, "AssertionArtifact is missing | 缺少 AssertionArtifact")
}

// defaultSAMLResponse renders an unsigned SAML 1.1 response with an authentication statement and an
// attribute statement. | defaultSAMLResponse 渲染包含认证语句与属性语句的未签名 SAML 1.1 响应。
func defaultSAMLResponse(validation *SAMLValidation) []byte {
	now := validation.IssueInstant
	if now.IsZero() {
		now = time.Now().UTC()
	}
	notBefore := now.Add(-samlClockSkew)
	notOnOrAfter := now.Add(samlValidity)
	responseID, _ := auth.RandomToken(16)
	assertionID, _ := auth.RandomToken(16)
	authenticationInstant := validation.Ticket.IssuedAt
	if validation.Principal != nil && !validation.Principal.AuthTime.IsZero() {
		authenticationInstant = validation.Principal.AuthTime
	}
	if authenticationInstant.IsZero() {
		authenticationInstant = now
	}
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
	b.WriteString("<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"")
	b.WriteString(samlSOAPNamespace)
	b.WriteString("\">")
	b.WriteString("<SOAP-ENV:Header/><SOAP-ENV:Body>")
	b.WriteString("<saml1p:Response xmlns:saml1p=\"")
	b.WriteString(samlProtocolNamespace)
	b.WriteString("\" MajorVersion=\"1\" MinorVersion=\"1\" IssueInstant=\"")
	b.WriteString(now.UTC().Format(time.RFC3339))
	b.WriteString("\" ResponseID=\"_")
	writeEscaped(&b, responseID)
	b.WriteString("\"><saml1p:Status><saml1p:StatusCode Value=\"saml1p:Success\"/></saml1p:Status>")
	b.WriteString("<saml1:Assertion xmlns:saml1=\"")
	b.WriteString(samlAssertionNamespace)
	b.WriteString("\" MajorVersion=\"1\" MinorVersion=\"1\" AssertionID=\"_")
	writeEscaped(&b, assertionID)
	b.WriteString("\" IssueInstant=\"")
	b.WriteString(now.UTC().Format(time.RFC3339))
	b.WriteString("\" Issuer=\"")
	writeEscaped(&b, validation.Issuer)
	b.WriteString("\">")
	b.WriteString("<saml1:Conditions NotBefore=\"")
	b.WriteString(notBefore.UTC().Format(time.RFC3339))
	b.WriteString("\" NotOnOrAfter=\"")
	b.WriteString(notOnOrAfter.UTC().Format(time.RFC3339))
	b.WriteString("\"><saml1:AudienceRestrictionCondition><saml1:Audience>")
	writeEscaped(&b, validation.Service)
	b.WriteString("</saml1:Audience></saml1:AudienceRestrictionCondition></saml1:Conditions>")
	b.WriteString("<saml1:AuthenticationStatement AuthenticationInstant=\"")
	b.WriteString(authenticationInstant.UTC().Format(time.RFC3339))
	b.WriteString("\" AuthenticationMethod=\"")
	b.WriteString(samlAuthenticationMethod)
	b.WriteString("\"><saml1:Subject><saml1:NameIdentifier>")
	writeEscaped(&b, validation.User)
	b.WriteString("</saml1:NameIdentifier></saml1:Subject></saml1:AuthenticationStatement>")
	writeSAMLAttributeStatement(&b, validation)
	b.WriteString("</saml1:Assertion></saml1p:Response></SOAP-ENV:Body></SOAP-ENV:Envelope>")
	return []byte(b.String())
}

// writeSAMLAttributeStatement writes the attribute statement of the default assertion. Attributes
// without a legal XML name are omitted because SAML 1.1 cannot represent them. | writeSAMLAttributeStatement
// 写出默认断言的属性语句。名称不是合法 XML 的属性会被省略，因为 SAML 1.1 无法表示它们。
func writeSAMLAttributeStatement(b *strings.Builder, validation *SAMLValidation) {
	if len(validation.Attributes) == 0 {
		return
	}
	keys := make([]string, 0, len(validation.Attributes))
	for key := range validation.Attributes {
		if validXMLName(key) {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return
	}
	sort.Strings(keys)
	b.WriteString("<saml1:AttributeStatement><saml1:Subject><saml1:NameIdentifier>")
	writeEscaped(b, validation.User)
	b.WriteString("</saml1:NameIdentifier></saml1:Subject>")
	for _, key := range keys {
		b.WriteString("<saml1:Attribute AttributeName=\"")
		writeEscaped(b, key)
		b.WriteString("\" AttributeNamespace=\"urn:oasis:names:tc:SAML:1.0:assertion\">")
		for _, value := range validation.Attributes[key] {
			b.WriteString("<saml1:AttributeValue>")
			writeEscaped(b, value)
			b.WriteString("</saml1:AttributeValue>")
		}
		b.WriteString("</saml1:Attribute>")
	}
	b.WriteString("</saml1:AttributeStatement>")
}

// writeEscaped writes s as escaped XML text. | writeEscaped 把 s 作为转义后的 XML 文本写出。
func writeEscaped(b *strings.Builder, s string) {
	if s == "" {
		return
	}
	_ = xml.EscapeText(b, []byte(s))
}

// validXMLName reports whether name is a conservative XML name suitable for a CAS 2.0 attribute
// element. | validXMLName 报告 name 是否为适合 CAS 2.0 属性元素的保守 XML 名称。
func validXMLName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case i > 0 && (c >= '0' && c <= '9' || c == '-' || c == '.' || c == ':'):
		default:
			return false
		}
	}
	return true
}
