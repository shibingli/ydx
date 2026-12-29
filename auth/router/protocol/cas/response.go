package cas

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	corecas "github.com/shibingli/ydx/auth/protocol/cas"
	"github.com/shibingli/ydx/json"
	"github.com/shibingli/ydx/xml"
)

// casContentType is the content type of CAS XML protocol responses. | casContentType 是 CAS XML 协议响应的内容类型。
const casContentType = "text/xml; charset=utf-8"

// casJSONContentType is the content type of CAS JSON protocol responses. | casJSONContentType 是
// CAS JSON 协议响应的内容类型。
const casJSONContentType = "application/json; charset=utf-8"

// validationFormat identifies the wire format of a validation response. | validationFormat 标识校验
// 响应的线格式。
type validationFormat int

const (
	// validationFormatXML selects the CAS 2.0/3.0 XML body or the CAS 1.0 plain-text body. |
	// validationFormatXML 选择 CAS 2.0/3.0 XML 正文或 CAS 1.0 纯文本正文。
	validationFormatXML validationFormat = iota
	// validationFormatJSON selects the CAS 3.0 JSON body. | validationFormatJSON 选择 CAS 3.0 JSON 正文。
	validationFormatJSON
)

// jsonAttributes is the CAS 3.0 JSON attributes object. | jsonAttributes 是 CAS 3.0 JSON 属性对象。
type jsonAttributes map[string][]string

// jsonAuthenticationSuccess is the CAS 3.0 authenticationSuccess object. | jsonAuthenticationSuccess
// 是 CAS 3.0 authenticationSuccess 对象。
type jsonAuthenticationSuccess struct {
	// User is the protocol user identifier. | User 是协议用户标识。
	User string `json:"user"`
	// Attributes are the released user attributes. | Attributes 是发布的用户属性。
	Attributes jsonAttributes `json:"attributes,omitempty"`
	// ProxyGrantingTicket is the PGT identifier sent to the service, if any. | ProxyGrantingTicket
	// 是发送给服务的 PGT 标识（如有）。
	ProxyGrantingTicket string `json:"proxyGrantingTicket,omitempty"`
	// Proxies lists the pgtUrl of every proxy traversed by the ticket. | Proxies 列出票据经过的每个
	// 代理 pgtUrl。
	Proxies []string `json:"proxies,omitempty"`
}

// jsonAuthenticationFailure is the CAS 3.0 authenticationFailure object. | jsonAuthenticationFailure
// 是 CAS 3.0 authenticationFailure 对象。
type jsonAuthenticationFailure struct {
	// Code is the CAS protocol error code. | Code 是 CAS 协议错误码。
	Code string `json:"code"`
	// Description is the human-readable failure description. | Description 是人类可读的失败描述。
	Description string `json:"description"`
}

// jsonValidationEnvelope is the root object of a CAS 3.0 JSON validation response. | jsonValidationEnvelope
// 是 CAS 3.0 JSON 校验响应的根对象。
type jsonValidationEnvelope struct {
	// AuthenticationSuccess is set on success. | AuthenticationSuccess 在成功时设置。
	AuthenticationSuccess *jsonAuthenticationSuccess `json:"authenticationSuccess,omitempty"`
	// AuthenticationFailure is set on failure. | AuthenticationFailure 在失败时设置。
	AuthenticationFailure *jsonAuthenticationFailure `json:"authenticationFailure,omitempty"`
}

// validationResponseFormat selects the response dialect from the format parameter and, for the XML
// endpoints, the Accept header. An explicit format parameter always wins; format=xml (or an
// unrecognized value) preserves XML, and format=json selects JSON. The CAS 1.0 plain-text endpoint
// ignores Accept so that legacy clients keep receiving its yes/no body. | validationResponseFormat
// 从 format 参数以及 XML 端点的 Accept 头选择响应方言。显式 format 参数总是优先；format=xml（或
// 无法识别的值）保留 XML，format=json 选择 JSON。CAS 1.0 纯文本端点忽略 Accept，使旧客户端继续
// 收到 yes/no 正文。
func validationResponseFormat(r *http.Request, cas1 bool) validationFormat {
	if r == nil || r.URL == nil {
		return validationFormatXML
	}
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format"))) {
	case "json":
		return validationFormatJSON
	case "xml":
		return validationFormatXML
	case "":
	default:
		return validationFormatXML
	}
	if cas1 {
		return validationFormatXML
	}
	if prefersJSON(r.Header.Get("Accept")) {
		return validationFormatJSON
	}
	return validationFormatXML
}

// prefersJSON reports whether an Accept header prefers application/json over XML. Wildcards such as
// */* fall back to XML so the default protocol body never changes for clients that do not name a
// format. | prefersJSON 报告 Accept 头是否更偏好 application/json 而非 XML。*/* 之类的通配符回退到
// XML，因此未指明格式的客户端看到的默认协议正文不会改变。
func prefersJSON(accept string) bool {
	if strings.TrimSpace(accept) == "" {
		return false
	}
	jsonQuality, jsonPosition := -1.0, -1
	xmlQuality, xmlPosition := -1.0, -1
	for index, part := range strings.Split(accept, ",") {
		mediaType, quality := parseAcceptPart(part)
		if mediaType == "" || quality <= 0 {
			continue
		}
		switch {
		case mediaType == "application/json", strings.HasSuffix(mediaType, "+json"):
			if jsonQuality < 0 || quality > jsonQuality {
				jsonQuality, jsonPosition = quality, index
			}
		case mediaType == "text/xml", mediaType == "application/xml",
			mediaType == "text/*", mediaType == "application/*", mediaType == "*/*":
			if xmlQuality < 0 || quality > xmlQuality {
				xmlQuality, xmlPosition = quality, index
			}
		}
	}
	if jsonQuality <= 0 {
		return false
	}
	if xmlQuality <= 0 {
		return true
	}
	if jsonQuality != xmlQuality {
		return jsonQuality > xmlQuality
	}
	// Equal quality: the media range listed first wins. | 质量相同时排在前面的媒体范围胜出。
	return jsonPosition <= xmlPosition
}

// parseAcceptPart parses one comma-separated Accept entry into its media type and quality. | parseAcceptPart
// 把一个逗号分隔的 Accept 项解析为媒体类型与质量值。
func parseAcceptPart(part string) (string, float64) {
	quality := 1.0
	segments := strings.Split(part, ";")
	mediaType := strings.ToLower(strings.TrimSpace(segments[0]))
	for _, parameter := range segments[1:] {
		parameter = strings.TrimSpace(parameter)
		if len(parameter) < 2 || strings.ToLower(parameter[:2]) != "q=" {
			continue
		}
		value, err := strconv.ParseFloat(strings.TrimSpace(parameter[2:]), 64)
		if err != nil {
			return mediaType, 0
		}
		switch {
		case value < 0:
			value = 0
		case value > 1:
			value = 1
		}
		quality = value
	}
	return mediaType, quality
}

// writeValidationSuccess writes a CAS 2.0 or 3.0 authenticationSuccess response. cas3 selects the
// <cas:attribute name="..." value="..."/> representation; otherwise attributes use one element per
// attribute name. | writeValidationSuccess 写出 CAS 2.0 或 3.0 的 authenticationSuccess 响应。cas3
// 选择 <cas:attribute name="..." value="..."/> 表示法；否则每个属性名使用一个元素。
func writeValidationSuccess(w http.ResponseWriter, result *corecas.ValidationResult, cas3 bool) {
	if result == nil {
		result = &corecas.ValidationResult{}
	}
	var b strings.Builder
	writeResponseHead(&b)
	b.WriteString("<cas:authenticationSuccess>")
	b.WriteString("<cas:user>")
	writeEscaped(&b, result.User)
	b.WriteString("</cas:user>")
	writeAttributes(&b, result.Attributes, cas3)
	if result.ProxyGrantingTicket != "" {
		b.WriteString("<cas:proxyGrantingTicket>")
		writeEscaped(&b, result.ProxyGrantingTicket)
		b.WriteString("</cas:proxyGrantingTicket>")
	}
	if len(result.Proxies) > 0 {
		b.WriteString("<cas:proxies>")
		for _, proxy := range result.Proxies {
			b.WriteString("<cas:proxy>")
			writeEscaped(&b, proxy)
			b.WriteString("</cas:proxy>")
		}
		b.WriteString("</cas:proxies>")
	}
	b.WriteString("</cas:authenticationSuccess>")
	b.WriteString("</cas:serviceResponse>")
	writeCASXML(w, b.String())
}

// writeValidationFailure writes a CAS 2.0 or 3.0 authenticationFailure response. | writeValidationFailure
// 写出 CAS 2.0 或 3.0 的 authenticationFailure 响应。
func writeValidationFailure(w http.ResponseWriter, code, message string) {
	var b strings.Builder
	writeResponseHead(&b)
	b.WriteString("<cas:authenticationFailure code=\"")
	writeEscaped(&b, code)
	b.WriteString("\">")
	writeEscaped(&b, message)
	b.WriteString("</cas:authenticationFailure>")
	b.WriteString("</cas:serviceResponse>")
	writeCASXML(w, b.String())
}

// writeCAS10Validation writes the CAS 1.0 plain-text validation response. | writeCAS10Validation 写出
// CAS 1.0 纯文本校验响应。
func writeCAS10Validation(w http.ResponseWriter, success bool, user string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if success {
		_, _ = w.Write([]byte("yes\n" + user + "\n"))
		return
	}
	_, _ = w.Write([]byte("no\n\n"))
}

// writeValidationSuccessJSON writes a CAS 3.0 authenticationSuccess JSON body. | writeValidationSuccessJSON
// 写出 CAS 3.0 authenticationSuccess JSON 正文。
func writeValidationSuccessJSON(w http.ResponseWriter, result *corecas.ValidationResult) {
	if result == nil {
		result = &corecas.ValidationResult{}
	}
	writeCASJSON(w, jsonValidationEnvelope{
		AuthenticationSuccess: &jsonAuthenticationSuccess{
			User:                result.User,
			Attributes:          jsonAttributes(result.Attributes),
			ProxyGrantingTicket: result.ProxyGrantingTicket,
			Proxies:             result.Proxies,
		},
	})
}

// writeValidationFailureJSON writes a CAS 3.0 authenticationFailure JSON body. Protocol failures are
// carried in the body with HTTP 200, exactly like the XML dialect. | writeValidationFailureJSON 写出
// CAS 3.0 authenticationFailure JSON 正文。协议失败与 XML 方言一样由正文承载并使用 HTTP 200。
func writeValidationFailureJSON(w http.ResponseWriter, code, message string) {
	writeCASJSON(w, jsonValidationEnvelope{
		AuthenticationFailure: &jsonAuthenticationFailure{Code: code, Description: message},
	})
}

// writeCASJSON encodes value and writes it as a no-store JSON protocol response with status 200. |
// writeCASJSON 编码 value，并以状态 200 写出禁止缓存的 JSON 协议响应。
func writeCASJSON(w http.ResponseWriter, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		// The protocol payload only contains strings, slices and maps, so encoding cannot fail in
		// practice. Report a server error rather than an empty body if it ever does. | 协议载荷只含
		// 字符串、切片与映射，实际不会编码失败；若发生则报告服务端错误而不是空正文。
		body = []byte(`{"authenticationFailure":{"code":"INTERNAL_ERROR","description":"The response could not be encoded | 响应无法编码"}}`)
		w.Header().Set("Content-Type", casJSONContentType)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(body)
		return
	}
	w.Header().Set("Content-Type", casJSONContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// writeProxySuccess writes a successful CAS 2.0 proxy response. | writeProxySuccess 写出成功的 CAS 2.0 代理响应。
func writeProxySuccess(w http.ResponseWriter, proxyTicket string) {
	var b strings.Builder
	writeResponseHead(&b)
	b.WriteString("<cas:proxySuccess>")
	b.WriteString("<cas:proxyTicket>")
	writeEscaped(&b, proxyTicket)
	b.WriteString("</cas:proxyTicket>")
	b.WriteString("</cas:proxySuccess>")
	b.WriteString("</cas:serviceResponse>")
	writeCASXML(w, b.String())
}

// writeProxyFailure writes a failed CAS 2.0 proxy response. | writeProxyFailure 写出失败的 CAS 2.0 代理响应。
func writeProxyFailure(w http.ResponseWriter, code, message string) {
	var b strings.Builder
	writeResponseHead(&b)
	b.WriteString("<cas:proxyFailure code=\"")
	writeEscaped(&b, code)
	b.WriteString("\">")
	writeEscaped(&b, message)
	b.WriteString("</cas:proxyFailure>")
	b.WriteString("</cas:serviceResponse>")
	writeCASXML(w, b.String())
}

// writeResponseHead writes the XML declaration and the serviceResponse root. | writeResponseHead
// 写出 XML 声明与 serviceResponse 根元素。
func writeResponseHead(b *strings.Builder) {
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
	b.WriteString("<cas:serviceResponse xmlns:cas=\"")
	b.WriteString(corecas.Namespace)
	b.WriteString("\">")
}

// writeAttributes writes the attributes element in the selected CAS dialect. | writeAttributes
// 按选定的 CAS 方言写出 attributes 元素。
func writeAttributes(b *strings.Builder, attributes map[string][]string, cas3 bool) {
	if len(attributes) == 0 {
		return
	}
	keys := make([]string, 0, len(attributes))
	for key := range attributes {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	b.WriteString("<cas:attributes>")
	for _, key := range keys {
		for _, value := range attributes[key] {
			if cas3 {
				b.WriteString("<cas:attribute name=\"")
				writeEscaped(b, key)
				b.WriteString("\" value=\"")
				writeEscaped(b, value)
				b.WriteString("\"/>")
				continue
			}
			if !validXMLName(key) {
				// CAS 2.0 encodes the attribute name as an element name; a name that is not a
				// legal XML name cannot be represented and is skipped. | CAS 2.0 把属性名编码为
				// 元素名；不是合法 XML 名称的属性无法表示，因此跳过。
				continue
			}
			b.WriteString("<cas:")
			b.WriteString(key)
			b.WriteString(">")
			writeEscaped(b, value)
			b.WriteString("</cas:")
			b.WriteString(key)
			b.WriteString(">")
		}
	}
	b.WriteString("</cas:attributes>")
}

// writeCASXML writes a complete CAS XML body with status 200. Protocol errors are carried in the
// body, not the HTTP status. | writeCASXML 以状态码 200 写出完整 CAS XML 正文。协议错误由正文承载，
// 而不是 HTTP 状态码。
func writeCASXML(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", casContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

// writeSAMLFault writes a SOAP fault for a SAML request that cannot be answered with an assertion. |
// writeSAMLFault 为无法以断言回答的 SAML 请求写出 SOAP 错误。
func writeSAMLFault(w http.ResponseWriter, message string) {
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
	b.WriteString("<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"")
	b.WriteString("http://schemas.xmlsoap.org/soap/envelope/")
	b.WriteString("\"><SOAP-ENV:Header/><SOAP-ENV:Body><SOAP-ENV:Fault>")
	b.WriteString("<faultcode>SOAP-ENV:Client</faultcode><faultstring>")
	writeEscaped(&b, message)
	b.WriteString("</faultstring></SOAP-ENV:Fault></SOAP-ENV:Body></SOAP-ENV:Envelope>")
	writeSAMLResponse(w, []byte(b.String()))
}

// writeSAMLResponse writes a complete SAML SOAP response. | writeSAMLResponse 写出完整的 SAML SOAP 响应。
func writeSAMLResponse(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", casContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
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
