package saml

import (
	"errors"
	"net/http"
	"strings"

	coresaml "github.com/shibingli/ydx/auth/protocol/saml"
	"github.com/shibingli/ydx/errs"
)

// readForm limits and parses a form-encoded request body. | readForm 限制并解析表单编码的请求正文。
func readForm(w http.ResponseWriter, r *http.Request) error {
	if r == nil {
		return errs.Detail(coresaml.ErrInvalidRequest, "request is nil | 请求为空")
	}
	if r.ContentLength > coresaml.MaxSAMLFormBytes {
		return errs.Detail(coresaml.ErrLimit, "SAML form body exceeds %d bytes | SAML 表单体超过 %d 字节", coresaml.MaxSAMLFormBytes, coresaml.MaxSAMLFormBytes)
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, coresaml.MaxSAMLFormBytes)
	}
	if err := r.ParseForm(); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return errs.Detail(coresaml.ErrLimit, "SAML form body exceeds %d bytes | SAML 表单体超过 %d 字节", coresaml.MaxSAMLFormBytes, coresaml.MaxSAMLFormBytes)
		}
		return errs.Wrap(err, coresaml.ErrInvalidBinding)
	}
	return nil
}

// writePostForm writes the auto-submitting SAML POST form. | writePostForm 写入自动提交的 SAML POST 表单。
func writePostForm(w http.ResponseWriter, action, parameter, value, relayState string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(coresaml.PostFormHTML(action, parameter, value, relayState)))
}

// writeMetadata writes a SAML metadata document. | writeMetadata 写入 SAML 元数据文档。
func writeMetadata(w http.ResponseWriter, data []byte, err error) {
	if err != nil {
		http.Error(w, "metadata error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// jsonEscape escapes a string for a JSON string literal. | jsonEscape 为 JSON 字符串字面量转义字符串。
func jsonEscape(value string) string {
	var b strings.Builder
	for _, r := range value {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				const hex = "0123456789abcdef"
				b.WriteByte(hex[(r>>4)&0xf])
				b.WriteByte(hex[r&0xf])
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}
