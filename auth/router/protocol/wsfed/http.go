package wsfed

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	corewsfed "github.com/shibingli/ydx/auth/protocol/wsfed"
	"github.com/shibingli/ydx/errs"
)

// requestValues reads the query string and a form body, preferring body values. | requestValues 读取
// 查询串与表单正文，正文值优先。
func requestValues(r *http.Request) (url.Values, error) {
	if r == nil {
		return nil, errs.Detail(corewsfed.ErrInvalidRequest, "request is nil | 请求为空")
	}
	values := make(url.Values)
	for key, list := range r.URL.Query() {
		values[key] = append(values[key], list...)
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return values, nil
	}
	if r.ContentLength > corewsfed.MaxRequestBytes {
		return nil, errs.Detail(corewsfed.ErrRequestTooLarge, "content length %[1]d | 正文长度 %[1]d", r.ContentLength)
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(nil, r.Body, corewsfed.MaxRequestBytes)
	}
	if err := r.ParseForm(); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, errs.Detail(corewsfed.ErrRequestTooLarge, "body exceeds %[1]d bytes | 正文超过 %[1]d 字节", corewsfed.MaxRequestBytes)
		}
		return nil, errs.Wrap(err, corewsfed.ErrInvalidRequest)
	}
	for key, list := range r.PostForm {
		values[key] = append([]string(nil), list...)
	}
	return values, nil
}

// postForm writes an auto-submitting HTML form carrying fields to action. | postForm 写入携带 fields
// 并自动提交到 action 的 HTML 表单。
func postForm(w http.ResponseWriter, action string, fields [][2]string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(postFormHTML(action, fields)))
}

// postFormHTML returns the auto-submitting form markup. | postFormHTML 返回自动提交表单标记。
func postFormHTML(action string, fields [][2]string) string {
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><title>Continue</title></head><body>")
	b.WriteString("<form id=\"wsfed\" method=\"post\" action=\"")
	b.WriteString(escapeHTML(action))
	b.WriteString("\">")
	for _, field := range fields {
		b.WriteString("<input type=\"hidden\" name=\"")
		b.WriteString(escapeHTML(field[0]))
		b.WriteString("\" value=\"")
		b.WriteString(escapeHTML(field[1]))
		b.WriteString("\">")
	}
	b.WriteString("</form><script>document.getElementById('wsfed').submit()</script></body></html>")
	return b.String()
}

// escapeHTML escapes value for HTML text and attribute context. | escapeHTML 为 HTML 文本与属性上下文转义 value。
func escapeHTML(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	for _, r := range value {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&#34;")
		case '\'':
			b.WriteString("&#39;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
