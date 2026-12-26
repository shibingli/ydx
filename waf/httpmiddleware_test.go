package waf

import "net/http"

// HTTPMiddleware is a test-only adapter preserved so the package's existing
// net/http lifecycle tests keep exercising Guard. Production code must use the
// independent waf/router subpackage instead.
// HTTPMiddleware 是仅用于测试的适配器，使包内既有 net/http 生命周期测试继续覆盖
// Guard。生产代码必须改用独立的 waf/router 子包。
func (w *WAF) HTTPMiddleware(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.Guard(rw, r, func(writer http.ResponseWriter) {
			next.ServeHTTP(writer, r)
		})
	})
}
