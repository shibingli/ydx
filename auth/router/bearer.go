package router

import (
	"net/http"
)

// RequireBearer returns the net/http middleware that copies a bearer token into the request
// Authorization header and continues. | RequireBearer 返回把承载令牌复制到请求 Authorization 头并继续的
// net/http 中间件。
//
// It is useful when a resource server also accepts the token from a cookie or a query parameter; the
// caller's authenticator can then always read Authorization. | 当资源服务器还接受来自 Cookie 或查询
// 参数的令牌时，它很有用；调用方的认证器随后总可以读取 Authorization。
func RequireBearer(source func(*http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if source != nil && r.Header.Get("Authorization") == "" {
				if token := source(r); token != "" {
					r = r.Clone(r.Context())
					r.Header.Set("Authorization", "Bearer "+token)
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
