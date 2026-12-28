// Package jwt adapts the transport-neutral github.com/shibingli/ydx/auth/token/jwt core to
// the YD router and to native net/http. The core package keeps signing, parsing, key
// selection and the error sentinels; this package reads a token from a header, query
// parameter or cookie, rejects a request whose token cannot be verified, and stores the
// verified *Token where the handler can read it.
// | Package jwt 把与传输无关的 github.com/shibingli/ydx/auth/token/jwt 核心适配到 YD 路由与原生
// net/http。核心包保留签发、解析、密钥选择与错误哨兵；本包负责从头部、查询参数或 Cookie 读取
// token，拒绝无法通过校验的请求，并把已校验的 *Token 存入处理器可读取的位置。
//
// # YD router | YD 路由
//
//	r := ydxrouter.New()
//	r.Use(authjwt.Middleware(authjwt.MiddlewareOptions{
//		KeyFunc:      keyFunc,
//		ParseOptions: corejwt.ParseOptions{ValidAlgs: []corejwt.Alg{corejwt.HS256}},
//	}))
//	r.GET("/me", func(c *ydxrouter.Ctx) {
//		tok, ok := authjwt.FromContext(c)
//		if !ok {
//			_ = c.String(http.StatusUnauthorized, "unauthorized")
//			return
//		}
//		_ = c.String(http.StatusOK, tok.Claims.Subject())
//	})
//
// # net/http | 原生 net/http
//
//	mux := http.NewServeMux()
//	mux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
//		tok, ok := authjwt.FromRequest(r)
//		if !ok {
//			http.Error(w, "unauthorized", http.StatusUnauthorized)
//			return
//		}
//		_, _ = w.Write([]byte(tok.Claims.Subject()))
//	})
//	handler := authjwt.HTTPMiddleware(authjwt.HTTPMiddlewareOptions{
//		KeyFunc:      keyFunc,
//		ParseOptions: corejwt.ParseOptions{ValidAlgs: []corejwt.Alg{corejwt.HS256}},
//	})(mux)
//
// Both entry points accept the same TokenLookup forms and reject a failed request before the
// business handler runs; failures are the core sentinels (corejwt.ErrTokenNotFound,
// corejwt.ErrNoKeyFunc, corejwt.ErrBadTokenLookup or the error returned by corejwt.Parse), so
// error handlers can classify them with errors.Is. | 两个入口接受相同的 TokenLookup 形式，并在
// 业务处理器执行前拒绝失败请求；失败使用核心包哨兵（corejwt.ErrTokenNotFound、
// corejwt.ErrNoKeyFunc、corejwt.ErrBadTokenLookup 或 corejwt.Parse 返回的错误），错误处理器可用
// errors.Is 分类。
package jwt
