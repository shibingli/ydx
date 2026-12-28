package jwt

import (
	"strings"

	corejwt "github.com/shibingli/ydx/auth/token/jwt"
	"github.com/shibingli/ydx/errs"
	ydxrouter "github.com/shibingli/ydx/router"
)

// DefaultTokenLookup is the lookup used when MiddlewareOptions.TokenLookup or
// HTTPMiddlewareOptions.TokenLookup is empty. | DefaultTokenLookup 是 MiddlewareOptions.TokenLookup 或
// HTTPMiddlewareOptions.TokenLookup 为空时使用的提取方式。
const DefaultTokenLookup = "header:Authorization:Bearer "

// DefaultCtxKey is the router context key used when MiddlewareOptions.CtxKey is empty. | DefaultCtxKey
// 是 MiddlewareOptions.CtxKey 为空时使用的路由上下文键。
const DefaultCtxKey = "jwt.token"

// MiddlewareOptions configures Middleware. | MiddlewareOptions 配置 Middleware。
type MiddlewareOptions struct {
	// KeyFunc resolves the verification key; a nil KeyFunc fails every request instead of panicking. | KeyFunc 解析校验密钥；为空时每个请求都失败，而不是 panic。
	KeyFunc corejwt.KeyFunc
	// ErrorHandler renders the failure; nil means 401 with a short plain-text body. | ErrorHandler 负责输出失败响应；为空表示返回 401 与简短纯文本正文。
	ErrorHandler func(*ydxrouter.Ctx, error)
	// TokenLookup selects where the token is read from; the accepted forms are listed on Middleware. | TokenLookup 指定 token 的读取位置；可用形式见 Middleware 文档。
	TokenLookup string
	// CtxKey is the router context key holding the *Token; see DefaultCtxKey. | CtxKey 是保存 *Token 的路由上下文键；见 DefaultCtxKey。
	CtxKey string
	// ParseOptions is forwarded to Parse verbatim. | ParseOptions 原样转发给 Parse。
	ParseOptions corejwt.ParseOptions
}

// Middleware verifies the token of a request and stores the *Token in the router context. | Middleware
// 校验请求携带的令牌，并把 *Token 存入路由上下文。
//
// A request without a token is rejected with corejwt.ErrTokenNotFound and a request whose token fails
// corejwt.Parse is rejected with the error Parse returned, so errors.Is works inside ErrorHandler. | 未携带
// token 的请求以 corejwt.ErrTokenNotFound 拒绝；token 未通过 corejwt.Parse 的请求以 Parse 返回的错误拒绝，
// 因此 ErrorHandler 内可用 errors.Is 判定。
//
// TokenLookup accepts these forms, defaulting to DefaultTokenLookup | TokenLookup 接受以下形式，默认为 DefaultTokenLookup：
//
//	"header:Authorization:Bearer "  the named header, with the scheme prefix removed | 指定头部，去掉 scheme 前缀
//	"header:X-Token:"               the named header read as-is | 指定头部，原样读取
//	"X-Token"                       a bare name is treated as a header | 裸名称按头部处理
//	"query:token"                   a query parameter | 查询参数
//	"cookie:jwt"                    a cookie | 从 Cookie 读取
//
// The chain is stopped with Ctx.Abort before the error handler runs, so a rejected request never reaches
// the business handler. | 错误处理器执行前，链路会通过 Ctx.Abort 终止，因此被拒绝的请求绝不会到达业务处理器。
func Middleware(o MiddlewareOptions) ydxrouter.Middleware {
	lookup, lookupErr := parseTokenLookup(o.TokenLookup)
	ctxKey := o.CtxKey
	if ctxKey == "" {
		ctxKey = DefaultCtxKey
	}
	handle := o.ErrorHandler
	if handle == nil {
		handle = defaultErrorHandler
	}
	keyFn := o.KeyFunc
	return func(c *ydxrouter.Ctx) {
		if lookupErr != nil {
			c.Abort()
			handle(c, lookupErr)
			return
		}
		if keyFn == nil {
			c.Abort()
			handle(c, corejwt.ErrNoKeyFunc)
			return
		}
		raw, ok := lookup(c)
		if !ok {
			c.Abort()
			handle(c, corejwt.ErrTokenNotFound)
			return
		}
		tok, err := corejwt.Parse(raw, keyFn, o.ParseOptions)
		if err != nil {
			c.Abort()
			handle(c, err)
			return
		}
		c.Set(ctxKey, tok)
		c.Next()
	}
}

// FromContext returns the *Token stored by Middleware for DefaultCtxKey. | FromContext 返回 Middleware 以
// DefaultCtxKey 存入的 *Token。
func FromContext(c *ydxrouter.Ctx) (*corejwt.Token, bool) {
	v, ok := c.Get(DefaultCtxKey)
	if !ok {
		return nil, false
	}
	tok, ok := v.(*corejwt.Token)
	return tok, ok
}

// tokenLookup extracts a token from a request. | tokenLookup 从请求中提取 token。
type tokenLookup func(c *ydxrouter.Ctx) (string, bool)

// parseTokenLookup compiles a TokenLookup specification into an extractor. | parseTokenLookup 把
// TokenLookup 配置编译成提取器。
//
// The scheme prefix of a header lookup is compared case-insensitively, so "bearer " and "Bearer " behave
// alike, and the extracted value is trimmed before the emptiness check. | 头部提取的 scheme 前缀按大小写不敏感比较，
// 因此 "bearer " 与 "Bearer " 行为一致；提取出的取值先去除首尾空白，再判断是否为空。
func parseTokenLookup(spec string) (tokenLookup, error) {
	if spec == "" {
		spec = DefaultTokenLookup
	}
	kind, rest := spec, ""
	if i := strings.IndexByte(spec, ':'); i >= 0 {
		kind, rest = spec[:i], spec[i+1:]
	}
	switch kind {
	case "header":
		name, prefix := rest, ""
		if i := strings.IndexByte(rest, ':'); i >= 0 {
			name, prefix = rest[:i], rest[i+1:]
		}
		if name == "" {
			return nil, errs.Detail(corejwt.ErrBadTokenLookup, "empty header name | 头部名称为空")
		}
		return func(c *ydxrouter.Ctx) (string, bool) {
			return headerToken(c.Header(name), prefix)
		}, nil
	case "query":
		if rest == "" {
			return nil, errs.Detail(corejwt.ErrBadTokenLookup, "empty query name | 查询参数名为空")
		}
		return func(c *ydxrouter.Ctx) (string, bool) { return nonEmptyToken(c.Query(rest)) }, nil
	case "cookie":
		if rest == "" {
			return nil, errs.Detail(corejwt.ErrBadTokenLookup, "empty cookie name | Cookie 名为空")
		}
		return func(c *ydxrouter.Ctx) (string, bool) { return nonEmptyToken(c.Cookie(rest)) }, nil
	}
	// No recognised kind: the whole specification is a header name. | 未识别出类型：整个配置就是一个头部名称。
	return func(c *ydxrouter.Ctx) (string, bool) { return headerToken(c.Header(spec), "") }, nil
}

// headerToken strips prefix from value and reports whether a token remains. | headerToken 从 value 中去掉
// prefix，并报告是否还剩 token。
func headerToken(value, prefix string) (string, bool) {
	if prefix == "" {
		return nonEmptyToken(value)
	}
	if len(value) < len(prefix) || !strings.EqualFold(value[:len(prefix)], prefix) {
		return "", false
	}
	return nonEmptyToken(value[len(prefix):])
}

// nonEmptyToken trims surrounding whitespace and reports whether anything is left. | nonEmptyToken 去除
// 首尾空白，并报告是否还有内容。
func nonEmptyToken(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	return v, true
}

// defaultErrorHandler writes a 401 with a short plain-text body. | defaultErrorHandler 写出 401 与简短纯文本正文。
//
// The body never echoes the failure reason, so an attacker learns nothing about which check rejected the
// token. | 正文绝不回显失败原因，攻击者无法从中得知是哪一项校验拒绝了 token。
func defaultErrorHandler(c *ydxrouter.Ctx, _ error) {
	_ = c.String(401, "unauthorized | 未授权")
}
