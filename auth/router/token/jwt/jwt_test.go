package jwt

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corejwt "github.com/shibingli/ydx/auth/token/jwt"
	ydxrouter "github.com/shibingli/ydx/router"
)

// testSecret is the shared HMAC secret of these tests. | testSecret 是这些测试共用的 HMAC 密钥。
var testSecret = []byte("ydx-framework-jwt-test-secret-0123456789")

// fixedNow is the deterministic clock used by time-dependent tests. | fixedNow 是依赖时间的测试使用的确定性时钟。
var fixedNow = time.Unix(1_700_000_000, 0).UTC()

// testKeyFunc returns a KeyFunc that always yields testSecret. | testKeyFunc 返回恒定给出 testSecret 的 KeyFunc。
func testKeyFunc() corejwt.KeyFunc {
	return func(corejwt.Header) (any, error) { return testSecret, nil }
}

// signTestToken signs claims with testSecret and fails the test on error. | signTestToken 用 testSecret
// 签发 claims，出错即判定测试失败。
func signTestToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	raw, err := corejwt.Sign(claims, testSecret, corejwt.HS256, corejwt.SignOptions{})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return raw
}

// testParseOptions restricts parsing to HS256 with a deterministic clock. | testParseOptions 把验签限定为
// HS256 并使用确定性时钟。
func testParseOptions() corejwt.ParseOptions {
	return corejwt.ParseOptions{
		ValidAlgs: []corejwt.Alg{corejwt.HS256},
		Now:       func() time.Time { return fixedNow },
	}
}

// echoSubject writes the verified subject, or 500 when the token is missing. | echoSubject 输出已校验的
// sub；token 缺失时输出 500。
func echoSubject(c *ydxrouter.Ctx) {
	tok, ok := FromContext(c)
	if !ok {
		_ = c.String(http.StatusInternalServerError, "missing token")
		return
	}
	_ = c.String(http.StatusOK, tok.Claims.Subject())
}

// TestMiddlewareExtractsBearerAndSetsContext proves the bearer header lookup, the context
// accessor, the abort-on-failure behavior and the option hooks. | TestMiddlewareExtractsBearerAndSetsContext
// 证明 Bearer 头提取、上下文访问器、失败中止行为与选项钩子。
func TestMiddlewareExtractsBearerAndSetsContext(t *testing.T) {
	raw := signTestToken(t, map[string]any{"sub": "u-7", "exp": int64(4102444800)})

	var seen *corejwt.Token
	handler := func(c *ydxrouter.Ctx) {
		tok, ok := FromContext(c)
		if !ok {
			_ = c.String(http.StatusInternalServerError, "no token in context")
			return
		}
		seen = tok
		_ = c.String(http.StatusOK, tok.Claims.Subject())
	}
	r := ydxrouter.New()
	opts := testParseOptions()
	opts.RequireExp = true
	r.GET("/me", handler, Middleware(MiddlewareOptions{
		KeyFunc:      testKeyFunc(),
		ParseOptions: opts,
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/me", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("状态码 = %d，期望 200，正文 %q", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "u-7" {
		t.Fatalf("正文 = %q，期望 %q", rec.Body.String(), "u-7")
	}
	if seen == nil || seen.Header.Alg != corejwt.HS256 {
		t.Fatalf("上下文中的 token 不正确: %+v", seen)
	}

	// A lower-case bearer scheme is accepted too. | 小写的 bearer 前缀同样接受。
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/me", nil)
	req.Header.Set("Authorization", "bearer "+raw)
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("小写 bearer 的状态码 = %d，期望 200", rec.Code)
	}

	// A missing Authorization header yields 401 with a short body. | 缺少 Authorization 头 → 401 且带简短正文。
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/me", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("缺少 token 的状态码 = %d，期望 401", rec.Code)
	}
	if rec.Body.String() == "" {
		t.Errorf("缺少 token 时正文为空，期望简短文本")
	}

	// An invalid token yields 401 and the route handler must not run. | 非法 token → 401，且业务处理器不得执行。
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/me", nil)
	req.Header.Set("Authorization", "Bearer not.a.token")
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("非法 token 的状态码 = %d，期望 401", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "u-7") {
		t.Errorf("非法 token 下业务处理器仍被调用: %q", rec.Body.String())
	}

	// A mismatched scheme prefix yields 401. | 前缀不匹配 → 401。
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/me", nil)
	req.Header.Set("Authorization", "Basic "+raw)
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("前缀不匹配的状态码 = %d，期望 401", rec.Code)
	}

	// An expired token yields 401. | 过期 token → 401。
	expired := signTestToken(t, map[string]any{"exp": int64(1)})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/me", nil)
	req.Header.Set("Authorization", "Bearer "+expired)
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("过期 token 的状态码 = %d，期望 401", rec.Code)
	}

	// A custom CtxKey and ErrorHandler. | 自定义 CtxKey 与 ErrorHandler。
	var handlerErr error
	r2 := ydxrouter.New()
	r2.GET("/custom", func(c *ydxrouter.Ctx) {
		v, ok := c.Get("custom.token")
		tok, isToken := v.(*corejwt.Token)
		if !ok || !isToken {
			_ = c.String(http.StatusInternalServerError, "missing")
			return
		}
		_ = c.String(http.StatusOK, tok.Header.Kid)
	}, Middleware(MiddlewareOptions{
		KeyFunc:      testKeyFunc(),
		ParseOptions: testParseOptions(),
		CtxKey:       "custom.token",
		ErrorHandler: func(c *ydxrouter.Ctx, err error) {
			handlerErr = err
			_ = c.String(http.StatusTeapot, "custom error")
		},
	}))
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/custom", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	r2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("自定义 CtxKey 的状态码 = %d，期望 200", rec.Code)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/custom", nil)
	req.Header.Set("Authorization", "Bearer ")
	r2.ServeHTTP(rec, req)
	if rec.Code != http.StatusTeapot || handlerErr == nil {
		t.Fatalf("自定义 ErrorHandler 未被调用: code=%d err=%v", rec.Code, handlerErr)
	}
	if !errors.Is(handlerErr, corejwt.ErrTokenNotFound) {
		t.Errorf("自定义 ErrorHandler 的 err = %v，期望 ErrTokenNotFound", handlerErr)
	}

	// A nil KeyFunc must not panic; it takes the error path instead. | KeyFunc 为 nil 时不得 panic，而是走错误分支。
	r3 := ydxrouter.New()
	r3.GET("/nil", handler, Middleware(MiddlewareOptions{ParseOptions: testParseOptions()}))
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/nil", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	r3.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("KeyFunc 为 nil 的状态码 = %d，期望 401", rec.Code)
	}
}

// TestMiddlewareTokenLookupQueryAndCookie proves every TokenLookup form and the default
// specification. | TestMiddlewareTokenLookupQueryAndCookie 证明所有 TokenLookup 形式与默认配置。
func TestMiddlewareTokenLookupQueryAndCookie(t *testing.T) {
	raw := signTestToken(t, map[string]any{"sub": "u-q", "exp": int64(4102444800)})
	keyFn := testKeyFunc()
	parseOpts := testParseOptions()

	// Query lookup. | query 查找。
	rq := ydxrouter.New()
	rq.GET("/q", echoSubject, Middleware(MiddlewareOptions{
		KeyFunc: keyFn, ParseOptions: parseOpts, TokenLookup: "query:token",
	}))
	rec := httptest.NewRecorder()
	rq.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/q?token="+raw+"&x=1", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "u-q" {
		t.Errorf("query 查找: code=%d body=%q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	rq.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/q?token=", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("query 为空: code=%d，期望 401", rec.Code)
	}

	// Cookie lookup. | cookie 查找。
	rc := ydxrouter.New()
	rc.GET("/c", echoSubject, Middleware(MiddlewareOptions{
		KeyFunc: keyFn, ParseOptions: parseOpts, TokenLookup: "cookie:jwt",
	}))
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/c", nil)
	req.AddCookie(&http.Cookie{Name: "jwt", Value: raw})
	rc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "u-q" {
		t.Errorf("cookie 查找: code=%d body=%q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	rc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/c", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("无 cookie: code=%d，期望 401", rec.Code)
	}

	// A custom header with an empty prefix. | 自定义头 + 空前缀 "header:X-Token:"。
	rh := ydxrouter.New()
	rh.GET("/h", echoSubject, Middleware(MiddlewareOptions{
		KeyFunc: keyFn, ParseOptions: parseOpts, TokenLookup: "header:X-Token:",
	}))
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/h", nil)
	req.Header.Set("X-Token", raw)
	rh.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "u-q" {
		t.Errorf("header:X-Token: 查找: code=%d body=%q", rec.Code, rec.Body.String())
	}
	// A bare header name without a kind prefix is treated as a header. | 裸头名（无 kind 前缀）按 header 处理。
	rb := ydxrouter.New()
	rb.GET("/h", echoSubject, Middleware(MiddlewareOptions{
		KeyFunc: keyFn, ParseOptions: parseOpts, TokenLookup: "X-Token",
	}))
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/h", nil)
	req.Header.Set("X-Token", raw)
	rb.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "u-q" {
		t.Errorf("裸头名查找: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// The default spec only inspects the Authorization header. | 默认规则只看 Authorization 头。
	rd := ydxrouter.New()
	rd.GET("/d", echoSubject, Middleware(MiddlewareOptions{KeyFunc: keyFn, ParseOptions: parseOpts}))
	rec = httptest.NewRecorder()
	rd.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/d?token="+raw, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("默认规则下的 query token: code=%d，期望 401", rec.Code)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/d", nil)
	req.AddCookie(&http.Cookie{Name: "jwt", Value: raw})
	rd.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("默认规则下的 cookie token: code=%d，期望 401", rec.Code)
	}
}

// TestMiddlewareInvalidTokenLookup proves a malformed specification is reported as
// corejwt.ErrBadTokenLookup and aborts the chain. | TestMiddlewareInvalidTokenLookup 证明非法配置以
// corejwt.ErrBadTokenLookup 上报，并终止调用链。
func TestMiddlewareInvalidTokenLookup(t *testing.T) {
	cases := []string{"header:", "query:", "cookie:"}
	for _, spec := range cases {
		t.Run(spec, func(t *testing.T) {
			var got error
			called := false
			r := ydxrouter.New()
			r.GET("/bad", func(*ydxrouter.Ctx) { called = true }, Middleware(MiddlewareOptions{
				KeyFunc:     testKeyFunc(),
				TokenLookup: spec,
				ErrorHandler: func(c *ydxrouter.Ctx, err error) {
					got = err
					_ = c.String(http.StatusBadRequest, "bad lookup")
				},
			}))
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bad", nil))
			if called {
				t.Fatal("handler must not run for an invalid TokenLookup")
			}
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if !errors.Is(got, corejwt.ErrBadTokenLookup) {
				t.Fatalf("error = %v, want ErrBadTokenLookup", got)
			}
		})
	}
}

// TestFromContextMissing proves FromContext reports absence on a request without a verified
// token. | TestFromContextMissing 证明 FromContext 在请求没有已校验令牌时报告不存在。
func TestFromContextMissing(t *testing.T) {
	r := ydxrouter.New()
	r.GET("/none", func(c *ydxrouter.Ctx) {
		if tok, ok := FromContext(c); ok || tok != nil {
			t.Errorf("FromContext = (%v, %v), want (nil, false)", tok, ok)
		}
		_ = c.String(http.StatusNoContent, "")
	})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/none", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
}
