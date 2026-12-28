package jwt

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	corejwt "github.com/shibingli/ydx/auth/token/jwt"
)

// httpFixture builds a valid HS256 token and the matching native middleware. |
// httpFixture 构造一个有效的 HS256 令牌与对应的原生中间件。
func httpFixture(t *testing.T, lookup string) (string, func(http.Handler) http.Handler) {
	t.Helper()
	token := signTestToken(t, map[string]any{"sub": "alice"})
	opts := testParseOptions()
	mw := HTTPMiddleware(HTTPMiddlewareOptions{
		KeyFunc:      testKeyFunc(),
		TokenLookup:  lookup,
		ParseOptions: opts,
	})
	return token, mw
}

// TestHTTPMiddlewareHeaderAndFromRequest proves the bearer header lookup and the
// request-context token accessor. | TestHTTPMiddlewareHeaderAndFromRequest 证明
// Bearer 头提取与请求上下文令牌访问器。
func TestHTTPMiddlewareHeaderAndFromRequest(t *testing.T) {
	token, mw := httpFixture(t, "header:Authorization:Bearer ")
	called := false
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		tok, ok := FromRequest(r)
		if !ok || tok == nil {
			t.Error("FromRequest did not find the verified token")
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !called || rec.Code != http.StatusNoContent {
		t.Fatalf("called=%v status=%d, want true/204", called, rec.Code)
	}

	// A lower-case bearer scheme is accepted too. | 小写的 bearer 前缀同样接受。
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Errorf("lower-case bearer status = %d, want 204", rec.Code)
	}
}

// TestHTTPMiddlewareQueryAndCookie proves the query and cookie lookup forms. |
// TestHTTPMiddlewareQueryAndCookie 证明 query 与 cookie 两种提取形式。
func TestHTTPMiddlewareQueryAndCookie(t *testing.T) {
	t.Run("query", func(t *testing.T) {
		token, mw := httpFixture(t, "query:token")
		req := httptest.NewRequest(http.MethodGet, "/?token="+token, nil)
		rec := httptest.NewRecorder()
		mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
	})
	t.Run("cookie", func(t *testing.T) {
		token, mw := httpFixture(t, "cookie:jwt")
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: "jwt", Value: token})
		rec := httptest.NewRecorder()
		mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
	})
}

// TestHTTPMiddlewareRejectsMissingAndInvalid proves failures are 401 and never
// reach the handler or leak the parsing reason. | TestHTTPMiddlewareRejectsMissingAndInvalid
// 证明失败返回 401、不会到达处理器，也不会泄露解析原因。
func TestHTTPMiddlewareRejectsMissingAndInvalid(t *testing.T) {
	cases := []struct {
		name  string
		token string
	}{
		{"missing", ""},
		{"invalid", "not-a-jwt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, mw := httpFixture(t, "header:Authorization:Bearer ")
			called := false
			h := mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if called {
				t.Fatal("handler must not run on an authentication failure")
			}
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if body := strings.ToLower(rec.Body.String()); strings.Contains(body, "signature") || strings.Contains(body, "parse") {
				t.Fatalf("body leaks the failure reason: %q", rec.Body.String())
			}
		})
	}
}

// TestHTTPMiddlewareCustomErrorHandler proves the hook receives the original
// sentinel. | TestHTTPMiddlewareCustomErrorHandler 证明钩子收到原始哨兵错误。
func TestHTTPMiddlewareCustomErrorHandler(t *testing.T) {
	var got error
	mw := HTTPMiddleware(HTTPMiddlewareOptions{
		KeyFunc: testKeyFunc(),
		ErrorHandler: func(w http.ResponseWriter, err error) {
			got = err
			w.WriteHeader(http.StatusTeapot)
		},
	})
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if !errors.Is(got, corejwt.ErrTokenNotFound) {
		t.Fatalf("error = %v, want ErrTokenNotFound", got)
	}
	if rec.Code != http.StatusTeapot {
		t.Fatalf("status = %d, want 418", rec.Code)
	}
}

// TestHTTPMiddlewareNilKeyFunc proves a nil KeyFunc takes the error path instead of
// panicking. | TestHTTPMiddlewareNilKeyFunc 证明 KeyFunc 为空时走错误分支而不是 panic。
func TestHTTPMiddlewareNilKeyFunc(t *testing.T) {
	var got error
	called := false
	mw := HTTPMiddleware(HTTPMiddlewareOptions{
		ErrorHandler: func(w http.ResponseWriter, err error) {
			got = err
			w.WriteHeader(http.StatusUnauthorized)
		},
	})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+signTestToken(t, map[string]any{"sub": "alice"}))
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(rec, req)
	if called {
		t.Fatal("handler must not run when KeyFunc is nil")
	}
	if !errors.Is(got, corejwt.ErrNoKeyFunc) {
		t.Fatalf("error = %v, want ErrNoKeyFunc", got)
	}
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// TestHTTPMiddlewareInvalidTokenLookup proves a malformed specification is reported as
// corejwt.ErrBadTokenLookup. | TestHTTPMiddlewareInvalidTokenLookup 证明非法配置以
// corejwt.ErrBadTokenLookup 上报。
func TestHTTPMiddlewareInvalidTokenLookup(t *testing.T) {
	var got error
	called := false
	mw := HTTPMiddleware(HTTPMiddlewareOptions{
		KeyFunc:     testKeyFunc(),
		TokenLookup: "cookie:",
		ErrorHandler: func(w http.ResponseWriter, err error) {
			got = err
			w.WriteHeader(http.StatusBadRequest)
		},
	})
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if called {
		t.Fatal("handler must not run for an invalid TokenLookup")
	}
	if !errors.Is(got, corejwt.ErrBadTokenLookup) {
		t.Fatalf("error = %v, want ErrBadTokenLookup", got)
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

// TestFromRequestMissing proves FromRequest reports absence for a nil request and for a
// request without a verified token. | TestFromRequestMissing 证明 FromRequest 对空请求与没有
// 已校验令牌的请求报告不存在。
func TestFromRequestMissing(t *testing.T) {
	if tok, ok := FromRequest(nil); ok || tok != nil {
		t.Fatalf("FromRequest(nil) = (%v, %v), want (nil, false)", tok, ok)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if tok, ok := FromRequest(req); ok || tok != nil {
		t.Fatalf("FromRequest(req) = (%v, %v), want (nil, false)", tok, ok)
	}
}
