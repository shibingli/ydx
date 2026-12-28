package rbac

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/shibingli/ydx/auth"
	corerbac "github.com/shibingli/ydx/auth/authz/rbac"
)

func TestRequireHTTPMiddleware(t *testing.T) {
	engine := corerbac.New()
	mustAddRole(t, engine, corerbac.Role{Name: "viewer", Permissions: []string{"post:read"}})
	mustAssign(t, engine, corerbac.Assignment{Subject: "alice", Role: "viewer"})
	mustAddPolicy(t, engine, corerbac.Policy{ID: "api-read", Effect: corerbac.EffectPermit, Resource: "/api/*", Action: "read"})

	mux := http.NewServeMux()
	mux.HandleFunc("/api/posts", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/other", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cases := []struct {
		name      string
		principal *auth.Principal
		handler   func() http.Handler
		target    string
		want      int
	}{
		{
			name:    "missing principal",
			handler: func() http.Handler { return RequireHTTP(engine, "post:read", nil)(mux) },
			target:  "/api/posts",
			want:    http.StatusUnauthorized,
		},
		{
			name:      "allowed",
			principal: &auth.Principal{Subject: "alice"},
			handler:   func() http.Handler { return RequireHTTP(engine, "post:read", nil)(mux) },
			target:    "/api/posts",
			want:      http.StatusOK,
		},
		{
			name:      "denied",
			principal: &auth.Principal{Subject: "bob"},
			handler:   func() http.Handler { return RequireHTTP(engine, "post:read", nil)(mux) },
			target:    "/api/posts",
			want:      http.StatusForbidden,
		},
		{
			name:      "resource callback allows",
			principal: &auth.Principal{Subject: "alice"},
			handler: func() http.Handler {
				return RequireHTTP(engine, "read", func(r *http.Request) string { return r.URL.Path })(mux)
			},
			target: "/api/posts",
			want:   http.StatusOK,
		},
		{
			name:      "resource callback denies",
			principal: &auth.Principal{Subject: "alice"},
			handler: func() http.Handler {
				return RequireHTTP(engine, "read", func(r *http.Request) string { return r.URL.Path })(mux)
			},
			target: "/other",
			want:   http.StatusForbidden,
		},
		{
			name:      "require any",
			principal: &auth.Principal{Subject: "alice"},
			handler: func() http.Handler {
				return RequireAnyHTTP(engine, []string{"post:write", "post:read"}, nil)(mux)
			},
			target: "/api/posts",
			want:   http.StatusOK,
		},
		{
			name:      "require all denied",
			principal: &auth.Principal{Subject: "alice"},
			handler: func() http.Handler {
				return RequireAllHTTP(engine, []string{"post:read", "post:write"}, nil)(mux)
			},
			target: "/api/posts",
			want:   http.StatusForbidden,
		},
		{
			name:      "nil engine",
			principal: &auth.Principal{Subject: "alice"},
			handler: func() http.Handler {
				return RequireHTTP(nil, "post:read", nil)(mux)
			},
			target: "/api/posts",
			want:   http.StatusInternalServerError,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, testCase.target, nil)
			if testCase.principal != nil {
				request = request.WithContext(auth.ContextWithPrincipal(request.Context(), testCase.principal))
			}
			recorder := httptest.NewRecorder()
			testCase.handler().ServeHTTP(recorder, request)
			if recorder.Code != testCase.want {
				t.Fatalf("status = %d want %d body=%s", recorder.Code, testCase.want, recorder.Body.String())
			}
		})
	}
}

func TestRequireHTTPCustomErrorHandler(t *testing.T) {
	engine := corerbac.New()
	mustAddRole(t, engine, corerbac.Role{Name: "viewer", Permissions: []string{"post:read"}})
	mustAssign(t, engine, corerbac.Assignment{Subject: "alice", Role: "viewer"})

	var captured error
	mux := http.NewServeMux()
	mux.HandleFunc("/posts", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := RequireHTTP(engine, "post:write", nil, WithHTTPErrorHandler(func(w http.ResponseWriter, _ *http.Request, err error) {
		captured = err
		w.WriteHeader(http.StatusTeapot)
	}))(mux)

	request := httptest.NewRequest(http.MethodGet, "/posts", nil)
	request = request.WithContext(auth.ContextWithPrincipal(request.Context(), &auth.Principal{Subject: "alice"}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusTeapot {
		t.Fatalf("status = %d want %d", recorder.Code, http.StatusTeapot)
	}
	if !errors.Is(captured, auth.ErrForbidden) {
		t.Fatalf("captured error = %v want auth.ErrForbidden", captured)
	}
}

// TestRequireHTTPPropagatesRequestCancellation verifies the net/http middlewares authorize with
// the incoming request context. | TestRequireHTTPPropagatesRequestCancellation 验证 net/http
// 中间件使用传入的请求上下文进行授权。
func TestRequireHTTPPropagatesRequestCancellation(t *testing.T) {
	engine := corerbac.New()
	mustAddRole(t, engine, corerbac.Role{Name: "viewer", Permissions: []string{"post:read", "post:write"}})
	mustAssign(t, engine, corerbac.Assignment{Subject: "alice", Role: "viewer"})
	principal := &auth.Principal{Subject: "alice"}

	cases := []struct {
		name    string
		handler func(HTTPErrorHandler, http.Handler) http.Handler
		context func() (context.Context, context.CancelFunc)
		want    error
	}{
		{
			name: "require canceled",
			handler: func(handler HTTPErrorHandler, next http.Handler) http.Handler {
				return RequireHTTP(engine, "post:read", nil, WithHTTPErrorHandler(handler))(next)
			},
			context: canceledContext,
			want:    context.Canceled,
		},
		{
			name: "require any canceled",
			handler: func(handler HTTPErrorHandler, next http.Handler) http.Handler {
				return RequireAnyHTTP(engine, []string{"post:read", "post:write"}, nil, WithHTTPErrorHandler(handler))(next)
			},
			context: canceledContext,
			want:    context.Canceled,
		},
		{
			name: "require all canceled",
			handler: func(handler HTTPErrorHandler, next http.Handler) http.Handler {
				return RequireAllHTTP(engine, []string{"post:read", "post:write"}, nil, WithHTTPErrorHandler(handler))(next)
			},
			context: canceledContext,
			want:    context.Canceled,
		},
		{
			name: "require deadline exceeded",
			handler: func(handler HTTPErrorHandler, next http.Handler) http.Handler {
				return RequireHTTP(engine, "post:read", nil, WithHTTPErrorHandler(handler))(next)
			},
			context: expiredContext,
			want:    context.DeadlineExceeded,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var captured error
			nextCalled := false
			next := nextOKHandler(&nextCalled)
			ctx, cancel := testCase.context()
			defer cancel()
			principalCtx := auth.ContextWithPrincipal(ctx, principal)
			request := httptest.NewRequest(http.MethodGet, "/posts", nil).WithContext(principalCtx)
			recorder := httptest.NewRecorder()
			testCase.handler(func(w http.ResponseWriter, _ *http.Request, err error) {
				captured = err
				w.WriteHeader(http.StatusTeapot)
			}, next).ServeHTTP(recorder, request)
			if nextCalled {
				t.Fatal("protected handler ran for a canceled request | 已取消的请求仍执行了受保护处理器")
			}
			if recorder.Code != http.StatusTeapot {
				t.Fatalf("status = %d want %d", recorder.Code, http.StatusTeapot)
			}
			if !errors.Is(captured, corerbac.ErrCanceled) {
				t.Fatalf("captured error = %v want ErrCanceled", captured)
			}
			if !errors.Is(captured, testCase.want) {
				t.Fatalf("captured error = %v want %v", captured, testCase.want)
			}
		})
	}
}

// nextOKHandler returns a handler that records whether it ran. | nextOKHandler 返回记录是否执行的处理器。
func nextOKHandler(called *bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if called != nil {
			*called = true
		}
		w.WriteHeader(http.StatusOK)
	})
}
