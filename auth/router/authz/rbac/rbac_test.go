package rbac

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth"
	corerbac "github.com/shibingli/ydx/auth/authz/rbac"
	ydxrouter "github.com/shibingli/ydx/router"
)

func mustAddRole(t *testing.T, engine *corerbac.Engine, role corerbac.Role) {
	t.Helper()
	if err := engine.AddRole(context.Background(), role); err != nil {
		t.Fatalf("AddRole(%q): %v", role.Name, err)
	}
}

// mustAssign adds an assignment or fails the test. | mustAssign 添加分配，失败时终止测试。
func mustAssign(t *testing.T, engine *corerbac.Engine, assignment corerbac.Assignment) {
	t.Helper()
	if err := engine.Assign(context.Background(), assignment); err != nil {
		t.Fatalf("Assign(%q, %q): %v", assignment.Subject, assignment.Role, err)
	}
}

// mustAddPolicy adds a policy or fails the test. | mustAddPolicy 添加策略，失败时终止测试。
func mustAddPolicy(t *testing.T, engine *corerbac.Engine, policy corerbac.Policy) {
	t.Helper()
	if err := engine.AddPolicy(context.Background(), policy); err != nil {
		t.Fatalf("AddPolicy(%q): %v", policy.ID, err)
	}
}

// injectPrincipal attaches principal to the request context for PrincipalFromRequest. | injectPrincipal
// 把主体附加到请求上下文，供 PrincipalFromRequest 读取。
func injectPrincipal(principal *auth.Principal) ydxrouter.Middleware {
	return func(c *ydxrouter.Ctx) {
		c.Request = c.Request.WithContext(auth.ContextWithPrincipal(c.Request.Context(), principal))
		c.Next()
	}
}

// okRouterHandler writes 200 OK. | okRouterHandler 写出 200 OK。
func okRouterHandler(c *ydxrouter.Ctx) {
	_ = c.String(http.StatusOK, "ok")
}

// newRouterWithPrincipal returns a router that optionally injects principal. | newRouterWithPrincipal
// 返回可选注入主体的路由。
func newRouterWithPrincipal(principal *auth.Principal) *ydxrouter.Router {
	r := ydxrouter.New()
	if principal != nil {
		r.Use(injectPrincipal(principal))
	}
	return r
}

// serveRouter runs one router request. | serveRouter 执行一次路由请求。
func serveRouter(r *ydxrouter.Router, target string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, target, nil)
	recorder := httptest.NewRecorder()
	r.ServeHTTP(recorder, request)
	return recorder
}
func TestRequireRouterMiddleware(t *testing.T) {
	engine := corerbac.New()
	mustAddRole(t, engine, corerbac.Role{Name: "viewer", Permissions: []string{"post:read"}})
	mustAssign(t, engine, corerbac.Assignment{Subject: "alice", Role: "viewer"})
	mustAddPolicy(t, engine, corerbac.Policy{ID: "api-read", Effect: corerbac.EffectPermit, Resource: "/api/*", Action: "read"})
	mustAddPolicy(t, engine, corerbac.Policy{
		ID:     "named-profile",
		Effect: corerbac.EffectPermit,
		Action: "profile:read",
		Conditions: []corerbac.Condition{
			{Key: "subject.username", Operator: corerbac.OperatorEquals, Value: "alice"},
		},
	})

	cases := []struct {
		name       string
		principal  *auth.Principal
		middleware func() ydxrouter.Middleware
		target     string
		want       int
	}{
		{
			name:       "missing principal",
			middleware: func() ydxrouter.Middleware { return Require(engine, "post:read", nil) },
			target:     "/api/posts",
			want:       http.StatusUnauthorized,
		},
		{
			name:       "allowed",
			principal:  &auth.Principal{Subject: "alice"},
			middleware: func() ydxrouter.Middleware { return Require(engine, "post:read", nil) },
			target:     "/api/posts",
			want:       http.StatusOK,
		},
		{
			name:       "denied",
			principal:  &auth.Principal{Subject: "bob"},
			middleware: func() ydxrouter.Middleware { return Require(engine, "post:read", nil) },
			target:     "/api/posts",
			want:       http.StatusForbidden,
		},
		{
			name:      "resource callback allows",
			principal: &auth.Principal{Subject: "alice"},
			middleware: func() ydxrouter.Middleware {
				return Require(engine, "read", func(c *ydxrouter.Ctx) string { return c.Request.URL.Path })
			},
			target: "/api/posts",
			want:   http.StatusOK,
		},
		{
			name:      "resource callback denies",
			principal: &auth.Principal{Subject: "alice"},
			middleware: func() ydxrouter.Middleware {
				return Require(engine, "read", func(c *ydxrouter.Ctx) string { return c.Request.URL.Path })
			},
			target: "/other",
			want:   http.StatusForbidden,
		},
		{
			name:      "principal attributes satisfy policy condition",
			principal: &auth.Principal{Subject: "alice", Username: "alice"},
			middleware: func() ydxrouter.Middleware {
				return Require(engine, "profile:read", nil)
			},
			target: "/api/posts",
			want:   http.StatusOK,
		},
		{
			name:      "other principal fails policy condition",
			principal: &auth.Principal{Subject: "bob", Username: "bobby"},
			middleware: func() ydxrouter.Middleware {
				return Require(engine, "profile:read", nil)
			},
			target: "/api/posts",
			want:   http.StatusForbidden,
		},
		{
			name:      "require any",
			principal: &auth.Principal{Subject: "alice"},
			middleware: func() ydxrouter.Middleware {
				return RequireAny(engine, []string{"post:write", "post:read"}, nil)
			},
			target: "/api/posts",
			want:   http.StatusOK,
		},
		{
			name:      "require all denied",
			principal: &auth.Principal{Subject: "alice"},
			middleware: func() ydxrouter.Middleware {
				return RequireAll(engine, []string{"post:read", "post:write"}, nil)
			},
			target: "/api/posts",
			want:   http.StatusForbidden,
		},
		{
			name:      "require all empty denied",
			principal: &auth.Principal{Subject: "alice"},
			middleware: func() ydxrouter.Middleware {
				return RequireAll(engine, nil, nil)
			},
			target: "/api/posts",
			want:   http.StatusForbidden,
		},
		{
			name:      "nil engine",
			principal: &auth.Principal{Subject: "alice"},
			middleware: func() ydxrouter.Middleware {
				return Require(nil, "post:read", nil)
			},
			target: "/api/posts",
			want:   http.StatusInternalServerError,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			r := newRouterWithPrincipal(testCase.principal)
			r.GET(testCase.target, okRouterHandler, testCase.middleware())
			recorder := serveRouter(r, testCase.target)
			if recorder.Code != testCase.want {
				t.Fatalf("status = %d want %d body=%s", recorder.Code, testCase.want, recorder.Body.String())
			}
		})
	}
}

func TestRequireRouterPrincipalRoles(t *testing.T) {
	engine := corerbac.New()
	mustAddRole(t, engine, corerbac.Role{Name: "editor", Permissions: []string{"post:write"}})
	r := newRouterWithPrincipal(&auth.Principal{Subject: "eve", Roles: []string{"editor"}})
	r.GET("/posts", okRouterHandler, Require(engine, "post:write", nil))
	if recorder := serveRouter(r, "/posts"); recorder.Code != http.StatusOK {
		t.Fatalf("role from principal status = %d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestRequireRouterCustomErrorHandler(t *testing.T) {
	engine := corerbac.New()
	mustAddRole(t, engine, corerbac.Role{Name: "viewer", Permissions: []string{"post:read"}})
	mustAssign(t, engine, corerbac.Assignment{Subject: "alice", Role: "viewer"})

	var captured error
	r := newRouterWithPrincipal(&auth.Principal{Subject: "alice"})
	r.GET("/posts", okRouterHandler, Require(engine, "post:write", nil, WithErrorHandler(func(c *ydxrouter.Ctx, err error) {
		captured = err
		_ = c.JSON(http.StatusTeapot, map[string]string{"error": "custom"})
	})))
	recorder := serveRouter(r, "/posts")
	if recorder.Code != http.StatusTeapot {
		t.Fatalf("status = %d want %d", recorder.Code, http.StatusTeapot)
	}
	if !errors.Is(captured, auth.ErrForbidden) {
		t.Fatalf("captured error = %v want auth.ErrForbidden", captured)
	}
}

func TestEnvironmentOperandsInMiddleware(t *testing.T) {
	engine := corerbac.New()
	mustAddPolicy(t, engine, corerbac.Policy{
		ID:     "api-get",
		Effect: corerbac.EffectPermit,
		Action: "read",
		Conditions: []corerbac.Condition{
			{Key: "env.method", Operator: corerbac.OperatorEquals, Value: http.MethodGet},
			{Key: "env.path", Operator: corerbac.OperatorEquals, Value: "/api/posts"},
		},
	})

	r := newRouterWithPrincipal(&auth.Principal{Subject: "alice"})
	r.GET("/api/posts", okRouterHandler, Require(engine, "read", nil))
	if recorder := serveRouter(r, "/api/posts"); recorder.Code != http.StatusOK {
		t.Fatalf("environment condition status = %d body=%s", recorder.Code, recorder.Body.String())
	}
}

// serveRouterContext runs one router request with ctx. | serveRouterContext 使用 ctx 执行一次路由请求。
func serveRouterContext(r *ydxrouter.Router, target string, ctx context.Context) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx)
	recorder := httptest.NewRecorder()
	r.ServeHTTP(recorder, request)
	return recorder
}

// canceledContext returns an already canceled context. | canceledContext 返回已取消的上下文。
func canceledContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx, func() {}
}

// expiredContext returns a context whose deadline has already passed. | expiredContext 返回截止时间已过的上下文。
func expiredContext() (context.Context, context.CancelFunc) {
	return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
}

// TestRequireRouterPropagatesRequestCancellation verifies the router middlewares authorize with
// the incoming request context instead of a detached background context. | TestRequireRouterPropagatesRequestCancellation
// 验证路由中间件使用传入的请求上下文而非脱离的后台上下文进行授权。
func TestRequireRouterPropagatesRequestCancellation(t *testing.T) {
	engine := corerbac.New()
	mustAddRole(t, engine, corerbac.Role{Name: "viewer", Permissions: []string{"post:read", "post:write"}})
	mustAssign(t, engine, corerbac.Assignment{Subject: "alice", Role: "viewer"})
	principal := &auth.Principal{Subject: "alice"}

	cases := []struct {
		name       string
		middleware func(handler ErrorHandler) ydxrouter.Middleware
		context    func() (context.Context, context.CancelFunc)
		want       error
	}{
		{
			name: "require canceled",
			middleware: func(handler ErrorHandler) ydxrouter.Middleware {
				return Require(engine, "post:read", nil, WithErrorHandler(handler))
			},
			context: canceledContext,
			want:    context.Canceled,
		},
		{
			name: "require any canceled",
			middleware: func(handler ErrorHandler) ydxrouter.Middleware {
				return RequireAny(engine, []string{"post:read", "post:write"}, nil, WithErrorHandler(handler))
			},
			context: canceledContext,
			want:    context.Canceled,
		},
		{
			name: "require all canceled",
			middleware: func(handler ErrorHandler) ydxrouter.Middleware {
				return RequireAll(engine, []string{"post:read", "post:write"}, nil, WithErrorHandler(handler))
			},
			context: canceledContext,
			want:    context.Canceled,
		},
		{
			name: "require deadline exceeded",
			middleware: func(handler ErrorHandler) ydxrouter.Middleware {
				return Require(engine, "post:read", nil, WithErrorHandler(handler))
			},
			context: expiredContext,
			want:    context.DeadlineExceeded,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var captured error
			nextCalled := false
			r := newRouterWithPrincipal(principal)
			r.GET("/posts", func(c *ydxrouter.Ctx) {
				nextCalled = true
				_ = c.String(http.StatusOK, "ok")
			}, testCase.middleware(func(c *ydxrouter.Ctx, err error) {
				captured = err
				_ = c.JSON(http.StatusTeapot, map[string]string{"error": "canceled"})
			}))
			ctx, cancel := testCase.context()
			defer cancel()
			recorder := serveRouterContext(r, "/posts", ctx)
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

// TestRequireRouterAbortsDeniedChain verifies a rejected request never reaches the protected
// handler. The YD router continues the dispatch loop after a middleware returns, so the middleware
// must abort explicitly. | TestRequireRouterAbortsDeniedChain 验证被拒绝的请求绝不会到达受保护
// 处理器。YD 路由在中间件返回后会继续调度循环，因此中间件必须显式中止。
func TestRequireRouterAbortsDeniedChain(t *testing.T) {
	engine := corerbac.New()
	mustAddRole(t, engine, corerbac.Role{Name: "viewer", Permissions: []string{"post:read"}})
	mustAssign(t, engine, corerbac.Assignment{Subject: "alice", Role: "viewer"})

	cases := []struct {
		name      string
		principal *auth.Principal
		build     func() ydxrouter.Middleware
		want      int
	}{
		{
			name:  "missing principal",
			build: func() ydxrouter.Middleware { return Require(engine, "post:read", nil) },
			want:  http.StatusUnauthorized,
		},
		{
			name:      "denied principal",
			principal: &auth.Principal{Subject: "bob"},
			build:     func() ydxrouter.Middleware { return Require(engine, "post:read", nil) },
			want:      http.StatusForbidden,
		},
		{
			name:      "require any denied",
			principal: &auth.Principal{Subject: "bob"},
			build: func() ydxrouter.Middleware {
				return RequireAny(engine, []string{"post:write", "post:delete"}, nil)
			},
			want: http.StatusForbidden,
		},
		{
			name:      "require all denied",
			principal: &auth.Principal{Subject: "alice"},
			build: func() ydxrouter.Middleware {
				return RequireAll(engine, []string{"post:read", "post:write"}, nil)
			},
			want: http.StatusForbidden,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			called := false
			r := newRouterWithPrincipal(testCase.principal)
			r.GET("/posts", func(c *ydxrouter.Ctx) {
				called = true
				_ = c.String(http.StatusOK, "ok")
			}, testCase.build())
			recorder := serveRouter(r, "/posts")
			if called {
				t.Fatal("protected handler ran after authorization was denied | 授权被拒绝后仍执行了受保护处理器")
			}
			if recorder.Code != testCase.want {
				t.Fatalf("status = %d want %d body=%s", recorder.Code, testCase.want, recorder.Body.String())
			}
		})
	}
}
