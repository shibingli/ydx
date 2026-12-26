package router_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/shibingli/ydx/log"
	ydxrouter "github.com/shibingli/ydx/router"
	"github.com/shibingli/ydx/waf"
	wafrouter "github.com/shibingli/ydx/waf/router"
)

// newWAF builds a blocking WAF for the adapter tests.
// newWAF 为适配器测试构建阻断型 WAF。
func newWAF(t *testing.T) *waf.WAF {
	t.Helper()
	instance, err := waf.New(waf.Options{
		Directives: []string{
			`SecRule REQUEST_URI "@contains /forbidden" "id:9901,phase:1,deny,status:403"`,
		},
		Logger: log.New(log.Options{Writer: io.Discard, Level: log.ErrorLevel}),
	})
	if err != nil {
		t.Fatalf("waf.New: %v", err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	return instance
}

// TestYDRouterMiddleware verifies the YD router adapter blocks and allows.
// TestYDRouterMiddleware 验证 YD 路由适配器的阻断与放行。
func TestYDRouterMiddleware(t *testing.T) {
	engine := newWAF(t)
	r := ydxrouter.New()
	r.Use(wafrouter.Middleware(engine))
	r.GET("/forbidden", func(c *ydxrouter.Ctx) {
		c.String(http.StatusOK, "unreachable")
	})
	r.GET("/allowed", func(c *ydxrouter.Ctx) {
		c.String(http.StatusOK, "allowed")
	})
	blocked := httptest.NewRecorder()
	r.ServeHTTP(blocked, httptest.NewRequest(http.MethodGet, "/forbidden", nil))
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("blocked status = %d", blocked.Code)
	}
	allowed := httptest.NewRecorder()
	r.ServeHTTP(allowed, httptest.NewRequest(http.MethodGet, "/allowed", nil))
	if allowed.Code != http.StatusOK || allowed.Body.String() != "allowed" {
		t.Fatalf("allowed status=%d body=%q", allowed.Code, allowed.Body.String())
	}
}

// TestNetHTTPMiddleware verifies the native net/http adapter.
// TestNetHTTPMiddleware 验证原生 net/http 适配器。
func TestNetHTTPMiddleware(t *testing.T) {
	engine := newWAF(t)
	handler := wafrouter.HTTPMiddleware(engine, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(rw, "ok")
	}))
	blocked := httptest.NewRecorder()
	handler.ServeHTTP(blocked, httptest.NewRequest(http.MethodGet, "/forbidden", nil))
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("blocked status = %d", blocked.Code)
	}
	allowed := httptest.NewRecorder()
	handler.ServeHTTP(allowed, httptest.NewRequest(http.MethodGet, "/allowed", nil))
	if allowed.Code != http.StatusOK || allowed.Body.String() != "ok" {
		t.Fatalf("allowed status=%d body=%q", allowed.Code, allowed.Body.String())
	}
}

// TestNilEngineFailsClosed verifies nil engines never reach the next handler.
// TestNilEngineFailsClosed 验证空 engine 绝不进入后续处理器。
func TestNilEngineFailsClosed(t *testing.T) {
	r := ydxrouter.New()
	called := false
	r.Use(wafrouter.Middleware(nil))
	r.GET("/x", func(c *ydxrouter.Ctx) {
		called = true
		c.String(http.StatusOK, "unreachable")
	})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if called || rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("called=%v status=%d", called, rec.Code)
	}
}
