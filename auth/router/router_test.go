package router

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth"
	ydxrouter "github.com/shibingli/ydx/router"
)

// testClock is a concurrency-safe clock for deterministic tests. | testClock 是用于确定性测试的并发安全时钟。
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

// Now returns the current fake time. | Now 返回当前假时间。
func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the fake clock. | Advance 推进假时钟。
func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// newTestSessionManager returns a manager with in-memory stores. | newTestSessionManager 返回使用内存
// 存储的管理器。
func newTestSessionManager(t *testing.T, clock *testClock, config auth.SessionConfig) (*auth.SessionManager, *auth.MemoryUserStore) {
	t.Helper()
	users := auth.NewMemoryUserStore()
	manager, err := auth.NewSessionManager(auth.NewMemorySessionStore(), users, config)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	if clock != nil {
		manager.SetClock(clock.Now)
	}
	return manager, users
}

// createTestUser creates an active user. | createTestUser 创建活跃用户。
func createTestUser(t *testing.T, users auth.UserStore, id string) *auth.User {
	t.Helper()
	user := &auth.User{ID: id, Username: id, Status: auth.UserActive, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := users.CreateUser(context.Background(), user); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return user
}

// rotatedCookie returns the named cookie from a recorded response. | rotatedCookie 从记录的响应中
// 返回指定名称的 Cookie。
func rotatedCookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

// principalMiddleware attaches principal to the request context and continues. | principalMiddleware
// 把主体附加到请求上下文并继续。
func principalMiddleware(principal *auth.Principal) ydxrouter.Middleware {
	return func(c *ydxrouter.Ctx) {
		c.Request = c.Request.WithContext(auth.ContextWithPrincipal(c.Request.Context(), principal))
		c.Next()
	}
}

func TestIsUnsafeMethod(t *testing.T) {
	if !isUnsafeMethod(http.MethodPost) || !isUnsafeMethod("put") || !isUnsafeMethod(http.MethodPatch) || !isUnsafeMethod(http.MethodDelete) {
		t.Fatal("unsafe method not detected")
	}
	if isUnsafeMethod(http.MethodGet) || isUnsafeMethod(http.MethodHead) || isUnsafeMethod(http.MethodOptions) {
		t.Fatal("safe method flagged unsafe")
	}
}

func TestWriteHTTPError(t *testing.T) {
	w := httptest.NewRecorder()
	writeHTTPError(w, http.StatusTeapot, "oops")
	if w.Code != http.StatusTeapot || w.Header().Get("Cache-Control") != "no-store" ||
		w.Header().Get("Content-Type") != "application/json; charset=utf-8" ||
		w.Body.String() != `{"error":"oops"}` {
		t.Fatalf("writeHTTPError response = %d %v %s", w.Code, w.Header(), w.Body.String())
	}
}
