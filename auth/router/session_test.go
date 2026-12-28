package router

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth"
	ydxrouter "github.com/shibingli/ydx/router"
)

// testService returns a Service with fast Argon2id parameters for tests. | testService 返回使用快速
// Argon2id 参数的测试服务。
func testService(t *testing.T) *auth.Service {
	t.Helper()
	hasher, err := auth.NewArgon2idHasher(auth.Argon2idConfig{Time: 1, Memory: 8 * 1024, Threads: 1, KeyLength: 32, SaltLength: 16})
	if err != nil {
		t.Fatalf("hasher: %v", err)
	}
	svc, err := auth.New(auth.Config{
		Stores:    auth.NewMemoryStores(),
		Passwords: hasher,
		Session: auth.SessionConfig{
			CookieName:      "test_session",
			Path:            "/",
			IdleTimeout:     time.Hour,
			AbsoluteTimeout: time.Hour,
		},
		Lockout:       auth.LockoutPolicy{MaxAttempts: 3, BaseLockout: time.Second, MaxLockout: time.Minute},
		ResetTokenTTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return svc
}

func TestSessionMiddlewareRouterAndNetHTTP(t *testing.T) {
	svc := testService(t)
	ctx := context.Background()
	user, err := svc.Register(ctx, auth.RegisterInput{Username: "grace", Password: "session password"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	session, err := svc.Sessions().Create(ctx, user.ID, "app", nil, []string{"pwd"}, "")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	r := ydxrouter.New()
	r.Use(Middleware(svc.Sessions(), SessionOptions{RequireSession: true}))
	r.GET("/me", func(c *ydxrouter.Ctx) {
		principal, ok := PrincipalFromCtx(c)
		if !ok {
			_ = c.JSON(http.StatusInternalServerError, "missing principal")
			return
		}
		_ = c.JSON(http.StatusOK, map[string]string{"sub": principal.Subject})
	})
	req := httptest.NewRequest(http.MethodGet, "/me", nil)
	req.AddCookie(httpCookie(svc.Sessions().Cookie(session)))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("router status = %d body=%s", w.Code, w.Body.String())
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/me", func(w http.ResponseWriter, req *http.Request) {
		principal, ok := PrincipalFromRequest(req)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(principal.Subject))
	})
	handler := HTTPMiddleware(svc.Sessions(), SessionOptions{RequireSession: true})(mux)
	req = httptest.NewRequest(http.MethodGet, "/me", nil)
	req.AddCookie(httpCookie(svc.Sessions().Cookie(session)))
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Body.String() != user.ID {
		t.Fatalf("http status = %d body=%s", w.Code, w.Body.String())
	}
}

func TestSessionMiddlewareAutoRotates(t *testing.T) {
	base := time.Date(2026, 9, 1, 8, 0, 0, 0, time.UTC)
	clock := &testClock{now: base}
	manager, users := newTestSessionManager(t, clock, auth.SessionConfig{
		AbsoluteTimeout: time.Hour,
		IdleTimeout:     30 * time.Minute,
		RotateAfter:     10 * time.Minute,
		TouchInterval:   30 * time.Second,
	})
	user := createTestUser(t, users, "user-rotate-router")
	ctx := context.Background()
	session, err := manager.Create(ctx, user.ID, "app", nil, []string{"pwd"}, "urn:acr:1")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	oldCSRF := session.CSRFSecret
	clock.Advance(11 * time.Minute)
	now := clock.Now()

	var handlerSession *auth.Session
	r := ydxrouter.New()
	r.Use(Middleware(manager, SessionOptions{RequireSession: true}))
	r.GET("/me", func(c *ydxrouter.Ctx) {
		stored, ok := SessionFromCtx(c)
		if !ok {
			t.Error("session missing from router context")
			return
		}
		principal, ok := PrincipalFromCtx(c)
		if !ok {
			t.Error("principal missing from router context")
			return
		}
		handlerSession = stored
		if stored.ID == session.ID {
			t.Errorf("handler saw the old session id %q", stored.ID)
		}
		if principal.SessionID != stored.ID {
			t.Errorf("principal session = %q, context session = %q", principal.SessionID, stored.ID)
		}
		if !principal.AuthTime.Equal(base) {
			t.Errorf("auth time = %v, want %v", principal.AuthTime, base)
		}
		if !principal.IssuedAt.Equal(now) {
			t.Errorf("issued at = %v, want %v", principal.IssuedAt, now)
		}
		if stored.CSRFSecret != oldCSRF {
			t.Errorf("automatic rotation changed the CSRF secret")
		}
		if !stored.AuthenticatedAt.Equal(base) {
			t.Errorf("authenticated at = %v, want %v", stored.AuthenticatedAt, base)
		}
		_ = c.JSON(http.StatusOK, "ok")
	})

	req := httptest.NewRequest(http.MethodGet, "/me", nil)
	req.AddCookie(httpCookie(manager.Cookie(session)))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body.String())
	}
	cookie := rotatedCookie(w, manager.Config().CookieName)
	if cookie == nil {
		t.Fatal("automatic rotation did not set a cookie")
	}
	if cookie.Value == session.ID || cookie.Value == "" {
		t.Fatalf("cookie value = %q, want a fresh id", cookie.Value)
	}
	if cookie.Path != "/" || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Secure {
		t.Fatalf("cookie attributes = %+v", cookie)
	}
	if cookie.MaxAge <= 0 || cookie.Expires.IsZero() {
		t.Fatalf("cookie lifetime = MaxAge %d Expires %v", cookie.MaxAge, cookie.Expires)
	}
	if !cookie.Expires.Equal(now.Add(time.Hour)) {
		t.Fatalf("cookie expires = %v, want %v", cookie.Expires, now.Add(time.Hour))
	}
	if handlerSession == nil || handlerSession.ID != cookie.Value {
		t.Fatalf("handler session = %+v, cookie = %q", handlerSession, cookie.Value)
	}

	if _, err := manager.Validate(ctx, session.ID); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("old session = %v, want ErrSessionRevoked", err)
	}
	rotated, err := manager.Validate(ctx, cookie.Value)
	if err != nil {
		t.Fatalf("rotated session: %v", err)
	}
	if rotated.CSRFSecret != oldCSRF || !rotated.AuthenticatedAt.Equal(base) || !rotated.CreatedAt.Equal(now) {
		t.Fatalf("rotated session = %+v", rotated)
	}

	// Explicit rotation keeps its historical behavior and issues a fresh CSRF secret. | 显式轮换保持
	// 既有行为并生成新的 CSRF 密钥。
	explicit, err := manager.Rotate(ctx, rotated.ID)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if explicit.CSRFSecret == oldCSRF {
		t.Fatal("explicit rotation reused the CSRF secret")
	}
	if !explicit.AuthenticatedAt.Equal(base) {
		t.Fatalf("explicit rotation lost auth time: %v", explicit.AuthenticatedAt)
	}
}

func TestSessionHTTPMiddlewareAutoRotates(t *testing.T) {
	base := time.Date(2026, 9, 2, 8, 0, 0, 0, time.UTC)
	clock := &testClock{now: base}
	manager, users := newTestSessionManager(t, clock, auth.SessionConfig{
		AbsoluteTimeout: time.Hour,
		RotateAfter:     10 * time.Minute,
		TouchInterval:   time.Hour,
	})
	user := createTestUser(t, users, "user-rotate-http")
	ctx := context.Background()
	session, err := manager.Create(ctx, user.ID, "", nil, nil, "")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	clock.Advance(11 * time.Minute)

	var seenID string
	handler := HTTPMiddleware(manager, SessionOptions{RequireSession: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := PrincipalFromRequest(r)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		seenID = principal.SessionID
		if !principal.AuthTime.Equal(base) {
			t.Errorf("auth time = %v, want %v", principal.AuthTime, base)
		}
		if stored, ok := auth.SessionFromContext(r.Context()); !ok || stored.ID != principal.SessionID {
			t.Errorf("context session = %+v %v, principal session = %q", stored, ok, principal.SessionID)
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(httpCookie(manager.Cookie(session)))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d", w.Code)
	}
	cookie := rotatedCookie(w, manager.Config().CookieName)
	if cookie == nil || cookie.Value == session.ID {
		t.Fatalf("rotation cookie = %+v", cookie)
	}
	if seenID != cookie.Value {
		t.Fatalf("principal session = %q, cookie = %q", seenID, cookie.Value)
	}

	// A request carrying the new cookie within the rotation window is stable. | 在轮换窗口内携带新
	// Cookie 的请求保持稳定。
	clock.Advance(time.Second)
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("second status = %d", w.Code)
	}
	if extra := rotatedCookie(w, manager.Config().CookieName); extra != nil {
		t.Fatalf("second request rotated again: %+v", extra)
	}
}

func TestSessionAutoRotationDisabled(t *testing.T) {
	base := time.Date(2026, 9, 3, 8, 0, 0, 0, time.UTC)
	clock := &testClock{now: base}
	manager, users := newTestSessionManager(t, clock, auth.SessionConfig{
		AbsoluteTimeout: 24 * time.Hour,
		IdleTimeout:     2 * time.Hour,
		RotateAfter:     0,
		TouchInterval:   time.Hour,
	})
	user := createTestUser(t, users, "user-rotate-off")
	session, err := manager.Create(context.Background(), user.ID, "", nil, nil, "")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	clock.Advance(90 * time.Minute)

	handler := HTTPMiddleware(manager, SessionOptions{RequireSession: true})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(httpCookie(manager.Cookie(session)))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d", w.Code)
	}
	if cookie := rotatedCookie(w, manager.Config().CookieName); cookie != nil {
		t.Fatalf("rotation disabled but got cookie %+v", cookie)
	}
}

// rotateFailStore fails every session update. | rotateFailStore 让每次会话更新失败。
type rotateFailStore struct {
	auth.SessionStore
	err error
}

// UpdateSession returns the injected failure. | UpdateSession 返回注入的失败。
func (s *rotateFailStore) UpdateSession(context.Context, *auth.Session) error { return s.err }

func TestSessionAutoRotationFailureContinues(t *testing.T) {
	base := time.Date(2026, 9, 4, 8, 0, 0, 0, time.UTC)
	clock := &testClock{now: base}
	users := auth.NewMemoryUserStore()
	injected := errors.New("session update failed")
	store := &rotateFailStore{SessionStore: auth.NewMemorySessionStore(), err: injected}
	manager, err := auth.NewSessionManager(store, users, auth.SessionConfig{
		AbsoluteTimeout: time.Hour,
		RotateAfter:     10 * time.Minute,
		TouchInterval:   time.Hour,
	})
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	manager.SetClock(clock.Now)
	user := createTestUser(t, users, "user-rotate-fail")
	ctx := context.Background()
	session, err := manager.Create(ctx, user.ID, "", nil, nil, "")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	clock.Advance(11 * time.Minute)

	var reported error
	var seenID string
	handler := HTTPMiddleware(manager, SessionOptions{
		RequireSession: true,
		RotateErrorHandler: func(err error) {
			reported = err
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, _ := PrincipalFromRequest(r)
		seenID = principal.SessionID
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(httpCookie(manager.Cookie(session)))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d", w.Code)
	}
	if !errors.Is(reported, injected) {
		t.Fatalf("rotate error = %v, want injected", reported)
	}
	if seenID != session.ID {
		t.Fatalf("principal session = %q, want %q", seenID, session.ID)
	}
	if cookie := rotatedCookie(w, manager.Config().CookieName); cookie != nil {
		t.Fatalf("failed rotation set cookie %+v", cookie)
	}
	if _, err := manager.Validate(ctx, session.ID); err != nil {
		t.Fatalf("validated session was lost after failed rotation: %v", err)
	}
}

func TestSessionHTTPMiddlewareConcurrentRotation(t *testing.T) {
	base := time.Date(2026, 9, 5, 8, 0, 0, 0, time.UTC)
	clock := &testClock{now: base}
	manager, users := newTestSessionManager(t, clock, auth.SessionConfig{
		AbsoluteTimeout: time.Hour,
		RotateAfter:     10 * time.Minute,
		TouchInterval:   time.Hour,
	})
	user := createTestUser(t, users, "user-rotate-race")
	ctx := context.Background()
	session, err := manager.Create(ctx, user.ID, "", nil, nil, "")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	clock.Advance(11 * time.Minute)

	handler := HTTPMiddleware(manager, SessionOptions{RequireSession: true})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	const requests = 24
	start := make(chan struct{})
	statuses := make([]int, requests)
	cookies := make([]string, requests)
	var wg sync.WaitGroup
	wg.Add(requests)
	for i := 0; i < requests; i++ {
		go func(i int) {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.AddCookie(httpCookie(manager.Cookie(session)))
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			statuses[i] = w.Code
			if c := rotatedCookie(w, manager.Config().CookieName); c != nil {
				cookies[i] = c.Value
			}
		}(i)
	}
	close(start)
	wg.Wait()

	successes := 0
	unique := make(map[string]bool)
	for i := range statuses {
		if statuses[i] == http.StatusNoContent {
			successes++
		} else if statuses[i] != http.StatusUnauthorized {
			t.Fatalf("request %d status = %d", i, statuses[i])
		}
		if cookies[i] != "" {
			unique[cookies[i]] = true
		}
	}
	if successes == 0 {
		t.Fatal("no concurrent request succeeded")
	}
	if len(unique) != 1 {
		t.Fatalf("concurrent rotation produced %d replacement cookies: %v", len(unique), unique)
	}
	if _, err := manager.Validate(ctx, session.ID); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("old session = %v, want ErrSessionRevoked", err)
	}
	sessions, err := manager.List(ctx, user.ID)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	active := 0
	for _, candidate := range sessions {
		if candidate.Active(clock.Now()) {
			active++
		}
	}
	if active != 1 || len(sessions) != 2 {
		t.Fatalf("sessions after concurrent rotation = %d active, %d total", active, len(sessions))
	}
}

func TestSessionMiddlewareCSRFAndAnonymous(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	manager, users := newTestSessionManager(t, clock, auth.SessionConfig{AbsoluteTimeout: time.Hour})
	user := createTestUser(t, users, "user-middleware")
	ctx := context.Background()
	session, err := manager.Create(ctx, user.ID, "", nil, nil, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	var customErr error
	r := ydxrouter.New()
	r.Use(Middleware(manager, SessionOptions{RequireSession: true, EnforceCSRF: true, ErrorHandler: func(c *ydxrouter.Ctx, err error) {
		customErr = err
		_ = c.JSON(http.StatusTeapot, "custom")
	}}))
	r.GET("/me", func(c *ydxrouter.Ctx) {
		p, ok := PrincipalFromCtx(c)
		if !ok {
			_ = c.JSON(http.StatusInternalServerError, "missing")
			return
		}
		s, ok := SessionFromCtx(c)
		if !ok || s.ID != session.ID {
			_ = c.JSON(http.StatusInternalServerError, "missing session")
			return
		}
		_ = c.JSON(http.StatusOK, map[string]string{"sub": p.Subject})
	})
	r.POST("/change", func(c *ydxrouter.Ctx) { _ = c.JSON(http.StatusOK, "changed") })

	req := httptest.NewRequest(http.MethodGet, "/me", nil)
	req.AddCookie(httpCookie(manager.Cookie(session)))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET status = %d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/change", nil)
	req.AddCookie(httpCookie(manager.Cookie(session)))
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusTeapot || !errors.Is(customErr, auth.ErrForbidden) {
		t.Fatalf("CSRF failure = %d %v", w.Code, customErr)
	}

	req = httptest.NewRequest(http.MethodPost, "/change", nil)
	req.AddCookie(httpCookie(manager.Cookie(session)))
	req.Header.Set(manager.Config().CSRFHeader, session.CSRFSecret)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST with CSRF = %d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/me", nil)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusTeapot || !errors.Is(customErr, auth.ErrSessionNotFound) {
		t.Fatalf("anonymous status = %d %v", w.Code, customErr)
	}

	// A disabled account behind an existing session is rejected. | 已有会话背后的禁用账号会被拒绝。
	user, _ = users.GetUser(ctx, user.ID)
	user.Status = auth.UserDisabled
	if err := users.UpdateUser(ctx, user); err != nil {
		t.Fatalf("disable: %v", err)
	}
	r2 := ydxrouter.New()
	r2.Use(Middleware(manager, SessionOptions{RequireSession: true}))
	r2.GET("/me", func(c *ydxrouter.Ctx) { _ = c.JSON(http.StatusOK, "ok") })
	req = httptest.NewRequest(http.MethodGet, "/me", nil)
	req.AddCookie(httpCookie(manager.Cookie(session)))
	w = httptest.NewRecorder()
	r2.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("disabled status = %d", w.Code)
	}

	// Anonymous requests pass through when RequireSession is off. | RequireSession 关闭时匿名请求放行。
	r3 := ydxrouter.New()
	r3.Use(Middleware(manager, SessionOptions{}))
	r3.GET("/public", func(c *ydxrouter.Ctx) {
		_, ok := PrincipalFromCtx(c)
		_ = c.JSON(http.StatusOK, ok)
	})
	req = httptest.NewRequest(http.MethodGet, "/public", nil)
	w = httptest.NewRecorder()
	r3.ServeHTTP(w, req)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "true") {
		t.Fatalf("anonymous public = %d %s", w.Code, w.Body.String())
	}
}

func TestSessionHTTPMiddleware(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)}
	manager, users := newTestSessionManager(t, clock, auth.SessionConfig{AbsoluteTimeout: time.Hour})
	user := createTestUser(t, users, "user-http")
	ctx := context.Background()
	session, err := manager.Create(ctx, user.ID, "", nil, nil, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	handler := HTTPMiddleware(manager, SessionOptions{RequireSession: true, EnforceCSRF: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := PrincipalFromRequest(r)
		if !ok || principal.Subject != user.ID {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(httpCookie(manager.Cookie(session)))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("GET status = %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodDelete, "/", nil)
	req.AddCookie(httpCookie(manager.Cookie(session)))
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("DELETE without CSRF = %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodDelete, "/", nil)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous DELETE = %d", w.Code)
	}
}

func TestSessionMiddlewareDenialAbortsRouterChain(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)}
	manager, users := newTestSessionManager(t, clock, auth.SessionConfig{AbsoluteTimeout: time.Hour})
	user := createTestUser(t, users, "user-abort")
	session, err := manager.Create(context.Background(), user.ID, "", nil, nil, "")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	reached := 0
	newRouter := func(opts SessionOptions) *ydxrouter.Router {
		r := ydxrouter.New()
		r.Use(Middleware(manager, opts))
		handler := func(c *ydxrouter.Ctx) {
			reached++
			_ = c.JSON(http.StatusOK, "protected")
		}
		r.GET("/protected", handler)
		r.POST("/protected", handler)
		return r
	}

	// A rejected anonymous request must never reach the protected handler. | 被拒绝的匿名请求不得进入受保护处理器。
	w := httptest.NewRecorder()
	newRouter(SessionOptions{RequireSession: true}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/protected", nil))
	if w.Code != http.StatusUnauthorized || reached != 0 {
		t.Fatalf("anonymous denial: status=%d reached=%d", w.Code, reached)
	}

	// CSRF failures, including ones rendered by a custom error handler, must abort the chain. | CSRF
	// 失败（包括自定义错误处理器渲染的失败）必须终止调用链。
	options := []SessionOptions{
		{RequireSession: true, EnforceCSRF: true},
		{RequireSession: true, EnforceCSRF: true, ErrorHandler: func(c *ydxrouter.Ctx, _ error) {
			_ = c.JSON(http.StatusTeapot, "custom")
		}},
	}
	for i, opts := range options {
		reached = 0
		r := newRouter(opts)
		req := httptest.NewRequest(http.MethodPost, "/protected", nil)
		req.AddCookie(httpCookie(manager.Cookie(session)))
		w = httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if reached != 0 {
			t.Fatalf("CSRF denial %d reached protected handler", i)
		}
		if i == 0 && w.Code != http.StatusForbidden {
			t.Fatalf("CSRF denial %d status = %d", i, w.Code)
		}
		if i == 1 && w.Code != http.StatusTeapot {
			t.Fatalf("custom CSRF denial %d status = %d", i, w.Code)
		}
	}
}

func TestMiddlewareNilManager(t *testing.T) {
	r := ydxrouter.New()
	r.Use(Middleware(nil, SessionOptions{}))
	r.GET("/", func(c *ydxrouter.Ctx) { _ = c.JSON(http.StatusOK, "should not run") })
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "should not run") {
		t.Fatalf("nil manager status = %d body=%s", w.Code, w.Body.String())
	}

	handler := HTTPMiddleware(nil, SessionOptions{})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("nil manager HTTP status = %d", w.Code)
	}
}

func TestHTTPMiddlewareNilNext(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 9, 6, 8, 0, 0, 0, time.UTC)}
	manager, _ := newTestSessionManager(t, clock, auth.SessionConfig{AbsoluteTimeout: time.Hour})
	w := httptest.NewRecorder()
	HTTPMiddleware(manager, SessionOptions{})(nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("nil next status = %d", w.Code)
	}
}

func TestClientInfoFromRequest(t *testing.T) {
	if ClientInfoFromRequest(nil) != nil {
		t.Fatal("nil request produced client info")
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("User-Agent", "agent")
	req.Header.Set("X-Device-ID", "device-1")
	info := ClientInfoFromRequest(req)
	if info == nil || info.IP != "203.0.113.9" || info.UserAgent != "agent" || info.DeviceID != "device-1" {
		t.Fatalf("client info = %+v", info)
	}
}

func TestSessionCookieConversion(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 9, 7, 8, 0, 0, 0, time.UTC)}
	manager, _ := newTestSessionManager(t, clock, auth.SessionConfig{
		AbsoluteTimeout: time.Hour,
		CookieName:      "sid",
		Path:            "/app",
		Domain:          "example.com",
		Secure:          true,
		SameSite:        auth.SameSiteStrict,
	})
	session := &auth.Session{ID: "session-1", ExpiresAt: clock.Now().Add(time.Hour)}
	cookie := httpCookie(manager.Cookie(session))
	if cookie.Name != "sid" || cookie.Value != "session-1" || cookie.Path != "/app" ||
		cookie.Domain != "example.com" || !cookie.Secure || !cookie.HttpOnly ||
		cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge != 3600 {
		t.Fatalf("cookie = %+v", cookie)
	}
	cleared := httpCookie(manager.ClearCookie())
	if cleared.MaxAge != -1 || cleared.Value != "" || !cleared.Expires.Before(time.Now()) {
		t.Fatalf("clear cookie = %+v", cleared)
	}
	if httpCookie(nil).MaxAge != -1 {
		t.Fatal("nil cookie did not delete")
	}
}

func TestVerifyRequestCSRF(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 9, 8, 8, 0, 0, 0, time.UTC)}
	manager, _ := newTestSessionManager(t, clock, auth.SessionConfig{AbsoluteTimeout: time.Hour})
	session := &auth.Session{ID: "csrf-session", CSRFSecret: "csrf-secret"}

	headerReq := httptest.NewRequest(http.MethodPost, "/", nil)
	headerReq.Header.Set(manager.Config().CSRFHeader, session.CSRFSecret)
	if !verifyRequestCSRF(manager, session, headerReq) {
		t.Fatal("header CSRF rejected")
	}

	form := url.Values{manager.Config().CSRFParam: {session.CSRFSecret}}
	formReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !verifyRequestCSRF(manager, session, formReq) {
		t.Fatal("form CSRF rejected")
	}

	wrong := httptest.NewRequest(http.MethodPost, "/", nil)
	wrong.Header.Set(manager.Config().CSRFHeader, "wrong")
	if verifyRequestCSRF(manager, session, wrong) {
		t.Fatal("wrong CSRF accepted")
	}
	if verifyRequestCSRF(manager, session, nil) {
		t.Fatal("nil request accepted")
	}
}
