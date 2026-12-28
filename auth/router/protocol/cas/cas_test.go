package cas

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth"
	corecas "github.com/shibingli/ydx/auth/protocol/cas"
	ydxrouter "github.com/shibingli/ydx/router"
)

func newTestServer(t *testing.T) (*corecas.Server, *corecas.MemoryTicketStore) {
	t.Helper()
	store := corecas.NewMemoryTicketStore()
	server, err := corecas.NewServer(corecas.ServerConfig{
		Issuer:          "https://cas.example.com",
		AllowAnyService: true,
		TicketStore:     store,
		Authenticator: corecas.AuthenticatorFunc(func(context.Context, *corecas.LoginRequest) (*auth.Principal, error) {
			return nil, corecas.ErrInvalidCredentials
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server, store
}

func saveTGT(t *testing.T, store *corecas.MemoryTicketStore) *corecas.Ticket {
	t.Helper()
	now := time.Now().UTC()
	ticket := &corecas.Ticket{
		ID: "TGT-test", Type: corecas.TicketTGT,
		Principal: &auth.Principal{Subject: "user-1", Username: "alice"},
		UserID:    "user-1", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := store.Save(context.Background(), ticket); err != nil {
		t.Fatalf("Save TGT: %v", err)
	}
	return ticket
}

func TestMiddleware(t *testing.T) {
	server, store := newTestServer(t)
	tgt := saveTGT(t, store)
	middleware := Middleware(server, corecas.MiddlewareOptions{RequireTGT: true, LoginPath: "/cas/login"})

	protected := ydxrouter.New()
	protected.Use(middleware)
	protected.GET("/private", func(c *ydxrouter.Ctx) {
		principal, ok := auth.PrincipalFromContext(c.Request.Context())
		if !ok {
			_, _ = c.Writer.Write([]byte("anonymous"))
			return
		}
		_, _ = c.Writer.Write([]byte(principal.Username))
	})
	recorder := httptest.NewRecorder()
	protected.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/private", nil))
	if recorder.Code != http.StatusFound {
		t.Fatalf("anonymous status = %d, want 302", recorder.Code)
	}
	if location := recorder.Header().Get("Location"); location == "" {
		t.Fatal("anonymous request did not redirect to the login endpoint")
	}

	req := httptest.NewRequest(http.MethodGet, "/private", nil)
	req.AddCookie(&http.Cookie{Name: corecas.CookieNameTGC, Value: tgt.ID})
	recorder = httptest.NewRecorder()
	protected.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK || recorder.Body.String() != "alice" {
		t.Fatalf("authenticated response = %d %q", recorder.Code, recorder.Body.String())
	}

	optional := ydxrouter.New()
	optional.Use(Middleware(server, corecas.MiddlewareOptions{}))
	optional.GET("/public", func(c *ydxrouter.Ctx) {
		if _, ok := auth.PrincipalFromContext(c.Request.Context()); ok {
			_, _ = c.Writer.Write([]byte("principal"))
			return
		}
		_, _ = c.Writer.Write([]byte("anonymous"))
	})
	recorder = httptest.NewRecorder()
	optional.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/public", nil))
	if recorder.Code != http.StatusOK || recorder.Body.String() != "anonymous" {
		t.Fatalf("optional response = %d %q", recorder.Code, recorder.Body.String())
	}

	api := ydxrouter.New()
	api.Use(Middleware(server, corecas.MiddlewareOptions{RequireTGT: true}))
	api.GET("/api", func(c *ydxrouter.Ctx) {})
	recorder = httptest.NewRecorder()
	api.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api", nil))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("API status = %d, want 401", recorder.Code)
	}
}

func TestMiddlewareDenialAbortsRouterChain(t *testing.T) {
	server, _ := newTestServer(t)
	reached := false
	r := ydxrouter.New()
	r.Use(Middleware(server, corecas.MiddlewareOptions{RequireTGT: true}))
	r.GET("/protected", func(c *ydxrouter.Ctx) {
		reached = true
	})
	recorder := httptest.NewRecorder()
	r.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/protected", nil))
	if reached {
		t.Fatal("denied request reached the protected handler")
	}
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
}

func TestRegisterMountsEndpoints(t *testing.T) {
	server, _ := newTestServer(t)
	r := ydxrouter.New()
	Register(r, server, "/cas")
	recorder := httptest.NewRecorder()
	r.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/cas/login", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200", recorder.Code)
	}
	Register(nil, server, "/cas")
	Register(r, nil, "/cas")
}
