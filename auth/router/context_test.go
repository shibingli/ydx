package router

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/shibingli/ydx/auth"
	ydxrouter "github.com/shibingli/ydx/router"
)

func TestCtxPrincipalOrError(t *testing.T) {
	if _, err := CtxPrincipalOrError(nil); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("nil router context = %v", err)
	}
	var seen *auth.Principal
	r := ydxrouter.New()
	r.Use(principalMiddleware(&auth.Principal{Subject: "subject"}))
	r.GET("/", func(c *ydxrouter.Ctx) {
		seen, _ = CtxPrincipalOrError(c)
		_ = c.JSON(http.StatusNoContent, nil)
	})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusNoContent || seen == nil || seen.Subject != "subject" {
		t.Fatalf("router principal = %+v", seen)
	}

	var err error
	r = ydxrouter.New()
	r.GET("/", func(c *ydxrouter.Ctx) {
		_, err = CtxPrincipalOrError(c)
		_ = c.JSON(http.StatusNoContent, nil)
	})
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("anonymous router principal = %v", err)
	}
}

func TestContextAccessorsWithoutMiddleware(t *testing.T) {
	if p, ok := PrincipalFromCtx(nil); ok || p != nil {
		t.Fatal("nil router context reported principal")
	}
	if _, ok := SessionFromCtx(nil); ok {
		t.Fatal("nil router context reported session")
	}
	r := ydxrouter.New()
	r.GET("/", func(c *ydxrouter.Ctx) {
		if p, ok := PrincipalFromCtx(c); ok || p != nil {
			t.Error("anonymous request reported principal")
		}
		if s, ok := SessionFromCtx(c); ok || s != nil {
			t.Error("anonymous request reported session")
		}
	})
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
}
