package router

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shibingli/ydx/auth"
	ydxrouter "github.com/shibingli/ydx/router"
)

func TestRequireAccessRouter(t *testing.T) {
	r := ydxrouter.New()
	r.Use(RequireAccess(AccessOptions{Permissions: []string{"user:read"}}))
	r.GET("/", func(c *ydxrouter.Ctx) { _ = c.JSON(http.StatusNoContent, nil) })

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous status = %d", w.Code)
	}

	allowed := ydxrouter.New()
	allowed.Use(principalMiddleware(&auth.Principal{Subject: "user-1", Permissions: []string{"user:read"}}))
	allowed.Use(RequireAccess(AccessOptions{Permissions: []string{"user:read"}}))
	allowed.GET("/", func(c *ydxrouter.Ctx) { _ = c.JSON(http.StatusNoContent, nil) })
	w = httptest.NewRecorder()
	allowed.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusNoContent {
		t.Fatalf("allowed status = %d", w.Code)
	}

	forbidden := ydxrouter.New()
	forbidden.Use(principalMiddleware(&auth.Principal{Subject: "user-1", Permissions: []string{"user:read"}}))
	forbidden.Use(RequirePermission("user:write"))
	forbidden.GET("/", func(c *ydxrouter.Ctx) { _ = c.JSON(http.StatusOK, "should not run") })
	w = httptest.NewRecorder()
	forbidden.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "should not run") {
		t.Fatalf("forbidden status = %d body=%s", w.Code, w.Body.String())
	}
}

func TestRequireAccessAnyAndCustomHandler(t *testing.T) {
	var seen error
	r := ydxrouter.New()
	r.Use(principalMiddleware(&auth.Principal{Subject: "user-1", Roles: []string{"support"}, Scopes: []string{"openid"}}))
	r.Use(RequireAccess(AccessOptions{
		Permissions: []string{"admin:read"}, Roles: []string{"staff"}, Scopes: []string{"openid"},
		Any: true, ErrorHandler: func(c *ydxrouter.Ctx, err error) {
			seen = err
			_ = c.JSON(http.StatusTeapot, "custom")
		},
	}))
	r.GET("/", func(c *ydxrouter.Ctx) { _ = c.JSON(http.StatusOK, "allowed") })

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("any match status = %d body=%s", w.Code, w.Body.String())
	}

	r = ydxrouter.New()
	r.Use(principalMiddleware(&auth.Principal{Subject: "user-1", Roles: []string{"support"}, Scopes: []string{"openid"}}))
	r.Use(RequireAccess(AccessOptions{
		Permissions: []string{"admin:read"}, Roles: []string{"staff"}, Scopes: []string{"openid"},
		ErrorHandler: func(c *ydxrouter.Ctx, err error) {
			seen = err
			_ = c.JSON(http.StatusTeapot, "custom")
		},
	}))
	r.GET("/", func(c *ydxrouter.Ctx) { _ = c.JSON(http.StatusOK, "allowed") })
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusTeapot || !errors.Is(seen, auth.ErrForbidden) {
		t.Fatalf("all match status = %d err=%v", w.Code, seen)
	}

	r = ydxrouter.New()
	r.Use(RequireAccess(AccessOptions{ErrorHandler: func(c *ydxrouter.Ctx, err error) {
		seen = err
		_ = c.JSON(http.StatusTeapot, "custom")
	}}))
	r.GET("/", func(c *ydxrouter.Ctx) { _ = c.JSON(http.StatusOK, "allowed") })
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusTeapot || !errors.Is(seen, auth.ErrUnauthorized) {
		t.Fatalf("anonymous custom status = %d err=%v", w.Code, seen)
	}
}

func TestRequireAccessHTTP(t *testing.T) {
	handler := RequireAccessHTTP(AccessOptions{Permissions: []string{"user:read"}})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous status = %d", w.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(auth.ContextWithPrincipal(req.Context(), &auth.Principal{Permissions: []string{"user:write"}}))
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("forbidden status = %d", w.Code)
	}

	req = req.WithContext(auth.ContextWithPrincipal(req.Context(), &auth.Principal{Permissions: []string{"user:read"}}))
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("allowed status = %d", w.Code)
	}

	permissionHandler := RequirePermissionHTTP("user:read")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	w = httptest.NewRecorder()
	permissionHandler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("permission handler status = %d", w.Code)
	}

	// A nil next behaves as http.NotFoundHandler. | next 为空时按 http.NotFoundHandler 处理。
	w = httptest.NewRecorder()
	RequireAccessHTTP(AccessOptions{})(nil).ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("nil next status = %d", w.Code)
	}
}

func TestPrincipalSatisfies(t *testing.T) {
	principal := &auth.Principal{Permissions: []string{"user:read"}, Roles: []string{"admin"}, Scopes: []string{"openid"}}
	if !principalSatisfies(principal, AccessOptions{}) {
		t.Fatal("empty requirements rejected")
	}
	if !principalSatisfies(principal, AccessOptions{Permissions: []string{"user:read"}, Roles: []string{"admin"}, Scopes: []string{"openid"}}) {
		t.Fatal("all requirements rejected")
	}
	if principalSatisfies(principal, AccessOptions{Permissions: []string{"user:read"}, Roles: []string{"staff"}}) {
		t.Fatal("missing role accepted")
	}
	if !principalSatisfies(principal, AccessOptions{Permissions: []string{"user:read"}, Roles: []string{"staff"}, Any: true}) {
		t.Fatal("any requirement rejected")
	}
	if principalSatisfies(principal, AccessOptions{Permissions: []string{"user:write"}, Roles: []string{"staff"}, Any: true}) {
		t.Fatal("no requirement matched")
	}
}
