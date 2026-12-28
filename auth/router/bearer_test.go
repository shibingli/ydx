package router

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequireBearer(t *testing.T) {
	var sawHeader string
	var sawCookie string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawHeader = r.Header.Get("Authorization")
		sawCookie = r.Header.Get("X-Cookie")
		w.WriteHeader(http.StatusNoContent)
	})
	handler := RequireBearer(func(r *http.Request) string {
		return r.Header.Get("X-Cookie")
	})(next)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Cookie", "cookie-token")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if sawHeader != "Bearer cookie-token" || sawCookie != "cookie-token" {
		t.Fatalf("header = %q cookie = %q", sawHeader, sawCookie)
	}

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer explicit")
	req.Header.Set("X-Cookie", "cookie-token")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if sawHeader != "Bearer explicit" {
		t.Fatalf("explicit bearer overwritten: %q", sawHeader)
	}

	sawHeader = ""
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if sawHeader != "" {
		t.Fatalf("empty source produced header %q", sawHeader)
	}

	RequireBearer(nil)(next).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if sawHeader != "" {
		t.Fatalf("nil source produced header %q", sawHeader)
	}

	RequireBearer(nil)(nil).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
}
