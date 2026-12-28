package router

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/shibingli/ydx/auth"
)

func TestBearerToken(t *testing.T) {
	if _, err := BearerToken(nil); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("nil request = %v", err)
	}
	cases := []struct {
		header string
		token  string
		ok     bool
	}{
		{"", "", false},
		{"Bearer", "", false},
		{"Bearer ", "", false},
		{"Basic abc", "", false},
		{"Bearer token-1", "token-1", true},
		{"bearer token-2", "token-2", true},
		{"BEARER token-3", "token-3", true},
		{"Bearer   token-4  ", "token-4", true},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		}
		token, err := BearerToken(req)
		if tc.ok {
			if err != nil || token != tc.token {
				t.Fatalf("BearerToken(%q) = %q %v", tc.header, token, err)
			}
		} else if !errors.Is(err, auth.ErrUnauthorized) || token != "" {
			t.Fatalf("BearerToken(%q) = %q %v", tc.header, token, err)
		}
	}
}

func TestPrincipalOrError(t *testing.T) {
	if _, err := PrincipalOrError(nil); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("nil request = %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if _, err := PrincipalOrError(req); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("anonymous request = %v", err)
	}
	principal := &auth.Principal{Subject: "subject"}
	req = req.WithContext(auth.ContextWithPrincipal(req.Context(), principal))
	got, err := PrincipalOrError(req)
	if err != nil || got.Subject != "subject" {
		t.Fatalf("request principal = %+v %v", got, err)
	}
}

func TestPrincipalFromRequest(t *testing.T) {
	if _, ok := PrincipalFromRequest(nil); ok {
		t.Fatal("nil request reported principal")
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if _, ok := PrincipalFromRequest(req); ok {
		t.Fatal("plain request reported principal")
	}
	principal := &auth.Principal{Subject: "user-context"}
	req = req.WithContext(auth.ContextWithPrincipal(req.Context(), principal))
	if got, ok := PrincipalFromRequest(req); !ok || got.Subject != "user-context" {
		t.Fatalf("request principal = %+v %v", got, ok)
	}
}
