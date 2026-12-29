package federation

import (
	"net/http"
	"net/url"
	"testing"

	corefederation "github.com/shibingli/ydx/auth/protocol/federation"
)

func TestBrokerNativeHandlers(t *testing.T) {
	mock := newMockOAuthServer(t)
	service, _ := newTestAuthService(t)
	broker := newTestBroker(t, service, map[string]*corefederation.Provider{"mock": mock.provider("mock")}, nil)

	login := broker.LoginHandler("mock")
	redirect, loginCookies := loginRedirectWithCookies(t, login, "/login")
	state := redirect.Query().Get("state")
	if state == "" {
		t.Fatal("LoginHandler redirect has no state")
	}
	if rec := serveHTTP(t, login, http.MethodPost, "/login", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("login POST status = %d", rec.Code)
	}
	if rec := serveHTTP(t, broker.LoginHandler(""), http.MethodGet, "/login", nil); rec.Code != http.StatusNotFound {
		t.Errorf("empty provider login status = %d", rec.Code)
	}

	callback := broker.CallbackHandler("mock")
	rec := serveHTTPWithCookies(t, callback, http.MethodGet, "/callback?state="+url.QueryEscape(state)+"&code=test-code", nil, loginCookies)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/app" {
		t.Fatalf("callback status = %d location = %q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if rec := serveHTTP(t, callback, http.MethodPut, "/callback", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("callback PUT status = %d", rec.Code)
	}
	if rec := serveHTTP(t, callback, http.MethodGet, "/callback", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("missing state status = %d", rec.Code)
	}
	if rec := serveHTTP(t, callback, http.MethodGet, "/callback?state=forged&code=x", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("forged state status = %d", rec.Code)
	}
	if rec := serveHTTP(t, callback, http.MethodGet, "/callback?error=access_denied", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("provider error status = %d", rec.Code)
	}

	if rec := serveHTTP(t, broker.LoginHandler("mock"), http.MethodHead, "/login", nil); rec.Code != http.StatusFound {
		t.Errorf("HEAD login status = %d", rec.Code)
	}

	httpHandler := broker.HTTPHandler("auth")
	if rec := serveHTTP(t, httpHandler, http.MethodGet, "/nope", nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown path status = %d", rec.Code)
	}
	if rec := serveHTTP(t, httpHandler, http.MethodGet, "/auth/mock/other", nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown action status = %d", rec.Code)
	}
	if rec := serveHTTP(t, httpHandler, http.MethodPost, "/auth/mock/login", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("HTTP login POST status = %d", rec.Code)
	}
	if rec := serveHTTP(t, httpHandler, http.MethodPut, "/auth/mock/callback", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("HTTP callback PUT status = %d", rec.Code)
	}
	redirect = loginRedirect(t, httpHandler, "/auth/mock/login")
	if redirect.Query().Get("state") == "" {
		t.Error("HTTPHandler login has no state")
	}
	mountBroker(nil, broker, "/auth")
}

func TestBrokerLoginFailureModes(t *testing.T) {
	mock := newMockOAuthServer(t)
	service, _ := newTestAuthService(t)
	provider := mock.provider("mock")
	provider.RedirectURL = ""
	broker := newTestBroker(t, service, map[string]*corefederation.Provider{"mock": provider}, nil)
	if rec := serveHTTP(t, broker.LoginHandler("mock"), http.MethodGet, "/login", nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("missing redirect URL status = %d body=%s", rec.Code, rec.Body.String())
	}

	broker = newTestBroker(t, service, map[string]*corefederation.Provider{"mock": mock.provider("mock")}, nil)
	broker.Core().StateStore = nil
	if rec := serveHTTP(t, broker.LoginHandler("mock"), http.MethodGet, "/login", nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("nil state store status = %d", rec.Code)
	}
}
