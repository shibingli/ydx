package federation

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/shibingli/ydx/auth"
)

const (
	mockTokenResponse = `{"access_token":"mock-access-token","token_type":"Bearer","expires_in":3600,"scope":"openid email"}`
	mockUserResponse  = `{"sub":"subject-1","email":"alice@example.com","email_verified":true,"name":"Alice","preferred_username":"alice","picture":"https://example.com/alice.png"}`
)

type mockOAuthServer struct {
	server           *httptest.Server
	tokenResponse    string
	userInfoResponse string
	tokenStatus      int
	userInfoStatus   int

	mu            sync.Mutex
	tokenForms    []url.Values
	userInfoCalls int
}

func newMockOAuthServer(t *testing.T) *mockOAuthServer {
	t.Helper()
	mock := &mockOAuthServer{
		tokenResponse:    mockTokenResponse,
		userInfoResponse: mockUserResponse,
		tokenStatus:      http.StatusOK,
		userInfoStatus:   http.StatusOK,
	}
	mock.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			mock.mu.Lock()
			mock.tokenForms = append(mock.tokenForms, cloneForm(r.PostForm))
			status := mock.tokenStatus
			body := mock.tokenResponse
			mock.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		case "/userinfo":
			mock.mu.Lock()
			mock.userInfoCalls++
			status := mock.userInfoStatus
			body := mock.userInfoResponse
			mock.mu.Unlock()
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				http.Error(w, "missing bearer", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(mock.server.Close)
	return mock
}

func (m *mockOAuthServer) provider(name string) *Provider {
	return &Provider{
		Name:         name,
		DisplayName:  "Mock " + name,
		Kind:         KindOAuth2,
		ClientID:     "mock-client-" + name,
		ClientSecret: "mock-secret-" + name,
		RedirectURL:  "https://app.example/auth/" + name + "/callback",
		Scopes:       []string{"openid", "email"},
		AuthURL:      m.server.URL + "/authorize",
		TokenURL:     m.server.URL + "/token",
		UserInfoURL:  m.server.URL + "/userinfo",
		PKCE:         true,
		AuthStyle:    AuthStylePost,
	}
}

func (m *mockOAuthServer) lastTokenForm() url.Values {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.tokenForms) == 0 {
		return nil
	}
	return m.tokenForms[len(m.tokenForms)-1]
}

func (m *mockOAuthServer) tokenCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.tokenForms)
}

func (m *mockOAuthServer) userInfoCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.userInfoCalls
}

func cloneForm(values url.Values) url.Values {
	out := make(url.Values, len(values))
	for key, items := range values {
		out[key] = append([]string(nil), items...)
	}
	return out
}

func newTestAuthService(t *testing.T) (*auth.Service, auth.Stores) {
	t.Helper()
	stores := auth.NewMemoryStores()
	service, err := auth.New(auth.Config{Stores: stores})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	return service, stores
}
