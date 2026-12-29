package oauth2

import (
	. "github.com/shibingli/ydx/auth/protocol/oauth2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// objectHandler serves a fixed request object and counts fetches. | objectHandler 提供固定请求对象并
// 统计抓取次数。
func objectHandler(body *string, fetches *int32, contentType string, status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(fetches, 1)
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(status)
		if body != nil {
			_, _ = w.Write([]byte(*body))
		}
	}
}

func TestRequestURIExternalFetch(t *testing.T) {
	var fetches int32
	var body string
	server := httptest.NewServer(objectHandler(&body, &fetches, "application/oauth-authz-req+jwt", http.StatusOK))
	defer server.Close()
	objectURI := server.URL + "/object"

	key, _ := newTestJWTKey(t)
	verifier, _ := pkcePair(t)
	claims := requestObjectClaims("web", codeAuthorizationValues(flowClient(), verifier), flowNow)
	body = signRequestObject(t, key, claims)

	authServer, client, _ := requestObjectServer(t, func(config *testConfig, client *Client) {
		client.JWKS = publicJWKS(t, key)
		client.RequestURIs = []string{objectURI}
		config.RequestURIs = RequestURIConfig{
			Enabled:             true,
			RequireRegistration: true,
			AllowLoopback:       true,
			Timeout:             2 * time.Second,
			CacheTTL:            time.Minute,
		}
	})
	resp := authorize(t, authServer, url.Values{
		"client_id":   {client.ID},
		"request_uri": {objectURI},
	})
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status = %d", resp.StatusCode)
	}
	values := locationValues(t, resp)
	if values.Get("code") == "" || values.Get("state") != "state-1" {
		t.Fatalf("response = %v", values)
	}
	if got := atomic.LoadInt32(&fetches); got != 1 {
		t.Fatalf("fetches = %d want 1", got)
	}
}

func TestRequestURIDisabled(t *testing.T) {
	authServer, client, _ := requestObjectServer(t, func(config *testConfig, client *Client) {
		client.RequestURIs = []string{"https://client.example/object"}
		config.RequestURIs = RequestURIConfig{Enabled: false, RequireRegistration: true}
	})
	w := doRequest(t, authServer.Authorize, http.MethodGet, "/authorize?"+url.Values{
		"client_id":   {client.ID},
		"request_uri": {"https://client.example/object"},
	}.Encode(), nil, nil)
	requireErrorCode(t, w, http.StatusBadRequest, ErrorRequestURINotSupported)
}

func TestRequestURIRedirectRefused(t *testing.T) {
	var fetches int32
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&fetches, 1)
		if r.URL.Path == "/object" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/jwt")
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	objectURI := server.URL + "/object"
	authServer, client, _ := requestObjectServer(t, func(config *testConfig, client *Client) {
		client.RequestURIs = []string{objectURI}
		config.RequestURIs = RequestURIConfig{
			Enabled:             true,
			RequireRegistration: true,
			AllowLoopback:       true,
		}
	})
	w := doRequest(t, authServer.Authorize, http.MethodGet, "/authorize?"+url.Values{
		"client_id":   {client.ID},
		"request_uri": {objectURI},
	}.Encode(), nil, nil)
	requireErrorCode(t, w, http.StatusBadRequest, ErrorInvalidRequestURI)
	if got := atomic.LoadInt32(&fetches); got != 1 {
		t.Fatalf("redirect was followed, fetches = %d", got)
	}
}
