package cas

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	corecas "github.com/shibingli/ydx/auth/protocol/cas"
)

// TestMethodAllowed covers HEAD acceptance and the Allow header. | TestMethodAllowed 覆盖 HEAD 接受与
// Allow 头。
func TestMethodAllowed(t *testing.T) {
	server, _, _ := newTestServer(t)
	handler := NewHandler(server, Options{})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodHead, "/cas/serviceValidate", nil)
	if !handler.methodAllowed(recorder, request, http.MethodGet) {
		t.Fatal("HEAD was not allowed for a GET endpoint")
	}
	recorder = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/cas/serviceValidate", nil)
	if handler.methodAllowed(recorder, request, http.MethodGet) {
		t.Fatal("POST was allowed for a GET endpoint")
	}
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", recorder.Code)
	}
	if allow := recorder.Header().Get("Allow"); allow != http.MethodGet {
		t.Fatalf("Allow = %q, want GET", allow)
	}
}

// TestP3ProxyValidate covers the CAS 3.0 proxy validation endpoint. |
// TestP3ProxyValidate 覆盖 CAS 3.0 代理校验端点。
func TestP3ProxyValidate(t *testing.T) {
	server, _, _ := newTestServer(t)
	handler := newTestRouter(t, server)
	_, st := issueTestTickets(t, server, testAppService)
	recorder := serve(t, handler, http.MethodGet, validateURL("p3/proxyValidate", st.ID, testAppService, nil), nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", recorder.Code, recorder.Body.String())
	}
	if user := elementText(t, recorder.Body.String(), "user"); user != "alice" {
		t.Fatalf("user = %q, want alice", user)
	}
	replay := serve(t, handler, http.MethodGet, validateURL("p3/proxyValidate", st.ID, testAppService, nil), nil)
	if body := replay.Body.String(); !strings.Contains(body, corecas.ErrorCodeInvalidTicket) || !strings.Contains(body, "The ticket is not valid") {
		t.Fatalf("replay body = %s", body)
	}
	missing := serve(t, handler, http.MethodGet, "/cas/p3/proxyValidate?service="+testAppService, nil)
	if body := missing.Body.String(); !strings.Contains(body, corecas.ErrorCodeInvalidRequest) {
		t.Fatalf("missing ticket body = %s", body)
	}
}

// TestClientProxyValidateV3AndConfig covers the CAS 3.0 client entry point. |
// TestClientProxyValidateV3AndConfig 覆盖 CAS 3.0 客户端入口。
func TestClientProxyValidateV3AndConfig(t *testing.T) {
	server, client, _ := newClientFixture(t)
	if config := client.Config(); config.ServerURL == "" || config.ServiceURL != testAppService {
		t.Fatalf("Config() = %#v", config)
	}
	_, st := issueTestTickets(t, server, testAppService)
	response, err := client.ProxyValidateV3(context.Background(), st.ID, testAppService)
	if err != nil {
		t.Fatalf("ProxyValidateV3: %v", err)
	}
	if !response.Success || response.User != "alice" {
		t.Fatalf("ProxyValidateV3 = %#v", response)
	}
}
