package cas

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corecas "github.com/shibingli/ydx/auth/protocol/cas"
)

// newClientFixture starts a CAS server and a client pointed at it. | newClientFixture 启动 CAS
// 服务端以及指向它的客户端。
func newClientFixture(t *testing.T) (*corecas.Server, *corecas.Client, *httptest.Server) {
	t.Helper()
	server, _, _ := newTestServer(t, func(config *corecas.ServerConfig) {
		config.ServiceRegistry = corecas.NewAllowAllServiceRegistry()
	})
	httpServer := httptest.NewServer(newTestHandler(server, Options{}).HTTPHandler("/cas"))
	t.Cleanup(httpServer.Close)
	client, err := NewClient(corecas.ClientConfig{ServerURL: httpServer.URL + "/cas", ServiceURL: testAppService})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return server, client, httpServer
}

// TestClientValidate validates a ticket end to end. | TestClientValidate 端到端校验票据。
func TestClientValidate(t *testing.T) {
	server, client, _ := newClientFixture(t)
	_, st := issueTestTickets(t, server, testAppService)
	response, err := client.Validate(context.Background(), st.ID, "")
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !response.Success || response.User != "alice" {
		t.Fatalf("Validate = %#v", response)
	}
	if got := response.Attributes["email"]; len(got) != 1 || got[0] != "alice@example.com" {
		t.Fatalf("Validate attributes = %#v", response.Attributes)
	}
	if len(response.Raw) == 0 || response.Code != "" || response.Message != "" {
		t.Fatalf("Validate raw/code = %#v", response)
	}
	replay, err := client.Validate(context.Background(), st.ID, testAppService)
	if err != nil {
		t.Fatalf("replay Validate: %v", err)
	}
	if replay.Success || replay.Code != corecas.ErrorCodeInvalidTicket || replay.Message == "" {
		t.Fatalf("replay = %#v", replay)
	}
}

// TestClientValidateV3 validates through the CAS 3.0 endpoint. | TestClientValidateV3 通过 CAS 3.0
// 端点校验。
func TestClientValidateV3(t *testing.T) {
	server, client, _ := newClientFixture(t)
	_, st := issueTestTickets(t, server, testAppService)
	response, err := client.ValidateV3(context.Background(), st.ID, testAppService)
	if err != nil {
		t.Fatalf("ValidateV3: %v", err)
	}
	if !response.Success || response.User != "alice" {
		t.Fatalf("ValidateV3 = %#v", response)
	}
	if got := response.Attributes["role"]; len(got) != 1 || got[0] != "admin" {
		t.Fatalf("ValidateV3 attributes = %#v", response.Attributes)
	}
}

// TestClientValidateCAS10 validates through the CAS 1.0 endpoint. | TestClientValidateCAS10 通过
// CAS 1.0 端点校验。
func TestClientValidateCAS10(t *testing.T) {
	server, client, _ := newClientFixture(t)
	_, st := issueTestTickets(t, server, testAppService)
	response, err := client.ValidateCAS10(context.Background(), st.ID, testAppService)
	if err != nil {
		t.Fatalf("ValidateCAS10: %v", err)
	}
	if !response.Success || response.User != "alice" {
		t.Fatalf("ValidateCAS10 = %#v", response)
	}
	replay, err := client.ValidateCAS10(context.Background(), st.ID, testAppService)
	if err != nil {
		t.Fatalf("replay ValidateCAS10: %v", err)
	}
	if replay.Success || replay.Code != corecas.ErrorCodeInvalidTicket {
		t.Fatalf("replay ValidateCAS10 = %#v", replay)
	}
}

// TestClientValidateServiceMismatch reports an invalid service. | TestClientValidateServiceMismatch
// 报告无效服务。
func TestClientValidateServiceMismatch(t *testing.T) {
	server, client, _ := newClientFixture(t)
	_, st := issueTestTickets(t, server, testAppService)
	response, err := client.Validate(context.Background(), st.ID, testOtherService)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if response.Success || response.Code != corecas.ErrorCodeInvalidService {
		t.Fatalf("mismatch response = %#v", response)
	}
}

// TestClientProxy exchanges a PGT for a PT and validates it. | TestClientProxy 把 PGT 兑换为 PT 并
// 校验。
func TestClientProxy(t *testing.T) {
	server, client, _ := newClientFixture(t)
	principal := testPrincipal()
	tgt, _ := issueTestTickets(t, server, testAppService)
	now := time.Now().UTC()
	pgt := &corecas.Ticket{
		ID: "PGT-test", Type: corecas.TicketPGT, Principal: principal, UserID: principal.Subject,
		Service: "https://proxy.example.com/cb", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
		ParentID: tgt.ID, RootTGTID: tgt.ID,
	}
	if err := server.Store().Save(context.Background(), pgt); err != nil {
		t.Fatalf("save PGT: %v", err)
	}
	proxyResponse, err := client.Proxy(context.Background(), pgt.ID, testAPIEndpoint)
	if err != nil {
		t.Fatalf("Proxy: %v", err)
	}
	if !proxyResponse.Success || !strings.HasPrefix(proxyResponse.ProxyTicket, corecas.TicketPrefixPT) {
		t.Fatalf("Proxy = %#v", proxyResponse)
	}
	validation, err := client.ProxyValidate(context.Background(), proxyResponse.ProxyTicket, testAPIEndpoint)
	if err != nil {
		t.Fatalf("ProxyValidate: %v", err)
	}
	if !validation.Success || validation.User != "alice" {
		t.Fatalf("ProxyValidate = %#v", validation)
	}
	if len(validation.Proxies) != 1 || validation.Proxies[0] != "https://proxy.example.com/cb" {
		t.Fatalf("ProxyValidate proxies = %#v", validation.Proxies)
	}
	failure, err := client.Proxy(context.Background(), "PGT-unknown", testAPIEndpoint)
	if err != nil {
		t.Fatalf("Proxy unknown: %v", err)
	}
	if failure.Success || failure.Code != corecas.ErrorCodeInvalidTicket {
		t.Fatalf("Proxy unknown = %#v", failure)
	}
}

// TestClientParsesCAS10TextFallback detects the CAS 1.0 body. | TestClientParsesCAS10TextFallback
// 检测 CAS 1.0 正文。
func TestClientParsesCAS10TextFallback(t *testing.T) {
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("yes\ncarol\n"))
	}))
	defer httpServer.Close()
	client, err := NewClient(corecas.ClientConfig{ServerURL: httpServer.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	response, err := client.Validate(context.Background(), "ST-any", testAppService)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !response.Success || response.User != "carol" {
		t.Fatalf("fallback response = %#v", response)
	}
}

// TestClientRejectsBadResponses rejects malformed and failing responses. | TestClientRejectsBadResponses
// 拒绝畸形与失败的响应。
func TestClientRejectsBadResponses(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		wantErr error
	}{
		{"http error", http.StatusInternalServerError, "boom", corecas.ErrClientRequest},
		{"malformed xml", http.StatusOK, "<cas:serviceResponse", corecas.ErrInvalidResponse},
		{"empty", http.StatusOK, "", corecas.ErrInvalidResponse},
		{"unknown envelope", http.StatusOK, "<cas:serviceResponse xmlns:cas=\"http://www.yale.edu/tp/cas\"></cas:serviceResponse>", corecas.ErrInvalidResponse},
		{"bad text", http.StatusOK, "maybe\nalice", corecas.ErrInvalidResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer httpServer.Close()
			client, err := NewClient(corecas.ClientConfig{ServerURL: httpServer.URL})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if _, err := client.Validate(context.Background(), "ST-any", testAppService); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Validate error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestClientRefusesRedirects refuses HTTP redirects. | TestClientRefusesRedirects 拒绝 HTTP 重定向。
func TestClientRefusesRedirects(t *testing.T) {
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://elsewhere.example.com/", http.StatusFound)
	}))
	defer httpServer.Close()
	client, err := NewClient(corecas.ClientConfig{ServerURL: httpServer.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := client.Validate(ctx, "ST-any", testAppService); !errors.Is(err, corecas.ErrClientRequest) {
		t.Fatalf("redirect Validate error = %v, want ErrClientRequest", err)
	}
}

// TestClientJSONValidation requests and parses the CAS 3.0 JSON view. | TestClientJSONValidation
// 请求并解析 CAS 3.0 JSON 视图。
func TestClientJSONValidation(t *testing.T) {
	server, _, _ := newTestServer(t, func(config *corecas.ServerConfig) {
		config.ServiceRegistry = corecas.NewAllowAllServiceRegistry()
	})
	httpServer := httptest.NewServer(newTestHandler(server, Options{}).HTTPHandler("/cas"))
	t.Cleanup(httpServer.Close)
	client, err := NewClient(corecas.ClientConfig{
		ServerURL:        httpServer.URL + "/cas",
		ServiceURL:       testAppService,
		ValidationFormat: "json",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, st := issueTestTickets(t, server, testAppService)
	response, err := client.Validate(context.Background(), st.ID, "")
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !response.Success || response.User != "alice" {
		t.Fatalf("Validate = %#v", response)
	}
	if got := response.Attributes["email"]; len(got) != 1 || got[0] != "alice@example.com" {
		t.Fatalf("Validate attributes = %#v", response.Attributes)
	}
	if strings.TrimSpace(string(response.Raw))[0] != '{' {
		t.Fatalf("Validate raw is not JSON: %s", response.Raw)
	}
	replay, err := client.Validate(context.Background(), st.ID, testAppService)
	if err != nil {
		t.Fatalf("replay Validate: %v", err)
	}
	if replay.Success || replay.Code != corecas.ErrorCodeInvalidTicket || replay.Message == "" {
		t.Fatalf("replay = %#v", replay)
	}

	_, st = issueTestTickets(t, server, testAppService)
	response, err = client.ValidateV3(context.Background(), st.ID, "")
	if err != nil {
		t.Fatalf("ValidateV3: %v", err)
	}
	if !response.Success || len(response.Attributes["role"]) != 1 {
		t.Fatalf("ValidateV3 = %#v", response)
	}
	_, st = issueTestTickets(t, server, testAppService)
	response, err = client.ProxyValidate(context.Background(), st.ID, "")
	if err != nil {
		t.Fatalf("ProxyValidate: %v", err)
	}
	if !response.Success || response.User != "alice" {
		t.Fatalf("ProxyValidate = %#v", response)
	}
	_, st = issueTestTickets(t, server, testAppService)
	response, err = client.ProxyValidateV3(context.Background(), st.ID, "")
	if err != nil {
		t.Fatalf("ProxyValidateV3: %v", err)
	}
	if !response.Success || len(response.Attributes["role"]) != 1 {
		t.Fatalf("ProxyValidateV3 = %#v", response)
	}
	_, st = issueTestTickets(t, server, testAppService)
	response, err = client.ValidateCAS10(context.Background(), st.ID, "")
	if err != nil {
		t.Fatalf("ValidateCAS10: %v", err)
	}
	if !response.Success || response.User != "alice" {
		t.Fatalf("ValidateCAS10 = %#v", response)
	}
	if strings.HasPrefix(strings.TrimSpace(string(response.Raw)), "{") {
		t.Fatalf("ValidateCAS10 negotiated JSON: %s", response.Raw)
	}
}

// TestClientJSONRequestAndXMLFallback accepts an XML body for a JSON request. |
// TestClientJSONRequestAndXMLFallback 接受 JSON 请求的 XML 正文。
func TestClientJSONRequestAndXMLFallback(t *testing.T) {
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("format"); got != "json" {
			t.Errorf("format = %q, want json", got)
		}
		if accept := r.Header.Get("Accept"); !strings.Contains(accept, "application/json") {
			t.Errorf("Accept = %q, want application/json", accept)
		}
		w.Header().Set("Content-Type", casContentType)
		_, _ = w.Write([]byte(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:user>alice</cas:user></cas:authenticationSuccess></cas:serviceResponse>`))
	}))
	t.Cleanup(httpServer.Close)
	client, err := NewClient(corecas.ClientConfig{
		ServerURL:        httpServer.URL,
		ServiceURL:       testAppService,
		ValidationFormat: "json",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	response, err := client.Validate(context.Background(), "ST-any", "")
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !response.Success || response.User != "alice" {
		t.Fatalf("fallback response = %#v", response)
	}
}

// TestClientRejectsValidationWithoutUser rejects success bodies without a user. |
// TestClientRejectsValidationWithoutUser 拒绝没有用户的成功正文。
func TestClientRejectsValidationWithoutUser(t *testing.T) {
	bodies := map[string]string{
		"xml":  `<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:user></cas:user></cas:authenticationSuccess></cas:serviceResponse>`,
		"json": `{"authenticationSuccess":{"user":""}}`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", casContentType)
				_, _ = w.Write([]byte(body))
			}))
			t.Cleanup(httpServer.Close)
			client, err := NewClient(corecas.ClientConfig{ServerURL: httpServer.URL, ServiceURL: testAppService})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			response, err := client.Validate(context.Background(), "ST-any", "")
			if response != nil || !errors.Is(err, corecas.ErrInvalidResponse) {
				t.Fatalf("Validate = %#v, %v; want nil, ErrInvalidResponse", response, err)
			}
		})
	}
}

// TestClientSendLogoutRequest sends a back-channel logout request. | TestClientSendLogoutRequest
// 发送后端登出请求。
func TestClientSendLogoutRequest(t *testing.T) {
	service, receiver := newLogoutReceiver(t, http.StatusOK, 0)
	server, _, store, _ := newSLOServer(t, []string{service.URL})
	httpServer := httptest.NewServer(newTestHandler(server, Options{}).HTTPHandler("/cas"))
	t.Cleanup(httpServer.Close)
	client, err := NewClient(corecas.ClientConfig{ServerURL: httpServer.URL + "/cas", ServiceURL: testAppService})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	tgt, st := issueTestTickets(t, server, service.URL)
	second := issueSecondST(t, server, tgt.ID, service.URL)
	if err := client.SendLogoutRequest(context.Background(), "", st.ID); err != nil {
		t.Fatalf("SendLogoutRequest: %v", err)
	}
	for _, id := range []string{st.ID, second.ID} {
		if _, err := store.Get(context.Background(), id); !errors.Is(err, corecas.ErrTicketNotFound) {
			t.Fatalf("ticket %q survived: %v", id, err)
		}
	}
	requests := receiver.snapshot()
	if len(requests) != 1 || requests[0].SessionIndex != second.ID || requests[0].NameIdentifier != "alice" {
		t.Fatalf("deliveries = %#v", requests)
	}
	if err := client.SendLogoutRequest(context.Background(), "", ""); !errors.Is(err, corecas.ErrInvalidLogoutRequest) {
		t.Fatalf("empty SendLogoutRequest error = %v, want ErrInvalidLogoutRequest", err)
	}
	if err := client.SendLogoutRequest(nil, "", "ST-unknown"); err != nil {
		t.Fatalf("nil-context unknown session = %v", err)
	}
}

// TestClientSendLogoutRequestFailures reports delivery failures. | TestClientSendLogoutRequestFailures
// 报告投递失败。
func TestClientSendLogoutRequestFailures(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(failing.Close)
	client, err := NewClient(corecas.ClientConfig{ServerURL: failing.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.SendLogoutRequest(context.Background(), "alice", ""); !errors.Is(err, corecas.ErrClientRequest) {
		t.Fatalf("non-2xx error = %v, want ErrClientRequest", err)
	}
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	client, err = NewClient(corecas.ClientConfig{ServerURL: closedURL})
	if err != nil {
		t.Fatalf("NewClient closed: %v", err)
	}
	if err := client.SendLogoutRequest(context.Background(), "", "ST-any"); !errors.Is(err, corecas.ErrClientRequest) {
		t.Fatalf("connection error = %v, want ErrClientRequest", err)
	}
}
