package cas

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	corecas "github.com/shibingli/ydx/auth/protocol/cas"
)

// logoutReceiver is a test service that accepts back-channel logout requests. | logoutReceiver 是
// 接受后端登出请求的测试服务。
type logoutReceiver struct {
	mu       sync.Mutex
	requests []*corecas.LogoutRequest
	values   []string
	status   int
	delay    time.Duration
}

// newLogoutReceiver starts a test service that parses logoutRequest and answers status. | newLogoutReceiver
// 启动解析 logoutRequest 并以 status 应答的测试服务。
func newLogoutReceiver(t *testing.T, status int, delay time.Duration) (*httptest.Server, *logoutReceiver) {
	t.Helper()
	receiver := &logoutReceiver{status: status, delay: delay}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "form", http.StatusBadRequest)
			return
		}
		value := r.PostForm.Get(logoutRequestParameter)
		parsed, err := corecas.ParseLogoutRequest(value)
		if err != nil {
			http.Error(w, "request", http.StatusBadRequest)
			return
		}
		receiver.mu.Lock()
		receiver.requests = append(receiver.requests, parsed)
		receiver.values = append(receiver.values, value)
		status := receiver.status
		receiver.mu.Unlock()
		if receiver.delay > 0 {
			select {
			case <-time.After(receiver.delay):
			case <-r.Context().Done():
				return
			}
		}
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)
	return server, receiver
}

// snapshot returns a copy of the parsed requests. | snapshot 返回已解析请求的副本。
func (r *logoutReceiver) snapshot() []*corecas.LogoutRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*corecas.LogoutRequest(nil), r.requests...)
}

// count returns the number of received requests. | count 返回已接收请求数量。
func (r *logoutReceiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.requests)
}

// newSLOServer builds a server with a session registry and the given registered services. |
// newSLOServer 构建带会话注册表与指定已注册服务的服务端。
func newSLOServer(t *testing.T, services []string, options ...func(*corecas.ServerConfig)) (*corecas.Server, *corecas.MemoryServiceSessionRegistry, *corecas.MemoryTicketStore, *testClock) {
	t.Helper()
	registry := corecas.NewMemoryServiceSessionRegistry()
	configs := []func(*corecas.ServerConfig){
		func(config *corecas.ServerConfig) {
			config.SessionRegistry = registry
			if len(services) > 0 {
				config.ServiceRegistry = corecas.NewStaticServiceRegistry(services...)
			}
		},
	}
	configs = append(configs, options...)
	server, store, clock := newTestServer(t, configs...)
	t.Cleanup(func() { _ = registry.Close() })
	return server, registry, store, clock
}

// issueSecondST issues another ST for service over an existing TGT session. | issueSecondST 通过既有
// TGT 会话为 service 再签发一个 ST。
func issueSecondST(t *testing.T, server *corecas.Server, tgtID, service string) *corecas.Ticket {
	t.Helper()
	outcome, err := server.Login(context.Background(), corecas.LoginInput{
		Params: corecas.LoginParams{Service: service},
		TGTID:  tgtID,
	})
	if err != nil {
		t.Fatalf("SSO Login: %v", err)
	}
	location, err := url.Parse(outcome.RedirectURL)
	if err != nil {
		t.Fatalf("redirect URL %q: %v", outcome.RedirectURL, err)
	}
	ticket, err := server.Store().Get(context.Background(), location.Query().Get("ticket"))
	if err != nil {
		t.Fatalf("get ST: %v", err)
	}
	return ticket
}

// TestSLOLogoutRequestRevokesFamilyAndNotifiesOthers covers inbound back-channel logout. |
// TestSLOLogoutRequestRevokesFamilyAndNotifiesOthers 覆盖入站后端登出。
func TestSLOLogoutRequestRevokesFamilyAndNotifiesOthers(t *testing.T) {
	firstService, firstReceiver := newLogoutReceiver(t, http.StatusOK, 0)
	secondService, secondReceiver := newLogoutReceiver(t, http.StatusOK, 0)
	server, registry, store, _ := newSLOServer(t, []string{firstService.URL, secondService.URL})
	handler := newTestRouter(t, server)
	cookie, stFirst := loginAndTicket(t, handler, firstService.URL)
	secondTicket := issueSecondST(t, server, cookie.Value, secondService.URL)
	if registry.Len() != 2 {
		t.Fatalf("registered sessions = %d, want 2", registry.Len())
	}
	document, err := corecas.BuildLogoutRequest("", stFirst, time.Time{})
	if err != nil {
		t.Fatalf("BuildLogoutRequest: %v", err)
	}
	form := url.Values{logoutRequestParameter: {string(document)}}
	recorder := serve(t, handler, http.MethodPost, "/cas/logout", form)
	if recorder.Code != http.StatusOK {
		t.Fatalf("logout request status = %d, want 200; body: %s", recorder.Code, recorder.Body.String())
	}
	for _, id := range []string{cookie.Value, stFirst, secondTicket.ID} {
		if _, err := store.Get(t.Context(), id); !errors.Is(err, corecas.ErrTicketNotFound) {
			t.Fatalf("ticket %q survived logout: %v", id, err)
		}
	}
	if registry.Len() != 0 {
		t.Fatalf("sessions survived logout: %d", registry.Len())
	}
	if firstReceiver.count() != 0 {
		t.Fatalf("origin service received %d requests, want 0", firstReceiver.count())
	}
	received := secondReceiver.snapshot()
	if len(received) != 1 {
		t.Fatalf("other service received %d requests, want 1", len(received))
	}
	if received[0].SessionIndex != secondTicket.ID {
		t.Fatalf("SessionIndex = %q, want %q", received[0].SessionIndex, secondTicket.ID)
	}
	if received[0].NameIdentifier != "alice" {
		t.Fatalf("NameIdentifier = %q, want alice", received[0].NameIdentifier)
	}
	replay := serve(t, handler, http.MethodPost, "/cas/logout", form)
	if replay.Code != http.StatusOK {
		t.Fatalf("replay status = %d, want 200; body: %s", replay.Code, replay.Body.String())
	}
	if secondReceiver.count() != 1 {
		t.Fatalf("replay delivered again: %d", secondReceiver.count())
	}
}

// TestSLOLogoutRequestNameIdentifierFallback covers a request without SessionIndex. |
// TestSLOLogoutRequestNameIdentifierFallback 覆盖不带 SessionIndex 的请求。
func TestSLOLogoutRequestNameIdentifierFallback(t *testing.T) {
	firstService, firstReceiver := newLogoutReceiver(t, http.StatusOK, 0)
	secondService, secondReceiver := newLogoutReceiver(t, http.StatusOK, 0)
	server, registry, store, _ := newSLOServer(t, []string{firstService.URL, secondService.URL})
	handler := newTestRouter(t, server)
	firstCookie, stFirst := loginAndTicket(t, handler, firstService.URL)
	secondCookie, stSecond := loginAndTicket(t, handler, secondService.URL)
	if registry.Len() != 2 {
		t.Fatalf("registered sessions = %d, want 2", registry.Len())
	}
	document, err := corecas.BuildLogoutRequest("alice", "", time.Time{})
	if err != nil {
		t.Fatalf("BuildLogoutRequest: %v", err)
	}
	form := url.Values{logoutRequestParameter: {string(document)}}
	recorder := serve(t, handler, http.MethodPost, "/cas/logout", form)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", recorder.Code, recorder.Body.String())
	}
	if registry.Len() != 0 {
		t.Fatalf("sessions survived: %d", registry.Len())
	}
	for _, id := range []string{firstCookie.Value, secondCookie.Value, stFirst, stSecond} {
		if _, err := store.Get(t.Context(), id); !errors.Is(err, corecas.ErrTicketNotFound) {
			t.Fatalf("ticket %q survived: %v", id, err)
		}
	}
	if firstReceiver.count() != 1 || secondReceiver.count() != 1 {
		t.Fatalf("deliveries = %d/%d, want 1/1", firstReceiver.count(), secondReceiver.count())
	}
}

// TestSLOLogoutRequestUnknownSessionIsNoOp covers replay-safe unknown session indices. |
// TestSLOLogoutRequestUnknownSessionIsNoOp 覆盖可安全重放的未知会话索引。
func TestSLOLogoutRequestUnknownSessionIsNoOp(t *testing.T) {
	service, receiver := newLogoutReceiver(t, http.StatusOK, 0)
	server, registry, store, _ := newSLOServer(t, []string{service.URL})
	handler := newTestRouter(t, server)
	_, st := loginAndTicket(t, handler, service.URL)
	document, err := corecas.BuildLogoutRequest("alice", "ST-unknown", time.Time{})
	if err != nil {
		t.Fatalf("BuildLogoutRequest: %v", err)
	}
	form := url.Values{logoutRequestParameter: {string(document)}}
	recorder := serve(t, handler, http.MethodPost, "/cas/logout", form)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	if _, err := store.Get(t.Context(), st); err != nil {
		t.Fatalf("known ticket was revoked by an unknown session index: %v", err)
	}
	if registry.Len() != 1 {
		t.Fatalf("sessions = %d, want 1", registry.Len())
	}
	if receiver.count() != 0 {
		t.Fatalf("receiver got %d requests, want 0", receiver.count())
	}
}

// TestSLOLogoutRequestMalformedAndOversized covers rejection before any state change. |
// TestSLOLogoutRequestMalformedAndOversized 覆盖任何状态变更前的拒绝。
func TestSLOLogoutRequestMalformedAndOversized(t *testing.T) {
	server, registry, _, _ := newSLOServer(t, nil)
	handler := newTestRouter(t, server)
	cases := []struct {
		name   string
		method string
		target string
		form   url.Values
		status int
	}{
		{"empty query", http.MethodGet, "/cas/logout?logoutRequest=", nil, http.StatusBadRequest},
		{"plain garbage", http.MethodGet, "/cas/logout?logoutRequest=not-xml", nil, http.StatusBadRequest},
		{"invalid base64", http.MethodGet, "/cas/logout?logoutRequest=!!!!", nil, http.StatusBadRequest},
		{"other xml", http.MethodGet, "/cas/logout?logoutRequest=" + url.QueryEscape("<foo/>"), nil, http.StatusBadRequest},
		{"missing identifiers", http.MethodGet, "/cas/logout?logoutRequest=" + url.QueryEscape(`<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:1.0:protocol"></samlp:LogoutRequest>`), nil, http.StatusBadRequest},
		{"truncated xml", http.MethodGet, "/cas/logout?logoutRequest=" + url.QueryEscape(`<samlp:LogoutRequest>`), nil, http.StatusBadRequest},
		{"oversized query", http.MethodGet, "/cas/logout?logoutRequest=" + strings.Repeat("a", corecas.MaxProtocolBody+1), nil, http.StatusRequestEntityTooLarge},
		{"oversized form", http.MethodPost, "/cas/logout", url.Values{logoutRequestParameter: {strings.Repeat("a", corecas.MaxProtocolBody)}}, http.StatusRequestEntityTooLarge},
		{"empty form field", http.MethodPost, "/cas/logout", url.Values{logoutRequestParameter: {""}}, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := serve(t, handler, tc.method, tc.target, tc.form)
			if recorder.Code != tc.status {
				t.Fatalf("status = %d, want %d; body: %s", recorder.Code, tc.status, recorder.Body.String())
			}
		})
	}
	if registry.Len() != 0 {
		t.Fatalf("malformed requests created sessions: %d", registry.Len())
	}
}

// TestSLOLogoutRequestValue covers presence detection for GET and POST. | TestSLOLogoutRequestValue
// 覆盖 GET 与 POST 的存在性检测。
func TestSLOLogoutRequestValue(t *testing.T) {
	if _, ok := logoutRequestValue(nil); ok {
		t.Fatal("nil request reported a logout request")
	}
	request := httptest.NewRequest(http.MethodGet, "/cas/logout?logoutRequest=value", nil)
	if value, ok := logoutRequestValue(request); !ok || value != "value" {
		t.Fatalf("GET value = %q, %v", value, ok)
	}
	request = httptest.NewRequest(http.MethodGet, "/cas/logout", nil)
	if _, ok := logoutRequestValue(request); ok {
		t.Fatal("GET without parameter reported a logout request")
	}
	request = httptest.NewRequest(http.MethodPost, "/cas/logout", nil)
	request.PostForm = url.Values{logoutRequestParameter: {"form-value"}}
	if value, ok := logoutRequestValue(request); !ok || value != "form-value" {
		t.Fatalf("POST value = %q, %v", value, ok)
	}
	request.PostForm = url.Values{logoutRequestParameter: {}}
	if value, ok := logoutRequestValue(request); !ok || value != "" {
		t.Fatalf("POST empty value = %q, %v", value, ok)
	}
	request = httptest.NewRequest(http.MethodPost, "/cas/logout", nil)
	if _, ok := logoutRequestValue(request); ok {
		t.Fatal("POST without parameter reported a logout request")
	}
}

// TestBrowserLogoutNotifiesServices covers browser logout with back-channel delivery. |
// TestBrowserLogoutNotifiesServices 覆盖带后端投递的浏览器登出。
func TestBrowserLogoutNotifiesServices(t *testing.T) {
	service, receiver := newLogoutReceiver(t, http.StatusOK, 0)
	server, registry, store, _ := newSLOServer(t, []string{service.URL})
	handler := newTestRouter(t, server)
	cookie, st := loginAndTicket(t, handler, service.URL)
	recorder := serve(t, handler, http.MethodGet, "/cas/logout", nil, cookie)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), "Signed out") {
		t.Fatalf("body = %q", recorder.Body.String())
	}
	if _, err := store.Get(t.Context(), st); !errors.Is(err, corecas.ErrTicketNotFound) {
		t.Fatalf("ST survived logout: %v", err)
	}
	if registry.Len() != 0 {
		t.Fatalf("sessions survived logout: %d", registry.Len())
	}
	requests := receiver.snapshot()
	if len(requests) != 1 || requests[0].SessionIndex != st {
		t.Fatalf("deliveries = %#v", requests)
	}
}

// TestSLOLogoutWithoutSessionRegistry covers local revocation when back-channel tracking is off. |
// TestSLOLogoutWithoutSessionRegistry 覆盖未启用后端跟踪时的本地撤销。
func TestSLOLogoutWithoutSessionRegistry(t *testing.T) {
	server, store, _ := newTestServer(t)
	handler := newTestRouter(t, server)
	cookie, st := loginAndTicket(t, handler, testAppService)
	document, err := corecas.BuildLogoutRequest("", st, time.Time{})
	if err != nil {
		t.Fatalf("BuildLogoutRequest: %v", err)
	}
	form := url.Values{logoutRequestParameter: {string(document)}}
	recorder := serve(t, handler, http.MethodPost, "/cas/logout", form)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", recorder.Code, recorder.Body.String())
	}
	for _, id := range []string{cookie.Value, st} {
		if _, err := store.Get(t.Context(), id); !errors.Is(err, corecas.ErrTicketNotFound) {
			t.Fatalf("ticket %q survived: %v", id, err)
		}
	}
}

// TestSLOLogoutSessionRegistryFallback covers resolving the TGT after the ticket record is gone. |
// TestSLOLogoutSessionRegistryFallback 覆盖票据记录已消失后解析 TGT。
func TestSLOLogoutSessionRegistryFallback(t *testing.T) {
	service, receiver := newLogoutReceiver(t, http.StatusOK, 0)
	server, registry, store, _ := newSLOServer(t, []string{service.URL})
	handler := newTestRouter(t, server)
	cookie, st := loginAndTicket(t, handler, service.URL)
	second := issueSecondST(t, server, cookie.Value, service.URL)
	if err := store.Delete(t.Context(), st); err != nil {
		t.Fatalf("Delete ST: %v", err)
	}
	document, err := corecas.BuildLogoutRequest("", st, time.Time{})
	if err != nil {
		t.Fatalf("BuildLogoutRequest: %v", err)
	}
	form := url.Values{logoutRequestParameter: {string(document)}}
	recorder := serve(t, handler, http.MethodPost, "/cas/logout", form)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", recorder.Code, recorder.Body.String())
	}
	if _, err := store.Get(t.Context(), cookie.Value); !errors.Is(err, corecas.ErrTicketNotFound) {
		t.Fatalf("TGT survived: %v", err)
	}
	if _, err := store.Get(t.Context(), second.ID); !errors.Is(err, corecas.ErrTicketNotFound) {
		t.Fatalf("second ST survived: %v", err)
	}
	if registry.Len() != 0 {
		t.Fatalf("sessions survived: %d", registry.Len())
	}
	if requests := receiver.snapshot(); len(requests) != 1 || requests[0].SessionIndex != second.ID {
		t.Fatalf("deliveries = %#v", requests)
	}
}
