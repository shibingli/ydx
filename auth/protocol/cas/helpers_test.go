package cas

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth"
)

// testHTTPDoer implements HTTPDoer with net/http for protocol tests. | testHTTPDoer 为协议测试使用
// net/http 实现 HTTPDoer。
type testHTTPDoer struct {
	client *http.Client
}

// Do implements HTTPDoer. | Do 实现 HTTPDoer。
func (d *testHTTPDoer) Do(ctx context.Context, request *HTTPRequest) (*HTTPResponse, error) {
	var body io.Reader
	if request.Body != nil {
		body = bytes.NewReader(request.Body)
	}
	httpRequest, err := http.NewRequestWithContext(ctx, request.Method, request.URL, body)
	if err != nil {
		return nil, err
	}
	for key, value := range request.Header {
		httpRequest.Header.Set(key, value)
	}
	response, err := d.client.Do(httpRequest)
	if err != nil {
		return nil, err
	}
	return &HTTPResponse{Body: response.Body, Header: response.Header, StatusCode: response.StatusCode}, nil
}

// newTestHTTPDoer returns a test HTTP doer that refuses redirects. | newTestHTTPDoer 返回拒绝重定向
// 的测试 HTTP doer。
func newTestHTTPDoer() HTTPDoer {
	return &testHTTPDoer{client: &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

const (
	testIssuer       = "https://cas.example.com"
	testAppService   = "https://app.example.com/callback"
	testOtherService = "https://other.example.com/home"
	testAPIEndpoint  = "https://api.example.com/data"
)

// testClock is a concurrency-safe manually advanced clock. | testClock 是并发安全、可手动推进的时钟。
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

// Now returns the current test time. | Now 返回当前测试时间。
func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward. | Advance 向前推进时钟。
func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// testAuthenticator accepts alice/secret and bob/secret and maps the special logins "locked" and
// "mfa" to the corresponding auth failures. | testAuthenticator 接受 alice/secret 与 bob/secret，
// 并把特殊登录名 "locked" 与 "mfa" 映射到对应认证失败。
func testAuthenticator(_ context.Context, req *LoginRequest) (*auth.Principal, error) {
	switch {
	case req.Username == "alice" && req.Password == "secret":
		return testPrincipal(), nil
	case req.Username == "bob" && req.Password == "secret":
		return &auth.Principal{Subject: "user-2", Username: "bob", DisplayName: "Bob"}, nil
	case req.Username == "locked":
		return nil, auth.ErrAccountLocked
	case req.Username == "mfa":
		return nil, auth.ErrMFARequired
	default:
		return nil, auth.ErrInvalidCredentials
	}
}

// newTestServer builds a CAS server backed by a fresh memory store and test clock. | newTestServer
// 构建由新的内存存储与测试时钟支撑的 CAS 服务器。
func newTestServer(t *testing.T, options ...func(*ServerConfig)) (*Server, *MemoryTicketStore, *testClock) {
	t.Helper()
	clock := &testClock{now: time.Date(2026, time.January, 1, 12, 0, 0, 0, time.UTC)}
	store := NewMemoryTicketStore()
	config := ServerConfig{
		AllowAnyService: true,
		Issuer:          testIssuer,
		ServiceRegistry: NewStaticServiceRegistry(testAppService, testOtherService, testAPIEndpoint, "https://proxy.example.com/*"),
		TicketStore:     store,
		Authenticator:   AuthenticatorFunc(testAuthenticator),
		Clock:           clock.Now,
		HTTPDoer:        newTestHTTPDoer(),
	}
	for _, option := range options {
		option(&config)
	}
	server, err := NewServer(config)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() {
		_ = server.Close()
	})
	return server, store, clock
}

// issueTestTickets creates a TGT and an ST directly in the store. | issueTestTickets 直接在存储中创建 TGT 与 ST。
func issueTestTickets(t *testing.T, server *Server, service string) (*Ticket, *Ticket) {
	t.Helper()
	principal := testPrincipal()
	tgt, err := server.issueTicket(context.Background(), TicketTGT, principal, principal.Subject, "", nil, server.config.TGTTimeout, false, false)
	if err != nil {
		t.Fatalf("issue TGT: %v", err)
	}
	st, err := server.issueTicket(context.Background(), TicketST, principal, principal.Subject, service, tgt, server.config.ServiceTicketTimeout, false, false)
	if err != nil {
		t.Fatalf("issue ST: %v", err)
	}
	return tgt, st
}
