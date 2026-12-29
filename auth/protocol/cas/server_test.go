package cas

import (
	"context"
	"errors"
	"net/url"
	"testing"
)

// TestEndpointURL checks endpoint URL construction. | TestEndpointURL 检查端点 URL 构建。
func TestEndpointURL(t *testing.T) {
	server, _, _ := newTestServer(t)
	if got := server.EndpointURL("/cas", "/login"); got != testIssuer+"/cas/login" {
		t.Fatalf("EndpointURL = %q", got)
	}
	if got := server.EndpointURL("", "/login"); got != testIssuer+"/login" {
		t.Fatalf("EndpointURL without prefix = %q", got)
	}
}

// TestNewServerConfigValidation rejects invalid configurations. | TestNewServerConfigValidation
// 拒绝非法配置。
func TestNewServerConfigValidation(t *testing.T) {
	if _, err := NewServer(ServerConfig{Issuer: testIssuer}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing authenticator error = %v", err)
	}
	if _, err := NewServer(ServerConfig{Authenticator: AuthenticatorFunc(testAuthenticator)}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing issuer error = %v", err)
	}
	if _, err := NewServer(ServerConfig{
		AllowAnyService: true,
		Issuer:          testIssuer,
		Authenticator:   AuthenticatorFunc(testAuthenticator),
		CookieConfig:    CookieConfig{SameSite: SameSiteNone},
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("SameSite=None without Secure error = %v", err)
	}
}

// TestServiceURLValidation checks that non-http(s), protocol-relative, relative and
// credential-bearing service URLs can never receive a ticket even when the registry allows
// everything. | TestServiceURLValidation 检查即使注册表允许全部，非 http(s)、协议相对、相对以及
// 携带凭据的服务 URL 也永远无法获得票据。
func TestServiceURLValidation(t *testing.T) {
	server, _, _ := newTestServer(t, func(config *ServerConfig) {
		config.ServiceRegistry = NewAllowAllServiceRegistry()
	})
	ctx := context.Background()
	invalid := []string{
		"javascript:alert(1)",
		"data:text/html,hello",
		"//evil.example.com/path",
		"/relative/path",
		"https://user:pass@app.example.com/callback",
		"https://",
		"mailto:alice@example.com",
	}
	for _, service := range invalid {
		t.Run(service, func(t *testing.T) {
			if _, err := server.Login(ctx, LoginInput{Params: LoginParams{Service: service}}); err == nil {
				t.Fatalf("login service %q accepted", service)
			}
			if _, err := server.LoginSubmit(ctx, LoginInput{Params: LoginParams{
				Username: "alice", Password: "secret", Service: service,
			}}); err == nil {
				t.Fatalf("login POST service %q accepted", service)
			}
			if target := server.LogoutTarget(ctx, url.Values{"service": {service}}, nil); target != "" {
				t.Fatalf("logout service %q target = %q", service, target)
			}
			if result := server.Proxy(ctx, "PGT-x", service); result.Code != ErrorCodeInvalidService {
				t.Fatalf("proxy service %q result = %+v", service, result)
			}
		})
	}

	valid := "HTTPS://app.example.com/callback?x=1"
	target, err := withTicket(valid, "ST-test")
	if err != nil {
		t.Fatalf("withTicket(valid) error = %v", err)
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "app.example.com" || parsed.Query().Get("ticket") != "ST-test" || parsed.Query().Get("x") != "1" {
		t.Fatalf("withTicket(valid) = %q, err = %v", target, err)
	}
	for _, service := range invalid {
		if _, err := withTicket(service, "ST-test"); !errors.Is(err, ErrInvalidService) {
			t.Errorf("withTicket(%q) error = %v, want ErrInvalidService", service, err)
		}
	}
}

// TestAllowsServiceFailsClosedWithoutRegistry pins that a CAS server without a ServiceRegistry
// refuses every service unless AllowAnyService is explicit. |
// TestAllowsServiceFailsClosedWithoutRegistry 固化：没有 ServiceRegistry 的 CAS 服务器拒绝所有
// 服务，除非显式 AllowAnyService。
func TestAllowsServiceFailsClosedWithoutRegistry(t *testing.T) {
	server := &Server{config: ServerConfig{}}
	if server.allowsService(context.Background(), "https://app.example.com/callback") {
		t.Fatal("nil registry accepted a service without AllowAnyService")
	}
	server.config.AllowAnyService = true
	if !server.allowsService(context.Background(), "https://app.example.com/callback") {
		t.Fatal("AllowAnyService did not accept a valid service URL")
	}
}
