package cas

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
)

// TestClientURLs checks login and logout URL construction. | TestClientURLs 检查登录与登出 URL 构建。
func TestClientURLs(t *testing.T) {
	client, err := NewClient(ClientConfig{ServerURL: "https://cas.example.com/cas/"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	login := client.LoginURL("https://app.example.com/callback?x=1&y=2")
	parsed, err := url.Parse(login)
	if err != nil {
		t.Fatalf("LoginURL: %v", err)
	}
	if parsed.Scheme+"://"+parsed.Host+parsed.Path != "https://cas.example.com/cas/login" {
		t.Fatalf("LoginURL path = %q", login)
	}
	if parsed.Query().Get("service") != "https://app.example.com/callback?x=1&y=2" {
		t.Fatalf("LoginURL service = %q", parsed.Query().Get("service"))
	}
	if got := client.LoginURL(""); got != "https://cas.example.com/cas/login" {
		t.Fatalf("LoginURL with no service = %q", got)
	}
	logout := client.LogoutURL("https://app.example.com/bye")
	if !strings.Contains(logout, "/cas/logout?") || !strings.Contains(logout, "service=https%3A%2F%2Fapp.example.com%2Fbye") {
		t.Fatalf("LogoutURL = %q", logout)
	}
}

// TestClientNewClientValidation rejects invalid server URLs. | TestClientNewClientValidation 拒绝
// 非法服务端 URL。
func TestClientNewClientValidation(t *testing.T) {
	cases := []string{"", "not-a-url", "/relative/path", "ftp://cas.example.com"}
	for _, serverURL := range cases {
		if _, err := NewClient(ClientConfig{ServerURL: serverURL}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("NewClient(%q) error = %v, want ErrInvalidConfig", serverURL, err)
		}
	}
}

// TestClientValidationFormatConfig normalizes the validation format. | TestClientValidationFormatConfig
// 规范化校验格式。
func TestClientValidationFormatConfig(t *testing.T) {
	cases := []struct {
		format string
		want   string
	}{
		{"", ""},
		{"xml", ""},
		{"XML", ""},
		{"json", "json"},
		{" JSON ", "json"},
	}
	for _, tc := range cases {
		client, err := NewClient(ClientConfig{ServerURL: "https://cas.example.com/cas", ValidationFormat: tc.format})
		if err != nil {
			t.Fatalf("NewClient(%q): %v", tc.format, err)
		}
		if got := client.Config().ValidationFormat; got != tc.want {
			t.Fatalf("format %q normalized to %q, want %q", tc.format, got, tc.want)
		}
	}
	if _, err := NewClient(ClientConfig{ServerURL: "https://cas.example.com/cas", ValidationFormat: "yaml"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("invalid format error = %v, want ErrInvalidConfig", err)
	}
}

// TestClientMissingService rejects a validation without a service. | TestClientMissingService 拒绝
// 没有 service 的校验。
func TestClientMissingService(t *testing.T) {
	client, err := NewClient(ClientConfig{ServerURL: "https://cas.example.com/cas"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := client.Validate(context.Background(), "ST-any", ""); !errors.Is(err, ErrInvalidService) {
		t.Fatalf("Validate without service error = %v, want ErrInvalidService", err)
	}
}

// TestParseJSONValidationResponse parses CAS 3.0 JSON bodies. | TestParseJSONValidationResponse 解析
// CAS 3.0 JSON 正文。
func TestParseJSONValidationResponse(t *testing.T) {
	response, err := parseJSONValidationResponse([]byte(`{"authenticationSuccess":{"user":"alice","attributes":{"role":"admin","groups":["a","b"],"none":null}}}`))
	if err != nil {
		t.Fatalf("parse success: %v", err)
	}
	if !response.Success || response.User != "alice" {
		t.Fatalf("success = %#v", response)
	}
	if got := response.Attributes["role"]; len(got) != 1 || got[0] != "admin" {
		t.Fatalf("scalar attribute = %#v", response.Attributes)
	}
	if got := response.Attributes["groups"]; len(got) != 2 {
		t.Fatalf("array attribute = %#v", response.Attributes)
	}
	if got, ok := response.Attributes["none"]; !ok || got != nil {
		t.Fatalf("null attribute = %#v", response.Attributes)
	}
	response, err = parseJSONValidationResponse([]byte(`{"authenticationSuccess":{"user":"bob","proxyGrantingTicket":"PGT-1","proxies":["https://proxy.example.com"]}}`))
	if err != nil {
		t.Fatalf("parse proxy success: %v", err)
	}
	if response.ProxyGrantingTicket != "PGT-1" || len(response.Proxies) != 1 {
		t.Fatalf("proxy success = %#v", response)
	}
	response, err = parseJSONValidationResponse([]byte(`{"authenticationFailure":{"code":"INVALID_TICKET","description":" Ticket is invalid "}}`))
	if err != nil {
		t.Fatalf("parse failure: %v", err)
	}
	if response.Success || response.Code != ErrorCodeInvalidTicket || response.Message != "Ticket is invalid" {
		t.Fatalf("failure = %#v", response)
	}
	for _, raw := range []string{"{", "{}", `{"authenticationSuccess":{"user":1}}`} {
		if _, err := parseJSONValidationResponse([]byte(raw)); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("parse %q error = %v, want ErrInvalidResponse", raw, err)
		}
	}
}

// TestParseValidationResponseRejectsMissingUser rejects success bodies without a user. |
// TestParseValidationResponseRejectsMissingUser 拒绝没有用户的成功正文。
func TestParseValidationResponseRejectsMissingUser(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "xml empty user",
			raw:  `<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:user></cas:user></cas:authenticationSuccess></cas:serviceResponse>`,
		},
		{
			name: "xml missing user",
			raw:  `<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:attributes><cas:role>admin</cas:role></cas:attributes></cas:authenticationSuccess></cas:serviceResponse>`,
		},
		{
			name: "xml whitespace user",
			raw:  `<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:user>   </cas:user></cas:authenticationSuccess></cas:serviceResponse>`,
		},
		{
			name: "json empty user",
			raw:  `{"authenticationSuccess":{"user":""}}`,
		},
		{
			name: "json missing user",
			raw:  `{"authenticationSuccess":{"attributes":{"role":["admin"]}}}`,
		},
		{
			name: "json whitespace user",
			raw:  `{"authenticationSuccess":{"user":"   "}}`,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := parseValidationResponse([]byte(testCase.raw)); !errors.Is(err, ErrInvalidResponse) {
				t.Fatalf("error = %v, want ErrInvalidResponse", err)
			}
		})
	}
}
