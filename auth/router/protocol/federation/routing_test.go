package federation

import "testing"

// TestRoutingHelpers verifies prefix normalization and native route matching. | TestRoutingHelpers
// 校验前缀规范化与原生路由匹配。
func TestRoutingHelpers(t *testing.T) {
	prefixes := []struct{ in, want string }{
		{"", ""}, {"/", ""}, {"auth", "/auth"}, {"/auth/", "/auth"}, {" /auth ", "/auth"},
	}
	for _, tc := range prefixes {
		if got := normalizePrefix(tc.in); got != tc.want {
			t.Errorf("normalizePrefix(%q) = %q，期望 %q", tc.in, got, tc.want)
		}
	}
	routes := []struct {
		base, path, provider, action string
		ok                           bool
	}{
		{"", "/p/login", "p", "login", true},
		{"", "/p/callback", "p", "callback", true},
		{"", "p/login", "", "", false},
		{"", "/p", "", "", false},
		{"", "/p/other", "", "", false},
		{"/auth", "/auth/p/login", "p", "login", true},
		{"/auth", "/other/p/login", "", "", false},
		{"/auth", "/auth//login", "", "", false},
		{"/auth", "/auth/p/x/y", "", "", false},
	}
	for _, tc := range routes {
		provider, action, ok := matchHTTPRoute(tc.base, tc.path)
		if ok != tc.ok || provider != tc.provider || action != tc.action {
			t.Errorf("matchHTTPRoute(%q,%q) = (%q,%q,%v)，期望 (%q,%q,%v)", tc.base, tc.path, provider, action, ok, tc.provider, tc.action, tc.ok)
		}
	}
}
