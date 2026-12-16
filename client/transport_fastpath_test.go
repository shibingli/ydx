package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// TestCanRewriteForwardTarget verifies the safe in-place Forward retarget predicate.
// TestCanRewriteForwardTarget 验证 Forward 安全原地改目标的判定。
func TestCanRewriteForwardTarget(t *testing.T) {
	host := &Host{URL: &url.URL{Scheme: "http", Host: "upstream.example"}}
	req := httptest.NewRequest(http.MethodGet, "http://logical.example/api?q=1", nil)
	base := context.WithValue(req.Context(), useDefaultHostsKey{}, true)
	ctx := context.WithValue(base, forwardNoRetryKey{}, true)
	req = req.WithContext(ctx)
	if !canRewriteForwardTarget(host, nil, req) {
		t.Fatal("expected safe Forward retarget")
	}

	cases := []struct {
		name string
		host *Host
		rule *Rule
		req  *http.Request
	}{
		{name: "nil host", host: nil, req: req},
		{name: "rule headers", host: host, rule: &Rule{Headers: http.Header{"X-Test": {"1"}}}, req: req},
		{name: "host path", host: &Host{URL: &url.URL{Scheme: "http", Host: "upstream.example", Path: "/base"}}, req: req},
		{name: "host headers", host: &Host{URL: host.URL, Headers: http.Header{"X-Test": {"1"}}}, req: req},
		{name: "missing forward marker", host: host, req: httptest.NewRequest(http.MethodGet, "http://logical.example/api", nil)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if canRewriteForwardTarget(tc.host, tc.rule, tc.req) {
				t.Fatal("expected unsafe retarget")
			}
		})
	}
}
