package wsfed

import (
	"testing"

	ydxrouter "github.com/shibingli/ydx/router"
)

func TestJoinPathVariants(t *testing.T) {
	cases := []struct{ prefix, path, want string }{
		{"", "/reply", "/reply"},
		{"/", "reply", "/reply"},
		{"/idp", "signin", "/idp/signin"},
		{"/idp/", "/signin", "/idp/signin"},
		{"/idp", "", "/idp"},
	}
	for _, tc := range cases {
		if got := joinPath(tc.prefix, tc.path); got != tc.want {
			t.Fatalf("joinPath(%q, %q) = %q, want %q", tc.prefix, tc.path, got, tc.want)
		}
	}
}

func TestRegisterNilSafety(t *testing.T) {
	r := ydxrouter.New()
	RegisterRP(r, nil, "/rp")
	RegisterRP(nil, nil, "/rp")
	RegisterSTS(r, nil, "/idp")
	RegisterSTS(nil, nil, "/idp")
}
