package scim

import (
	"testing"

	ydxrouter "github.com/shibingli/ydx/router"
)

func TestRegisterNilSafety(t *testing.T) {
	r := ydxrouter.New()
	Register(r, nil, "/scim")
	Register(nil, nil, "/scim")
}
