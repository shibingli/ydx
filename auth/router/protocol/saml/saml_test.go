package saml

import (
	"testing"

	ydxrouter "github.com/shibingli/ydx/router"
)

func TestRegisterNilSafety(t *testing.T) {
	r := ydxrouter.New()
	RegisterIdP(r, nil, "/saml")
	RegisterSP(r, nil, "/saml")
	RegisterIdP(nil, nil, "/saml")
	RegisterSP(nil, nil, "/saml")
}
