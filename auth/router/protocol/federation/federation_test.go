package federation

import (
	"testing"

	ydxrouter "github.com/shibingli/ydx/router"
)

func TestRegisterNilSafety(t *testing.T) {
	r := ydxrouter.New()
	Register(r, nil, "/auth")
	Register(nil, nil, "/auth")
}
