package auth

import (
	"context"
	"testing"
)

func TestPrincipalContextRoundTrip(t *testing.T) {
	principal := &Principal{Subject: "ctx"}
	ctx := ContextWithPrincipal(context.Background(), principal)
	if got, ok := PrincipalFromContext(ctx); !ok || got.Subject != "ctx" {
		t.Fatalf("round trip = %+v %v", got, ok)
	}
}
