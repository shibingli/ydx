package cn

import (
	"context"
	"errors"
	"testing"
)

func TestRealNameFunc(t *testing.T) {
	t.Parallel()
	want := &RealNameResult{Verified: true, Provider: "func", RequestID: "r1"}
	fn := RealNameFunc(func(ctx context.Context, req RealNameRequest) (*RealNameResult, error) {
		if req.Name != "张三" || req.IDNumber != "11010519491231002X" {
			t.Fatalf("unexpected request: %+v", req)
		}
		return want, nil
	})
	got, err := fn.Verify(context.Background(), RealNameRequest{Name: "张三", IDNumber: "11010519491231002X"})
	if err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
	if got != want {
		t.Fatalf("Verify result = %+v, want %+v", got, want)
	}

	var nilFunc RealNameFunc
	if _, err := nilFunc.Verify(context.Background(), RealNameRequest{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil RealNameFunc error = %v, want ErrInvalidConfig", err)
	}
}

func TestStaticVerifier(t *testing.T) {
	t.Parallel()
	verifier := StaticVerifier{Result: RealNameResult{Verified: true, RequestID: "static-1"}}
	result, err := verifier.Verify(context.Background(), RealNameRequest{Name: "张三", IDNumber: "x"})
	if err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
	if !result.Verified || result.Provider != "static" || result.RequestID != "static-1" {
		t.Fatalf("unexpected result: %+v", result)
	}

	boom := errors.New("boom")
	failing := StaticVerifier{Err: boom}
	if _, err := failing.Verify(context.Background(), RealNameRequest{}); !errors.Is(err, boom) {
		t.Fatalf("Verify error = %v, want boom", err)
	}
}
