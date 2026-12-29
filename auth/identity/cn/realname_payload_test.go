package cn

import (
	"errors"
	"strings"
	"testing"

	"github.com/shibingli/ydx/json"
)

func TestEncodeRealNameRequest(t *testing.T) {
	t.Parallel()
	body, err := EncodeRealNameRequest(RealNameRequest{
		Name:     " 张三 ",
		IDNumber: " 11010519491231002X ",
		Mobile:   " 13800138000 ",
	})
	if err != nil {
		t.Fatalf("EncodeRealNameRequest returned error: %v", err)
	}
	var payload struct {
		Name     string `json:"name"`
		IDNumber string `json:"idNumber"`
		Mobile   string `json:"mobile"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	if payload.Name != "张三" || payload.IDNumber != "11010519491231002X" || payload.Mobile != "13800138000" {
		t.Fatalf("payload = %+v", payload)
	}
	if _, err := EncodeRealNameRequest(RealNameRequest{Name: "张三"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("missing ID error = %v, want ErrInvalidRequest", err)
	}
	if _, err := EncodeRealNameRequest(RealNameRequest{IDNumber: "11010519491231002X"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("missing name error = %v, want ErrInvalidRequest", err)
	}
}

func TestDecodeRealNameResponse(t *testing.T) {
	t.Parallel()
	result, err := DecodeRealNameResponse(200, []byte(`{"verified":true,"requestId":"req-1","message":"ok","provider":"mock"}`))
	if err != nil {
		t.Fatalf("DecodeRealNameResponse returned error: %v", err)
	}
	if !result.Verified || result.Provider != "mock" || result.RequestID != "req-1" || result.Message != "ok" {
		t.Fatalf("unexpected result: %+v", result)
	}

	_, err = DecodeRealNameResponse(500, []byte(`{}`))
	if !errors.Is(err, ErrProviderResponse) || !errors.Is(err, ErrRealNameProvider) {
		t.Fatalf("non-2xx error = %v, want ErrProviderResponse and ErrRealNameProvider", err)
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("non-2xx error = %v, want the status code", err)
	}

	_, err = DecodeRealNameResponse(200, []byte(`not json`))
	if !errors.Is(err, ErrProviderResponse) {
		t.Fatalf("invalid body error = %v, want ErrProviderResponse", err)
	}
}

func TestDecodeRealNameResponseFieldLimits(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
	}{
		{"requestId", `{"verified":true,"requestId":"` + strings.Repeat("r", maxProviderRequestIDLength+1) + `"}`},
		{"message", `{"verified":true,"message":"` + strings.Repeat("m", maxProviderMessageLength+1) + `"}`},
		{"provider", `{"verified":true,"provider":"` + strings.Repeat("p", maxProviderNameLength+1) + `"}`},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := DecodeRealNameResponse(200, []byte(tc.body))
			if !errors.Is(err, ErrProviderResponse) {
				t.Fatalf("decode = %v, want ErrProviderResponse", err)
			}
			if strings.Contains(err.Error(), strings.Repeat(tc.name[:1], 16)) {
				t.Fatalf("error %q echoes the oversized %s value", err, tc.name)
			}
		})
	}
}

func TestDecodeRealNameResponseDoesNotEchoPII(t *testing.T) {
	t.Parallel()
	const (
		name     = "张三"
		idNumber = "11010519491231002X"
	)
	_, err := DecodeRealNameResponse(200, []byte(`{"message":"`+name+` `+idNumber+`",`))
	if !errors.Is(err, ErrProviderResponse) {
		t.Fatalf("decode = %v, want ErrProviderResponse", err)
	}
	for _, secret := range []string{name, idNumber} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error %q leaks %q", err, secret)
		}
	}
}
