package cn

import (
	"errors"
	"strings"
	"testing"

	"github.com/shibingli/ydx/json"
)

func TestEncodeSMSRequest(t *testing.T) {
	t.Parallel()
	body, err := EncodeSMSRequest("+8613800138000", "template-1", map[string]string{"code": "123456"})
	if err != nil {
		t.Fatalf("EncodeSMSRequest returned error: %v", err)
	}
	var payload struct {
		Mobile     string            `json:"mobile"`
		TemplateID string            `json:"templateId"`
		Params     map[string]string `json:"params"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	if payload.Mobile != "+8613800138000" || payload.TemplateID != "template-1" || payload.Params["code"] != "123456" {
		t.Fatalf("payload = %+v", payload)
	}
}

func TestDecodeSMSResponse(t *testing.T) {
	t.Parallel()
	requestID, err := DecodeSMSResponse(200, []byte(`{"requestId":"req-9"}`))
	if err != nil {
		t.Fatalf("DecodeSMSResponse returned error: %v", err)
	}
	if requestID != "req-9" {
		t.Fatalf("request ID = %q, want req-9", requestID)
	}
	messageID, err := DecodeSMSResponse(200, []byte(`{"messageId":"msg-7"}`))
	if err != nil {
		t.Fatalf("DecodeSMSResponse messageId fallback returned error: %v", err)
	}
	if messageID != "msg-7" {
		t.Fatalf("message ID = %q, want msg-7", messageID)
	}

	_, err = DecodeSMSResponse(403, []byte(`{}`))
	if !errors.Is(err, ErrProviderResponse) || !errors.Is(err, ErrSMSSend) {
		t.Fatalf("non-2xx error = %v, want ErrProviderResponse and ErrSMSSend", err)
	}

	_, err = DecodeSMSResponse(200, []byte(`not json`))
	if !errors.Is(err, ErrProviderResponse) {
		t.Fatalf("invalid body error = %v, want ErrProviderResponse", err)
	}
}

func TestDecodeSMSResponseFieldLimits(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		field string
		body  string
	}{
		{"requestId", "requestId", `{"requestId":"` + strings.Repeat("r", maxProviderRequestIDLength+1) + `"}`},
		{"messageId", "messageId", `{"messageId":"` + strings.Repeat("m", maxProviderRequestIDLength+1) + `"}`},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := DecodeSMSResponse(200, []byte(tc.body))
			if !errors.Is(err, ErrProviderResponse) {
				t.Fatalf("decode = %v, want ErrProviderResponse", err)
			}
			if strings.Contains(err.Error(), strings.Repeat(tc.field[:1], 16)) {
				t.Fatalf("error %q echoes the oversized %s value", err, tc.field)
			}
		})
	}
}

func TestDecodeSMSResponseDoesNotEchoBody(t *testing.T) {
	t.Parallel()
	const mobile = "13800138000"
	_, err := DecodeSMSResponse(200, []byte(`{"mobile":"`+mobile+`",`))
	if !errors.Is(err, ErrProviderResponse) {
		t.Fatalf("decode = %v, want ErrProviderResponse", err)
	}
	if strings.Contains(err.Error(), mobile) {
		t.Fatalf("error %q echoes the provider body", err)
	}
}
