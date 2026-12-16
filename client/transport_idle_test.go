package client

import (
	"errors"
	"net/http"
	"testing"
)

// roundTripIdleFunc is a non-*http.Transport test RoundTripper.
// roundTripIdleFunc 是非 *http.Transport 的测试 RoundTripper。
type roundTripIdleFunc func(*http.Request) (*http.Response, error)

func (f roundTripIdleFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestWithTransportIdleConns verifies configurable idle pool limits.
// TestWithTransportIdleConns 验证可配置的空闲连接池上限。
func TestWithTransportIdleConns(t *testing.T) {
	client, err := New(WithHosts("http://example.test"), WithTransportIdleConns(256, 64))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	transport := client.engine.baseTransport
	if transport == nil || transport.MaxIdleConns != 256 || transport.MaxIdleConnsPerHost != 64 {
		t.Fatalf("idle transport = %+v", transport)
	}

	custom := &http.Transport{}
	client, err = New(WithTransport(custom), WithTransportIdleConns(10, 5))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if client.engine.baseTransport == custom {
		t.Fatal("custom transport was not cloned")
	}
	if client.engine.baseTransport.MaxIdleConns != 10 || client.engine.baseTransport.MaxIdleConnsPerHost != 5 {
		t.Fatalf("custom idle transport = %+v", client.engine.baseTransport)
	}
	if custom.MaxIdleConns != 0 {
		t.Fatalf("caller transport mutated: %+v", custom)
	}
}

// TestWithTransportIdleConnsRejectsInvalid verifies option validation.
// TestWithTransportIdleConnsRejectsInvalid 验证配置校验。
func TestWithTransportIdleConnsRejectsInvalid(t *testing.T) {
	if _, err := New(WithTransportIdleConns(-1, 1)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("negative limit error = %v", err)
	}
	_, err := New(WithTransport(roundTripIdleFunc(func(*http.Request) (*http.Response, error) {
		return nil, ErrInvalidResponse
	})), WithTransportIdleConns(10, 5))
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("non-http transport error = %v", err)
	}
}
