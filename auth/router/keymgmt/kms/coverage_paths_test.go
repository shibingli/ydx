package kms

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/shibingli/ydx/base64"
)

// TestServerCryptoAuthorizationAndDecoding verifies per-endpoint authorization and Base64 decoding
// failures. | TestServerCryptoAuthorizationAndDecoding 校验逐端点授权与 Base64 解码失败。
func TestServerCryptoAuthorizationAndDecoding(t *testing.T) {
	service, _ := newServiceForTest(t, Config{})
	denied, err := NewServer(service, ServerConfig{Authorizer: func(_ context.Context, _ *http.Request, _, _ string) error {
		return ErrForbidden
	}})
	if err != nil {
		t.Fatalf("NewServer: %v | NewServer：%v", err, err)
	}
	key := createKeyForTest(t, service, CreateKeyRequest{ID: "srv-key", Type: KeyTypeAES, Bits: 256}, true)
	deniedHandler := denied.HTTPHandler("/api")
	encoded := base64.StdEncoding.EncodeToString([]byte("data"))
	requests := []struct {
		path string
		body any
	}{
		{"/api/encrypt", encryptJSON{KeyID: key.ID, Plaintext: encoded}},
		{"/api/decrypt", decryptJSON{KeyID: key.ID, Ciphertext: encoded}},
		{"/api/sign", signJSON{KeyID: key.ID, Data: encoded}},
		{"/api/verify", signJSON{KeyID: key.ID, Data: encoded, Signature: encoded}},
		{"/api/generate-data-key", generateDataKeyJSON{KeyID: key.ID}},
		{"/api/random", randomJSON{Length: 8}},
	}
	for _, request := range requests {
		expectStatus(t, jsonRequest(t, deniedHandler, http.MethodPost, request.path, request.body), http.StatusForbidden)
	}

	server, err := NewServer(service, ServerConfig{})
	if err != nil {
		t.Fatalf("NewServer allowed: %v | NewServer 允许：%v", err, err)
	}
	handler := server.HTTPHandler("/api")
	expectStatus(t, jsonRequest(t, handler, http.MethodPost, "/api/encrypt", encryptJSON{KeyID: key.ID, Plaintext: "not-base64!"}), http.StatusBadRequest)
	expectStatus(t, jsonRequest(t, handler, http.MethodPost, "/api/encrypt", encryptJSON{KeyID: key.ID, Plaintext: encoded, AAD: "not-base64!"}), http.StatusBadRequest)
	expectStatus(t, jsonRequest(t, handler, http.MethodPost, "/api/decrypt", decryptJSON{KeyID: key.ID, Ciphertext: "not-base64!"}), http.StatusBadRequest)
	expectStatus(t, jsonRequest(t, handler, http.MethodPost, "/api/decrypt", decryptJSON{KeyID: key.ID, Ciphertext: encoded, AAD: "not-base64!"}), http.StatusBadRequest)
	expectStatus(t, jsonRequest(t, handler, http.MethodPost, "/api/sign", signJSON{KeyID: key.ID, Data: "not-base64!"}), http.StatusBadRequest)
	expectStatus(t, jsonRequest(t, handler, http.MethodPost, "/api/sign", signJSON{KeyID: key.ID, Data: encoded, Hash: "md5"}), http.StatusBadRequest)
	expectStatus(t, jsonRequest(t, handler, http.MethodPost, "/api/verify", signJSON{KeyID: key.ID, Data: "not-base64!"}), http.StatusBadRequest)
	expectStatus(t, jsonRequest(t, handler, http.MethodPost, "/api/verify", signJSON{KeyID: key.ID, Data: encoded, Signature: "not-base64!"}), http.StatusBadRequest)
	expectStatus(t, jsonRequest(t, handler, http.MethodPost, "/api/verify", signJSON{KeyID: key.ID, Data: encoded, Hash: "md5"}), http.StatusBadRequest)
	expectStatus(t, jsonRequest(t, handler, http.MethodPost, "/api/generate-data-key", generateDataKeyJSON{KeyID: key.ID, AAD: "not-base64!"}), http.StatusBadRequest)
	expectStatus(t, jsonRequest(t, handler, http.MethodGet, "/api/audit?offset=x", nil), http.StatusBadRequest)
	expectStatus(t, jsonRequest(t, handler, http.MethodGet, "/api/audit?until=not-a-time", nil), http.StatusBadRequest)

	generated := jsonRequest(t, handler, http.MethodPost, "/api/generate-data-key", generateDataKeyJSON{KeyID: key.ID})
	expectStatus(t, generated, http.StatusOK)
	var dataKey dataKeyResponse
	decodeResponse(t, generated, &dataKey)
	if dataKey.Plaintext == "" || dataKey.Wrapped == "" || dataKey.KeyID != key.ID {
		t.Fatalf("data key response = %+v | 数据密钥响应 = %+v", dataKey, dataKey)
	}
}

// TestSignOptionsFromJSONBranches verifies every hash spelling and the digest/PSS switches. |
// TestSignOptionsFromJSONBranches 校验每种摘要写法以及 digest/PSS 开关。
func TestSignOptionsFromJSONBranches(t *testing.T) {
	cases := []signJSON{
		{Digest: true},
		{PSS: true},
		{Hash: "SHA-384"},
		{Hash: "sha-512"},
		{Hash: "sha256"},
	}
	for _, body := range cases {
		options, err := signOptionsFromJSON(body)
		if err != nil || len(options) == 0 {
			t.Fatalf("signOptionsFromJSON(%+v) = %d options, %v | signOptionsFromJSON(%+v) = %d 个选项，%v", body, len(options), err, body, len(options), err)
		}
	}
	if _, err := signOptionsFromJSON(signJSON{Hash: "md5"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("md5 err = %v, want ErrInvalidRequest | md5 错误 = %v，期望 ErrInvalidRequest", err, err)
	}
}
