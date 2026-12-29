package oidc

import (
	. "github.com/shibingli/ydx/auth/protocol/oidc"
	"testing"

	"github.com/shibingli/ydx/auth/token/jose"
	"github.com/shibingli/ydx/json"
)

// handlerFor wraps a protocol provider in the HTTP handler. | handlerFor 把协议提供方包装为 HTTP 处理器。
func handlerFor(provider *Provider) *Handler {
	return NewHandler(provider, Options{})
}

// publicJWKS returns the public JSON key set for key. | publicJWKS 返回 key 的公开 JSON 密钥集。
func publicJWKS(t *testing.T, key *jose.Key) []byte {
	t.Helper()
	set := &jose.KeySet{}
	if err := set.Add(key.Public()); err != nil {
		t.Fatalf("add public key: %v", err)
	}
	raw, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	return raw
}

// newEncryptionKey returns a fresh RSA encryption key. | newEncryptionKey 返回新的 RSA 加密密钥。
func newEncryptionKey(t *testing.T) *jose.Key {
	t.Helper()
	key, err := jose.GenerateKey("RSA-OAEP-256", 2048)
	if err != nil {
		t.Fatalf("generate encryption key: %v", err)
	}
	key.Use = "enc"
	return key
}
