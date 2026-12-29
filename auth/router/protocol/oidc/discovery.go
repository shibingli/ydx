package oidc

import (
	"net/http"
	"strconv"
	"time"
)

// jwksMaxAge is the Cache-Control max-age of the JWKS endpoint. | jwksMaxAge 是 JWKS 端点的
// Cache-Control max-age。
const jwksMaxAge = time.Hour

// Discovery serves the OpenID Provider metadata document. | Discovery 提供 OpenID 提供方元数据文档。
func (h *Handler) Discovery(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.provider == nil || r == nil {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed | 方法不允许")
		return
	}
	body, err := h.provider.DiscoveryDocumentJSON()
	if err != nil {
		invalidConfig(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// JWKS serves the published JWK Set. | JWKS 提供发布的 JWK Set。
func (h *Handler) JWKS(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.provider == nil || r == nil {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed | 方法不允许")
		return
	}
	// Always project the configured set onto public material here before encoding: the provider key
	// set also holds the signing private key, and a regression in a shared publisher must not turn
	// this endpoint into a key-disclosure oracle. Symmetric keys are omitted entirely because an
	// "oct" key has no public half; serializing "k" would disclose the HMAC secret. |
	// 在这里先把配置的密钥集投影为公开材料再编码：提供方密钥集同时保存签名私钥，共享发布器出现
	// 回归时不能让该端点变成密钥泄露渠道。对称密钥完全省略，因为 oct 密钥没有公开部分，序列化 k
	// 会泄露 HMAC 密钥。
	body, etag, err := h.provider.PublicKeys().MarshalETag(false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "key set unavailable | 密钥集不可用")
		return
	}
	header := w.Header()
	header.Set("Content-Type", "application/jwk-set+json")
	header.Set("ETag", etag)
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Cache-Control", "public, max-age="+strconv.FormatInt(int64(jwksMaxAge/time.Second), 10))
	if ifNoneMatch(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	header.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
