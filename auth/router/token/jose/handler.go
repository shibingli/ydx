package jose

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	corejose "github.com/shibingli/ydx/auth/token/jose"
)

// HandlerOptions configures HandlerWithOptions. | HandlerOptions 配置 HandlerWithOptions。
type HandlerOptions struct {
	// MaxAge is the Cache-Control max-age; zero uses DefaultJWKSMaxAge and a negative value is
	// encoded as max-age=0. | MaxAge 是 Cache-Control max-age；零值使用 DefaultJWKSMaxAge，负值
	// 编码为 max-age=0。
	MaxAge time.Duration
	// IncludeSymmetricKeys publishes "oct" keys, including their "k" member. Enable it only on a
	// trusted internal distribution channel: a public JWKS must never disclose a symmetric key. |
	// IncludeSymmetricKeys 发布 "oct" 密钥及其 "k" 成员。仅应在可信的内部发布通道开启：公网
	// JWKS 绝不能泄露对称密钥。
	IncludeSymmetricKeys bool
}

// Handler returns an http.Handler that publishes set as application/jwk-set+json. | Handler 返回以
// application/jwk-set+json 发布 set 的 http.Handler。
//
// The response carries a strong ETag and a Cache-Control max-age of DefaultJWKSMaxAge, and
// If-None-Match is answered with 304. Only GET and HEAD are allowed. Mount it on ydx/router with
// router.HandleRaw or use it directly with net/http. | 响应携带强 ETag 与 DefaultJWKSMaxAge 的
// Cache-Control max-age，并对 If-None-Match 返回 304。仅允许 GET 与 HEAD。可通过
// router.HandleRaw 挂载到 ydx/router，也可直接用于 net/http。
//
// Symmetric "oct" keys are omitted because they have no public half: serializing "k" would hand the
// HMAC or key-wrap secret to anyone who can read the endpoint. Use HandlerWithOptions with
// IncludeSymmetricKeys only on a trusted internal channel. | 对称 "oct" 密钥会被省略，因为它们
// 没有公开部分：序列化 "k" 会把 HMAC 或密钥包装密钥交给任何能读取该端点的人。仅在可信内部通道
// 使用 HandlerWithOptions 并开启 IncludeSymmetricKeys。
func Handler(set *corejose.KeySet) http.Handler {
	return handler(set, DefaultJWKSMaxAge, false)
}

// HandlerWithMaxAge is Handler with an explicit cache lifetime. | HandlerWithMaxAge 是使用显式
// 缓存时长的 Handler。
//
// A negative maxAge is encoded as max-age=0. Private key members are never published: every key is
// projected to its public form before serialization, even when the set still holds private material
// for signing. Symmetric "oct" keys are omitted as in Handler. | 负的 maxAge 编码为 max-age=0。
// 私钥成员绝不会被发布：即使集合仍保留用于签名的私钥材料，序列化前也会把每个密钥投影为公开形式。
// 与 Handler 一样，对称 "oct" 密钥会被省略。
func HandlerWithMaxAge(set *corejose.KeySet, maxAge time.Duration) http.Handler {
	return handler(set, maxAge, false)
}

// HandlerWithOptions is Handler with an explicit cache lifetime and projection policy. |
// HandlerWithOptions 是使用显式缓存时长与投影策略的 Handler。
//
// Private key members are never published: every key is projected to its public form before
// serialization, even when the set still holds private material for signing. Symmetric keys are
// published only when IncludeSymmetricKeys is set, and that option belongs on a trusted internal
// channel, never on a public endpoint. | 私钥成员绝不会被发布：即使集合仍保留用于签名的私钥材料，
// 序列化前也会把每个密钥投影为公开形式。仅当设置 IncludeSymmetricKeys 时才发布对称密钥，且该
// 选项只能用于可信内部通道，绝不能用于公网端点。
func HandlerWithOptions(set *corejose.KeySet, opts HandlerOptions) http.Handler {
	maxAge := opts.MaxAge
	if maxAge == 0 {
		maxAge = DefaultJWKSMaxAge
	}
	return handler(set, maxAge, opts.IncludeSymmetricKeys)
}

// handler serves the set with the given cache lifetime and projection policy. | handler 以给定缓存
// 时长与投影策略提供密钥集。
func handler(set *corejose.KeySet, maxAge time.Duration, includeSymmetric bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed | 方法不允许", http.StatusMethodNotAllowed)
			return
		}
		body, etag, err := set.MarshalETag(includeSymmetric)
		if err != nil {
			http.Error(w, "key set unavailable | 密钥集不可用", http.StatusInternalServerError)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "application/jwk-set+json")
		h.Set("ETag", etag)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", cacheControl(maxAge))
		if etagMatches(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		h.Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body)
	})
}

// etagMatches reports whether an If-None-Match header names etag. | etagMatches 报告
// If-None-Match 头部是否命中 etag。
func etagMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "*" || part == etag || strings.TrimPrefix(part, "W/") == etag {
			return true
		}
	}
	return false
}
