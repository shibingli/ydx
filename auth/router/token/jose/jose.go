package jose

import (
	"strconv"
	"time"
)

// DefaultJWKSMaxAge is the Cache-Control max-age used by Handler. | DefaultJWKSMaxAge 是 Handler
// 使用的 Cache-Control max-age。
const DefaultJWKSMaxAge = time.Hour

// DefaultJWKSHTTPTimeout is the timeout of the HTTP client NewFetcher creates when no client is
// supplied. | DefaultJWKSHTTPTimeout 是 NewFetcher 在未提供客户端时创建的 HTTP 客户端超时。
const DefaultJWKSHTTPTimeout = 15 * time.Second

// cacheControl returns the public Cache-Control value for maxAge. A negative value is encoded as
// max-age=0. | cacheControl 返回 maxAge 对应的 public Cache-Control 值。负值编码为 max-age=0。
func cacheControl(maxAge time.Duration) string {
	seconds := int64(maxAge / time.Second)
	if seconds < 0 {
		seconds = 0
	}
	return "public, max-age=" + strconv.FormatInt(seconds, 10)
}
