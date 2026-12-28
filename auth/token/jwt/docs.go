// Package jwt implements JWT (RFC 7519) signing, verification and claim validation,
// with a validation path that never reflects and never builds a map of the claims.
// | Package jwt 实现 JWT（RFC 7519）的签发、校验与声明验证，其校验路径既不使用反射，
// 也不构造声明 map。
//
// The design follows the framework rule that a decision about a claim must be taken on
// the bytes that were signed. Parse never decodes the payload into map[string]any: it
// scans the decoded payload bytes with the hand-written scanner in scan.go, so exp / nbf
// / iss / aud / sub are enforced against exactly the bytes the signature covers. iat is
// parsed and exposed through Claims.IssuedAt; it is window-checked only when
// ParseOptions.ValidateIssuedAt or RequireIssuedAt is set.
// | 本设计遵循框架约定：关于声明的判定必须落在被签名的字节上。Parse 绝不把载荷解码成
// map[string]any，而是用 scan.go 中手写的扫描器读取解码后的载荷字节，因此 exp / nbf / iss /
// aud / sub 校验的正是签名所覆盖的那份字节。iat 会被解析并通过 Claims.IssuedAt 暴露；仅在设置
// ParseOptions.ValidateIssuedAt 或 RequireIssuedAt 时才做时间窗口校验。
//
// Supported algorithms | 受支持的算法：
//
//	HS256 HS384 HS512  HMAC with SHA-2 | HMAC + SHA-2
//	RS256 RS384 RS512  RSASSA-PKCS1-v1_5
//	PS256 PS384 PS512  RSASSA-PSS
//	ES256 ES384 ES512  ECDSA
//	EdDSA              Ed25519
//
// "none" is never accepted, and a key from the wrong family is rejected with
// ErrSignatureInvalid, which closes the classic algorithm-confusion attack. | 永不接受
// "none"；密钥族不符一律以 ErrSignatureInvalid 拒绝，从而封堵经典的算法混淆攻击。
//
// HTTP adapters live in the separate module github.com/shibingli/ydx/auth/router/token/jwt:
// YD router middleware and native net/http middleware are implemented there on top of
// Parse, so this package stays transport-neutral.
// | HTTP 适配器位于独立模块 github.com/shibingli/ydx/auth/router/token/jwt：YD 路由中间件与原生
// net/http 中间件都在该模块内基于 Parse 实现，因此本包保持传输无关。
//
// Typical usage | 典型用法：
//
//	tok, err := jwt.Parse(token, keyFn, jwt.ParseOptions{ValidAlgs: []jwt.Alg{jwt.HS256}})
//	if err != nil {
//		// Classify with errors.Is, for example jwt.ErrSignatureInvalid. | 用 errors.Is 分类，
//		// 例如 jwt.ErrSignatureInvalid。
//	}
//	defer tok.Release()
package jwt
