// Package jose adapts the transport-neutral github.com/shibingli/ydx/auth/token/jose core to
// native net/http. The core package keeps JWK/JWS/JWE codecs, key-set parsing, key rotation caches
// and the transport-neutral fetch state machine; this package owns the HTTP presentation and
// transport: the application/jwk-set+json publisher and the net/http JWKS fetcher.
// | Package jose 把与传输无关的 github.com/shibingli/ydx/auth/token/jose 核心适配到原生
// net/http。核心包保留 JWK/JWS/JWE 编解码、密钥集解析、密钥轮换缓存与传输无关的抓取状态机；本包
// 负责 HTTP 呈现与传输：application/jwk-set+json 发布器与 net/http JWKS 抓取器。
//
// # YD router | YD 路由
//
//	set := &corejose.KeySet{Keys: []*corejose.Key{signingKey.Public()}}
//	r.HandleRaw(http.MethodGet, "/.well-known/jwks.json", authjose.Handler(set))
//
// # net/http | 原生 net/http
//
//	mux.Handle("/.well-known/jwks.json", authjose.Handler(set))
//	fetcher, err := authjose.NewFetcher("https://op.example/jwks.json", authjose.FetcherOptions{})
//	if err != nil {
//		return err
//	}
//	verified, err := corejose.VerifyContext(ctx, token, fetcher.Resolver(), corejose.VerifyOptions{})
//
// Handler publishes only public material: every key is projected with KeySet.Publishable, private
// members never appear, and symmetric "oct" keys are omitted unless HandlerOptions.IncludeSymmetricKeys
// is set on a trusted internal channel. NewFetcher performs conditional GETs with ETag and
// Last-Modified, enforces a hard body-size limit and force-refreshes on an unknown kid through the
// core Fetcher state machine. | Handler 只发布公开材料：每个密钥都经 KeySet.Publishable 投影，私钥
// 成员绝不会出现，对称 "oct" 密钥默认省略，只有可信内部通道上的
// HandlerOptions.IncludeSymmetricKeys 才会发布。NewFetcher 通过核心 Fetcher 状态机执行带 ETag 与
// Last-Modified 的条件 GET、硬性正文大小限制，以及未知 kid 时的强制刷新。
package jose
