// Package cn adapts the transport-neutral github.com/shibingli/ydx/auth/identity/cn core to
// native net/http. The core package keeps mainland-China validators, masking, SMS one-time-password
// state and the pure request encoders and response decoders; this package provides HTTPVerifier and
// HTTPProvider, the HTTP transports that call a real-name or SMS provider.
// | Package cn 把与传输无关的 github.com/shibingli/ydx/auth/identity/cn 核心适配到原生
// net/http。核心包保留中国大陆校验器、脱敏、短信一次性验证码状态以及纯请求编码器与响应解码器；
// 本包提供 HTTPVerifier 与 HTTPProvider，即调用实名认证或短信服务方的 HTTP 传输。
//
// Both transports are plain net/http clients configured with a URL and optional static-header and
// signing hooks, so no vendor credential is hardcoded and no redirect can leak a credential header
// to another host. HTTPVerifier implements cn.RealNameVerifier and HTTPProvider implements
// cn.SMSProvider, so they plug into the core interfaces without adapters.
// | 两个传输都是标准 net/http 客户端，通过 URL 与可选的静态请求头/签名钩子配置，因此不硬编码任何
// 厂商凭据，且重定向不会把凭据请求头泄露到其他主机。HTTPVerifier 实现 cn.RealNameVerifier，
// HTTPProvider 实现 cn.SMSProvider，可直接插入核心接口而无需额外适配。
//
// # YD router | YD 路由
//
//	verifier, _ := authcn.NewHTTPVerifier(authcn.HTTPVerifierConfig{URL: endpoint})
//	r.POST("/identity/verify", func(c *ydxrouter.Ctx) {
//		result, err := verifier.Verify(c.Request.Context(), corecn.RealNameRequest{
//			Name: "张三", IDNumber: "11010519491231002X",
//		})
//		if err != nil {
//			_ = c.JSON(http.StatusBadGateway, map[string]string{"error": "verify failed"})
//			return
//		}
//		_ = c.JSON(http.StatusOK, result)
//	})
//
// # net/http | 原生 net/http
//
//	provider, _ := authcn.NewHTTPProvider(authcn.HTTPProviderConfig{URL: endpoint})
//	otp := corecn.NewSMSOTP(corecn.SMSOTPConfig{Provider: provider, TemplateID: "login"})
//	mux.HandleFunc("/identity/sms", func(w http.ResponseWriter, r *http.Request) {
//		challengeID, err := otp.Send(r.Context(), r.FormValue("mobile"))
//		// ...
//		_ = challengeID
//	})
//
// The package is named cn to mirror the core path, so import it with an alias such as authcn or
// authroutercn when both packages are used in one file.
// | 本包名为 cn 以镜像核心路径；同一文件同时使用两个包时请以 authcn 或 authroutercn 等别名导入。
package cn
