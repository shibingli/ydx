// Package auth is the identity, credential, session and account-lifecycle foundation of the ydx
// authentication toolkit. | Package auth 是 ydx 认证工具集的身份、凭据、会话与账号生命周期基础。
//
// Subpackages are grouped by domain and must not be added flat under auth/:
//
//	auth/token/      jwt, jose
//	auth/protocol/   oauth2, oidc, saml, cas, wsfed, federation, radius, kerberos
//	auth/directory/  ldap, scim, ntlm
//	auth/mfa/        otp, webauthn
//	auth/authz/      rbac
//	auth/keymgmt/    kms, kmip
//	auth/crypto/     xmlsig
//	auth/identity/   cn
//
// HTTP adapters are not part of this module: they live in the standalone
// github.com/shibingli/ydx/auth/router module. This package and the domain packages stay
// transport-neutral so a service can use the YD router, native net/http or another router
// framework without dragging router types into the authentication model. | 子包按领域分组，不得在
// auth/ 下新增平铺子包：token/、protocol/、directory/、mfa/、authz/、keymgmt/、crypto/、identity/。
// HTTP 适配不属于本模块：它们位于独立的 github.com/shibingli/ydx/auth/router 模块。本包与各领域包
// 保持传输无关，因此服务可以使用 YD 路由、原生 net/http 或其它路由框架，而不会把路由类型带入认证模型。
//
// They all build on the types, stores and session manager declared here, so a deployment can mix
// them without translating principals, sessions or audit records. | 它们都建立在这里声明的类型、
// 存储与会话管理器之上，因此同一部署可以混用它们而无需转换主体、会话或审计记录。
//
// All timestamps are UTC and all identifiers are opaque strings. Stores never mutate the values they
// receive; they store deep copies so callers can keep using the value they passed in. | 所有时间戳均为
// UTC，所有标识符均为不透明字符串。存储实现从不修改收到的值，而是保存深拷贝，因此调用方可以继续
// 使用传入的值。
//
// # HTTP entries | HTTP 入口
//
// HTTP integration lives in github.com/shibingli/ydx/auth/router: SessionMiddleware,
// RequireAccess, PrincipalFromRequest and their YD router equivalents convert the transport-neutral
// seams exposed here. A router framework that is not supported by that module can bind
// SessionManager.Validate, VerifyCSRF, RotateIfDue and Principal directly, and use
// ContextWithPrincipal or ContextWithSession for request-scoped values. | HTTP 集成位于
// github.com/shibingli/ydx/auth/router：SessionMiddleware、RequireAccess、PrincipalFromRequest 及
// 其 YD 路由等价物转换这里暴露的与传输无关的接缝。该模块未支持的路由框架可以直接绑定
// SessionManager.Validate、VerifyCSRF、RotateIfDue 与 Principal，并使用 ContextWithPrincipal 或
// ContextWithSession 存取请求作用域取值。
//
// # Start here | 从这里开始
//
//	stores := auth.NewMemoryStores()
//	hasher, _ := auth.NewArgon2idHasher(auth.DefaultArgon2idConfig())
//	svc, _ := auth.New(auth.Config{Stores: stores, Passwords: hasher})
//	user, _ := svc.Register(ctx, auth.RegisterInput{Username: "alice", Password: "..."})
//	result, _ := svc.Authenticate(ctx, auth.AuthenticateInput{Login: "alice", Password: "..."})
//
// The same service is the authentication delegate for the oauth2, oidc, saml and cas servers. | 同一个
// 服务同时是 oauth2、oidc、saml 与 cas 服务器的认证委托。
package auth
