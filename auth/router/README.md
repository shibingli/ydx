# auth/router — ydx 认证工具集的 HTTP 适配层

`github.com/shibingli/ydx/auth/router` 是 `ydx/auth` 各核心包与 `ydx/router`、原生
`net/http` 之间**唯一**的适配模块。核心认证包只保留与传输无关的主体、会话、凭据、存储与
协议逻辑；路由中间件、HTTP 处理器、Cookie 转换和请求上下文读取全部位于本模块。

| 项 | 值 |
|---|---|
| 模块路径 | `github.com/shibingli/ydx/auth/router` |
| 包名 | `router` |
| Go 版本 | 1.27.5 |
| 许可证 | Apache-2.0 |

## 单向依赖

```text
auth（核心，无 ydx/router / net/http 传输代码）
  ↑
auth/router（YD 路由 + net/http 适配）
  ↑
业务服务
```

`auth` 核心向适配层暴露一组稳定接缝：

- `SessionManager.Validate`、`VerifyCSRF`、`RotateIfDue`、`Principal`
- `SessionManager.Cookie` / `ClearCookie` 返回与传输无关的 `auth.SessionCookie`
- `auth.ContextWithPrincipal`、`auth.ContextWithSession`
- `auth.ClientInfo` 承载 IP、User-Agent 与设备标识

本包负责把这些接缝转换成 `ydx/router` 中间件与 `net/http` 中间件，并完成
`SameSite`、Cookie 属性、CSRF 请求头/表单字段等 HTTP 细节。其它路由框架可以直接绑定同一组
接缝，无需引入本模块或 `ydx/router`。

## 快速开始（ydx/router）

```go
import (
    "github.com/shibingli/ydx/auth"
    authrouter "github.com/shibingli/ydx/auth/router"
    "github.com/shibingli/ydx/router"
)

r := router.New()
r.Use(authrouter.Middleware(svc.Sessions(), authrouter.SessionOptions{RequireSession: true}))
r.Use(authrouter.RequirePermission("user:read"))
r.GET("/me", func(c *router.Ctx) {
    principal, ok := authrouter.PrincipalFromCtx(c)
    if !ok {
        _ = c.JSON(401, map[string]string{"error": "unauthorized"})
        return
    }
    _ = c.JSON(200, principal)
})
```

## 快速开始（原生 net/http）

```go
import (
    authrouter "github.com/shibingli/ydx/auth/router"
)

mux := http.NewServeMux()
mux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
    principal, ok := authrouter.PrincipalFromRequest(r)
    if !ok {
        http.Error(w, "unauthorized", http.StatusUnauthorized)
        return
    }
    _ = principal
})
handler := authrouter.HTTPMiddleware(svc.Sessions(), authrouter.SessionOptions{RequireSession: true})(mux)
```

## 目录布局

适配子包与 `auth` 的领域目录一一对应，便于从核心包路径推导适配路径：

| 路径 | 对应核心包 | 内容 |
|---|---|---|
| `auth/router` | `auth` | 会话中间件、访问控制、主体/会话上下文、承载令牌 |
| `auth/router/authz/rbac` | `auth/authz/rbac` | 策略引擎的 YD 路由与 net/http 中间件 |
| `auth/router/token/jwt` | `auth/token/jwt` | JWT 校验中间件与 `FromContext` / `FromRequest` |
| `auth/router/protocol/cas` | `auth/protocol/cas` | CAS 完整 HTTP 服务器、客户端与 TGC 会话中间件 |
| `auth/router/protocol/wsfed` | `auth/protocol/wsfed` | WS-Federation RP/STS HTTP 服务器 |
| `auth/router/protocol/oauth2` | `auth/protocol/oauth2` | OAuth 2.1 服务器、客户端与全部端点 |
| `auth/router/protocol/oidc` | `auth/protocol/oidc` | OIDC 提供方与依赖方 HTTP 服务器 |
| `auth/router/protocol/saml` | `auth/protocol/saml` | SAML IdP/SP HTTP 服务器与工件传输 |
| `auth/router/protocol/federation` | `auth/protocol/federation` | 联邦登录代理服务器与出站 HTTP 客户端 |
| `auth/router/directory/scim` | `auth/directory/scim` | SCIM 2.0 完整 HTTP 服务器与客户端 |
| `auth/router/keymgmt/kms` | `auth/keymgmt/kms` | KMS REST 服务器与 OPTIONS 预检 |
| `auth/router/identity/cn` | `auth/identity/cn` | 实名认证与短信 OTP 的 HTTP 客户端 |
| `auth/router/token/jose` | `auth/token/jose` | JWKS 抓取、条件请求与发布处理器 |

后续协议适配沿用同一规则：`auth/protocol/oauth2` → `auth/router/protocol/oauth2`，
`auth/protocol/saml` → `auth/router/protocol/saml`，其余以此类推。

## 功能

| 功能 | API | 说明 |
|---|---|---|
| 会话解析 | `Middleware` / `HTTPMiddleware` | 读取会话 Cookie、可选强制登录、CSRF 校验、到期自动轮换、写入主体与会话 |
| 访问控制 | `RequireAccess` / `RequirePermission` 及 HTTP 变体 | 按权限、角色、作用域检查，支持任意/全部匹配 |
| 主体读取 | `PrincipalFromCtx` / `PrincipalFromRequest` | 从 YD 路由上下文或请求上下文读取主体 |
| 会话读取 | `SessionFromCtx` | 读取本次请求的已校验会话 |
| 承载令牌 | `BearerToken` / `RequireBearer` | RFC 6750 解析与 Cookie/查询参数回填 |
| 客户端元数据 | `ClientInfoFromRequest` | 投影 IP、User-Agent、`X-Device-ID` 供 `Create`/`Authenticate` 使用 |

## 安全默认值

- 会话 Cookie 默认 `HttpOnly`、`SameSite=Lax`；`SameSite=None` 必须同时启用 `Secure`。
- 拒绝请求会显式终止 YD 路由调用链，避免受保护处理器在错误响应之后继续执行。
- `HTTPMiddleware` 忽略路由专用的 `ErrorHandler` 字段，统一输出紧凑 JSON 错误体并带
  `Cache-Control: no-store`。
- 中间件只读取请求上下文中的主体，不信任调用方自行注入的路由私有键。

## 迁移状态

| 阶段 | 内容 | 状态 |
|---|---|---|
| 1 | 核心会话、访问控制、主体/会话上下文、承载令牌；`auth/authz/rbac` 与 `auth/token/jwt` 适配 | 已完成 |
| 2 | CAS、WS-Federation 的 YD 路由适配 | 已完成 |
| 3 | OAuth2、OIDC 的 YD 路由适配 | 已完成 |
| 4 | SAML、SCIM、KMS、联邦登录的 YD 路由适配 | 已完成 |
| 5 | 各协议 net/http 服务器与实名/短信、JOSE 抓取的传输分离 | 已完成 |

阶段 1–5 已把全部 YD 路由与 net/http 服务器、客户端、处理器和 Cookie/重定向逻辑移入本模块；
核心协议包只保留票据、令牌、断言、签名、存储与请求解析后的纯逻辑，非测试源码不再 import
`net/http` 或 `ydx/router`。

## 发布顺序

本模块依赖 `auth` 新增的传输无关接缝（`ClientInfo`、`SessionCookie`、`RotateIfDue` 等）。
发布时必须先打 `auth/v0.1.14`（或更高的下一个版本）标签，再运行 `go mod tidy` 补齐
`auth` 的 `go.sum` 记录，最后打 `auth/router/v0.1.0` 标签。开发期如需本地构建，可在仓库外
临时使用 `go.work`，或临时在 `go.mod` 中加入本地 `replace`；提交前必须移除 `replace`。

## 相关文档

- `auth/README.md`：认证核心、协议、存储与会话管理。
- `CLAUDE.md`：仓库结构与依赖方向约束。
