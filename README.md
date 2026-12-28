# ydx — YunDev 可独立引用的 Go 组件集

`ydx` 是 [yd](https://github.com/shibingli/yd) 全栈框架的可复用组件仓库。每个带
`go.mod` 的组件目录都是一个**独立的 Go 模块**，可以单独 `go get`，也可以由 yd 主仓
直接引用；HTTP 相关模块同时提供 YD 路由（`router.Middleware`）与原生 `net/http`
两种入口。

- 源码仓库：<https://github.com/shibingli/ydx>
- 开源协议：Apache-2.0（见 `LICENSE`）
- Go 版本：1.27.5
- 仓库根目录**不是** Go 模块，也没有 `go.work`；组件按子目录标签单独发布，例如
  `errs/v0.1.0`、`middleware/cors/v0.1.0`。根目录的 `docs.go` 只是文档锚点，不是
  可导入模块。

## 模块索引

| 导入路径 | 包名 | 职责 |
|---|---|---|
| `github.com/shibingli/ydx/errs` | `errs` | 声明式哨兵错误与上下文包装 |
| `github.com/shibingli/ydx/sysinfo` | `sysinfo` | GOMAXPROCS / cgroup / 主机内存探测 |
| `github.com/shibingli/ydx/gc` | `gc` | 空闲期 GC 调度：负载与空闲窗口门控、堆下限、内存压力强制执行、自适应退避 |
| `github.com/shibingli/ydx/buffpool` | `buffpool` | 九级 2× 尺寸分级的字节缓冲池 |
| `github.com/shibingli/ydx/pool` | `pool` | 超低延迟分片协程池：无锁 MPMC 环、工作窃取、同步/异步/批量、panic 安全 |
| `github.com/shibingli/ydx/protocol` | `protocol` | HTTP 协议判定（extended CONNECT 等） |
| `github.com/shibingli/ydx/nodeid` | `nodeid` | 稳定节点身份：显式配置、持久身份文件、平台种子、容器策略与唯一性 Claim |
| `github.com/shibingli/ydx/base64` | `base64` | 硬件自适应 Base64（兼容 `encoding/base64` 全量 API） |
| `github.com/shibingli/ydx/json` | `json` | 硬件自适应 JSON（兼容 `encoding/json` v1 全量 API） |
| `github.com/shibingli/ydx/xml` | `xml` | 硬件自适应 XML 编解码、零拷贝 DOM、编译式路径与流式解析（兼容 `encoding/xml` 全量 API） |
| `github.com/shibingli/ydx/afs` | `afs` | afero 之上的文件系统门面（OS / 内存 / embed） |
| `github.com/shibingli/ydx/config` | `config` | 多源分层配置（flags > env > file > defaults） |
| `github.com/shibingli/ydx/log` | `log` | 零拷贝结构化日志 |
| `github.com/shibingli/ydx/regexpx` | `regexpx` | 自研正则引擎（线性 NFA + 惰性 DFA + 回溯 + SIMD 预过滤 + 启动预热 + 调用方缓冲区 API） |
| `github.com/shibingli/ydx/router` | `router` | 基数树路由 + 原生 http 适配 |
| `github.com/shibingli/ydx/raft` | `raft` | 高性能强一致 Raft：单组 Node + 多组 NodeHost、联合共识、ReadIndex、流式/分块快照、WAL、TCP/HTTP/RDMA 传输；HTTP 传输原生兼容 `ydx/router` 与 `net/http` |
| `github.com/shibingli/ydx/wal` | `wal` | 分段预写日志：组提交、提交标记、MANIFEST/侧车/恢复锚点、快照隔离事务、AES-GCM/SM4-GCM、压缩、去重、幂等、流、完整备份集与自动保留 |
| `github.com/shibingli/ydx/wal/zstd` | `zstd` | WAL 记录级 Zstandard codec（ID 2）：纯 Go、池化编解码器、1 GiB 解码上限 |
| `github.com/shibingli/ydx/wal/uring` | `uring` | WAL 可选 Linux io_uring IOEngine：原始系统调用 + mmap，纯 Go、无 cgo/liburing；其它平台为显式桩 |
| `github.com/shibingli/ydx/wal/cronbackup` | `cronbackup` | 用 ydx/cron 定时调度 `wal.BackupNow`：校验备份目标、默认跳过重入、错误进入 cron 历史并支持管理路由；不 import wal |
| `github.com/shibingli/ydx/rdma` | `rdma` | 纯 Go 零拷贝 RDMA：purego 运行时加载 libibverbs（无 cgo）、RoCE v1/v2/IB、RC/UC/UD、批量提交、预注册大页池与零拷贝消息连接 |
| `github.com/shibingli/ydx/gorm` | `gorm` | GORM 装配、连接串预置与自动建库（MySQL / PostgreSQL / SQLite / 达梦 DM8）；四方言用法见 [yd 的方言指南](https://github.com/shibingli/yd/blob/main/docs/gorm-dialects.md) |
| `github.com/shibingli/ydx/redis` | `redis` | go-redis 通用客户端、探活与读透缓存 |
| `github.com/shibingli/ydx/asynq` | `asynq` | 基于 asynq 的异步任务层（注册表、客户端、服务端） |
| `github.com/shibingli/ydx/cron` | `cron` | 单机/多机全生命周期定时任务：cron/Quartz 语法、持久化、超时/重试/并发策略、分布式锁与 YD 路由原生管理 API（net/http 适配）；Redis 适配见 `cron/redis` |
| `github.com/shibingli/ydx/cache` | `cache` | 二级缓存（L1 环形缓存 + Redis） |
| `github.com/shibingli/ydx/client` | `client` | 策略化 HTTP 客户端：全方法/路径规则、多 Host 与重试、缓存/合并/镜像、SSE 转发、WAF/ACL、TLS、Pipeline 编排 |
| `github.com/shibingli/ydx/client/waf` | `waf` | 将 `ydx/waf` 适配为 `client.Guard` 的可选模块 |
| `github.com/shibingli/ydx/client/sse` | `sse` | 将 `ydx/sse` 适配为 `client.EventSink` 的 SSE 多订阅者扇出 |
| `github.com/shibingli/ydx/sse` | `sse` | Server-Sent Events 写入器与广播器 |
| `github.com/shibingli/ydx/websocket` | `websocket` | RFC 6455 / 7692 / 8441 / 9220 WebSocket |
| `github.com/shibingli/ydx/webtransport` | `webtransport` | HTTP/3 WebTransport 服务端/客户端、带帧消息通道与会话追踪 |
| `github.com/shibingli/ydx/realtime` | `realtime` | 传输无关的实时中枢：单机扇出、Redis 多机后端、失败广播持久补发、慢消费者策略与 SSE/WS/WT 适配器 |
| `github.com/shibingli/ydx/render` | `render` | 编译式 `html/template` 引擎 |
| `github.com/shibingli/ydx/i18n` | `i18n` | 多语言目录加载、语言协商与路由中间件 |
| `github.com/shibingli/ydx/openapi` | `openapi` | OpenAPI 3.0/3.1 文档构建、注解解析与自包含查看器（标准 `net/http`，不依赖路由） |
| `github.com/shibingli/ydx/openapi/ydrouter` | `ydrouter` | `ydx/router` 适配：路由树转 OpenAPI 文档与路由处理器 |
| `github.com/shibingli/ydx/auth` | `auth` | 认证与权限工具集总模块（身份、会话、密码、OAuth2/OIDC/SAML 2.0/Kerberos/LDAP/AD/SCIM/WebAuthn/OTP/RBAC/CAS/WS-Fed/联邦登录/RADIUS/KMS/KMIP/XML 安全/TPM EK activation/国密与中国实名校验，含 `auth/token/jwt`） |
| `github.com/shibingli/ydx/auth/router` | `router` | auth 的 YD 路由与原生 `net/http` 适配模块（会话、访问控制、主体/会话上下文、承载令牌）；auth 核心保持传输无关，其它路由可自行绑定同一组接缝 |
| `github.com/shibingli/ydx/authstore` | `authstore` | auth 多实例共享存储：`authstore/redis` 及 `authstore/{oauth2,oidc,saml,cas,scim,rbac,kms,kmip,wsfed,otp,webauthn}` 的 Redis 实现（独立模块，不反压 auth 核心依赖） |
| `github.com/shibingli/ydx/captcha` | `captcha` | 多类型验证码、风险控制、防录屏/截屏、行为审计、短信/邮件插件与浏览器/Node SDK；内置 8 语言 i18n、明暗主题、内存与 Redis 多机状态 |
| `github.com/shibingli/ydx/workflow` | `workflow` | BPMN 2.0 可执行子集、中国式审批（或签/会签/票签/加签/转办/委派/退回/撤回）、多版本、自动审批、通知 outbox、AI 决策（OpenAI / Anthropic）与 [GORM 存储](workflow/gormstore) |
| `github.com/shibingli/ydx/guomi` | `guomi` | 纯 Go 国密套件（SM2/SM3/SM4） |
| `github.com/shibingli/ydx/middleware` | `middleware` | 中间件聚合门面（保持旧 API） |
| `github.com/shibingli/ydx/middleware/accesslog` | `accesslog` | 访问日志 |
| `github.com/shibingli/ydx/middleware/asyncafter` | `asyncafter` | 响应后异步管线 |
| `github.com/shibingli/ydx/middleware/compress` | `compress` | 响应压缩协商 |
| `github.com/shibingli/ydx/middleware/cors` | `cors` | CORS |
| `github.com/shibingli/ydx/middleware/ratelimit` | `ratelimit` | 限流（内存 / Redis） |
| `github.com/shibingli/ydx/middleware/recovery` | `recovery` | panic 恢复 |
| `github.com/shibingli/ydx/middleware/requestid` | `requestid` | 请求 ID |
| `github.com/shibingli/ydx/middleware/reqlog` | `reqlog` | 中间件共享的计数写入器与头处理（公开路径，无稳定性承诺） |
| `github.com/shibingli/ydx/repotest` | `repotest` | 仓库级守卫（模块文件、命名、依赖与架构约束） |
| `github.com/shibingli/ydx/waf` | `waf` | 自研 SecLang WAF：兼容 ModSecurity/Coraza/OWASP CRS 规则，热更新、自动并行纯求值、钩子、原生/WASM 插件、报警；原生支持 `ydx/router` 与 `net/http` |

> `auth` 是认证与权限工具集总模块，按领域分组：`auth/token/`（`jwt`、`jose`）、
> `auth/protocol/`（`oauth2`、`oidc`、`saml`、`cas`、`wsfed`、`federation`、`radius`、`kerberos`）、
> `auth/directory/`（`ldap`、`scim`、`ntlm`）、`auth/mfa/`（`otp`、`webauthn`）、`auth/authz/rbac`、
> `auth/keymgmt/`（`kms`、`kmip`）、`auth/crypto/xmlsig` 与 `auth/identity/cn`。原根目录 `jwt`
> 模块的实现已迁入 `auth/token/jwt`；新代码请使用 `github.com/shibingli/ydx/auth/token/jwt`。
> 新包必须放入上述领域目录之一，不得新增平铺子包。HTTP 适配位于独立模块
> `github.com/shibingli/ydx/auth/router`：核心 auth 包不 import `ydx/router` 或 `net/http`，
> 路由与 HTTP 中间件、处理器、Cookie 转换集中在适配模块，其它路由框架可绑定核心接缝自行集成。
> 多实例共享存储位于独立模块 `github.com/shibingli/ydx/authstore`，依赖方向为 authstore → auth。

> WAF 使用自研 SecLang 引擎，不依赖 Coraza；仅引入 libinjection-go 与 wazero（纯 Go、无 cgo）。
> 它**不并入** `middleware` 聚合门面；需要 WAF 的服务直接依赖 `ydx/waf`，不需要的服务不付出
> 其依赖与编译成本。

## 多实例与命名空间（重要）

ydx 的组件实例默认**不共享 Go 内存状态**：同一个进程里创建两个 `cache.Manager`、两个
`cron.Scheduler` 或两个 `realtime.Hub`，各自拥有独立的堆、工作池、连接与缓存。真正需要
协调的是**外部资源**：Redis 键、队列、数据库与路由表。未隔离时通常不会报错，而是静默串
数据、互相消费或互相覆盖。

| 组件 | 需要区分的资源 | 默认值 | 隔离方式 |
|---|---|---|---|
| `cron` | 锁键 Namespace、Store 的命名空间、任务 ID | 锁键 `cron`；Store 默认 `cron` | `Options.Namespace` + `NewStore(client, namespace)`；同一集群保持一致，不同集群必须不同 |
| `cron` 管理 API | 路由前缀 | 由调用方传入 | `Mount(r, prefix)` / `HTTPHandler(prefix)` |
| `workflow` 调度器 | 共享 cron 实例、扫描任务 ID | 私有实例；`workflow-scan` | `WithCronScheduler`、`WithScanJobID`；共享实例勿配 `Store` |
| `cache` | Redis 键前缀、Manager 内 namespace、事件 NodeID | `ydx:cache:`；namespace 必填；NodeID 随机 | `cache.redis.prefix`、`Raw`/`New`、`WithNodeID` |
| `captcha` | Redis KeyPrefix、store Prefix、策略键、HTTP 路由前缀 | `ydx:captcha:` / 空 / `ydx:captcha:policy` / `/captcha` | `Options.KeyPrefix`、各 redisstore `Prefix`、`NewPolicyProvider` 的 key、`HandlerOptions.Prefix` |
| `realtime` | Redis ChannelPrefix、NodeID | `ydx:rt:`；NodeID 由 nodeid 解析 | `RedisOptions.ChannelPrefix`、`Options.NodeID` |
| `middleware/ratelimit` | RedisStore Prefix、规则 KeyPrefix | `ydx:rl:`；规则前缀为空 | `RedisStoreOptions.Prefix`、`RateLimitOptions.KeyPrefix` |
| `redis` | Cache 键前缀 | 由调用方传入 | `Options.KeyPrefix` / `CacheOptions.Prefix` |
| `asynq` | 队列名、Redis DB/实例 | `default` 队列；DB 0 | 不同应用使用不同队列名或独立 Redis DB；asynq 没有键前缀 |
| `openapi` | 文档/查看器/资源路径 | `/openapi.json`、`/docs`、`/openapi/assets/` | `Options.Path` / `DocsPath` / `AssetsPath` |
| `log` | 进程级默认 logger | `Default()` | 多套隔离服务应显式传入 logger，不要依赖 `SetDefault` |

原则：

- **同一逻辑集群**的所有节点使用相同的 Namespace/Prefix/队列名；**不同应用或不同环境**必须
  使用不同的值。前者决定协作，后者决定隔离。
- 多机场景下，数据库条件更新或 Redis 锁只负责**正确性**；命名空间负责**隔离**。两者不能互相
  替代。
- Namespace/Prefix 不是安全边界；多租户或不可信负载请使用独立 Redis DB、ACL 或独立实例。
- 同一个 `ydx/router` 上挂载多个带路由的组件时，前缀必须唯一；重复注册会在启动阶段冲突。

每个组件模块目录下的 `README.md` 提供该模块的功能、特性、快速开始、应用场景、性能指标与
第三方依赖鸣谢；基准模块的 README 说明对比对象、场景与实测结果。新增模块时请同步补齐。

`captcha` 的浏览器 SDK 源码在 `captcha/sdk/browser`，构建产物同步到 `captcha/transport/assets` 与 `captcha/pages/assets`
并随 Go 模块 `go:embed` 发布；Node 客户端在 `captcha/sdk/node`。

基准模块统一放在 `benchmarks/` 下，每个基准模块也拥有独立的 `go.mod`、`go.sum` 与
`docs.go`；组件模块本身不包含基准，也不依赖基准专用库。完整的方法、指标口径与本机实测
结果见 [benchmarks/README.md](benchmarks/README.md)。

| 基准模块 | 对比的主流实现 | 指标文档 |
|---|---|---|
| `benchmarks/base64` | `encoding/base64`、`cristalhq/base64`、`cloudwego/base64x` | [base64](benchmarks/base64/README.md) |
| `benchmarks/buffpool` | `sync.Pool`、`bytebufferpool` | [buffpool](benchmarks/buffpool/README.md) |
| `benchmarks/cache` | `bigcache`、`freecache`、`ristretto`、`sync.Map`、`go-cache`、`theine`、`ttlcache`、`golang-lru` | [cache](benchmarks/cache/README.md) |
| `benchmarks/client` | `net/http`、resty v2、req v3、fasthttp | [client](benchmarks/client/README.md) |
| `benchmarks/compress` | 标准库 gzip、klauspost gzip/zstd、brotli、snappy、lz4 | [compress](benchmarks/compress/README.md) |
| `benchmarks/cron` | `robfig/cron/v3`、`go-co-op/gocron/v2`、`adhocore/gronx` | [cron](benchmarks/cron/README.md) |
| `benchmarks/crypto` | 标准库 SHA-256/AES-GCM/ChaCha20-Poly1305/ECDSA/Ed25519、维护版与旧版 gmsm | [crypto](benchmarks/crypto/README.md) |
| `benchmarks/json` | `encoding/json`、`goccy/go-json`、`json-iterator`、`sonic`、`segmentio/encoding`、`go-json-experiment` | [json](benchmarks/json/README.md) |
| `benchmarks/jwt` | `golang-jwt/jwt`、`jwx`、`go-jose`、`cristalhq/jwt`、`kataras/jwt` | [jwt](benchmarks/jwt/README.md) |
| `benchmarks/log` | `zap`、`zerolog`、`slog`、`logrus` | [log](benchmarks/log/README.md) |
| `benchmarks/middleware` | `rs/cors`、`chi`、`gzhttp`、`x/time/rate` | [middleware](benchmarks/middleware/README.md) |
| `benchmarks/pool` | `ants/v2`、`pond/v2`、`gammazero/workerpool`、`sourcegraph/conc`、裸 goroutine | [pool](benchmarks/pool/README.md) |
| `benchmarks/raft` | Dragonboat v4、etcd raft v3.7、hashicorp/raft v1.8、并发/多组、FileStorage WAL、TCP | [raft](benchmarks/raft/README.md) |
| `benchmarks/rdma` | gordma v0.3.0、perftest（跨主机延迟与 4 KiB SEND 带宽） | [rdma](benchmarks/rdma/README.md) |
| `benchmarks/regexpx` | 标准库 `regexp`、`grafana/regexp`、`regexp2`、`go-re2` | [regexpx](benchmarks/regexpx/README.md) |
| `benchmarks/router` | `net/http.ServeMux`、`httprouter`、`chi`、`gin`、`echo`、`fiber` | [router](benchmarks/router/README.md) |
| `benchmarks/sse` | `gin-contrib/sse`、手写 `fmt.Fprintf` 基线 | [sse](benchmarks/sse/README.md) |
| `benchmarks/template` | `html/template`、`text/template`、Jet、Pongo2、Liquid、Raymond、Mustache、quicktemplate、templ | [template](benchmarks/template/README.md) |
| `benchmarks/waf` | Coraza v3.8.1（OWASP CRS 4.29.0） | [waf](benchmarks/waf/README.md) |
| `benchmarks/wal` | `tidwall/wal` v1.2.1、`rosedblabs/wal` v1.3.8 | [wal](benchmarks/wal/README.md) |
| `benchmarks/websocket` | `gorilla/websocket`、`coder/websocket`、`gobwas/ws`、`lxzan/gws` | [websocket](benchmarks/websocket/README.md) |
| `benchmarks/xml` | `encoding/xml`、`beevik/etree`、`antchfx/xmlquery`、`clbanning/mxj` | [xml](benchmarks/xml/README.md) |
| `benchmarks/workflow` | 无同类可比实现（BPMN 引擎语义差异过大），给出 SQLite 回归基线 | [workflow](benchmarks/workflow/README.md) |

> 目录名、模块名与包名三者一致；每个带实现代码的包还必须有一个与包同名的 `<package>.go`
> 主文件（例如 `cache/cache.go`，而不是 `cache/cachex.go`）。从 yd 迁移时需要同时更新
> import 路径与包标识符。

## YD 路由用法

```go
import (
	"github.com/shibingli/ydx/middleware"
	"github.com/shibingli/ydx/middleware/compress"
	"github.com/shibingli/ydx/middleware/cors"
	"github.com/shibingli/ydx/router"
)

r := router.New()
r.Use(
	middleware.RequestID(""),
	cors.CORS(cors.CORSOptions{}),
	compress.Compress(compress.CompressOptions{}),
)
r.GET("/", func(c *router.Ctx) { _ = c.String(200, "ok") })
```

## 原生 net/http 用法

```go
import (
	"net/http"

	"github.com/shibingli/ydx/middleware"
	"github.com/shibingli/ydx/middleware/compress"
	"github.com/shibingli/ydx/middleware/cors"
)

mux := http.NewServeMux()
mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("ok"))
})

handler := middleware.Adapt(mux,
	cors.CORS(cors.CORSOptions{}),
	compress.Compress(compress.CompressOptions{}),
)
_ = http.ListenAndServe(":8080", handler)
```

每个插件也提供 `Middleware(...) func(http.Handler) http.Handler`，可单独组合：

```go
handler := cors.Middleware(cors.CORSOptions{})(mux)
```

`auth/router/token/jwt` 使用 `HTTPMiddleware` / `FromRequest`，`sse` 使用 `HTTPHandler`，`websocket` 使用 `HtmxHTTPHandler`。

`openapi` 的前端资源与 Go 代码完全隔离：页面模板在 `openapi/pages/page/index.html`，样式表、
图标 sprite 与查看器脚本在 `openapi/pages/assets/`，全部经 `go:embed` 随模块发布
（`ViewerHTML` / `ViewerCSS` / `ViewerIcons` / `ViewerScript` 可取原始字节）。`HTTPHandler`
同时提供 JSON 文档、查看器页面与 `AssetsPath` 下的三类资源，标准 `net/http` 只需把同一个处理器
挂载到 `Path`、`DocsPath` 与 `AssetsPath`。需要完全静态部署时，`ViewerPage` 返回完整页面字节，
四个资源字节可直接写入磁盘并由任意文件服务器托管；接自有静态管线时，把 `Options.ViewerScript`
/ `ViewerCSS` / `ViewerIcons` 指向自己的 URL。`ydx/router` 项目改用 `openapi/ydrouter` 的
`FromRouter` / `Handler`；核心模块因此不依赖任何路由器。

## 基准与对比

基准统一在 `benchmarks/*` 中运行，产品模块不依赖任何基准库。默认采集口径为每项
`-count=5 -benchtime=500ms -benchmem`，再用 `benchstat` 汇总：

```bash
cd benchmarks/json
GOWORK=off go test ./... -run '^$' -bench . -benchmem -count=5 -benchtime=500ms

# 或对全部基准模块依次执行
for d in benchmarks/*/; do
  (cd "$d" && GOWORK=off go test ./... -run '^$' -bench . -benchmem -count=5 -benchtime=500ms)
done
```

参考主机（Linux Zen 5，Ryzen AI MAX+ 395，`GOMAXPROCS=32`，Go 1.27.3，`-count=5
-benchtime=500ms`）的几组代表结果（完整表格见 [benchmarks/README.md](benchmarks/README.md)）：

- `json`：`Marshal` 64 对象 2.59 µs，标准库 12.8 µs；goccy 4.23 µs、sonic 2.99 µs。
- `jwt`：HS256 `Parse`（同一规范 token）782.6 ns，golang-jwt 3.170 µs、jwx 4.726 µs、
  go-jose 5.846 µs。
- `log`：5 字段 JSON 134.1 ns，zap 395.2 ns、zerolog 168.6 ns、slog 529.9 ns。
- `router`：静态路由 8.40 ns，httprouter 12.86 ns、gin 33.17 ns、`ServeMux` 60.15 ns。
- `template`：渲染微基准（原 render 模块，现已并入 template）带绑定 253.7 ns，
  `html/template` 3.43 µs、`text/template` 2.12 µs。
- `pool`（远程 host-01，Linux AMD Ryzen AI MAX+ 395，`GOMAXPROCS=32`）：空任务 98.2 ns，
  ants 198.3 ns、pond 506.1 ns、workerpool 294.3 ns、conc 191.1 ns、裸 goroutine
  200.7 ns；64 任务 `GoBatch` 1821 ns（28.5 ns/任务）。

这些数字只用于同机相对比较，不是跨硬件或跨轮次承诺；CPU 频率/温度会让同一份代码在
不同轮次的绝对 ns/op 漂移数十个百分点。每个模块的完整表格、语义差异与
复现命令见 [benchmarks/README.md](benchmarks/README.md)。对比库只出现在
`benchmarks/*/go.mod`，不会进入产品模块。

## 版本与本地开发

- 每个模块独立打子目录标签，例如 `errs/v0.1.0`、`middleware/cors/v0.1.0`。
- 消费方直接用版本号引用；仓库内**不提交** `go.work`、**不使用** `replace` 指向本地路径。
- 同时修改多个模块（或要在发布前用本地源码跑基准）时，在两个仓库**之外**创建临时
  工作区，路径相对于该临时目录，结束后删除：

```bash
mkdir ../ydx-dev && cd ../ydx-dev
go work init
go work use ../yd ../ydx/errs ../ydx/router # 按需添加
```

基准模块按各组件**已发布的子目录标签**解析（例如 `json v0.1.18`、`base64 v0.1.14`、`xml v0.1.2`、`middleware v0.1.13`）；
本次发布后，最终主表可直接用 `GOWORK=off` 复现，无需工作区。开发期需要联调尚未发布的
组件改动时，才在两个仓库之外创建临时 `go.work`；该工作区不得提交。

## 验证

```bash
# POSIX
./scripts/test-all.sh

# Windows PowerShell
pwsh ./scripts/test-all.ps1
```

脚本对每个模块执行 `go build ./... && go vet ./... && go test ./... -race`。Windows
下脚本在未指定 `CC` 时会优先使用 `clang` 并设置 `CGO_ENABLED=1`，以支持 race
检测器。

项目同时支持 Linux、Windows 与 macOS（amd64/arm64，`CGO_ENABLED=0`）。交叉编译全部
模块：

```bash
./scripts/cross-build.sh
pwsh ./scripts/cross-build.ps1
```

`.github/workflows/ci.yml` 是发布主线：在 ubuntu 上并行运行产品模块的 `go vet` 与
`go test`，并对基准模块做编译检查。Windows/macOS 测试、六目标交叉编译与基准测试在
`.github/workflows/ci-extra.yml` 异步运行，不阻塞主线。平台相关实现集中在 `nodeid`、
`sysinfo` 与 `websocket`；macOS 上无法获取的内存/CPU 指标返回 0 或 `false`，调用方
按保守默认回退。

基准不在 `test-all` 中运行，避免拖慢流水线；按需运行方式见
[benchmarks/README.md](benchmarks/README.md)：

```bash
cd benchmarks/log
GOWORK=off go test -run '^$' -bench . -benchmem
```

每个产品模块都必须包含 `docs.go`、`go.mod`、`go.sum`；`docs.go` 给出包文档与
YD/原生两种用法。每个基准模块同样包含 `docs.go`、`go.mod`、`go.sum`，其 `docs.go`
描述基准与对比对象。
`repotest` 还会校验模块路径、包名、主文件名、本地 `replace`、标准库编解码与 `regexp` 直引、
`fmt.Errorf`、直接 `panic`、外键、cgo SQLite 以及基准位置：

```bash
cd repotest
GOWORK=off go test ./...
```
