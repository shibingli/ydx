# CLAUDE.md — ydx 项目 AI 助手全局上下文

本文件定义 AI 助手（Claude / 其他编码代理）在 **ydx** 仓库内的全局上下文与硬性约束。
ydx 是 yd 全栈框架的可复用组件仓库；组件源码以本仓库为唯一事实来源，yd 通过版本号依赖本仓库。

## 1. 项目身份

| 项 | 值 |
|---|---|
| 项目名 | ydx（YunDev 可独立引用的 Go 组件集） |
| 归属团队 | YunDev（https://yun-dev.cn 、https://yun-dev.net） |
| 源码仓库 | https://github.com/shibingli/ydx |
| 开源协议 | Apache-2.0（见 `LICENSE`） |
| 主仓 | https://github.com/shibingli/yd |
| Go 版本 | 1.27.5（每个模块 `go 1.27.5`） |

## 2. 仓库结构与命名（强制）

仓库根目录**没有** `go.mod` 与 `go.work`。每个子目录是一个独立 Go 模块，标签形如
`errs/v0.1.0`、`middleware/cors/v0.1.0`。

- **目录名 = 模块路径末段 = 包名**：`ydx/cache` 的包名必须是 `cache`；`ydx/middleware/cors`
  的包名必须是 `cors`。不得出现 `cachex`、`jsonx`、`b64x`、`logx`、`gormx`、`errx`、
  `bufpool`、`ws` 等旧前缀。
- **主文件名 = 包名**：每个带实现代码的包必须有 `<package>.go`（如 `cache/cache.go`）。
  其余文件按职责命名，但不得用旧包前缀。
- **框架默认前缀（强制）**：gorm 表 `ydx_`、派生索引 `ydx_idx_`；workflow 表
  `ydx_workflow_`；环境变量 `YDX_`；缓存/Cookie/Redis 键 `ydx:`/`ydx_`。默认值不得回退为
  `yd_`/`YD_`/`yd:`；调用方通过 `gorm.Options.TablePrefix`/`IndexPrefix`、
  `workflow.SetTablePrefix` 或各模块 Options 覆盖，禁止在业务代码硬编码表名/索引名前缀。
- **公开路径不含 `internal`**：共享设施放 `middleware/reqlog`，仓库守卫放 `repotest`。
- **每个模块必须包含** `docs.go`、`go.mod`、`go.sum`。`docs.go` 给出包文档，并同时给出
  YD 路由与原生 `net/http`（或原生 Go）两种用法。
- **组件模块不得包含基准**：所有 `Benchmark*` 放 `benchmarks/*` 独立模块；组件模块也不得
  依赖基准专用库。基准模块的包名同样等于目录名。
- 产品模块：`errs`、`sysinfo`、`gc`、`buffpool`、`pool`、`protocol`、`nodeid`、`base64`、`json`、`xml`、`afs`、
  `config`、`log`、`regexpx`、`router`、`gorm`、`redis`、`asynq`、`cron`、`cache`、`client`、`client/waf`、`client/sse`、`sse`、`websocket`、
  `webtransport`、`realtime`、`render`、`i18n`、`openapi`、`openapi/ydrouter`、`auth`、`auth/router`、`authstore`、`captcha`、`guomi`、
  `workflow`、`waf`、`raft`、`rdma`、`wal`、`wal/zstd`、`wal/uring`、`wal/cronbackup`、`wal/legacy`、`middleware` 及
  `middleware/{accesslog,asyncafter,compress,cors,ratelimit,recovery,requestid,reqlog}`。
- `auth` 是认证与权限工具集模块，子包共享一个 `go.mod`，并按领域分组：
  `auth/token/{jwt,jose}`、`auth/protocol/{oauth2,oidc,saml,cas,wsfed,federation,radius,kerberos}`、
  `auth/directory/{ldap,scim,ntlm}`、`auth/mfa/{otp,webauthn}`、`auth/authz/rbac`、
  `auth/keymgmt/{kms,kmip}`、`auth/crypto/xmlsig`、`auth/identity/cn`。**不得新增平铺子包**：
  新包必须放入上述领域目录之一；目录名必须等于包名，且每个带实现的子包必须有同名主文件；
  模块根目录提供 `docs.go`、`go.mod`、`go.sum`。`repotest` 会校验该布局。**HTTP 适配独立为
  `auth/router` 模块**：auth 核心与各领域包保持传输无关，非测试源码不 import `ydx/router`
  或 `net/http`；全部协议的 YD 路由与原生 `net/http` 服务器、中间件、处理器、客户端、Cookie
  转换与请求上下文读取集中
  在 `auth/router`，其它路由框架可绑定核心的 `Validate`/`VerifyCSRF`/`RotateIfDue`/`Principal`
  与 `ContextWithPrincipal`/`ContextWithSession` 接缝自行集成。根 `auth` 包按职责拆分文件
  （`user.go`、`principal.go`、`session_*.go`、`store_memory_*.go`、`password_*.go`、
  `service_*.go`），单个实现文件保持在约 600 行以内；`auth/router` 的子包镜像 auth 领域路径，
  例如 `auth/router/authz/rbac` 对应 `auth/authz/rbac`、`auth/router/token/jwt` 对应
  `auth/token/jwt`。不得反向依赖 `yd`。原根目录
  `jwt` 模块的实现已迁入 `auth/token/jwt`。`auth/token/jwt`
  的互操作测试可使用 `github.com/golang-jwt/jwt/v5` 作为仅测试对照，不得进入非测试代码；
  `auth` 依赖已发布的 `ydx/base64` v0.1.14、`ydx/json` v0.1.18（修复原生解码器字符串 arena
  越界、fast-struct 解码计划缓存污染与浮点编码差异）与 `ydx/xml` v0.1.2。`auth v0.1.4` 包含
  Kerberos/GSSAPI、TPM 2.0 EK activation 与完整 JOSE 序列化。
- `authstore` 是独立模块，提供 auth 各包 Store/Registry/Replay/Challenge/State 接口的 Redis
  多实例实现（`authstore/redis` 与 `authstore/{oauth2,oidc,saml,cas,scim,rbac,kms,kmip,wsfed,otp,webauthn}`）。
  依赖方向只能是 `authstore → auth`，auth 不得反向依赖 authstore/Redis；测试使用 miniredis，
  不得要求外部 Redis 才能通过 CI。模块根目录同样提供 `docs.go`、`go.mod`、`go.sum`。
- `client` 是策略化 HTTP 客户端与转发引擎：核心实现为 `http.RoundTripper`，兼容标准
  `http.Client` 语义；路径规则、Host 池、重试、缓存、合并、镜像、SSE 转发/镜像、WAF/ACL、
  TLS、Pipeline 编排均在核心模块内。核心只依赖 `errs`、`json`、`xml`、`log`、`buffpool`、
  `regexpx`、`base64`，不得引入 `waf`、Redis、gorm 等重依赖；WAF 与 SSE 扇出适配分别放
  嵌套模块 `client/waf`、`client/sse`，未使用时核心不承担其依赖。SSE 转发/镜像与反向代理
  `Handler` 必须逐块 Flush、不得整包缓冲；`Forward` 默认保持请求体流式并关闭隐式重试。
- `waf`（根目录）是唯一的 WAF 实现：自研 SecLang 引擎，原生支持 `router` 与 `net/http`，
  带热更新、钩子、原生/WASM 插件与报警；热路径使用必需字面量/字节集/最小长度预过滤与
  独立规则并发纯求值，动作仍按源码顺序提交。原 `middleware/waf`（Coraza 封装的 v1）已移除；
  依赖方向仍为 yd → ydx，不得让 `waf` 反向依赖 `yd` 或重新引入 Coraza 引擎。
- `openapi` 是独立模块：核心只接受 `openapi.Route` 并提供标准 `net/http` 处理器，
  **不得** import `ydx/router`；路由适配（`FromRouter` / `Handler`）只在 `openapi/ydrouter`。
- 基准模块（24 个）：`benchmarks/{auth,base64,buffpool,cache,client,compress,cron,crypto,json,jwt,log,middleware,pool,raft,rdma,regexpx,router,sse,template,waf,wal,websocket,workflow,xml}`。
  `benchmarks/cache/compare` 是 `cache` 模块内的对比子包。`benchmarks/xml` 以 `xml/v0.1.0`
  子目录标签发布为运行门禁，标签发布前通过仓库外临时 `go.work` 运行。yd 仓库不再保留基准，所有最终结果以本仓为准。
- 守卫模块：`repotest`。

## 3. 依赖与版本（强制）

- ydx 模块**不得** import `github.com/shibingli/yd`；依赖方向只能是 yd → ydx。
- 最终 `go.mod` **不得包含**指向本地路径的 `replace`。开发期需要联调时，在两个仓库之外
  临时创建 `go.work`，不得提交。
- 兄弟 ydx 模块按当前锁步版本 `v0.1.1` 引用；发布前用本地标签引导 `go.sum`。
  已发布标签不可移动：组件变更时先提升版本（本次由 `v0.1.0` 提升到 `v0.1.1`），
  再让 yd 同步新版本，禁止用 `-f` 改写已推送的标签。
- 外部依赖版本以 yd 根 `go.mod` 为准，不得在迁移或常规修改中擅自升级。
- 全仓固定 `github.com/quic-go/quic-go v0.64.1`：最新的
  `github.com/quic-go/webtransport-go v0.13.0` 尚不兼容 quic-go v0.65.0（后者把
  `http3.HTTPStreamer.HTTPStream` 改为返回 `(*Stream, error)`）。`webtransport` 与
  `realtime` 直接/间接依赖 webtransport-go；`websocket` 虽不依赖 webtransport-go，
  但消费方同时引用两者时 MVS 会选到 v0.65.0 并破坏 webtransport-go，因此也固定
  v0.64.1。待 webtransport-go 发布兼容版本后统一解除固定。
- `auth` 不引入任何第三方认证框架。密码哈希使用 `golang.org/x/crypto`（Argon2id/bcrypt/
  scrypt，仅 KDF）；国密 SM2/SM3/SM4 使用本仓 `github.com/shibingli/ydx/guomi`；
  JSON/Base64/XML/JWT 分别使用 `ydx/json`、`ydx/base64`、`ydx/xml` 与模块内 `auth/token/jwt`。
  OAuth2/OIDC/SAML/LDAP/SCIM/WebAuthn/CAS/RADIUS 均为自研实现。`auth` 的默认内存存储仅用于
  单进程；多实例必须替换为共享存储实现。
- `waf` 不依赖 Coraza 引擎；仅使用 `github.com/corazawaf/libinjection-go`（Apache-2.0，
  SQLi/XSS 检测）与 `github.com/tetratelabs/wazero`（Apache-2.0，纯 Go WASM 运行时，无 cgo）。
  两者版本由 `waf/go.mod` 锁定；升级需同步 `waf/README.md` 与 `waf/WASM.md`。`waf` 不并入
  `middleware` 聚合门面，未使用 WAF 的服务不承担其依赖与编译成本。
- `raft` 默认纯 Go；RDMA 传输仅在 Linux/amd64 或 Linux/arm64 + `-tags rdma` 下
  编译，使用本仓 `github.com/shibingli/ydx/rdma`（经 purego 运行时加载
  `libibverbs`，**不使用 cgo**），默认构建为返回 `ErrUnsupported` 的桩。`raft` 的
  RDMA 传输按注册槽位对流帧分块/重组，快照与大日志批次不要求超大槽位。`raft`
  核心不依赖 `ydx/router`；`HTTPTransport.Handler().ServeHTTP` 与
  `router.HandlerFuncRaw` 底层函数类型相同，可直接
  `r.HandleRaw(http.MethodPost, path, tr.Handler().ServeHTTP)`，原生 `net/http`
  使用 `tr.Handler()`，不再维护独立的 `raft/ydrouter` 包。
- `raft` 的持久化 WAL 由 `github.com/shibingli/ydx/wal`（v0.3.2）提供：每个
  `PersistBatch` 是一条原子记录，分段轮转、组提交、稀疏索引、META/MANIFEST/
  RECOVERY 与平台写路径（Unix `writev`/`pwritev2`，Windows 暂存合并）均由该模块
  维护；raft 只保留快照文件与 `HARDSTATE`，并通过 `AppendDirect` 单写者快路径
  写入；NoSync 下关闭轮转刷新与活动段周期检查点，并启用自适应用户态写缓冲
  （`WithWriteBuffer(-1)`）。大小相关路径由 `wal.SizePolicy` 选择：自动模式按实测
  CRC 扫描/合并成本、观测写延迟与批次大小直方图决定 CRC 合并、暂存合并与写缓冲
  阈值，也可用 `WithSizePolicy` 手动固定；`FileStorageOptions.SizePolicy` 透传该
  策略。WAL 目录格式随该切换变更，旧 `YDRWAL01` 目录不可直接复用。快照分块消息
  要求所有对端升级，默认关闭。
- `rdma` 是独立的纯 Go RDMA 传输模块：经 `github.com/ebitengine/purego`（Apache-2.0）
  在运行时加载 `libibverbs`，**不使用 cgo**；Linux + 64 位 + `-tags rdma` 编译，
  没有标签时为返回 `ErrUnsupported` 的桩实现。支持 RoCE v1/v2 与 InfiniBand、
  RC/UC/UD、SEND/RECV、RDMA WRITE/READ、原子操作、SRQ/AH、批量提交与零拷贝大页
  内存池；热路径直接调用 `ibv_context_ops` 函数指针。`Config.VerbsLibrary` 可覆盖
  发行版库路径，默认自动查找 soname 与 Debian/Ubuntu、RHEL/Fedora、SUSE、OFED
  路径。`rdma` 不得 import `yd`，也不并入 `middleware`；`raft` 的可选 RDMA 传输
  已由 gordma 切换到 `ydx/rdma`，两端均为纯 Go。`raft/go.mod` 当前锁定
  `rdma/v0.1.5`；rdma 发布新标签时同步升级并重新生成 `go.sum`。
- `wal/zstd` 是独立模块（`github.com/shibingli/ydx/wal/zstd`），提供 codec ID 2 的
  纯 Go Zstandard 实现，依赖 `github.com/klauspost/compress`（BSD-3-Clause）；不
  import `wal`，消费方显式引用才承担依赖。`wal/uring` 是独立模块
  （`github.com/shibingli/ydx/wal/uring`），在 Linux amd64/arm64 用原始
  `io_uring_setup/io_uring_enter` + mmap 实现 `wal.IOEngine`，纯 Go、无 cgo/
  liburing；其它平台为返回 `ErrUnsupported` 的桩。两者均不 import `wal`，可先于
  `wal` 标签独立构建与发布。
- `wal/cronbackup` 是独立模块（`github.com/shibingli/ydx/wal/cronbackup`），用
  `github.com/shibingli/ydx/cron` 定时调用 `wal.BackupNow`。它通过结构化
  `Target` 接口校验 `BackupNow`、`BackupConfigured` 与 `SupportsSnapshotBackup`，
  **不 import `wal`**，仅依赖 `cron` v0.1.2 与 `errs`；默认
  `Overlap=SkipIfRunning`，错误交给 cron 记录/重试，可选择附加到既有调度器。
  发布顺序在 `wal/v0.3.2` 之后，按 `wal/cronbackup/v0.1.2` 独立打标签。
- `wal/legacy` 是独立模块（`github.com/shibingli/ydx/wal/legacy`），把旧
  `YDRWAL01` 目录只读迁移到当前 WAL 格式：不 import `raft`，只用 `wal` 公开
  Open/Append/Sync API（禁止本地 replace）；逐段校验 magic/length/CRC32C/type、
  LSN 连续与快照清单，仅容忍最高段尾部撕裂；staging + rename 发布，失败不改源、
  不留下半成品，报告包含迁移前后 payload SHA-256 聚合。
  `cmd/main` 提供 CLI（`go build ./cmd/main`）。发布标签 `wal/legacy/v0.1.0`。
- `repotest` 会扫描本地 `replace`、旧包前缀、yd 依赖、标准库编解码直引、`fmt.Errorf`、
  直接 `panic`、外键、cgo SQLite 与基准位置。

### 磁盘与线格式版本（强制）

- **一个组件一个版本序列**：同一组件的全部持久化产物与线格式共享同一个
  `FormatVersion`，禁止按产物各自编号（如某文件 v3、另一文件 v8）。每个产物的
  头部存储该版本号，并用一个固定的最高位**统一标记**与统一之前的格式区分。
- **写方总是写最高版本**：任何写出路径都使用当前 `FormatVersion`，不得为兼容而降级
  写出旧版本。
- **读方兼容向前 3 个小版本**：接受 `[FormatVersion-3, FormatVersion]`；窗口之外、
  缺少统一标记或声明了未知 flags 的产物一律 `ErrUnsupported` 失败关闭，不得猜测、
  截断或按当前布局重建。
- **备份双版本**：备份快照、`.bak` 标记与 MANIFEST 记录同时携带容器
  `FormatVersion` 与备份数据语义版本 `BackupDataVersion`。前者描述字节布局，后者
  描述被备份数据的字段含义与恢复规则；
  布局变化升前者，语义变化升后者，两者都变则同时提升。写方总写两者最高值；读方
  各自接受向前 3 个小版本（数据版本最低为 1）并分别校验，不得用一个版本代替另一个。
  可再生成的凭据（如 `.bak` 标记）要求当前版本、旧值安全失效并重传；恢复在无数据
  语义转换器时必须失败关闭，并把旧容器版本的段头迁移为当前版本。
- **格式变更流程**：任何布局或语义变更都必须提升对应版本；为窗口内每个旧版本保留
  解码/迁移分支；新增“旧版本可迁移、迁移后校验一致、窗口外拒绝、写方写最高版本”
  的测试；同步组件 `README.md`、`docs.go` 与相关基准/审计报告。
- **升级必须迁移**：低版本升级到高版本时，先迁移旧版本数据（可变元数据与索引重写，
  不可变封段保持只读并在窗口内读取），迁移完成后做本地全量校验（walID、firstLSN、
  nextLSN、nextSeq、commitSeq、分段摘要、侧车索引）；多副本组件必须用公开的
  `wal.MigrationReport` 逐副本确认目标格式/数据版本一致且没有 `Pending` 迁移后才
  切换；WAL 内容摘要只用于同目录本地校验，不跨副本比较。切换后不得再写旧版本；
  任何一步失败都不得切换，旧数据保持原样。
- 仓库当前不携带统一之前的历史格式；旧目录直接拒绝，需要时用旧版本导出后重建，
  不得在恢复路径中静默迁移。
- `wal` 的当前统一版本为 `FormatVersion = 10`，读取窗口 `[7, 10]`；MANIFEST 在
  启用元数据密钥时用每分片 `.mac` 旁挂文件认证每条记录：v10 头部为 256 字节双槽，
  记录标签链接前一条标签并绑定 walID/分片/序号/密钥 ID，`sealTag` 封印分片计数、
  root 与最后标签，可检测尾部/整分片截断；封段另有 128 字节 `.att` 认证段头与
  内容摘要，`metaFlagAttested` 粘性位要求全部封段通过校验。认证成功的 MANIFEST
  可驱动恢复快路径。详见 `wal/format.go`、`wal/manifest.go`、
  `wal/segment_attest.go` 与 `wal/README.md` 的“磁盘格式版本”一节。
- 备份数据语义版本 `BackupDataVersion = 3`，与容器版本独立校验；v1→v2 与 v2→v3
  均为恒等转换，v3 为每个备份段增加 32 字节 `SegmentHMAC`（walID/seq/size/完整段
  字节）。v3 快照缺段标签失败关闭；v1/v2 无段标签，恢复需显式
  `WithAllowLegacyBackupSegments`。提升该版本必须为兼容窗口内每个旧版本保留转换器
  （可写 Open、编码、恢复三条路径），只允许提升到当前版本，转换目标非法或来源
  窗口外/未来一律 `ErrUnsupported`。
- 迁移状态：`wal` 已于 2026-12-23 完成统一；`raft` 的现有持久化/线格式仍是规则
  生效前的版本，下次触及对应产物时必须迁移到统一序列并遵循上述窗口。

## 4. 代码风格

1. 一个文件一个职责；文件超过约 600 行或承担两类职责即拆分。
2. **错误**：包级用 `errs` 声明哨兵（`errs.New("English | 中文")`）；默认禁止
   `fmt.Errorf`，附加细节用 `errs.Detail`，包装底层错误用 `errs.Wrap` / `errs.WrapDetail`；
   调用方用 `errors.Is` / `errors.As` 判定。**禁止直接 `panic`**，唯一例外是 `recover()`
   块里重新抛出已经发生的 panic。
3. **文档注释**：所有导出符号必须有以符号名开头的 Go doc 注释；注释与日志文案中英文同步，
   英文在前、中文在后，以 ` | ` 分隔。
4. **日志**：统一使用 `ydx/log`（包名 `log`）；禁止标准库 `log`、`fmt.Print*` 作为日志、
   禁止 zap/zerolog/logrus。局部变量与包同名时使用 `logx` 或 `ydlog` **导入别名**，
   不得让变量遮蔽日志包。
5. **JSON / Base64 / 正则**：分别只经 `ydx/json`、`ydx/base64`、`ydx/regexpx`；
   包装层之外禁止直接 `import "encoding/json"`、`"encoding/base64"`、`"regexp"`、
   `"regexp2"`（测试与基准模块可把标准库当对照实现）。
6. **热路径禁止反射**：请求处理、序列化、日志、JWT 验签路径不得使用 `reflect`；
   反射只允许出现在启动期装配与文档 Schema 构建。
7. **零拷贝优先**：优先 `AppendXxx` 与调用方缓冲区，避免不必要的 `string([]byte)` 往返。
8. **并发**：共享状态必须显式加锁或使用 `sync.Pool`/原子操作；每个 `go` 关键路径
   必须能回答「它何时退出」。
9. **格式**：`gofmt` / `go vet ./...` 零告警；导入分组为标准库 / 第三方 / 本项目。
10. **内存对齐**：提交前对改动过的模块运行 `betteralign -apply ./...`（可选工具，
    缺失不得阻塞构建）；重排后测试必须通过。
11. **无 cgo**：默认构建为纯 Go、`CGO_ENABLED=0`；禁止引入 `mattn/go-sqlite3` 等
    cgo 驱动。

## 5. HTTP 双入口

- YD 路由：`router.Middleware`、`router.HandlerFunc`、`router.Adapt`。
- 原生 `net/http`：`router.Adapt(next, mw...)`；各插件提供
  `Middleware(...) func(http.Handler) http.Handler`；`auth/router` 提供
  `HTTPMiddleware`、`RequireAccessHTTP`、`PrincipalFromRequest` 与
  `auth/router/token/jwt` 的 `HTTPMiddleware` / `FromRequest`，`sse` 提供 `HTTPHandler`，
  `websocket` 提供 `HtmxHTTPHandler`，`waf` 提供 `HTTPMiddleware`。
- 原生适配器只新增入口，不得改变 YD 入口的每请求路径。

## 6. 测试与基准（强制）

### 协作执行约束（Windows，强制）

Windows 上的调试、运行、构建、测试与脚本一律使用 PowerShell 7.x（`pwsh.exe`），禁止 Git Bash/MSYS/Cygwin/WSL bash；脚本必须显式设置 UTF-8（`[Console]::OutputEncoding`、`$OutputEncoding`、`$PSDefaultParameterValues['*:Encoding']='utf8NoBOM'`），文本读写显式 `utf8`/`utf8NoBOM`，并做中文往返校验；不得依赖 ANSI/UTF-16 默认编码或把 MSYS 路径传给 Go/外部工具。

所有 `.ps1` 脚本必须在顶部包含以下 UTF-8 前置设置：

```powershell
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$PSDefaultParameterValues['*:Encoding'] = 'utf8NoBOM'
```

- TDD：先写失败测试，再写最小实现；复制迁移的既有组件以原测试为验收。
- 文件名与被测文件同名加 `_test.go`；涉及并发必须 `-race` 通过。
- Windows 上没有 gcc 时用 `CGO_ENABLED=1 CC=clang go test ./... -race`；不得因未指定
  编译器就宣称 `-race` 不可用。
- 每个模块单独验证：

```powershell
# Windows（PowerShell 7.x）
$env:GOWORK = 'off'
go build ./...
go vet ./...
$env:CGO_ENABLED = '1'; $env:CC = 'clang'
go test ./... -race
```

```bash
# POSIX（Linux / macOS / CI）
GOWORK=off go build ./... && GOWORK=off go vet ./...
GOWORK=off CGO_ENABLED=1 CC=clang go test ./... -race
```

- 全仓验证：Windows 使用 PowerShell 7.x（`pwsh ./scripts/test-all.ps1`）；POSIX 使用
  `./scripts/test-all.sh`。
- **测试执行位置与 OS 默认开关**：性能、压力、`-race` 与跨主机测试默认在远程 Linux
  主机执行（c02–c04，经网关；c04 使用 16–31 核）；开发机只做 `gofmt`/`build`/`vet`。
  `scripts/test-all.sh` 在 Linux 且存在 `/sys/class/infiniband` 时默认追加
  `rdma`/`raft` 的 `-tags rdma` 构建、vet 与测试以及 `benchmarks/rdma` 编译；
  Darwin/Windows 默认跳过这些套件，只构建桩实现。Windows race 默认 `CC=clang`。
  不得要求在无 RDMA/io_uring 的平台上运行对应硬件套件。
- CI 分层：`ci.yml` 是发布主线，在 Linux 上并行运行产品模块的 `go vet` / `go test`
  并对基准模块做编译检查；`ci-extra.yml` 异步运行 Windows/macOS 测试、六目标交叉编译、
  基准测试与手动 arm64，不阻塞主线。
- 基准只在 `benchmarks/*` 运行；性能门禁为 benchstat 无统计显著回退、`allocs/op` 不增加。
- 不得通过删除/注释测试、放宽断言、`t.Skip` 让流水线变绿。

## 7. 发布与标签

- 每个模块独立打子目录标签，例如 `errs/v0.1.0`、`middleware/cors/v0.1.0`。
- 发布前必须：所有模块测试通过 → `repotest` 通过 → `ci` 主线全绿 → 打标签 →
  推送 `main` 与标签。`ci-extra` 异步结果单独核验，不作为发布阻塞条件。
- 标签提交中的 `go.sum` 由本地标签引导生成；改动模块内容后必须重新生成并验证各模块，
  不得让兄弟模块解析到旧内容。
- 消费方用版本号引用；不得把本地 `replace` 带入发布。

## 8. 提交纪律（强制）

**一律禁止在提交信息、作者、署名、脚注、PR 描述中出现任何 Claude / Anthropic / AI 助手相关内容**
（包括但不限于 `Claude`、`claude`、`Anthropic`、`noreply@anthropic.com`、
`Generated with Claude Code`、`🤖` 等标记）。

提交信息格式：**中文 Conventional Commits + 固定署名尾行**。

```
<类型>(<范围>): <中文简述>

<可选正文：为什么这么改、影响面、验证方式>

Co-Authored-By: Eric Shi <shibingli@sina.com>
```

- 类型：`feat` `fix` `refactor` `perf` `test` `docs` `chore` `build` `ci` `style`
- 范围：受影响的包名，如 `router`、`log`、`cache`、`middleware`
- 简述：中文，动词开头，不超过 50 字，句末不加句号
- 署名：凡本仓提交，一律使用 `Co-Authored-By: Eric Shi <shibingli@sina.com>`，不得省略

## 9. 安全与数据

- 不得在源码中硬编码任何密钥、口令、Token；测试密钥只能用明显的固定测试值。
- 错误文案与日志不得泄露口令、DSN、主密钥或完整请求体。
- 新增第三方依赖需说明理由与体积影响；能用标准库解决的不引依赖。

## 10. 常用命令

```powershell
# Windows（PowerShell 7.x；禁止 Git Bash/MSYS/Cygwin/WSL bash）
$env:GOWORK = 'off'

# 单个模块
go build ./...; go vet ./...
go test ./... -race

# 仓库守卫
Push-Location repotest; go test ./...; Pop-Location

# 全模块
pwsh ./scripts/test-all.ps1
```

```bash
# POSIX（Linux / macOS / CI）
# 单个模块
GOWORK=off go build ./... && GOWORK=off go vet ./...
GOWORK=off go test ./... -race

# 仓库守卫
cd repotest && GOWORK=off go test ./...

# 全模块
./scripts/test-all.sh
```
