# ydx/raft — 高性能强一致 Raft

`github.com/shibingli/ydx/raft` 是 ydx 的可独立引用 Raft 模块：单组 Raft 核心 +
持久化 WAL + 快照 + 联合共识成员变更 + 线性一致读 + TCP/HTTP/RDMA 传输。默认构建
为纯 Go、无 cgo；RDMA 通过 `-tags rdma` 可选启用。

- 源码：<https://github.com/shibingli/ydx/tree/main/raft>
- 协议：Apache-2.0
- Go 版本：1.27.5
- 发布标签：`raft/v0.1.33`

## 功能与特性

| 能力 | ydx/raft | 说明 |
|---|---|---|
| 领导者选举 | ✅ | 随机化选举超时、优先级一致的日志新旧判定 |
| Pre-Vote | ✅ | 默认开启，避免分区节点打扰健康领导者 |
| Check-Quorum | ✅ | 领导者失联法定人数后主动降级 |
| 日志复制 | ✅ | 批量、流水线、字节级 in-flight 流控 |
| 快照 | ✅ | 自动/手动快照、安装、压缩、CRC32C + SHA-256 校验 |
| 成员变更 | ✅ | **联合共识（joint consensus）**、一次一个变更、自动 LeaveJoint |
| 学习者 | ✅ | AddLearner / Promote，不参与投票 |
| 领导者转移 | ✅ | 追平后 TimeoutNow，新领导者立即竞选 |
| 线性一致读 | ✅ | ReadIndex（领导者与跟随者转发）、租约读 |
| 持久化 WAL | ✅ | 分段、组提交、撕裂写检测、快照标记恢复 |
| 传输 | ✅ | 内存、TCP、HTTP、可选 RDMA |
| 数据加密 | ✅ | WAL/快照/HARDSTATE 静态加密：AES-256-GCM、SM4-GCM、ChaCha20-Poly1305；多密钥轮换；一次性与流式 API |
| 安全 | ✅ | TCP/HTTP 可配 TLS；TCP/HTTP/RDMA 可配 HMAC-SHA256 |
| 可观测性 | ✅ | `Stats` 无锁计数器、`Status` 事件循环快照 |
| 多组 Raft | ✅ | `NodeHost` 共享传输/节点身份，每组独立 WAL/FSM/选举/快照 |
| 并发/并行 | ✅ | 控制面优先级队列、组提交窗口、流水线提案、多组并行 |
| 观测与调优 | ✅ | `Stats`/`Status`、`ProposalBatchDelay`、`PersistBatchDelay`、批量/inflight/队列参数 |

与主流实现的定位对比：

| 项目 | 核心定位 | 联合共识 | ReadIndex | 内置 WAL | 内置传输 | RDMA |
|---|---|---|---|---|---|---|
| **ydx/raft** | 完整单组实现 + 运维设施 | ✅ | ✅（含跟随者转发） | ✅ | TCP / HTTP / 可选 RDMA | ✅（可选构建） |
| etcd raft v3.7 | 共识核心库 | ✅ | ✅ | ❌ | ❌ | ❌ |
| hashicorp/raft v1.8 | FSM 单组框架 | ❌ | ❌（VerifyLeader/Barrier 确认领导权） | Bolt/Inmem 内置；MDB/raft-wal 外挂 | TCP | ❌ |
| Dragonboat v4 | 多组框架 | ❌ | ✅ | ✅ | 内置 + 自定义 | ❌ |

> etcd raft 与 hashicorp/raft 的详细特性来源见各自官方仓库；本表只列与本模块选型
> 直接相关的差异。

## 快速开始

### 单节点

```go
ctx := context.Background()
store := raft.NewMemStorage()
node, err := raft.New(raft.Config{
    ID:      1,
    Storage: store,
    FSM:     fsm,
})
if err != nil {
    return err
}
defer node.Close()
// New returns before the single voter's first election finishes; wait for a
// leader before proposing. | New 返回时单投票成员的首次选举可能尚未完成；
// 提案前先等待领导者。
if err := node.WaitReady(ctx); err != nil {
    return err
}

res, err := node.Propose(ctx, []byte("set key=value"))
```

### 三节点 TCP 集群

```go
tr, err := raft.NewTCPTransport(raft.TCPTransportOptions{
    ListenAddr: "192.168.2.2:22102",
    TLSConfig:  tlsConfig,        // 可选：TLS/mTLS
    SharedSecret: sharedSecret,   // 必填：帧级 HMAC-SHA256（至少 16 字节；纯 TLS 场景可显式 AllowInsecure）
})
if err != nil {
    return err
}
peers := []raft.Peer{
    {ID: 1, Addr: "192.168.2.2:22102"},
    {ID: 2, Addr: "192.168.2.3:22102"},
    {ID: 3, Addr: "192.168.2.4:22102"},
}
node, err := raft.New(raft.Config{
    ID:        1,
    Peers:     peers,
    Storage:   store,             // 推荐 FileStorage
    FSM:       fsm,
    Transport: tr,
})
```

每个节点使用相同的 `Peers`；`Config.Peers` 只在全新集群首次启动时用于初始化，
已有日志/快照时不影响成员配置。除成员初始化外，`Peers` 还会在启动时填充传输层
地址簿：TCP、HTTP 与 RDMA 都按地址投递，加入已有集群的新节点必须以现有成员及其
地址作为 `Peers` 启动，否则它在收到首份配置前无法回复领导者，日志/快照追赶不会
开始。内存传输按节点 ID 寻址，不需要地址簿。

```go
// 新节点：Join 跳过引导，Peers 仅用于传输层地址簿
tr4, _ := raft.NewTCPTransport(raft.TCPTransportOptions{
    ListenAddr: "192.168.2.5:22102", SharedSecret: sharedSecret,
})
node4, err := raft.New(raft.Config{
    ID: 4, Join: true, Peers: peers, Storage: store, FSM: fsm, Transport: tr4,
})
// 既有集群的领导者把它加入；addr 必须是新节点的监听地址
err = leader.AddLearner(ctx, 4, "192.168.2.5:22102")
```

### HTTP 传输（YD 路由优先 / 原生 net/http 兼容）

```go
tr, _ := raft.NewHTTPTransport(raft.HTTPTransportOptions{
    ID:           1,
    Path:         "/raft/message",
    SharedSecret: sharedSecret,
})

// YD 路由（一等公民）：共享路由器的中间件、认证与观测链。
// Handler().ServeHTTP 与 router.HandlerFuncRaw 的底层函数类型相同，无需适配包。
r := router.New()
r.HandleRaw(http.MethodPost, "/raft/message", tr.Handler().ServeHTTP)

// 原生 net/http 兼容入口
http.Handle("/raft/message", tr.Handler())
```

核心 `raft` 不依赖 `ydx/router`；不使用 YD 路由的应用只依赖 `raft` 并直接挂载
`tr.Handler()`。原 `raft/ydrouter` 用户改为上述一行 `HandleRaw` 即可，无需适配包。
HTTP 对端地址使用基础 URL，例如 `http://192.168.2.2:23102`。TLS 由外层 HTTP
服务器/客户端提供；`SharedSecret` 负责消息认证。

### RDMA（可选）

真实 RDMA 在 Linux/amd64 或 Linux/arm64 + `rdma` 构建标签下编译，使用
[`ydx/rdma`](../rdma)：经 purego 在运行时加载 `libibverbs`，**不需要 cgo**；系统
需安装 `libibverbs.so.1`。默认纯 Go 构建请求 RDMA 会返回 `raft.ErrUnsupported`。
大于一个注册槽位的流帧会自动分块，快照和大批次无需注册超大槽位。

```bash
CGO_ENABLED=0 go build -tags rdma ./...
```

```go
cfg.RDMA = true
cfg.RDMAOptions = raft.RDMATransportOptions{
    ListenAddr:   "192.168.2.2:22102",
    Device:       "mlx5_0", // 可选，空则自动选择
    BufferSize:   64 << 10, // 分块/注册槽位，默认 64 KiB
    SharedSecret: sharedSecret,
}
```

`Config.Transport` 显式设置时优先于 `Config.RDMA`。同一集群的所有对端必须使用
相同的 `BufferSize`，并保证 `QueueDepth` 能容纳一个发送批次（32 个分块）；RDMA
消息不能超过接收方注册的槽位。RDMA 链路本身不加密；需要保密性时使用
IPsec/MACsec，或改用启用 TLS 的 TCP/HTTP 传输。

### 传输安全与帧上限（生产必读）

- 传输层**默认不认证入站消息**。`NewTCPTransport` / `NewHTTPTransport` /
  `NewRDMATransport` 在 `SharedSecret` 为空时直接返回 `ErrInvalidConfig`，除非显式设置
  `AllowInsecure: true`。多节点部署必须配置 `SharedSecret`（至少 16 字节，
  HMAC-SHA256）或 TLS；两者同时使用最稳妥：TLS 负责加密与服务器身份，HMAC 负责
  帧完整性。RDMA 没有内置加密，生产环境应配合 IPsec/MACsec 与 HMAC。`AllowInsecure`
  只适用于可信网络或已由 TLS/mTLS/IPsec 在传输之外完成双向认证的场景。
- 同一集群的所有成员必须使用相同的 `SharedSecret`。密钥只从环境变量或密钥管理
  系统读取，不得写入源码、配置样例或日志。
- `FrameMaxAge`（TCP/HTTP/RDMA）启用 HMAC 覆盖的时间戳与发送方单调计数器：
  接收方拒绝过期、未来时间与重放帧。配置了 `SharedSecret`/`GroupSecrets` 时默认
  使用五分钟窗口（零值即默认开启），负值显式关闭；自定义窗口要求所有对端先升级。
  不可信网络仍应优先使用 TLS/mTLS。
- **每节点身份绑定（`PeerIdentity`，线格式 v3，TCP/HTTP 支持）**：仅持有集群
  `SharedSecret` 的成员可以声明任意 `From`，从而伪造选票、追加确认或读应答。配置
  `PeerIdentity` 后，每对节点用静态 X25519 公钥推导独立 HMAC 子密钥，帧头绑定
  `sender`、`destination` 与密钥 `epoch`，接收方只接受发往本地、且由声称发送方
  私钥对应的子密钥签名的帧。失陷成员无法冒充第三方；撤销成员时删除其公钥即可，
  轮换密钥时提升 `Epoch` 并让对端同步。所有节点必须同时启用 v3；未配置身份的
  传输会以 `ErrUnsupported` 拒绝 v3 帧，不会静默降级。

  ```go
  identity := &raft.PeerIdentity{
      LocalID:    2,
      PrivateKey: node2PrivateKey, // 32 字节 X25519 私钥，来自密钥管理系统
      Peers: map[raft.NodeID][]byte{
          1: node1PublicKey, // 32 字节 X25519 公钥
          3: node3PublicKey,
      },
      Epoch: 1,
  }
  tr, err := raft.NewTCPTransport(raft.TCPTransportOptions{
      ListenAddr:   "192.168.2.3:22102",
      PeerIdentity: identity, // 配置后 SharedSecret 可为空
  })
  ```

  RDMA 传输在分块重组后复用同一流帧 v3，因此同样支持 `PeerIdentity`：
  `RDMATransportOptions.PeerIdentity` 配置后只接受绑定 sender/dest/epoch 的 v3
  帧，旧 v1/v2 帧以 `ErrCorrupt` 拒绝。RDMA 链路本身不加密，生产环境仍应配合
  IPsec/MACsec（见下文 RDMA 段）。
- **在线轮换与撤销**：TCP/HTTP/RDMA 传输提供 `UpdatePeerIdentity(id, pub, epoch)`、
  `RotateLocalIdentity(priv, epoch)` 与 `RevokePeer(id)`。更新原子替换公钥/epoch
  并使该对端成对密钥缓存失效；撤销后该 sender 的入站帧与发往该 peer 的出站帧都以
  `ErrKeyNotFound` 失败关闭。换公钥对期间有短暂不可达窗口，应按“先分发新公钥、
  再切换 epoch/私钥”的顺序滚动。mTLS 可在外层 TCP/HTTP TLS 配置中启用
  `ClientCAs`/`ClientAuth`，与帧级 `PeerIdentity` 叠加。
- TCP 的 `MaxFrameBytes` 与 HTTP 的 `MaxBodyBytes` 必须大于最大快照的编码大小
  （快照数据 + 配置 + 帧头/HMAC，建议留 1 MiB 余量）。默认 64 MiB；超过上限的
  快照无法发送，领导者会记录 `snapshot exceeds transport frame limit` 错误而不是
  静默重试。RDMA 的 `MaxFrameBytes` 同理（分块不改变重组后的上限）。
- 设置 `Config.SnapshotChunkBytes > 0` 后，超过该值或传输帧上限的快照改用
  `MsgSnapChunk`/`MsgSnapChunkResp` 逐块传输。`SnapshotChunkBytes` 为零时默认
  `SnapshotAutoChunkBytes = 4 MiB`：超过 4 MiB 或无法放入单个传输帧的镜像同样
  自动分块，因此大于帧上限的快照不会再永久无法发送。发送端维持最多 8 块 / 32 MiB
  的在途窗口，接收端允许有界乱序并只在块落盘后确认；连续 60 个 tick（至少 5 秒）无
  进展的部分重组会释放主机级安装名额。分块不受传输帧上限约束，但总大小仍受协议上限
  `256 MiB` 约束。接收端按存储实现选择路径：`FileStorage` 把原始负载暂存到磁盘并
  交给 `StreamingRestoreFSM`，加密安装直接写成最终镜像；内存存储才整体重组。分块
  要求所有对端都已升级到支持该消息的版本；升级前请确认混合版本集群不会收到大于
  4 MiB 的镜像，或设置 `Config.DisableSnapshotAutoChunk` 并显式配置
  `SnapshotChunkBytes`/`SnapshotAutoChunkBytes`。
- 流式传输限制并发连接数（默认 256，`MaxConns` 可调，负值表示不限制）并对空闲/
  停滞读设置 60 秒截止时间；这避免半开连接按声明长度长期占用大缓冲区。每个对端
  通常占用一进一出两条连接，默认上限约容纳 128 个对端，更大集群应提高 `MaxConns`。
- 可选扩展：实现 `raft.PeerRemover` 的传输会在被移除成员的最终配置提交后释放其
  地址、队列与协程；实现 `raft.PeerDirectory` 的传输让 `Config.Peers` 只回填缺失
  地址，不会覆盖显式 `UpdatePeer` 或其它组学到的成员地址；`TCPTransport`、`HTTP`、
  `RDMA` 均已实现两者。
- TCP/HTTP/RDMA 传输为每个对端提供**控制/数据双通道**：选举、心跳、追加确认、
  ReadIndex 与快照确认走控制通道，AppendEntries、完整快照与快照分块走数据通道。
  大数据批次因此不会阻塞心跳；各通道内部保序，跨通道可能重排，Raft 能容忍。
  控制通道满时会回退到数据通道，优先保证不丢失活性消息。同一通道内已排队的多个
  批次会合并为一个帧（最多 8 批/256 条），减少系统调用与帧开销；合并帧超限时自动
  回退为逐批发送。
- 分块入站快照在 `FileStorage` 上会暂存到快照目录的私有临时文件（崩溃后由临时
  文件清理回收），并通过 `StreamingRestoreFSM.RestoreFrom` 流式还原，避免整镜像
  驻留堆内存；未实现该扩展的 FSM 仍会加载有界镜像。`Config.MaxSnapshotReceiveBytes`
  限制可接受镜像大小，`NodeHostConfig.MaxSnapshotInstalls`（默认 2，负值不限）
  限制整台主机并发安装数；临时文件在还原后删除，最终快照按正常格式持久化。
- RDMA 的 `ReadTimeout`（默认 60 秒，负值关闭）关闭长时间收不到完整帧的连接，
  防止停滞对端永久占用注册缓冲区与读协程；正常心跳会让健康连接远低于该值。

### 按组 HMAC 子密钥（DerivePerGroupKeys）

`TCPTransportOptions`、`HTTPTransportOptions` 与 `RDMATransportOptions` 新增
`DerivePerGroupKeys bool`，默认关闭，线格式与密钥保持版本 1 不变，可与旧版本互操作。
启用后：

- 每个 Raft 组的 HMAC 密钥为 `HKDF-SHA256(SharedSecret, info = "raft/group/<group>")`；
- 帧头为版本 2，含 8 字节组 ID；组 ID 与负载由 CRC32C 覆盖，整个帧（magic、
  版本、标志、组 ID、CRC 与负载）由 HMAC-SHA256 覆盖；
- 接收方读取帧头声明的组、派生该组子密钥并校验 HMAC；校验通过后组标签才可信，
  帧内每条消息的组必须等于被认证的组；
- 必须同时提供 `SharedSecret`；版本 1/2 混用会以帧损坏错误显式拒绝，不会回退或
  重新解释；
- 这是线格式变更，要求同一集群（含 `NodeHost` 的全部组）一次升级；每帧多 8 字节，
  请相应提高 `MaxFrameBytes`/`MaxBodyBytes`；
- 所有成员共享主密钥，子密钥提供域分离并认证组标签，但不能隔离已掌握主密钥的成员；
  需要强隔离时使用下面的 `GroupSecrets`。

### 显式按组密钥（GroupSecrets）

`TCPTransportOptions`、`HTTPTransportOptions` 与 `RDMATransportOptions` 新增
`GroupSecrets map[GroupID][]byte`，用于真正的组间隔离：

- 列出的组直接用自己的密钥签发并校验版本 2 帧，不再从 `SharedSecret` 派生；只持有
  A 组密钥的成员无法签发或验证 B 组的帧；
- `GroupSecrets` 隐含版本 2 组绑定线格式（即使 `DerivePerGroupKeys` 为 false），
  组 ID 与负载由 CRC32C 覆盖，整个帧（magic、版本、标志、组 ID、CRC 与负载）由
  HMAC 覆盖；
- 可只配置 `GroupSecrets` 而不配置 `SharedSecret`；未列出的组在配置了
  `SharedSecret` 时回退到 `HKDF-SHA256(SharedSecret, "raft/group/<group>")`，
  否则发送与接收都以 `ErrKeyNotFound` 直接失败；
- 每个组密钥必须非空且至少 16 字节；map 与密钥在构造时复制；
- 所有服务同一组的对端必须配置相同的组密钥，并同时升级到版本 2 线格式；版本 1/2
  混用会显式拒绝；
- 与 `DerivePerGroupKeys` 同时使用时，显式组密钥优先，未列出的组仍使用
  `HKDF(SharedSecret)`；
- 未列出的组：发送侧返回 `ErrKeyNotFound`；接收侧在完整帧到达后只丢弃该帧并保留
  连接，其它组不受影响。

### HTTP 传输服务端要求

`HTTPTransport.Handler()` 只处理请求体，不配置外层 `http.Server`。挂载时必须由
调用方设置 `ReadHeaderTimeout`（建议 5s）、`ReadTimeout`（建议 60s，至少覆盖一个
最大帧的传输时间）、`WriteTimeout`（建议 30s）、`IdleTimeout` 与 `MaxHeaderBytes`
（建议 1 MiB）。传输层按**实际到达字节**增量计入 `MaxPreAuthBytes`（默认
`max(2*MaxBodyBytes, 16 MiB)`），不信任声明的 `Content-Length`；每个请求体读取还受
`BodyReadTimeout`（默认 60s）约束。声明大 body 却不发送数据的慢客户端既不能预留
最大帧，也不能永久占住处理器。这些限制不能替代服务器超时。

- 发送方无法得知对端的 `MaxBodyBytes`；单个批次的帧超过接收方上限时仍会被投递并
  以 413 拒绝，交由 Raft 重传；请让所有对端保持一致，或把
  `MaxProposalBytes`/`SnapshotChunkBytes` 降到最小对端上限以下。

### 流式传输认证前与连接身份约束

- 入站帧先读取并校验 4 字节长度前缀；不超过 4 KiB 的控制帧不占用认证前字节预算；
  大帧按 32 KiB 分块、随数据实际到达增量预留全局字节预算，HMAC 校验后或出错时
  立即释放；只发送大帧帧头的连接最多占用一个分块预算；
- `Close` 会关闭已跟踪连接并唤醒所有等待预算/帧体的协程；
- RDMA 每帧使用绝对截止时间看门狗，到期直接关闭连接（即使 ydx/rdma 的逐次接收
  超时被禁用）；`Close` 会停止看门狗并唤醒所有等待者；
- 每条流式连接在首帧后绑定发送方 NodeID，后续帧切换发送方会被丢弃并关闭连接；
- `FrameMaxAge` 重放状态按传输实例隔离并以发送方 ID 为键；不要让两个进程在同一
  传输上以同一 NodeID 发送。不同传输实例各有独立的重放守卫与计数序列。

### 日志项解码分配

日志项计数仍受“剩余线字节 / 4”约束，并改为增量分配（预分配上限 1024）；声明大
计数但帧体畸形/截断的已认证帧不会再迫使最大 `Entry` 切片分配。合法帧线格式不变。
- 应用只在日志项**本地持久化后**执行，跟随者不会把尚未落盘的已提交项交给 FSM。


## 一致性语义

- `Propose` 成功返回时，日志项已被多数派提交并在本地状态机应用。
- `Propose` 在领导权变化后可能返回 `ErrLeadershipLost`：命令可能已提交，也可能
  没有；幂等命令可安全重试。提案入口满时返回 `ErrBusy`，调用方应施加背压后重试。
- 并发 `Campaign`/`Snapshot` 调用最多排队 64 个；超出返回 `ErrTooManyWaiters`，
  调用方应等待在途调用结束而不是立即重试。已超时的调用其通道会保留到下一次竞选
  或快照解决，因此上限同时约束了这段滞留窗口。
- 错误分类：没有已知领导者时返回 `ErrNoLeader`，领导者已知但不是本节点时返回
  `ErrNotLeader`；HARDSTATE、快照、线格式中的更高/未知版本返回 `ErrUnsupported`，
  只有结构确实非法时才返回 `ErrCorrupt`，便于降级与混部场景做版本判定。
- 启用 `DurableHighWater` 后，WAL 恢复低于持久高水位时返回 `ErrLSNRollback`
  （保留底层 `wal.ErrLSNRollback`，两处 `errors.Is` 均可匹配），不会复用已确认
  LSN；目录被外部截断或旧副本回滚时必须在人工核验后处理。
- `ReadIndex` 返回与调用线性一致的已提交索引；读取状态机前必须
  `WaitApplied(index)`（或直接使用 `Barrier`）。
- 领导者租约有效时，`ReadIndex` 走无锁快路径：租约截止时间以原子指针发布，读
  直接返回当前原子提交索引，不经过事件循环。租约只在当前任期已提交、且法定人数
  确认了最新心跳之后发布；降级、任期变化或领导权转移开始时立即清除。
- 租约未命中时，读加入心跳确认轮次。每次心跳携带单调递增的**读位置**，读请求在
  进入事件循环时分配一个位置；只有法定人数确认到该位置（即确认了一条在读调用之后
  发出的心跳）才会放行。读调用之前发出、延迟到达的 ACK 因此永远不能满足更新的读，
  消除了“旧 ACK 放行新读”的陈旧读窗口（与 etcd v3 的读位置模型一致）。
- 租约从心跳发送时刻起算且不超过 `(ElectionTicks-1)*TickInterval`，小于跟随者
  可能发起选举的最短时间，避免分区旧领导者继续服务过期读。跟随者自动把
  `ReadIndex` 转发给领导者，并等待本地应用追上。
- 跟随者并发读默认合批：`readBatchLoop` 把已排队的调用合并为一条
  `MsgReadIndexBatch`，连接的一次领导权确认轮次服务整批；领导者用一条
  `MsgReadIndexBatchResp` 返回同一个索引。单条读不等待合批窗口，顺序延迟不变；
  批内每个调用仍保留自己的 16 字节 epoch/请求上下文，迟到或拒绝的应答按上下文
  逐个丢弃。`MaxReadBatch`（默认 64）限制单批数量，`DisableReadBatch` 用于滚动
  升级到不认识新消息类型的旧领导者；`NodeHost` 的 `GroupConfig` 同样支持这两个
  字段。合批把跟随者读从“每读一次 RTT + 一次响应”降为“每批一次请求、一次
  领导权确认与一条响应”，2026-12-23 三节点内存基准从约 2.0 µs/7 allocs 降到
  约 0.8–1.2 µs/2 allocs。
- 领导权转移期间不延长租约；`abortTransfer`/`resolveTransfer` 会清除任何已发布
  的租约，避免转移目标绕过 pre-vote 后旧领导者仍用转移期租约服务读。
- 单投票成员集群的 `ReadIndex`/`Barrier` 在本地立即完成，不需要也不等待对端。
- 新领导者在本任期日志项提交前分别暂存本地与转发的 `ReadIndex`；上限由
  `MaxPendingReads` 配置，零值按 `MessageQueue/8` 推导（256–4096），提交推进后
  批量放行；避免返回尚未获知集群提交位置的过期索引。
- 领导者按每个跟随者的 `match` 封顶心跳中的提交索引；跟随者不会因心跳提交自己
  尚未与领导者校验的冲突后缀。`InstallSnapshot` 与本地快照并发时，旧镜像不会
  回退内存快照基点或配置基点。
- 心跳响应只是探测提示，**绝不降低 `match`**：跟随者报告比既有 `match` 更短的日志
  时，领导者从报告位置以 `probe` 状态重新探测（`next = 报告索引 + 1`），探测期间的
  `AppendEntries` 确认只推进 `next`，只有触及或超过 `match` 的确认才恢复正常复制并
  重新建立 `match`。持久化 fail-stop 存储不会丢失已确认后缀，因此迟到或存储回滚的
  心跳报告不得改写提交多数所依赖的复制账本；提交多数继续使用此前已确认的 `match`。
  重新探测中的跟随者不会被立即选为领导权转移目标。
- 该边界可观测：`Status().Peers[].ProbeBelowMatch`（JSON `probe_below_match`）为真
  表示某个跟随者正在重新证明更短的日志，`Stats().ProbeBelowStarts` /
  `Stats().ProbeBelowRecoveries`（JSON `probe_below_starts` /
  `probe_below_recoveries`）分别统计进入与恢复次数。**只有 start 没有对应 recovery
  时应告警**：这表示跟随者尚未重新证明此前确认的前缀，通常意味着它重启后丢失了已确认
  数据。若存储违反 fail-stop（已确认数据消失），探测能发现分叉，但任何 Raft 实现都
  无法在事后维持安全性；必须按存储故障处理并人工核验，而不是依赖自动回退。
- 默认关闭“任意本地读”；`ReadIndex`/`Barrier` 是唯一的线性一致读入口。
- 一次 `ReadIndex`/`Barrier`/`BatchReadIndex` 返回的索引可用于读取任意多个 key；
  并发读请求会在领导者当前心跳轮次内合并，调用方应把一批读合并到同一个索引，而不是
  每个 key 各做一次确认。`MaxPendingReads` 是背压上限，不是吞吐旋钮。
- 读多写少的 FSM 推荐写时复制模板：Apply 发布不可变状态并原子替换指针，读者无锁
  加载；`example_cow_test.go` 给出了可直接复用的实现与 `-race` 测试。多 key 一致
  读应先取得 ReadIndex，再在同一个已应用版本上读取。
- 分布式无序访问仍可能打散读：按地域把读路由到 follower/learner，并让写请求保持
  在领导者；跨组读不提供全局快照，需要一致视图时把相关 key 放在同一组。

## 可观测性与 JSON

`Status` 与 `Stats` 实现了 `MarshalJSON`，内部统一使用 `ydx/json`，输出稳定的
snake_case 字段；`state` 输出 `follower`/`pre-candidate`/`candidate`/`leader`/
`shutdown`，空列表输出 `[]` 而不是 `null`：

```go
status := node.Status()
raw, err := ydxjson.Marshal(status)

rawStats, err := ydxjson.Marshal(node.Stats())
```

`Status` 由事件循环组装：入队与回复各最多等待 1 秒，因此最坏约 2 秒；不要在 Raft 事件循环回调中调用。

## 选主算法与故障转移

选举采用细粒度墙钟 timer + 随机化超时 + pre-vote + 每任期一票；候选人自投票
持久化与投票扇出重叠，新领导者 no-op 复制与本地持久化重叠，两者都由持久化门控
保证不会提前计票或提交。可选 `ElectionStagger` 按 voter ID 排名错峰竞选；大集群
使用 `PreVoteSubsetThreshold` 限制首轮 pre-vote 扇出，未达多数时自动扩展。
详细的安全边界、延迟公式、高节点数下的分裂投票分析、可并行/不可并行的部分以及
参数建议见 [`ELECTION.md`](ELECTION.md)。内存传输、1ms tick 下的故障转移基准见
`benchmarks/raft/election_bench_test.go`。

## 成员变更

```go
node.AddLearner(ctx, 4, "192.168.2.5:22102")
node.Promote(ctx, 4)
node.AddNode(ctx, 4, "192.168.2.5:22102")
node.UpdateNodeAddress(ctx, 4, "192.168.2.6:22102")
node.RemoveNode(ctx, 4)
node.TransferLeader(ctx, 2)
```

- 投票成员变更走联合共识：旧配置多数 + 新配置多数同时满足才提交。
- **两投票成员组移除对端走简单变更**：联合条目在旧集合中需要两票，对端故障后永远
  无法提交，集群会永久无 leader。当前配置恰有两个投票成员且领导者移除另一个成员
  时，改用 `ConfChangeRemoveNodeSimple`，由新的一节点配置提交。被移除节点自身无法
  组成旧配置的多数，因此安全性不受影响。该日志项类型要求所有存活副本理解它；两节点
  场景下唯一的存活者就是领导者本身，仍建议先升级两端再执行移除。
- **永久失去法定人数的恢复**：若两节点组已无 leader（例如移除前领导者已退位），用
  `Config.ForceNewCluster: true` 重启存活的投票成员。它会把配置改写为仅含本节点并
  发起竞选。只有确认其它成员已永久消失或将被清空时才能使用，否则它们可能持有本节点
  没有的已提交日志项。
- 同一时间只允许一个成员变更；变更过程中新变更返回 `ErrConfChangeInProgress`。
  运行期新增/更新成员时地址必须唯一：比较前会去掉末尾 `/`、小写化主机名并忽略隐式
  `http://` 前缀（`https://` 仍区分）。重复地址返回 `ErrInvalidConfig`，避免两个
  NodeID 拨号同一端点或陈旧地址把消息路由到错误成员。`Config.Peers` 启动校验使用
  同一规则；快照安装的 `ConfState` 仍需由发送方的成员变更路径保证唯一。
- `UpdateNodeAddress` 只修改传输地址，不改变成员集合或法定人数；地址随配置日志项
  复制到所有副本，传输层在下一次发送时重连（不再等待旧连接失败）。该日志项类型
  要求所有副本都已升级，请先完成混合版本集群升级再调用。
- 领导者被移除时，会先完成 LeaveJoint 提交再主动降级；被移除节点会在收到最终
  配置后停止竞选。移除提交后，实现了 `PeerRemover` 的传输会释放该成员的地址簿
  条目与协程。
- 学习者不参与投票，可用于预热/只读副本；提升时自动走联合共识。

## 整状态快照与 fsync

本地全量快照的镜像写入与 fsync 已移出 WAL persist 协程，镜像落盘期间提案/追加仍可
继续进行；随后只排队一条小型 WAL 标记。标记可与紧随其后的连续 WAL 批次合并为
同一条记录，由一次 `fdatasync` 覆盖两者。快照写入一次遍历计算 CRC32C/SHA-256，
读取流式校验。完整路径、fsync 盘点、实测数据与后续方向见
[`SNAPSHOT.md`](SNAPSHOT.md)。

- **流式 FSM**：实现可选的 `StreamingFSM.SnapshotTo(io.Writer)` 后，基于
  `FileStorage` 的节点可把状态直接写入临时镜像文件，不再在堆中生成完整
  `[]byte`。镜像头部的写入、fsync、rename 与 WAL 标记仍在持久化协程完成；apply
  协程只承担 FSM 写文件的这段时间。未实现该接口时继续使用 `FSM.Snapshot()`。
- **文件支持与懒加载**：大镜像以文件路径参与后续发送，分块发送时逐块读取，
  不在内存保留完整负载；小镜像仍保留内存副本，避免单条 `MsgSnap` 在事件循环上
  读文件。
- **分块传输**：`Config.SnapshotChunkBytes`（或 `GroupConfig.SnapshotChunkBytes`）
  显式选择分块负载大小；为零时 `SnapshotAutoChunkBytes` 默认 4 MiB，超过该值或
  传输帧上限的镜像自动分块。每条消息在独立传输批次中发送，避免与其他控制消息合并
  后再次超过帧上限；发送窗口最多 8 块 / 32 MiB，按连续确认扩大，乱序与重复确认
  可恢复，丢失的分块按跟随者报告的连续偏移重传，最后一块丢失时用零长度探测消息
  重新获取安装响应。分块要求所有对端支持 `MsgSnapChunk`。
- **异步预取**：每个对端一个常驻 reader 按 `16 MiB/chunkLimit`（1–4 块）预读，
  事件循环只搬运已就绪块；模拟 2 ms 慢读时事件循环每块成本由 2.53 ms 降到
  1.78 µs。取消、换像、任期/领导权变化、对端移除和 Close 都会停止 reader 并
  释放缓冲；安装快照时纯追加且已被镜像覆盖的排队请求会被剪枝（硬状态与标记保留）。
- `GroupConfig` 同样暴露 `DisableSnapshotAutoChunk`、`MaxInboundBytes` 与
  `ForceNewCluster`，NodeHost 用户无需退回独立的 `Config`。`SnapshotAutoChunkBytes`
  与 `SnapshotChunkBytes` 都不能超过协议快照上限 256 MiB。
- `Config.MaxInboundBytes`（默认 256 MiB，上限 8 GiB）限制排队等待持久化的
  AppendEntries 日志项与快照镜像；预算耗尽时丢弃新的数据消息并由领导者重试，
  防止单个已认证成员按输入速率增长接收方内存。`MaxBatchBytes`/`MaxBatchEntries`
  仍限制单条 AppendEntries，`MaxSnapshotReceiveBytes` 限制单个快照镜像。
- **内存日志分段与按字节上限**：内存日志以约 4096 条/4 MiB 的不可变段加一个活动段
  保存，`compact`/`restore` 整段释放，`truncate` 只复制边界段；200k×48B 的累计
  分配由扁平切片的 25.2 MB 降到约 10.1 MB（−60%）。`Config.MaxLogBytes`
  （默认 256 MiB，`0` 用默认，负值拒绝）限制估算堆占用；`MaxLogEntries` 可选限制
  条数。超限时本地提案返回 `ErrBusy`（单条永远放不下返回 `ErrTooLarge`），入站
  AppendEntries 被拒绝并由领导者重试；预算拒绝会请求既有自动快照，压缩已应用日志
  并整段释放，**不会丢弃已接受的日志项**。`GroupConfig.MaxLogBytes`/
  `MaxLogEntries` 同步暴露。
- **校验策略**：`FileStorageOptions.SnapshotChecksum` 可选择仅 CRC32C，跳过
  超大镜像的 SHA-256 扫描；仅 CRC 镜像写为新文件版本，恢复时仍可同时读取旧版
  CRC+SHA 文件与新版仅 CRC 文件。
- **独立快照盘**：`FileStorageOptions.SnapshotDir` 可把镜像放到与 WAL 不同的卷；
  WAL 目录锁仍位于 `Dir`，快照目录应由单个存储实例独占。

## 持久化与恢复

`FileStorage` 目录布局：

```text
<dir>/
  HARDSTATE
  wal/
    META  META.mirror  RECOVERY  wal.lock
    manifest/
    00000000000000000001.wal
  snapshots/00000000000000001234-00000000000000000009.snap
```

`SnapshotDir` 非空时，快照文件写入该目录，WAL 仍在 `<dir>/wal`。

- **所有权**：`Node.New` 仅在成功返回节点时接管调用方提供的 `Storage` 与
  `Transport`；返回错误时调用方保留所有权并必须自行 `Close`（`Load`/引导可能已
  修改存储）。`NodeHost` 是工厂创建的 `Storage` 与每个 `GroupTransport` 的唯一
  关闭者，在 `StartGroup` 的每条失败路径、`StopGroup` 与 `Close` 中精确关闭一次；
  共享基础传输由 `NodeHost` 持有并关闭。

> **格式变更**：WAL 目录自本次重构起由 `ydx/wal` 管理，与此前的 `YDRWAL01`
> 分段不兼容。升级前必须备份目录；旧 `wal/*.wal` 会被识别为 `ErrUnsupported`
> 并给出迁移提示，而不是误报损坏；回退旧版本也无法读取新格式。当前明文快照使用
> 版本 4，加密快照使用版本 5，加密 `HARDSTATE` 使用版本 3；恢复仍兼容旧版本
> 1/2/3 与硬状态版本 1/2。未来/未知版本同样返回 `ErrUnsupported`，只有结构非法
> 才是 `ErrCorrupt`。回退旧版本前必须保留目录备份并由维护者评估。

- `HARDSTATE` 独立保存 term/vote 与候选 commit，恢复时与 WAL 硬状态合并取最高
  任期与对应选票；独立文件的 `commit` 只作为提示，不会被合并抬高。它使跟随者在
  安装大型快照镜像期间仍能持久化并应答选票，避免旧 leader 被杀死后整个快照
  fsync 期间无 leader。文件带 CRC，采用临时文件 + fsync + rename + 目录 fsync
  原子更新。
- 独立 `HARDSTATE` 的 commit 写入会被封顶到 `persistedIndex`（截断时已下调），
  因此崩溃后绝不会把仍在途或已分叉的旧后缀当成已提交日志应用；真实 commit 由
  领导者心跳重新教会，WAL 批次与快照标记仍原子携带自己的 commit。
- `FileStorageOptions.DurableHighWater` 启用 WAL 的独立双槽 `TAIL` 高水位见证，
  `MetadataMAC` 为 META、锚点、TAIL、`BACKUP.snap`、`.idx` 侧车与 `.bak` 标记
  增加 HMAC-SHA256 认证；两者默认关闭。`MetadataMAC` 需要加密目标，启用后旧二进制
  无法读取该目录。`RollbackGuard` 透传 WAL 的外部单调见证，在本地恢复之后、发布
  可用状态之前拒绝整目录（含 TAIL）旧副本回退；回调必须并发安全，`FileStorageFactory`
  的多个组会共享同一个闭包。
- 已认证目录中的 MANIFEST 仅作为分段摘要提示：未认证 MANIFEST 不再推进
  `firstLSN`/`commitSeq`、不能驱动分段删除或退休，也不能用来清除已认证锚点上的
  DurableHighWater 粘性位；损坏的单槽标签会回退到另一已认证槽。完整 MANIFEST/
  段头 MAC 仍需后续格式 v2，当前通过“未认证元数据不参与破坏性决策”失败关闭。
  `FileStorageOptions` 的其余字段见 `docs.go` 与 WAL README。
- `FileStorageFactory` 会为每个组把 `Dir`、`WALDir` 与 `SnapshotDir` 都重定位到
  `group-<id>` 子目录；多个组共享同一基线目录不会互相覆盖或恢复对方的快照。
- `HARDSTATE` 自 `raft/v0.1.8` 起是恢复的权威硬状态之一。升级后不要回退到不读取
  该文件的旧版本：旧版本可能只看到 WAL 中更旧的 term/vote，从而破坏选票安全。
  需要回退时必须保留目录备份并由维护者评估，不能直接在原目录上启动旧版本。

- WAL 由 `github.com/shibingli/ydx/wal` 提供：每个 `PersistBatch` 编码为一条
  原子记录，`Append` 在记录与其提交标记同步完成后才返回；分段轮转、稀疏索引、
  META/MANIFEST/RECOVERY 与尾部撕裂截断均由该模块维护。恢复按 LSN 重放记录，
  大日志项使用其平台向量写路径。raft 仍自行维护快照文件与 `HARDSTATE`。
- 快照文件包含索引、任期、配置、数据长度、CRC32C；默认还包含 SHA-256。新的明文
  版本 4 头部增加校验标志、SHA-256 字段与覆盖索引/任期/配置/标志/校验和的头部摘要；
  恢复同时支持旧版本 1、2、3。启用快照加密时使用版本 5：在版本 3 布局上增加 KCV
  与头部摘要，数据块的附加认证数据绑定头部摘要
  （索引、任期、密钥 ID、套件、标志、salt、分块大小与配置）、块序号、长度与结束
  标记，结束标记还绑定明文总长度，防止截断或调换。
- 快照先落盘，再写 WAL 标记；恢复只信任带标记的快照，避免“快照已写但未提交”
  的悬空状态。本地快照标记可与后续连续 WAL 批次共用一条记录和一次 fsync。
- `InstallSnapshot` 标记会清除旧日志项；本地压缩快照保留快照之后的日志尾。
- 本地压缩默认在内存中额外保留 `SnapshotCatchUpEntries` 条已覆盖日志（默认 256），
  略落后的跟随者可直接用 AppendEntries 追上；该窗口不跨重启保留。
- 存储目录带进程级排他锁，重复打开返回 `ErrStorageLocked`（Unix 使用 `flock`，
  Solaris 使用 `fcntl` 写锁）；崩溃遗留的临时快照文件
  会在下次打开时清理。
- 快照超过传输帧上限时默认会自动分块（`SnapshotAutoChunkBytes` 默认 4 MiB）；
  设置 `Config.DisableSnapshotAutoChunk` 关闭该默认路径后，才会出现
  `Status.Peers[].SnapshotError` 的 `ErrTooLarge`。仍无法发送时应提高
  `MaxBodyBytes`/`MaxFrameBytes` 或减小快照。
- `FileStorageOptions.NoSync` 只用于临时测试/基准；生产必须保持 fsync。

## 数据加密

`FileStorageOptions.Encryption` 为 WAL 记录、快照文件与 `HARDSTATE` 提供静态
加密，并提供可复用的一次性与流式加解密 API。

| 套件 | 类型 | 覆盖目标 |
|---|---|---|
| AES-256-GCM | 国际 | WAL / 快照 / HARDSTATE / 一次性与流式 API |
| SM4-GCM | 国标（GB/T 32907-2016） | WAL / 快照 / HARDSTATE / 一次性与流式 API |
| ChaCha20-Poly1305 | 国际 | 快照 / HARDSTATE / 一次性与流式 API（WAL 不支持） |

```go
opts := raft.FileStorageOptions{
    Dir: "/data/raft",
    Encryption: raft.EncryptionOptions{
        Keys: []raft.EncryptionKey{
            {ID: 1, Suite: raft.EncryptionAES256GCM, Bytes: aesKey32},
            {ID: 2, Suite: raft.EncryptionSM4GCM, Bytes: sm4Key16},
        },
        ActiveKeyID: 2,
        Targets:     raft.EncryptAll, // 零值同样表示全部目标
        ChunkSize:   64 << 10,        // 流式/快照分块，零值即 64 KiB
    },
}
store, err := raft.NewFileStorage(opts)
```

同一组密钥也可用于应用数据的一次性与流式加解密：

```go
enc, err := raft.NewEncryptor(raft.EncryptionOptions{
    Keys: keys, ActiveKeyID: 2, ChunkSize: 32 << 10,
})
sealed, err := enc.Encrypt(nil, plaintext, aad) // 一次性
opened, err := enc.Decrypt(nil, sealed, aad)

w, err := enc.NewEncryptWriter(file, aad) // 流式
_, err = w.Write(chunk)
err = w.Close() // 写入认证结束标记

r, err := enc.NewDecryptReader(file, aad)
_, err = io.Copy(dst, r)
```

- 一次性 API：`Encryptor.Encrypt` / `Encryptor.Decrypt`。密文自带魔数、版本、
  密钥 ID、套件与随机 nonce，解密按密钥 ID 选择密钥，支持多代密钥共存。
- 流式 API：`Encryptor.NewEncryptWriter` / `Encryptor.NewDecryptReader`，逐块
  独立封装；必须调用 `Close` 写入认证结束标记，读取端会拒绝篡改、乱序、截断与
  尾部多余数据。
- 轮换：保留旧密钥并调用 `FileStorage.SetActiveEncryptionKey(id)` 切换新写入的
  密钥；应用数据可用 `Encryptor.WithActiveKey(id)` 在不重建密钥环的情况下切换。
  WAL、快照与 `HARDSTATE` 各自携带密钥 ID，旧文件仍可读取。
- 目标可独立选择：`EncryptWAL`、`EncryptSnapshots`、`EncryptHardState` 或其组合；
  `Keys` 非空且 `Targets` 为零时加密全部目标。启用 WAL 加密时，密钥环中的每个
  密钥都必须是 AES-256-GCM 或 SM4-GCM。读取已加密的 WAL 必须继续启用
  `EncryptWAL`；快照与 `HARDSTATE` 只要求密钥环保留对应密钥。
- 密钥环在构建时深拷贝。密钥非法或缺失分别返回 `ErrInvalidKey`、`ErrKeyNotFound`；
  AEAD 认证失败（密钥错误或数据被篡改）在存储读取中映射为 `ErrCorrupt`，一次性与
  流式 API 直接返回 `ErrAuth`；随机源失败返回 `ErrRandom`。
- 加密只作用于新写入。对应目标未启用时既有明文快照与 `HARDSTATE` 仍可读取；
  启用快照/HARDSTATE 加密后，读取旧明文文件需显式设置 `AllowPlaintextFiles`。
  带密钥打开既有非空明文 WAL 需要 `AllowPlaintextWAL`，且 WAL 保持已持久化的
  明文策略，要在既有数据上启用加密应使用新的 WAL 目录。迁移既有明文目录时可同时
  设置 `AllowPlaintextWAL` 与 `AllowPlaintextFiles`，完成一次新快照与 HARDSTATE
  写入后移除 `AllowPlaintextFiles`。
- WAL 使用 `ydx/wal` 的记录级 AEAD；快照与 `HARDSTATE` 在读取时先验证再交给
  FSM，篡改不会被静默忽略。加密覆盖 WAL 记录负载、快照负载与 `HARDSTATE` 内容；
  WAL 记录头与快照头部的索引、任期、配置及校验和保持明文（快照配置参与 AEAD）。
- 本节的加密针对静态数据；节点间传输的保密性仍由 TLS（TCP/HTTP）或
  IPsec/MACsec（RDMA）提供。

## 性能

### 写密集集群的批量窗口

并发提案通过提案队列自然合批，`ProposalBatchDelay` 仅为 API 兼容保留且不再在
事件循环上睡眠——实测 50µs 就会同时延迟 tick/读/心跳并把 3 节点持久写从
269k/s 压到 17.7k/s。`PersistBatchDelay` 默认保持 0（延迟最优）；只有 fsync
延迟确实占主导且调用方接受额外确认延迟时才设置，自适应窗口已被限制为基础值的
两倍（至多 5ms），不再随队列深度正反馈放大。

2026-12-22 的 3 节点 NVMe 审计还修复了两个热点：心跳响应提前释放 inflight
导致迟到的 AppendEntries 确认被丢弃（3 节点 c64 持久写 100–152k/s →
522–595k/s，p99 8.5–9.5ms → 220–257µs），以及 apply 每批扫描 64 个 future
分片（深流水线最高 93×）。默认流水线随之为 `MaxInflightMsgs=512`、
`MaxInflightBytes=16 MiB`、`MaxBatchEntries=128`；大日志项仍受字节上限约束。
两节点的简单移除与 `ForceNewCluster` 恢复见“成员变更”一节。

以下为 2026-11-05 的单机 32 核 Linux 实测（AMD AI Max 395，30 GiB，Go 1.27.3，
`GOMAXPROCS=32`），64 B 提案、100 ms 选举节奏、等待 apply；跨主机结果使用 3 台
同型号主机与 TCP。完整方法与原始数据见
[`benchmarks/raft`](../benchmarks/raft/README.md)。

### 单组 in-process（ns/op，越小越好，括号为 allocs/op）

| 场景 | ydx/raft | Dragonboat v4 | etcd raft v3.7 | hashicorp/raft v1.8 |
|---|---:|---:|---:|---:|
| 单节点顺序 | **1,779** (7) | 11,981 (7) | 4,511 (39) | 3,812 (22) |
| 单节点并行 | **1,041** (5) | 1,418 (2) | 3,407 (26) | 1,894 (15) |
| 三节点顺序 | **10,180** (48) | 57,994 (106) | 14,188 (136) | 16,945 (109) |
| 三节点并行 | **2,342** (12) | 3,278 (16) | 11,617 (129) | 3,051 (33) |

- 单节点顺序比 etcd 快 2.5×、比 hashicorp 快 2.1×、比 Dragonboat 快 6.7×。
- 三节点并行比 Dragonboat 快 1.4×、比 hashicorp 快 1.3×、比 etcd 快 5.0×；
  每提案分配数最低。
- Dragonboat 的对比使用其默认 Pebble LogDB（tmpfs 上），比纯内存存储更重；
  ydx 的 FileStorage 三节点并行在 tmpfs 上约 2.6–2.7 µs，与内存存储差距很小。

2026-11-07 调度与内存优化后在 Windows 11（16 逻辑核）同机复测（中位数，
`-benchtime=1s -count=3`）：

| 场景 | ydx/raft | etcd raft v3.7 | hashicorp/raft v1.8 |
|---|---:|---:|---:|
| 单节点顺序 | **7,435 ns** (7) | 16,315 ns (39) | 9,031 ns (22) |
| 单节点并行 | **1,618 ns** (5) | 5,440 ns (26) | 2,267 ns (15) |
| 三节点顺序 | **22,237 ns** (25) | 38,777 ns (137) | 24,911 ns (110) |
| 三节点并行 | **4,100 ns** (11) | 26,270 ns (129) | 4,667 ns (42) |

三节点并行由优化前约 10.4 µs（落后 hashicorp ~5.0 µs）降到 4.1 µs。关键改动：
事件循环快速排空（仅空闲时进入多路 `select`）、`Future.Wait` 对不可取消上下文
使用普通通道接收、消息结构体空闲链表池与指针处理器、日志切片 2× 扩容。
Dragonboat 的三节点并行在该 Windows 主机上阻塞于其自身 `SyncPropose`，未纳入
本轮同机表。

### 并发与并行

- 32 个客户端各保持 16 个在途提案（流水线）时，三节点单组达到 **2.16M ops/s**。
- 单组三节点随客户端并发近线性扩展：32 客户端约 **459k ops/s**、128 客户端
  **799k ops/s**、256 客户端 **833k ops/s**；`MaxBatchEntries=512` 时 256 客户端
  达 **887k ops/s**。
- 3 节点 NodeHost 多组，每组客户端并发保持 32 时，聚合吞吐从 1 组的 **411k ops/s**
  提升到 8 组的 **1.027M ops/s**（2.5×）。多组用于故障隔离与水平扩展；单组状态机
  apply 仍按序串行。
- 提案入口使用 64 分片锁队列 + 位图就绪索引；同步 Propose 复用 Future/proposal；
  控制平面（选举/心跳/领导权转移/快照）走独立高优先级队列；复制积压不会饿死
  心跳或快照。

### WAL 与持久化（Windows）

WAL 由 `ydx/wal` 提供。`benchmarks/raft` 交替运行新旧实现，1s 采样、n=4 中位数
（Windows/i9-10980HK）：

| 模式 | 批量 | 旧实现 ns/op | 新实现 ns/op | 变化 |
|---|---:|---:|---:|---:|
| fsync | 1 | 1,671,000 | 1,673,000 | ~0% |
| fsync | 128 | 1,728,000 | 1,932,000 | +12%（不显著） |
| NoSync | 1 | 4,093 | **800** | **-80%** |
| NoSync | 128 | 13,310 | **6,400** | **-52%** |

- 每次追加由 `ydx/wal` 写入记录及其提交标记；默认策略在返回前完成同步，新分段
  与元数据由该模块维护。`FileStorage` 通过 `AppendDirect` 省去写队列往返，
  NoSync 关闭轮转整段刷新，活动段检查点对 raft 关闭（恢复总是全量重放）。
- NoSync 的小批量此前受每次追加一次写系统调用限制（4.1 µs 中 86% 是
  `WriteFile`）。第二轮优化启用自适应写缓冲（`wal.WithWriteBuffer(-1)`）：未同步
  追加先复制进用户态缓冲，只在 Sync、轮转、截断、备份捕获、打开读取器或 Close 时
  写出；读取器存在期间暂停缓冲。缓冲目标由 `wal.SizePolicy` 按批次大小直方图与
  “复制成本对比写系统调用成本”自动确定（默认 256 KiB–4 MiB，大于 1 MiB 的批次
  直接写出），也可用 `wal.WithSizePolicy` 手动固定。batch1 4.09→0.8 µs，
  batch128 13.3→6.4 µs（Windows 16 逻辑核，`-count=3` 中位数）。SyncAlways 绕过
  缓冲区，fsync 路径不受影响。
- 大日志项 NoSync（256 KiB/1 MiB）：164.1/680.0 µs → **144.7/653.2 µs**；
  fsync 256 KiB：1.957 ms → **1.774 ms**（1 MiB fsync 受设备波动主导）。
- 三节点 FileStorage + 本机磁盘：fsync 顺序约 2.30 ms/op、并发约 1.70 ms/op；
  NoSync 顺序约 33 µs/op（30k ops/s）、并发约 3.9 µs/op（256k ops/s），
  较优化前的 57 µs/5.1 µs 分别提升 1.7×/1.3×。完整数据见 `SNAPSHOT.md` §4。

### 跨主机 3 节点 TCP

`TickInterval=100ms`、心跳 2、选举 10、`MaxBatchEntries=128`、
`MaxInflightMsgs=128`、32 B 负载、50,000 提案 / 128 并发：

| 持久化 | 中位吞吐 | p50 | p99 |
|---|---:|---:|---:|
| FileStorage NoSync | 516k ops/s（3 轮 446k–603k） | 190 µs | 0.95 ms |
| FileStorage fsync | 57.1k ops/s（2 轮 50.5k–57.1k） | 2.01 ms | 3.62 ms |

RDMA 传输仍作为可选构建保留（`-tags rdma`），本轮主线优化不以 RDMA 为目标；
其历史对比数据见 benchmarks 目录的提交记录。

## 测试

```bash
GOWORK=off go build ./...
GOWORK=off go vet ./...
GOWORK=off CGO_ENABLED=1 CC=clang go test ./... -race
```

测试覆盖：选举/预投票（含隔离节点不提升任期）、分区与 Check-Quorum、日志冲突
回退、心跳提交索引按跟随者 match 封顶、分叉后缀不被心跳误提交、重启后较短日志
重新探测（心跳不改写 match，只启动探测，AppendEntries 确认才重新建立）、配置边界
与重复对端地址校验、批量/流水线并发提案、64 分片提案入口与对象复用、快照创建/安装/压缩/
高负载快照传输、快照失败不阻塞后续请求、带快照与 FileStorage 重启、WAL 撕裂写/
损坏恢复/重复追加重试恢复/多分段轮转与标记分段回收、持久化组提交窗口、持久化后
才 apply、联合共识增删/提升/移除、领导者转移、领导者与跟随者 ReadIndex、单投票
成员 ReadIndex/Barrier、降级时读请求释放、租约上限、HTTP/TCP 传输帧上限与连接
限制、编解码 fuzz、RDMA 不可用时的显式错误。仓库级守卫见 `repotest`。

## 多组 Raft（NodeHost）

`NodeHost` 在一个成员上运行多个 Raft 组：所有组共享节点身份与基础传输，消息按
`GroupID` 多路复用；每个组拥有独立的 WAL/快照目录、FSM、日志、选举状态、复制进度
与 apply 协程。

```go
host, err := raft.NewNodeHost(raft.NodeHostConfig{
    ID:        1,
    Transport: tcpTransport, // 共享基础传输
    Storage:   raft.FileStorageFactory("/data/raft", raft.FileStorageOptions{}),
    FSM: func(group raft.GroupID) (raft.FSM, error) {
        return openStateMachine(group) // 每个组独立状态机
    },
})
if err != nil {
    return err
}
defer host.Close()

peers := []raft.Peer{
    {ID: 1, Addr: "192.168.2.2:22102"},
    {ID: 2, Addr: "192.168.2.3:22102"},
    {ID: 3, Addr: "192.168.2.4:22102"},
}
if _, err := host.StartGroup(raft.GroupConfig{ID: 10, Peers: peers}); err != nil {
    return err
}
res, err := host.Propose(ctx, 10, []byte("set key=value"))
```

- 组 ID 必须非零且稳定；`ListGroups("/data/raft")` 可扫描已持久化组，配合
  `StartGroup` 完成重启恢复。
- `HTTPTransport`/`TCPTransport`/`RDMA` 的消息体携带 `GroupID`；同一节点只需一个
  监听端口即可承载任意多个组。
- 每个组独立选举、独立快照、独立成员变更；一个组不可用不会阻塞其它组。
- 每组的 `Node` 各有独立事件循环/apply 协程；大量组可共享基础传输与磁盘目录，
  但 CPU 调度由 Go runtime 负责。
- 设置 `GroupConfig.ElectionStagger > 0` 后，组 ID 会轮换首选竞选顺序：同一批
  组不再全部由低 ID 主机优先当选，写与心跳负载更均匀；偏好只影响竞选延迟，首选
  节点故障时其它副本仍会按 stagger 依次竞选。该行为对 `GroupID != 0` 生效，独立
  `Node` 保持原有排序。
- `NodeHostConfig.MaxSnapshotInstalls`（默认 2，负值不限）限制整台主机并发的
  分块快照重组；`Config.SnapshotJitter`（0-50）让各组自动快照阈值上下浮动，
  避免同时快照争抢磁盘与 CPU。
- `FileStorageOptions.WALDir`/`SnapshotDir` 可把 WAL 与快照放到不同卷，配合
  `NodeHost` 的每组独立目录降低 fsync 与快照 I/O 相互干扰；目录仍需 0700 权限，
  `Dir` 下的锁保证单写者。

## 升级迁移报告（多副本）

`FileStorage.MigrationReport()` 与 `NodeHost.MigrationReports()` 暴露每组 WAL 在
`Load`/`StartGroup` 时观测到的迁移报告（From/To 格式与备份数据版本、`Migrated`/
`Pending`、本地摘要与水位）。升级前在**每个副本**上收集报告，用
`wal.CompareMigrationReportGroups` 比较：所有副本目标版本一致、无 `Pending`、组完整
才切换。报告不比较 WAL 内容摘要（各副本 walID/LSN/分段布局天然不同），数据一致性仍由
Raft 日志/状态机校验。

## 限制与边界

- 每组使用独立 `Node`（独立事件循环与 apply 协程）；极多小热组场景可将多个组
  绑定到同一 `NodeHost` 以共享传输与端口，但调度仍按组隔离。
- FSM 的 `Apply`/`Snapshot`/`Restore` 串行执行；慢 FSM 会增加 apply 延迟与内存
  占用，但不会阻塞心跳。
- 错误与日志文案不泄露口令、DSN、密钥或完整请求体。
- 快照编码为一个帧；RDMA 传输会按 `BufferSize` 自动分块重组，TCP/HTTP 受单帧
  上限约束（默认 64 MiB，可配置 `MaxFrameBytes`/`MaxBodyBytes`）。超过 4 MiB 或
  传输帧上限的镜像默认自动改用 `MsgSnapChunk`（`SnapshotAutoChunkBytes` 默认
  4 MiB），因此超大状态机在 TCP/HTTP 上无需手工分块。
- 入站分块快照在支持 `SnapshotStager` 的存储上落盘暂存，但整包 `MsgSnap` 仍会
  在传输层解码时占用内存。`SnapshotAutoChunkBytes` 控制自动分块阈值（默认
  4 MiB，要求所有对端支持 `MsgSnapChunk`）；`MaxSnapshotReceiveBytes`
  与 `NodeHostConfig.MaxSnapshotInstalls` 提供预算与并发上限。未实现
  `StreamingRestoreFSM` 的 FSM 在还原时仍会加载完整镜像，超大状态机应实现该扩展。
- 帧级 HMAC 认证完整性。`FrameMaxAge > 0` 时帧携带时间戳与发送方单调计数器，
  接收方拒绝过期/未来/重放帧；该模式要求 `SharedSecret` 且所有对端已升级，默认
  关闭。不可信网络仍应优先使用 TLS/mTLS；RDMA 无内置加密，需要 IPsec/MACsec。
- `SharedSecret` 是主机级共享密钥：同一 `NodeHost` 的所有组共用它，持有密钥的成员
  可以在帧中声明其它组的 `Group`/`From`。请只让可信成员持有该密钥，成员被移除后
  轮换密钥；需要组级隔离时应为不同组使用独立的传输实例与密钥。
- TCP/HTTP/RDMA 的控制/数据双通道允许控制消息越过大数据批次；同一通道内保序。
  依赖传输层全局严格有序的自定义逻辑需要显式处理这种跨通道重排。
- 多组之间没有全局快照或跨组事务：跨组读可能看到不同日志索引，跨组原子写需要
  应用层 2PC 或把相关 key 放在同一组。
- `Config` 对时钟与队列参数做上界校验，避免派生时长溢出与无界分配：
  `TickInterval ≤ 1h`、`ElectionTicks ≤ 65536`、`HeartbeatTicks ≤ 32768`、
  `ElectionStagger ≤ 1h` 且 `2*ElectionTicks*TickInterval + ElectionStagger` 必须
  能放入 `time.Duration`；`MaxPendingReads`、`ProposalQueue`、`MessageQueue`、
  `OutboundQueue`、`MaxInflightMsgs` 上限 1,048,576，`MaxInflightBytes` 上限 1 GiB。
  每个成员的传输地址必须唯一；重复地址与列表顺序无关地被拒绝，本地 ID 也不例外。

## 依赖与鸣谢

- `github.com/shibingli/ydx/errs`：哨兵错误与上下文包装。
- `github.com/shibingli/ydx/log`：结构化日志（可选注入）。
- `github.com/shibingli/ydx/wal`：WAL 分段、组提交与记录级加密。
- `github.com/shibingli/ydx/guomi`：SM4-GCM 国密套件。
- `golang.org/x/crypto`（BSD-3-Clause）：ChaCha20-Poly1305。
- `github.com/shibingli/ydx/rdma`（仅 `-tags rdma`）：纯 Go RDMA verbs 传输，
  经 purego 运行时加载 `libibverbs`；默认构建不启用、不需要 cgo。
- 设计参考：Ongaro & Ousterhout, *In Search of an Understandable Consensus
  Algorithm*；etcd raft、hashicorp/raft 的公开接口与测试实践。

## License

Apache-2.0，见仓库根目录 `LICENSE`。
