# 2026-12-23c WAL / Raft 第二轮安全、兼容与性能审计

本报告记录 ydx `wal` 与 `raft` 在本轮的并行深审、已落地修复、Linux 复测数据与
剩余路线图。上一轮报告见 [`audit-2026-12-23-wal-raft.md`](audit-2026-12-23-wal-raft.md)。

## 0. 方法与范围

- 六路并行只读审计：WAL 安全、WAL 性能、WAL 兼容/格式、Raft 并发正确性、
  Raft 传输安全、Raft 性能/资源。结论要求 `file:line` 证据，关键攻击路径在模块副本
  中用测试复现。
- 远端：三台 AMD（32 逻辑核、30 GiB、Ubuntu、Go 1.27.5），经网关中转使用；
  `-race`、Linux 基准与 `go vet` 在远端执行。
- 本轮所有新修复均有回归测试；未修改任何磁盘格式版本（v10 仍是下一阶段工作）。

## 1. WAL 安全

### 1.1 P0：已认证目录中的 CRC-only META 可无密钥删段

攻击：保留已认证 MANIFEST、删除恢复锚点，写入 `firstLSN = nextLSN` 的仅 CRC META。
旧实现把该 META 当作可信状态，恢复据此退休并删除全部封段，随后用伪造水位继续服务；
加密、元数据 MAC、TAIL 均无法阻止。

修复（`recovery.go`）：

- 已认证目录中，未认证 META 被视为不存在（`state = metaState{}`），不再提供
  `firstLSN/nextLSN/commitSeq`；
- 由已认证锚点或已认证 MANIFEST 提供可信状态，目录扫描提供分段成员；
- 未认证 META 与已认证锚点并存仍按降级尝试返回 `ErrAuth`；
- `metaStore.markUntrusted` 允许后续写入越过受攻击者控制的水位做代次递增重写。

回归：`TestUnauthenticatedMetaCannotRetireAuthenticatedSegments`（复现原始删段攻击）、
`TestMetadataMACRejectsWholeSlotDowngrade`。

### 1.2 P0：无密钥打开已认证 MANIFEST

旧实现对带 `manifestFlagMAC` 的记录，在调用方没有元数据密钥时跳过标签校验，仍把
MANIFEST 当作可信见证；删除 META/锚点后可被伪造 MANIFEST 驱动恢复。

修复：`manifest.go` 在任何记录声明 MAC 而 `m.mac == nil` 时返回 `ErrAuth`；与
`WithMetadataMAC`/`WithMetadataKey` 的文档承诺一致。

回归：`TestManifestMACFlagWithoutKeyFailsClosed`。

### 1.3 兼容性修复

- 损坏字节之后存在更新版本的 CRC 有效 MANIFEST 记录时，可写打开失败关闭，不再把
  其当作未确认尾部截断（`TestFutureManifestRecordAfterCorruptTailFailsClosed`）。
- `v6`–`v8` MANIFEST 记录/`BACKUP.snap` 的保留数据版本槽为零时按
  `BackupDataVersion 1` 解释（该字段随 v9 引入），兼容窗口声明成立。
- 备份快照先校验 CRC 再解释版本；撕裂版本字节报告 `ErrCorrupt`。
- 侧车未知 flags/窗口外版本在任何 Open 或迁移路径都返回 `ErrUnsupported`，不再
  静默重建；目录扫描发现的旧侧车记录最低版本，迁移报告不再出现 `FromFormatVersion=0`。
- 旧版本空活动段在可写打开时升级段头，后续追加不再写旧格式版本。

回归集中在 `wal/audit2_regression_test.go`。

## 2. Raft 安全与正确性

### 2.1 每节点身份绑定（`PeerIdentity`，线格式 v3）

共享 `SharedSecret` 的持有者可以声明任意 `From`，伪造选票、追加确认、快照响应或
读应答。本轮新增可选每节点 X25519 身份：

- 每对节点由静态 ECDH 派生 HMAC 子密钥；帧 v3 头携带并认证
  `sender / destination / epoch / group`；
- 发送端按目的方选键，接收端按声称发送方选键并校验 `destination == local`；
- 解码后再校验每条消息的 `From/To` 与帧头一致；
- 失陷成员无法冒充第三方；撤销成员删除其公钥，轮换提升 `Epoch`；
- 未配置身份的传输以 `ErrUnsupported` 拒绝 v3，不静默降级。

测试：`raft/identity_test.go`（真实帧通过、发送方伪造拒绝、错误目的方拒绝、
混合发送方拒绝）。RDMA 尚未接入，需在可信 fabric 上配合 IPsec/MACsec。

### 2.2 已提交日志不可截断

`maybeAppend` 在冲突项位于本地 `commitIndex` 及之前时曾直接截断。现在
`maybeAppendCommitted` 返回 `conflict.committed`，`handleAppend` 丢弃请求并记录
协议违规，日志保持不变。回归：`TestMaybeAppendCommittedConflictIsRejected` 等 3 个。

### 2.3 空探测的持久化门控

`handleAppend` 对空 `AppendEntries` 的早退路径曾在 `lastNew > persistedIndex` 时
立即确认，领导者可把尚未 fsync 的跟随者计入多数派。现在：

- `lastNew <= persistedIndex` 才直接确认；
- `lastNew <= persistPendingIndex` 等待在途持久化的累计确认；
- 否则先持久化尚未调度的日志区间，回调完成后再确认。

### 2.4 入站预算与结构校验

- 只有 `MsgSnap`/`MsgSnapChunk` 可以携带 `Snapshot`；心跳/投票携带镜像被直接丢弃，
  不再以小型控制通道绕过数据消息的接收预算。
- `MaxBatchBytes` 与传输帧上限之间预留帧头、认证、HMAC 与逐项长度前缀开销；
  `MaxBatchBytes + overhead > FrameLimit` 在 `New` 时返回 `ErrInvalidConfig`，
  避免编码失败导致跟随者永久停滞。
- 跟随者转发读按 `MaxPendingReads` 限流并快速失败 `ErrBusy`，合批队列满时不再阻塞
  调用方；不可达领导者 + 不取消的调用不再无界增长 map/通道。
- 成员配置线格式仍限制为 4 MiB；身份模式下伪造快照响应的收益被发送方绑定消除。

### 2.5 探针放大与消息数回归（性能 P0）

v0.1.33 的 `maybeSendAppend` 在已有在途追加覆盖尾部时仍无条件发送空追加探测，响应
再触发探测，形成自持循环。修复后三节点并行从 6.99 µs 降到 **3.01–3.05 µs**，
消息数从 6.5 降到 **0.93 条/提案**；五节点 7.82→3.47–3.79 µs；流水线
1.05–1.27M→**1.58–1.79M ops/s**。详见 `benchmarks/raft/README.md` §1.4。

## 3. 性能数据（Linux 32 核，NVMe）

WAL（`GOMAXPROCS=16`，`TMPDIR=/data`）：

| 场景 | 结果 |
|---|---|
| `Append`（SyncNever，固定 1,000,000 次） | **930 ns/op、0 allocs/op**（8 并发 947–958 ns/op） |
| `Append`（SyncAlways） | 设备 fsync 主导，约 1.1 ms/批 |
| `AppendBatch512`（同步） | 1.06–1.24 ms（107–124 MB/s，0 allocs） |
| `AppendBatch512`（NoSync） | 86–87 µs（1.50–1.52 GB/s，0 allocs） |
| `ReadRandom` | 482 ns（1 alloc） |
| `Scan10000` | 1.32 ms（12 allocs） |
| `Open1000` | 31 µs（191 allocs） |

单条 `Append` 新增无竞争直提交通道：`commitMu.TryLock` 成功时在调用方协程直接
提交，失败时回落到组提交；合批与 fsync 共享语义不变。

读路径另有两项低风险改动：默认读 fd 缓存 32→128（108 段随机读由 140–199 µs
降到 12.6 µs 量级），加密记录读用池化 nonce/AAD 暂存消除每条记录的两次逃逸分配。
`WithWriteBuffer(-1)` 仍是显式选项（Windows 单条 NoSync 4.2→0.85 µs），默认未
开启，以保持 NoSync 的进程崩溃语义与既有测试约定。

Raft（同节数据来自 `raft-core.log`）：租约读 6–9 ns、跟随者合批读 0.76–0.97 µs、
三节点并行 3.0 µs、五节点并行 3.5–3.8 µs、三节点顺序 14.1–14.6 µs；p99 表见
`benchmarks/raft/README.md` §1.4。

### 3.1 三主机 TCP 复测（c02–c04，64 客户端，256 B）

| 负载 | 采样 | 吞吐 | p50 | p99 | 错误 |
|---|---|---:|---:|---:|---:|
| 纯写 | 16.4 s | **343k 写/s** | 139 µs | **399 µs** | 0 |
| 90% 读 | 24.3 s | **1.65M 读/s + 183k 写/s** | 读 0.16 µs / 写 142 µs | 读 **103 µs** / 写 **291 µs** | 0 |

与上一轮 264k 写/s、p99 755 µs 相比，纯写吞吐 +30%、p99 −47%；90% 读的读吞吐
约 2 倍，写 p99 由 1.72 ms 降到 291 µs。该运行使用 TCP + 共享密钥（v3 身份由
单元测试覆盖，未在跨主机启用），内存存储，未复跑 RDMA 与故障注入。

## 4. 本轮补齐与仍待完成

本轮在上述基础上又完成了：

1. **FormatVersion 10 + 段头 `.att` + MANIFEST 链式/封印 MAC**：128B `.att`
   （域 `ydx/wal/segment/v1`）、256B 双槽 `.mac` 头（walID/recordCount/rootTag/
   sealTag）、逐记录链与封印；窗口 `[7,10]`，v7–v9 可写迁移、v9 24B 头只读兼容。
   `metaFlagAttested` 粘性位要求全部封段通过校验。测试覆盖迁移、密钥轮换、
   备份恢复、空段、孤儿 `.att`、截断/重排/跨分片/跨 walID 篡改。
2. **备份段级 HMAC**：`BackupDataVersion 3`，段条目 112B，新增 32B SegmentHMAC
   （walID||seq||size||完整段字节）；v3 缺标签 `ErrAuth`，v1/v2 需显式
   `WithAllowLegacyBackupSegments`；v1/v2→v3 恒等转换。
3. **Raft 分段日志 + MaxLogBytes**：约 4096 条/4 MiB 不可变段 + 活动段；
   200k×48B 追加分配 25.2→10.1 MB（−60%）；`MaxLogBytes` 默认 256 MiB，
   `MaxLogEntries` 可选；超限 `ErrBusy`/入站 Reject 并触发自动快照，不丢已接受
   日志项；R1 二次优化后三节点并行 2.69–2.86 µs、五节点 3.76 µs（Windows 同机，
   与扁平日志持平）。
4. **WAL 并行 AEAD/压缩**：4 KiB×128 压缩 1684→614 µs（−63%），加密 −7–15%；
   256B 保持串行；并行输出与串行逐字节一致，错误隔离/nonce poison/arena 边界
   均有测试。
5. **YDRWAL01 迁移工具**：独立 `wal/legacy` 模块，28 组测试、真实 v0.1.9 夹具、
   staging+rename、SHA-256 对照、跨平台构建通过。
6. **RDMA 每节点身份**：分块重组后复用流帧 v3，`RDMATransportOptions.PeerIdentity`
   支持；伪造 From/错误 dest/旧帧/篡改头均有测试；TCP/HTTP 共用 `checkGroup`
   修复。
7. **跨主机 TCP/RDMA 故障矩阵**：TCP kill -9 新领导者 3.398 s、post 254.8k w/s；
   12.8 s 分区多数派 1.844 s 选出、恢复 0.911 s；两者 missing=0。3 节点 RDMA
   Raft 286.5k w/s、p99 688 µs、missing=0。perftest 4 KiB 3915 MiB/s，
   MTU 9000/4096 下无 retry-exceeded。
8. **ydx/rdma 四主机矩阵**：裸 QP 4 KiB 33.0 Gb/s（Conn best）/30.5 WRITE/
   29.0 READ，16B 10.6M msg/s；与 perftest 31.5/31.8/30.5 Gb/s 同一水平；
   Conn 同步 8 QP 15.75 Gb/s 为每 op 往返上限，吞吐场景用裸 QP/批提交。
   Ring Config、SRQ 深度余量、拨号竞态已修；详见
   [`audit-2026-12-23c-rdma.md`](audit-2026-12-23c-rdma.md)。

仍待完成：

1. **整目录回滚**仍依赖外部见证（`RollbackGuard`/TAIL/上层共识）；链式 MAC 与
   `.att` 不提供跨目录单调性。
2. **后台 sealer/预分配裸金属 NVMe A/B**：当前 Linux 数据来自 WSL2 ext4 on VHDX；
   预分配默认关闭，需真实 NVMe 复测后再考虑默认值。
3. **快照独立传输 lane**：本轮只把文件 I/O 移出事件循环，快照块仍与控制流量共享
   lane；极端慢盘下的传输隔离可继续优化。
4. **RDMA ConnSet 共享 CQ**：当前共享 Device/PD，CQ/MR/池仍每 Conn 独立；共享 CQ
   需要 QPN 分发与共享轮询器，收益与复杂度待 A/B。
5. **UC 不可靠吞吐**：发送端 47–57 Gb/s 但接收端 0.46–2.16 Gb/s 且有丢失，属协议
   语义，不应作为吞吐门禁。
6. **新补丁故障矩阵**：已用 `raft/v0.1.35 + wal/v0.5.0` 复跑 kill -9、分区与
   FileStorage AES-GCM，missing=0；并据此修复了恢复漏写 `.att` 的可用性缺陷
   （wal v0.5.1）。
7. **c01↔c02 8-QP Conn 差异**：12.0–13.2 vs c03↔c04 15.74 Gb/s，疑 c01 跳板机
   环境差异，需换机复验。

## 5. 2026-12-23d 补丁阶段

- **WAL 后台 sealer**：轮转写阻塞 64 MiB 段 14.10→8.25 ms（−41%）；有界队列
  4/256 MiB，满时回落同步；Sync/Close/Truncate/备份/SetActiveKey 等待在途封段；
  未同步封段不写 `.att`；崩溃窗口测试覆盖 `.att` 前后。新增
  `WithBackgroundSeal`（默认开）、`WithSealQueueLimit`。
- **WAL 预分配**：新增 `WithPreallocate`，A/B 无明确吞吐收益且空间 +24%，默认关闭；
  `FastPathCustom.Preallocate` 上限 64 MiB。
- **WAL Open/QueryKey**：单缓冲目录扫描、锚点前缀读、TAIL 关闭跳过、MANIFEST 摘要
  免深拷贝、原生小文件读、QueryKey 去嵌套租约/栈窗口。c02 NVMe `Open1000`
  31.9→**22.4 µs/130 allocs**，`QueryKeyActive` 829→**462–467 ns**，封段
  473–482 ns；ReadRandom/Scan 无回退。
- **Raft 快照异步 I/O**：每对端常驻预取 reader，慢读 2 ms 下事件循环每块
  2.53 ms→**1.78 µs**；安装快照剪枝无效追加；14 个新测试。
- **Raft 身份在线轮换**：`UpdatePeerIdentity`/`RotateLocalIdentity`/`RevokePeer`
  三传输生效，缓存代次防污染，撤销后入/出站失败关闭；mTLS 双向认证测试通过。
- **RDMA ConnSet**：`DialFromDevice`/`ListenFromDevice`/`ConnSet`，N Conn 共享
  Device/PD；8 Conn 建连 129.9→**24.0 ms**（1 个 Device），吞吐不变。
- **发布标签基准（P5）**：4 KiB SEND 32.97 Gb/s、1 MiB 32.93、WRITE/READ
  30.56/29.06；gordma 4 KiB 21.48 Gb/s / p50 16.03 µs，ydx 32.97 / 11.18 µs；
  UC 在丢失场景下不适用吞吐对比；perftest 与 ydx 同一量级。

### 5.1 2026-12-23e 故障矩阵与恢复修复

用发布标签 `raft/v0.1.35 + wal/v0.5.0` 复跑 3 节点故障矩阵：

- TCP 内存 kill -9：新领导者 2.16 s，故障前 329.1k w/s、p99 0.604 ms；故障后
  约 253.9k w/s；三副本 missing=0。
- 14.8 s 网络分区：多数派 694 ms 选主，隔离领导者确认计数不再增长；恢复后
  12,558,234 条确认记录 missing=0。
- FileStorage + AES-GCM NoSync：切主 1.98 s，重启 21.7 s 追平（快照），
  missing=0；SyncAlways 切主 1.99 s、重启 10.9 s 追平。
- **发现并修复高可用性缺陷**：崩溃留下的非空未封尾段在恢复时被同步并写
  `dataSynced` MANIFEST，但漏写 `.att`；随后粘性 `metaFlagAttested` 检查以
  “sealed segment N is missing a valid .att” 拒绝再次打开。修复为
  `recovery.go openLastSegment` 在封段元数据前调用 `writeSegmentAttestation`
  （与 `recovery_seal.go` 同序），新增
  `TestRecoveredLastSegmentWritesAttestation`。已确认记录在存活副本 missing=0，
  问题仅影响重启可用性，不静默接受数据。
- 同时修复 Windows 原子 rename 在并发读/杀软扫描下的瞬态
  `ERROR_ACCESS_DENIED/SHARING_VIOLATION`：checkpoint 侧车替换做约 200 ms 有界
  重试；全量 `-race` 稳定通过。
- **v0.5.1 复现回归（4/4）**：MetadataMAC + AES-GCM + SyncAlways 单节点，
  两次 kill -9 后两次 Open 均成功（344/441 ms），崩溃前最高未封段在恢复后生成
  有效 128B `.att`，二次重启仍成功；acked 232,202 + 85,030 条在最终 FSM
  missing=0。旧 v0.5.0 同场景会因缺失 `.att` 拒绝打开。

## 6. 验证状态

- 本机：`wal`、`raft`、`rdma`、`wal/legacy` 全量 `go test` 通过；
  `gofmt`/`go vet` 零告警；`repotest` 通过。P1 sealer 测试、P2 快照 IO 14 个
  测试、P3 身份轮换/mTLS、P4 ConnSet 9 个单测与 cross-host 基准均在集成工作树
  通过；P6 的 Open/QueryKey 基准在 c02 NVMe 复测达标。
- 远端最终代码：`wal`（v10）全量 `-race` **6.982 s**；`raft`（workspace 指向
  v10 WAL）全量 `-race` **18.068 s**；`rdma -tags rdma` 测试与 `wal/legacy`
  （workspace 指向 v10 WAL）`-race` 通过。补丁阶段新增测试在本机与 c02 定向
  `-race` 通过；P5 发布标签基准见
  [`audit-2026-12-23c-rdma.md`](audit-2026-12-23c-rdma.md) 与 `P5-release-benchmarks.md`。
- 三主机 TCP 复测：纯写 343k ops/s、p99 399 µs；90% 读 1.65M 读/s + 183k 写/s、
  读 p99 103 µs、写 p99 291 µs，零错误；kill -9/分区 missing=0。
- RDMA：裸 QP 4 KiB 33.0 Gb/s、16 B 10.6M msg/s、1 MiB 33.4 Gb/s；
  perftest 31.5/31.8/30.5 Gb/s；详见 `benchmarks/audit-2026-12-23c-rdma.md`。
- 所有安全修复都有对应回归测试；没有通过删除/放宽测试获得绿色。
