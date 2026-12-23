# ydx/raft 基准：Dragonboat v4、etcd raft、hashicorp/raft、并发与 WAL

本模块对比 `ydx/raft`、`go.etcd.io/raft/v3 v3.7.0`、
`github.com/hashicorp/raft v1.8.0` 与 `github.com/lni/dragonboat/v4`，并单独测量
并发/并行扩展性与 FileStorage WAL。

> **口径修正（2026-12-23）**：Dragonboat 使用持久化 Pebble LogDB、回环 TCP 与
> 不同的选举节奏，**不属于** ydx/etcd/hashicorp 的内存 Raft 同条件类别。下方旧主表
> 中的 Dragonboat 列只作量级参考，不能用于“快 N 倍”的结论；新增复测表不再并列
> Dragonboat。`BenchmarkYdxThreeNodeMixed` 与 `Pipelined` 的计时器此前在
> `StopTimer` 后只调用 `ResetTimer`、没有 `StartTimer`，会输出 0 ns/op；该缺陷已
> 修复，本节的数字来自修复后的计时器。

- 实测日期：2026-11-05
- 环境：AMD AI Max 395，32 核，30 GiB，Ubuntu，Go 1.27.3 linux/amd64，
  `GOMAXPROCS=32`
- Dragonboat 版本：`v4.0.0-20250723143628-076c7f6497dc`（Pebble LogDB）
- 采样：`-benchtime=2s -count=3 -benchmem`，下表取中位数；WAL 表为 `-count=1`
- 负载：64 B 提案；等待状态机 apply 后计一次
- in-process 表使用内存存储与内存传输；Dragonboat 的 LogDB 是持久化 Pebble，
  `TMPDIR` 指向 `/dev/shm`，因此其 WAL 写入是内存文件系统上的真实编码/提交路径

## 1. In-process 对比

所有实现单组、100 ms 选举节奏、等待 apply。表中为 **ns/op**（越小越好）与
**allocs/op**。

| 场景 | ydx/raft | Dragonboat v4 | etcd raft v3.7 | hashicorp/raft v1.8 |
|---|---:|---:|---:|---:|
| 单节点顺序 | **1,779 ns** (7) | 11,981 ns (7) | 4,511 ns (39) | 3,812 ns (22) |
| 单节点并行 | **1,041 ns** (5) | 1,418 ns (2) | 3,407 ns (26) | 1,894 ns (15) |
| 三节点顺序 | **10,180 ns** (48) | 57,994 ns (106) | 14,188 ns (136) | 16,945 ns (109) |
| 三节点并行 | **2,342 ns** (12) | 3,278 ns (16) | 11,617 ns (129) | 3,051 ns (33) |

要点：

- 单节点顺序：ydx 比 etcd 快 **2.5×**、比 hashicorp 快 **2.1×**、比 Dragonboat
  快 **6.7×**；三节点顺序比 etcd 快 **1.4×**、比 hashicorp 快 **1.7×**。
- 三节点并行：ydx 比 Dragonboat 快 **1.4×**、比 hashicorp 快 **1.3×**、比 etcd
  快 **5.0×**；单节点并行比 Dragonboat 快 **1.4×**。
- ydx 的每提案分配数全面最低（单节点 5–7；三节点 12 vs 16–136）。
- Dragonboat 单节点顺序受 Pebble WAL 提交影响（12 µs）；其三节点并行在 tmpfs 上
  表现良好。ydx 的 FileStorage 在 tmpfs 上的三节点并行约 2.6–2.7 µs（见 WAL 节），
  与内存存储差距很小。

### 1.1 2026-12-21 Linux 32 核复测（本地源码）

环境：AMD Ryzen AI MAX+ 395（32 逻辑核）、Linux、Go 1.27.5、`GOMAXPROCS=32`。
通过仓库外 `go.work` 使用本地 `raft` 源码；固定 `-benchtime=100000x -count=5`，
取中位数。内存存储 + 内存传输，64 B 提案，等待 apply。

| 场景 | ydx/raft | etcd raft v3.7 | hashicorp/raft v1.8 |
|---|---:|---:|---:|
| 单节点顺序 | **2.20 µs** (7 allocs) | 4.06 µs (39) | 3.46 µs (22) |
| 单节点并行 | **1.03 µs** (5) | 3.35 µs (26) | 1.86 µs (15) |
| 三节点顺序 | **11.21 µs** (24) | 14.14 µs (136) | 13.93 µs (109) |
| 三节点并行 | **1.94 µs** (8) | 11.24 µs (129) | 2.58 µs (34) |
| 五节点并行 | 3.19 µs (10) | — | — |
| 领导者租约读（单节点） | **15.9 ns** (0) | — | — |
| 领导者租约读（三节点） | **22.9 ns** (0) | — | — |
| 跟随者转发读（三节点） | 1.81 µs (7) | — | — |

要点：

- 三节点顺序比 etcd 快 **1.26×**、比 hashicorp 快 **1.24×**；三节点并行比 etcd
  快 **5.8×**、比 hashicorp 快 **1.33×**；每提案分配数仍全面最低。
- 领导者读路径改为“原子租约截止时间 + 原子提交索引”的无锁快路径，租约读从
  事件循环往返的约 3 µs 降到 **16–23 ns、0 alloc**，读吞吐可随核扩展。
- 读轮次采用读位置模型：旧心跳的延迟 ACK 无法放行新读；租约只在当前任期已提交
  且无法定人数转移时发布，转移中止时立即清除。
- 跟随者读仍需一次 RTT（约 1.8 µs），这是线性一致转发的固有成本；2026-12-23
  的请求/响应合批复测见 §1.3（三节点约 0.8–1.2 µs，2 allocs）。
- Dragonboat 使用持久化 Pebble LogDB 与回环 TCP，不属于本内存类别，未并入本表。

### 1.3 2026-12-23 读合批、心跳与快照修复后复测（Linux 32 核，v0.1.31）

环境：AMD Ryzen AI MAX+ 395（32 逻辑核）、Linux、Go 1.27.5、`GOMAXPROCS=16`，
基准模块 `go.mod` 锁定 `raft/v0.1.31`；内存存储 + 内存传输，64 B 提案，
`-benchtime=100000x -count=3`，取中位数。

| 场景 | ydx/raft | 说明 |
|---|---:|---|
| 单节点顺序 | 3.16 µs (8 allocs) | 客户端同步等待 |
| 单节点并行 | 0.90 µs (5) | |
| 三节点顺序 | 13.74 µs (25) | |
| 三节点并行 | 3.05 µs (11) | 1.23–1.29 条消息/提案（修复前约 1.6–1.8） |
| 五节点并行 | 3.52 µs (13) | |
| 领导者租约读（单节点） | 10.1 ns (0) | |
| 领导者租约读（三节点） | 13.9 ns (0) | |
| 跟随者转发读（默认合批） | **0.77–1.17 µs (2 allocs)** | 请求与响应均按批 |
| 跟随者转发读（`DisableReadBatch`） | 1.68–2.10 µs (7 allocs) | 旧逐读路径 |
| 混合读 50% | 1.50–1.57 µs (5) | 领导者在本地 |
| 混合读 90% | 0.33–0.36 µs (1) | |
| 混合读 100% | 12.5–13.2 ns (0) | 租约快路径 |
| 流水线提案 | 1.61–1.90M ops/s (9) | 修复计时器后实测，不再报 0 ns/op |

持久化三节点（同一主机三份 FileStorage，`TMPDIR` 在 NVMe `/data`，
`-benchtime=30000x -count=3`）：

| 场景 | ns/op | 聚合吞吐 |
|---|---:|---:|
| `sync` 顺序 | 2.09 ms | ~478 ops/s（每提案一次客户端闭环 fsync） |
| `sync/parallel` | 256–276 µs | 3.6–3.9k ops/s |
| `nosync` 顺序 | 18.4 µs | ~54k ops/s |
| `nosync/parallel` | 3.1 µs | ~320k ops/s |

跟随者读合批要点：单条读在队列中独自存在时立即转发，不增加定时器延迟；
`MaxReadBatch` 默认 64；旧领导者不认识 `MsgReadIndexBatch`，滚动升级期间在
新节点设置 `DisableReadBatch`（`NodeHost` 的 `GroupConfig` 同样支持）。批内所有
调用共享一个领导权确认轮次与一个索引，线性一致性不变。

### 1.4 2026-12-23c 探针放大修复与 p99 基准（Linux 32 核）

v0.1.33 在 `maybeSendAppend` 中，只要 `next` 越过日志尾部且 `match` 落后就发送空
`AppendEntries` 探测，即使已有在途追加覆盖尾部。每条探测响应又触发下一次探测，形成
自持空追加循环：三节点并行实测 6.15–7.04 条入站消息/提案，约 95% 为空追加，完整
日志项被重复发送 1.5–2.4 倍。修复为“仅当没有在途追加覆盖尾部时才探测”；同时空探测
只有在位置已持久化后才确认，若持久化在途则等待，若尚未调度则先持久化该区间，避免
跟随者在 fsync 前被计入多数派。

环境：AMD Ryzen AI MAX+ 395、Linux、Go 1.27.5、`GOMAXPROCS=16`、
`-benchtime=100000x -count=3 -benchmem`，取中位数。

| 场景 | 修复后 | 修复前（同源 B6 复现） | etcd raft v3.7 |
|---|---:|---:|---:|
| 三节点并行 | **2.94–3.00 µs（11 allocs）** | 6.99 µs（20 allocs，6.5 msg/提案） | 25.2 µs（129） |
| 五节点并行 | **3.29–3.42 µs（13）** | 7.82 µs | — |
| 消息数/提案（三节点） | **1.27** | 6.5 | — |
| 三节点顺序 | 14.1–14.6 µs（25） | 24.6 µs（28） | 37.2 µs（137） |
| 单节点顺序 | 2.68–2.82 µs（8） | 11.97 µs（Windows） | 15.3 µs |
| 单节点并行 | 0.82–0.88 µs（5） | 1.80 µs（Windows） | 5.38 µs |
| 跟随者转发读（合批） | **0.80–1.01 µs（2–3 allocs）** | 3.33 µs（Windows） | — |
| 领导者租约读（单节点 / 三节点） | **6.1–6.8 ns / 9.3–12.3 ns（0 alloc）** | 12.1 / 29.5 ns（Windows） | — |
| 流水线提案 | **1.58–1.79M ops/s（8–9 allocs）** | 1.05–1.27M | — |

p99 基准（`BenchmarkYdxLatencyPercentiles`，进程内并行，100k 样本 × 3）：

| 场景 | p50 | p90 | p99 | p999 | 吞吐 |
|---|---:|---:|---:|---:|---:|
| 单节点写 r0 | 13.4–14.7 µs | 19.0–23.7 µs | 37.1–43.9 µs | 148–208 µs | 0.93–1.10M/s |
| 单节点 90% 读 | 0.1 µs | 0.3 µs | 60–64 µs | 90–100 µs | 5.3–5.7M/s |
| 单节点纯读 | 0.2 µs | 0.3 µs | 0.5 µs | 0.7 µs | 39–40M/s |
| 三节点写 r0 | 56–58 µs | 65–71 µs | **90–101 µs** | 207–264 µs | 291–315k/s |
| 三节点 90% 读 | 0.1–0.2 µs | 5.8–9.0 µs | 68–79 µs | 120–126 µs | 3.4–3.7M/s |
| 三节点纯读 | 0.1–0.2 µs | 0.1–0.2 µs | 0.2–0.4 µs | 0.2–0.5 µs | 40–59M/s |
| 五节点写 r0 | 62–66 µs | 84–99 µs | **128–135 µs** | 222–288 µs | 232–257k/s |
| 五节点 90% 读 | 0.2 µs | 0.5 µs | 102–107 µs | 148–150 µs | 2.8–2.9M/s |
| 五节点纯读 | 0.2 µs | 0.3–0.4 µs | 0.4–0.5 µs | 0.5–0.7 µs | 25–28M/s |

进程内写延迟的 p99 主要来自 Go 调度与内存传输而非协议；跨主机 TCP p99 需要用
`benchmarks/raft` 的负载命令在真实主机上复测。`BenchmarkYdxLatencySequential` 的
单客户端顺序写中位数为单节点 2.6–2.7 µs、三节点 14.4–15.0 µs，p99 分别为
9.7–11.7 µs 与 27–31 µs。

内存日志改为约 4096 条/4 MiB 的不可变段 + 活动段后，200k×48B 追加的累计分配由
扁平切片的 **25.2 MB 降到 10.1 MB（−60%）**；同机交错复测三节点/五节点并行与
扁平日志持平（≈2.7–2.9 µs / 3.8–4.0 µs，段头预算每段 64B）。`MaxLogBytes`
默认 256 MiB，超限时本地提案 `ErrBusy`、入站 Append 拒绝并触发自动快照压缩，
不会丢弃已接受日志项。

### 1.2 2026-11-07 调度与内存优化后复测（Windows 11，16 逻辑核）

同机同期，`-benchtime=1s -count=3 -benchmem`，取中位数。Dragonboat 的三节点并行
在该 Windows 主机上阻塞于其自身 `SyncPropose`（10 分钟上下文不返回），单节点
（Pebble 约 0.93 ms/op）不具可比性，故本表不含 Dragonboat。

| 场景 | ydx/raft | etcd raft v3.7 | hashicorp/raft v1.8 |
|---|---:|---:|---:|
| 单节点顺序 | **7,435 ns** (7) | 16,315 ns (39) | 9,031 ns (22) |
| 单节点并行 | **1,618 ns** (5) | 5,440 ns (26) | 2,267 ns (15) |
| 三节点顺序 | **22,237 ns** (25) | 38,777 ns (137) | 24,911 ns (110) |
| 三节点并行 | **4,100 ns** (11) | 26,270 ns (129) | 4,667 ns (42) |

优化前同一主机上三节点并行为 ~10.4 µs，落后 hashicorp（~5.0 µs）；本轮事件循环
快速排空、`Future.Wait` 无取消上下文快路径、消息空闲链表与 2× 切片扩容后降到
4.1 µs，反超 hashicorp 1.14×，每提案分配 11 次。

## 2. 并发与并行

### 2.1 流水线提案（单组三节点）

32 个 worker，每个保持 16 个在途提案，期间每 100k 条自动快照：

| 实现 | 聚合吞吐 |
|---|---:|
| ydx/raft（内存存储、内存传输） | **2.16M ops/s**（5,000,000 条 / 2.3 s） |

流水线把每批平均提案数从约 5 提升到约 30，摊销了持久化、复制、apply 与 Future
唤醒成本。

> 本测试机的单调时钟粒度约 0.5 ms（100k 次加法测得 0 s，忙等 200 µs 测得约
> 529 µs）。时间型 `-benchtime=3s` 会让 benchmark 标定除以≈0 而选到超大 N，
> 表现为运行数分钟不结束。请使用固定次数，例如
> `-benchtime=4000000x`；本机 400 万条约 2.5 s（约 1.6M ops/s）。

### 2.2 客户端并发扩展（单组三节点）

固定 32 核，增加并发客户端（`GOMAXPROCS` 即 worker 数）：

| 客户端并发 | ns/op | 聚合吞吐 |
|---:|---:|---:|
| 16 | 3,393 | 295k ops/s |
| 32 | 2,180 | 459k ops/s |
| 64 | 1,621 | 617k ops/s |
| 128 | 1,252 | 799k ops/s |
| 256 | 1,200 | 833k ops/s |
| 256 + `MaxBatchEntries=512` | **1,127** | **887k ops/s** |

单组吞吐随并发近线性增长到 128–256 客户端；峰值受单组事件循环与 apply 串行化
限制，继续增加客户端只会增加排队。

### 2.3 多组并行（NodeHost）

3 节点 NodeHost 集群，组数增加时每组客户端并发保持 32（`SetParallelism(groups)`）：

| 组数 | ns/op | 聚合吞吐 |
|---:|---:|---:|
| 1 | 2,433 | 411k ops/s |
| 2 | 1,546 | 647k ops/s |
| 4 | 1,054 | 949k ops/s |
| 8 | **974** | **1.027M ops/s** |
| 16 | 1,111 | 900k ops/s |

组是独立的 Raft 实例，各有事件循环/apply/WAL；8 组达到 1.03M ops/s，是单组的
2.5×。16 组时 32 核已饱和并开始下降。多组用于**故障隔离与水平扩展**，而不是让
单组突破状态机串行应用的上限。

### 2.4 本轮并发优化

- 提案入口改为 64 分片锁队列 + 位图就绪索引 + 每 P 随机选片，替代单通道；
  生产者在短锁下追加，事件循环批量取走。
- 事件循环改为**快速排空 + 空闲阻塞**：`drainControl`/`drainMessages`/持久化确认/
  提案通知/tick/选举定时器/本地请求都用非阻塞单通道操作排空，仅当所有队列为空才
  进入多路 `select`。繁忙节点不再为每条消息支付 `selectgo` 的锁排序；该函数在
  CPU 采样中从 28.8% 降到 16%，三节点并行 10.4 µs → 4.5 µs。
- 进程内消息结构体使用有界通道空闲链表池（`sync.Pool` 会被 GC 清空），处理器改为
  `*Message` 签名，消除每条消息的结构体分配与值参数逃逸；延迟闭包只捕获标量。
- `raftLog.entries` 与 `MemStorage.entries` 改用 2× 扩容，替代 Go 对大切片的
  1.25× 增长，只追加路径的累计复制量约减半。
- 同步 `Propose` 复用 Future 与 proposal 对象，消除每个提案的通道/结构体分配。
- `Future.Wait` 先非阻塞接收，已完成流水线提案不再进入多路 select；上下文不可取消
  （`Done()==nil`）时使用普通通道接收，省去阻塞路径的 selectgo。
- 控制平面独立高优先级队列：心跳/选举/领导权转移/快照不再排在复制积压之后。
- 快照传输中的过时 AppendEntries 响应被忽略，避免跟随者被重新拉回普通复制而
  饿死快照（修复高负载下 Future 不完成）。
- 分组多路复用使用不可变处理器快照，逐消息分发不加锁。
- Future 存储 64 分片；被同索引提案取代时显式失败旧 Future；停机时排空提案队列。
- apply 通知器无等待者时不做通道分配。
- 追随者确认路径在切片前限制到 `MaxBatchEntries`，避免扫描整段日志尾部。

## 3. WAL 与持久化

### 3.1 FileStorage 直接写入（重构前，NVMe ext4）

> 下表是改用 `ydx/wal` 之前的旧 WAL 实现。重构后的 Windows 本机前后对比见
> [`raft/SNAPSHOT.md`](../../raft/SNAPSHOT.md) §4；Linux/NVMe 尚未复测。

`BenchmarkYdxFileStoragePersist`，64 B 负载：

| 模式 | 批量 | ns/op | 有效带宽 |
|---|---:|---:|---:|
| NoSync | 1 | 586 | 109 MB/s |
| NoSync | 32 | 1,271 | 1.61 GB/s |
| NoSync | 128 | 3,049 | **2.69 GB/s** |
| fsync | 1 | 993,457 | 0.06 MB/s |
| fsync | 32 | 884,105 | 2.32 MB/s |
| fsync | 128 | 908,633 | 9.02 MB/s |

tmpfs 上 fsync 是空操作，NoSync 与 fsync 均约 2.0 µs/128 条（4.1 GB/s），说明
编码/写入路径本身不是瓶颈；NVMe 上的 ~0.9 ms 是设备 `fdatasync` 成本。

### 3.2 组提交窗口

三节点 FileStorage、NVMe、32 个并发客户端、`PersistBatchDelay`：

| 窗口 | ns/op | 聚合吞吐 |
|---|---:|---:|
| 0（仅合并已排队请求） | ~124,000 | ~8.1k ops/s |
| 25 µs | 101,684 | 9.8k ops/s |
| 50 µs | 100,459 | 10.0k ops/s |
| 100 µs | **95,811** | **10.4k ops/s** |
| 250 µs | 100,937 | 9.9k ops/s |
| 500 µs | 104,651 | 9.6k ops/s |

窗口只延迟持久化确认，不阻塞 Raft 事件循环；默认 0，fsync 主导的部署可设
50–100 µs。

### 3.3 当前 WAL 架构（ydx/wal）

- 每个 `PersistBatch` 编码为一条 `ydx/wal` 记录；`Append` 在记录与提交标记
  同步完成后返回，默认即零 RPO。
- 分段轮转、稀疏索引、META/MANIFEST/RECOVERY、组提交与撕裂尾截断由
  `ydx/wal` 维护；raft 只保留快照文件与 `HARDSTATE`。
- 恢复分两遍：先定位最新快照标记，再按 LSN 重放，解决异步本地快照标记晚于
  其后日志项的问题。
- `PersistBatchDelay` 仍在 raft 持久化协程合并并发请求；实际窗口按实测 fsync
  成本与队列深度自适应，上限 5 ms。
- 大日志项由 `ydx/wal` 平台引擎写出：Unix 直接引用调用方字节并使用
  `writev`/`pwritev2`；Windows 合并到池化暂存缓冲。

联动优化（2026-11-07）后，交替 A/B（Windows/i9-10980HK，n=4 中位数）：

| 场景 | 旧实现 | 新实现 |
|---|---:|---:|
| NoSync 256 KiB | 164.1 µs | **144.7 µs** |
| NoSync 1 MiB | 680.0 µs | **653.2 µs** |
| fsync 256 KiB | 1.957 ms | **1.774 ms** |

第二轮优化引入用户态写缓冲，在当前 Windows 主机（16 逻辑核，`-count=3` 中位数）：

| 模式 | 批量 | ns/op | 有效带宽 |
|---|---:|---:|---:|
| NoSync | 1 | **~800 ns** | 80 MB/s |
| NoSync | 32 | **~2,100 ns** | 0.98 GB/s |
| NoSync | 128 | **~6,400 ns** | 1.3 GB/s |
| fsync | 1 | 948,000 ns | 0.07 MB/s |
| fsync | 128 | 936,000 ns | 8.8 MB/s |

此前 NoSync 小批量受“每次追加一次 `WriteFile` 系统调用”限制：batch1 的 4.1 µs 中
86% 是 `runtime.cgocall`/`syscall.writeFile`。本轮引入 `wal.SizePolicy`：自动模式
按 CRC 扫描/合并成本、观测写延迟与批次大小直方图决定 CRC 合并阈值、暂存合并阈值
与自适应写缓冲；所有阈值可用 `wal.WithSizePolicy` 手动固定。写缓冲让未同步追加
先复制进用户态缓冲，并由“复制成本对比写系统调用成本”决定吸收的最大批次（默认
128 KiB–1 MiB），仅在 Sync、轮转、截断、备份捕获、打开读取器或 Close 时写出（读取器
存在期间暂停缓冲）。NoSync batch1 由 4.09 µs 降到约 0.8 µs，batch128 由 13.3 µs
降到约 6.4 µs；SyncAlways 绕过缓冲区，fsync 路径不变。
三节点 FileStorage NoSync 顺序 56.9→33.1 µs，并行 5.1→3.9 µs。

新增 `BenchmarkYdxFileStorageRecovery` 覆盖启动重放：1k/10k/50k 批分别约
2.6/14.9/57.8 ms。完整数据见 [`raft/SNAPSHOT.md`](../../raft/SNAPSHOT.md) §4。

快照侧新增能力与基准入口：

- `StreamingFSM.SnapshotTo`：大状态直接写临时镜像，避免堆内完整 `[]byte`。
- `SnapshotChunkBytes`：逐块确认的分块快照，解除传输帧上限；领导者逐块读取文件。
- 标记与后续 WAL 批次合并，单次快照少一次 `fdatasync`。
- `SnapshotChecksumCRC32C`、`SnapshotDir` 与 `writev` 组合用于超大状态。
- `BenchmarkYdxFileStorageSnapshotWrite` / `BenchmarkYdxFileStorageSnapshotRead`
  覆盖本地镜像写入/读取；分块网络传输由
  `raft` 包内 `TestChunkedSnapshotTransfer` 与
  `TestChunkedFileBackedSnapshotTransfer` 做正确性门禁。

## 4. 跨主机 3 节点 TCP（主线网络）

3 台主机，`TickInterval=100ms`、心跳 2、选举 10、`MaxBatchEntries=128`、
`MaxInflightMsgs=128`、FileStorage `NoSync`、32 B 负载、50,000 提案 / 128 并发：

| 传输 / 持久化 | 中位吞吐 | p50 | p99 |
|---|---:|---:|---:|
| TCP over RoCE NIC / NoSync | 516k ops/s（3 轮 446k–603k） | 190 µs | 0.95 ms |
| TCP over RoCE NIC / fsync | 57.1k ops/s（2 轮 50.5k–57.1k） | 2.01 ms | 3.62 ms |

RDMA 传输已由 gordma 切换到 `ydx/rdma`（purego 加载 libibverbs，无 cgo）。早期
3 节点、NoSync、20,000 提案 / 128 并发测得 **409k ops/s**，p50 **282 µs**，
p99 **718 µs**。

2026-11-06 使用 `ydx/raft v0.1.7` + `ydx/rdma v0.1.5` 在 c02–c04 三节点复测
（ConnectX-5，RoCE v2，MemStorage NoSync，32 B 负载，128 并发，8 s）：

| 负载 / 并发 | 吞吐 | p50 | p99 | 错误 |
|---|---:|---:|---:|---:|
| 32 B / 128 | **390,969 ops/s**（3,127,827 提案） | 299 µs | 538 µs | 0 |
| 256 KiB / 16 | 129 ops/s（约 33 MB/s） | 122 ms | 173 ms | 0 |

256 KiB 提案经 RDMA 槽位自动分块/重组提交成功；大负载路径的延迟主要来自分块与
三副本复制，不以低延迟为目标。RDMA 数据面为 libibverbs SEND/RECV，TCP 仅用于
队列对参数交换。历史 gordma 数据（verbs 64 B 同步 RTT 19.7 µs、4 KiB 729 MB/s）
保留在仓库历史中，`ydx/rdma v0.1.5` 的 Conn/裸 verbs 复测见
[`benchmarks/rdma`](../rdma/README.md)。

### 4.1 2026-12-23 安全加固后三节点跨主机 p99（TCP / RDMA）

三台 AMD 主机（32 逻辑核，30 GiB，Ubuntu，Go 1.27.5），
`TickInterval=100ms`、`HeartbeatTicks=2`、`ElectionTicks=10`、`MaxBatchEntries=128`、
`MaxInflightMsgs=128`，内存存储，每节点 64 个同进程客户端（`-load-clients 64`），
30 s 采样，`p50/p99` 为端到端 `Propose` 延迟（提交并本地 apply），读为
`ReadIndex + WaitApplied`。管理网 `192.168.8.0/24`，RDMA 为 `192.168.2.0/24`
（ConnectX-5，RoCE v2，`ydx/raft` 以 `-tags rdma` 构建）。

| 传输 / 存储 | 负载 | 吞吐 | p50 | p99 | max | 错误 |
|---|---|---:|---:|---:|---:|---:|
| TCP / 内存 | 纯写 256 B | **264k ops/s** | 213 µs | 755 µs | 4.55 ms | 0 |
| RDMA / 内存 | 纯写 256 B | **222k ops/s** | 263 µs | 790 µs | 5.34 ms | 0 |
| TCP / 内存 | 90% 读 | 观测领导者 91k 写/s；领导者读 816k/s | 写 595 µs / 读 <1 µs | 写 1.72 ms / 读 58 µs | 48.2 ms | 0 |
| RDMA / 内存 | 90% 读 | 观测领导者 83.5k 写/s；领导者读 752k/s | 写 643 µs / 读 <1 µs | 写 1.86 ms / 读 66 µs | 24.7 ms | 0 |
| TCP / 内存 | 100% 读（128 客户端） | 领导者 **3.75M 读/s**；跟随者 271–309k/s | 领导者 <1 µs；跟随者 236–292 µs | 领导者 <1 µs；跟随者 1.59–1.68 ms | — | 0 |
| TCP / FileStorage NoSync + AES-256-GCM | 纯写 256 B | **232k ops/s** | 193 µs | 1.98 ms | 28.2 ms | 0 |
| TCP / FileStorage SyncAlways + AES-256-GCM | 纯写 256 B（32 客户端、20 s） | **14.1k ops/s** | 1.95 ms | 7.43 ms | 109 ms | 0 |

要点：

- 纯写领导者吞吐 222–264k ops/s，p99 755–790 µs；RDMA 的 p50 略高于 TCP（263 vs
  213 µs），与 RDMA SEND/RECV 的每帧往返及落盘路径有关，尾部与 TCP 同一量级。
- 领导者读走租约快路径（p99 <1 µs），跟随者转发读 p99 1.6–1.7 ms，主要由
  跨主机 RTT、转发合批与本地 apply 等待构成；这一点与 §1.3 的进程内 0.77–1.17 µs
  是不同口径。
- 90% 读的混合负载中发生了一次领导者变更（term 3），期间零错误、零超时；观测领导者
  写入 p99 1.7–1.9 ms，说明选举与新领导者接管在负载下可用。
- 加密 `FileStorage` 的 NoSync p99 由内存的 0.76 ms 升至 1.98 ms，SyncAlways 由
  fsync 组提交主导（p50 1.95 ms）。
- **数据完整性**：每次运行结束后用 FSM 位图核对领导者已确认的全部序号，三个副本
  `missing=0`，覆盖 TCP/RDMA、内存/NoSync/SyncAlways 五种组合。
- **故障注入**：`kill -9` 领导者后 c03 在 15 s 内接管并继续写入 259k ops/s
  （p99 631 µs、零错误），已确认的 7,773,011 条记录在两个存活副本上 `missing=0`；
  网络分区 15 s 时 c03 以 200k ops/s、p99 666 µs 服务，恢复后三方
  `applied=15,056,174`、分区期间的 9,941,687 条确认记录 `missing=0`。空存储重启的
  节点以 pre-candidate 反复预投票，CheckQuorum 投票租约阻止了任期抖动，随后通过
  快照追平。

### 4.2 2026-12-23c 探针修复后三节点跨主机复测（TCP，按需触发负载）

同一批 3 台 AMD 主机（c02–c04，管理网 `192.168.8.0/24`），内存存储，TCP 传输，
`SharedSecret` 认证并默认 `FrameMaxAge=5m`，`TickInterval=50ms`、`HeartbeatTicks=2`、
`ElectionTicks=20`、64 个同进程客户端、256 B 提案。通过管理端 `/load/start` 在
当选领导者上启动负载，避免把负载发到跟随者：

| 负载 | 采样 | 吞吐 | p50 | p99 | p999 | max | 错误 |
|---|---|---:|---:|---:|---:|---:|---:|
| 纯写 256 B | 16.4 s | **343k 写/s** | 139 µs | **399 µs** | 3.24 ms | 99.6 ms | 0 |
| 90% 读 | 24.3 s | **1.65M 读/s + 183k 写/s** | 读 0.16 µs / 写 142 µs | 读 **103 µs** / 写 **291 µs** | 读 166 µs / 写 1.72 ms | — | 0 |

与 §4.1（修复前 264k 写/s、p99 755 µs；90% 读 816k 读/s + 91k 写/s）相比，探针
放大修复把纯写吞吐提升约 30%，p99 降低约 47%；90% 读的读吞吐约 2 倍，写 p99 由
1.72 ms 降到 291 µs。所有运行零错误、零超时。本轮未复跑 RDMA 与故障注入矩阵；v3
每节点身份已由单元测试覆盖，跨主机运行仍使用共享密钥。

本轮还修复了审计发现的并发/安全缺陷（任期上限与跳变、转移中止后的租约抑制、
丢失的最终 AppendEntries 响应探测、转发读拒绝、超大读批拒绝、批/提案预算交叉校验、
`FrameMaxAge` 默认开启、帧解码与快照分块分配上限），详见
[`audit-2026-12-23-wal-raft.md`](audit-2026-12-23-wal-raft.md)。

## 5. 故障恢复实测（3 节点 TCP，NoSync）

- 领导者节点 2 上已提交 `fo=before`（index 3）。
- `kill -9` 领导者进程；节点 3/4 在 **517 ms** 内选出新领导者（节点 4，term 3）。
- 新领导者提交 `fo=after`（index 5），两个存活节点均读取到 `after`。
- 以同一 `FileStorage` 目录重启节点 2；它作为 follower 追平到 commit/applied
  index 5，读取到 `after`。
- 同一轮 `go test -race` 覆盖分区、Check-Quorum、领导者转移、快照追赶与重启。

### 5.1 选举故障转移（内存传输）

`BenchmarkYdxElectionFailover` 关闭当前领导者并等待另一个节点成为领导者；使用
`TickInterval=1ms`、`ElectionTicks=8`（8–16ms 超时窗口），另用 1ms 延迟存储模拟
fsync。Windows/i9-10980HK、3 次迭代，仅作趋势参考：

| voter 数 | 内存存储 | 模拟 1ms 持久化 |
|---:|---:|---:|
| 3 | 13.7 ms | 19.3 ms |
| 5 | 12.3 ms | 13.3 ms |
| 9 | 12.3 ms | 13.0 ms |
| 25 | 11.7 ms | 13.3 ms |
| 51 | 11.3 ms | 12.0 ms |
| 101 | 11.0 ms | 12.0 ms |

25 个以上 voter 默认启用有界 pre-vote 扇出；候选者自投票持久化与投票扇出、
领导者 no-op 持久化与复制分别重叠，因此 1ms 持久化只增加约 0–5ms；投票者响应前
的持久化仍在关键路径。算法细节见 [`raft/ELECTION.md`](../../raft/ELECTION.md)。

## 6. 复现

```bash
cd benchmarks/raft
# 发布前用仓库外临时 go.work，或开发期临时 replace 指向 ../../raft
TMPDIR=/dev/shm GOWORK=off GOMAXPROCS=32 \
  go test -run '^$' -bench . -benchmem -benchtime=2s -count=3
```

- WAL 磁盘数据：把 `TMPDIR` 指向目标文件系统的空目录，运行
  `-bench 'YdxFileStoragePersist|YdxFileStorageRecovery|YdxThreeNodeGroupCommit'`。
- 多组：`-bench 'YdxNodeHostGroups'`。
- 流水线：`-bench 'YdxThreeNodePipelined' -benchtime=5000000x`。
- 客户端扩展：`-cpu 16,32,64,128,256 -bench 'YdxThreeNodeParallel'`。
- 依赖：etcd raft v3.7.0、hashicorp/raft v1.8.0、Dragonboat v4；Dragonboat 使用
  默认 Pebble LogDB。
