# benchmarks/wal — 预写日志与主流实现对比

> 环境、指标口径与公平性约定见 [../README.md](../README.md)。

`ydx/wal` 是分段、可崩溃恢复的预写日志：单写协程组提交、每批提交标记、META 双文件双槽、
MANIFEST 分片索引、`.idx` 侧车、快照隔离事务、AES-256-GCM / SM4-GCM、记录级压缩与
段内去重。本基准把它与 Go 生态两个主流 WAL 实现放在同一目录、同一负载下对比。

## 对比对象

| 实现 | 版本 | 说明 |
|---|---|---|
| ydx/wal | v0.3.19 | 本仓库实现；默认 `SyncAlways`，每批一次 fsync |
| `github.com/tidwall/wal` | v1.2.1 | 单文件追加 + 内存段缓存（默认 `SegmentCacheSize=2`） |
| `github.com/rosedblabs/wal` | v1.3.8 | 分段追加 + 位置句柄式读取 |

## 场景

- `Append`：单条 256 B 记录逐条写入，默认同步策略（每次确认前 fsync）。
- `AppendBatch512` / `WriteBatch512` / `WriteAll512`：512 条 256 B 记录为一批，每批一次
  写入 + 一次 fsync（tidwall `WriteBatch`、rosedb `PendingWrites`+`WriteAll`+`Sync`）。
- `AppendParallel8`：`b.RunParallel` 并发 `Append`，实际并发由 `GOMAXPROCS` 决定，
  名称保留历史含义；考察组提交合并效率。
- `AppendBatch512Parallel`：并发调用方各自提交 512 条记录，考察组提交记录上限能否
  让多个批次共享一次 fsync。
- `ReadRandom` / `ReadRandomSealed`：预填 10000 条后随机读取；后者关闭并重新打开 WAL，
  使侧车与缓存走冷启动路径。
- `Scan10000`：从首条顺序扫描 10000 条；tidwall 对应 `ReadAll10000`，rosedb 对应
  `ReadAll10000`（按位置逐条读取）。
- `Open1000`：预填 1000 条、关闭后测量“打开 + 关闭”一次循环的耗时。
- `QueryKeyIndex` / `QueryKeyLinear`：预填 10000 条、每条不同 Key；前者开启
  `WithKeyIndex` 走索引，后者关闭索引走线性扫描。
- 全部场景 `b.ReportAllocs()`；读写均使用真实文件，不开内存模拟。

## 2026-12-23 公平性修复后复测（Linux 32 核，NVMe）

本轮的基准 harness 修复了三个会直接改变结论的问题：

1. tidwall 与 rosedb 之前在 `Write/WriteBatch` 内部已执行一次 fsync，外层又调用
   `Sync`，每条记录实际同步两次。现在两者以 `NoSync/Sync:false` 打开，只由外层
   `Sync` 计一次持久同步；ydx 仍为 `SyncAlways` 每次一批一次 fsync。
2. tidwall `Batch` 移到循环外复用（`WriteBatch` 成功后自动 `Clear`），不再每轮
   重新分配约 1.3 MB。
3. rosedb 的顺序扫描改用 `NewReader/Next`，不再逐位置 `Read`；tidwall 的扫描仍
   命中活动段内存缓存，单独标注。

环境：AMD Ryzen AI MAX+ 395、Linux、Go 1.27.5、`GOMAXPROCS=16`，`TMPDIR` 在
NVMe `/data`，`-benchtime=2s -count=3`，取中位数。

| 场景 | ydx/wal | tidwall/wal | rosedblabs/wal | 备注 |
|---|---:|---:|---:|---|
| Append（256 B，显式 Sync） | **1.05 ms** | 1.02 ms | 1.06 ms | 三者均只一次 fsync |
| AppendBatch512（同步） | 1.21 ms（108 MB/s） | 1.14 ms（114 MB/s） | **1.04 ms（125 MB/s）** | ydx 0 alloc；rosedb 513 alloc |
| AppendBatch512（NoSync） | **84 µs（1.56 GB/s）** | — | — | 0 alloc |
| AppendBatch512Parallel（默认同步） | **250 µs（523 MB/s）** | — | — | 并发批次共享组提交 |
| AppendParallel8（`RunParallel`） | **134 µs** | — | — | 0 alloc |
| ReadRandom（10000 条） | **480 ns** | — | 768 ns | ydx 1 alloc；rosedb 3 alloc |
| Scan10000 | 1.29 ms（12 allocs） | **0.37 ms（10000 allocs）** | 5.41 ms（40081 allocs） | tidwall 为内存缓存命中 |
| Open1000（打开+关闭） | **22.5 µs（139 allocs）** | 37.4 µs（32） | 5.4 µs（25） | rosedb 不做完整元数据/锚点校验 |

结论：

- 公平口径下单条同步写三者同一量级；ydx 的记录头与提交标记使其批量同步写比
  rosedb 慢约 16%，但保持 **0 allocs/op**，rosedb 每批 513 次分配。
- 组提交记录上限从 512 提升到 4096 后，并发 `AppendBatch512` 从旧默认的
  ~1.26 ms 降到 250 µs（约 5×），这是本轮最大的写吞吐改进；单请求/低并发不受影响。
- 读路径仍领先 rosedb；顺序扫描比 rosedb 快约 4×，但 tidwall 的“整段内存缓存”
  不能与真实文件扫描等同。
- Open 比 rosedb 慢是完整 META/MANIFEST/锚点校验与恢复信任成本；不得为跑分删除。

## 2026-12-23 安全加固后的读路径与加密文件复测（Linux 32 核，NVMe）

本轮在安全审计基础上改动三处读/启动路径：

- 冷启动随机读优先加载磁盘侧车（含每记录稠密偏移），不再先扫描整段重建稠密索引；
  侧车缺失的封段改为一次扫描重建稀疏索引并缓存。此前该路径每次随机读都从段头向前
  解码（实测数十毫秒），现在首次为毫秒级、后续为微秒级。
- 首次 `Open` 的 CRC 合并阈值与复制带宽标定改为后台执行，首次打开不再固定等待约
  20 ms；后续打开使用实测值。
- `QueryKey` 的命中窗口复用调用方缓冲，长 Key 列表不再每 4096 条命中分配一次。

三节点跨主机（TCP，64 客户端，256 B，30 s）实测 `FileStorage`，**开启 AES-256-GCM**
（`FileStorageOptions.Encryption` + `Targets: EncryptAll`）：

| 模式 | 吞吐 | p50 | p99 | max |
|---|---:|---:|---:|---:|
| NoSync | 232k ops/s | 193 µs | 1.98 ms | 28.2 ms |
| SyncAlways（32 客户端、20 s） | 14.1k ops/s | 1.95 ms | 7.43 ms | 109 ms |

同一轮内存存储纯写为 264k ops/s、p50 213 µs、p99 755 µs；三次运行（内存、NoSync、
SyncAlways）的三副本 acked 记录校验均为 `missing=0`。加密与跨主机复制成本主要体现
在 p99：NoSync 由 0.76 ms 升至 1.98 ms，SyncAlways 由组提交的 fsync 主导。

同机 in-process 复测（`GOMAXPROCS=16`、NVMe、`-benchtime 1s -count 3`）：
同步 `AppendBatch512` 1.07–1.26 ms（0 alloc）、NoSync 84 µs、`ReadRandom` 484 ns、
`ReadRandomSealed` 469–475 ns、`QueryKeyIndexActive` **0 B/op、0 allocs**（原 1 alloc）、
`Scan10000` 1.31 ms、`Open1000` 24.7 µs。除命中窗口归零外与既有表一致；`Open1000`
的差异在该主机日常波动范围内（既有表 22.5 µs）。

> 元数据 MAC 模式下的 `Open` 现在必须扫描目录（v1 MANIFEST 仅含 CRC，不再被采用），
> 明文目录仍走 MANIFEST 快路径。已认证目录在 `FormatVersion = 9` 的 MANIFEST
> `.mac` 校验通过后同样走快路径；未认证时仍回退目录扫描。安全修复与跨主机 p99 汇总见
> [`audit-2026-12-23-wal-raft.md`](audit-2026-12-23-wal-raft.md)。

## 2026-12-23e 崩溃恢复修复

- **恢复末段补写 `.att`**：`openLastSegment` 在同步并封存非空未封尾段、写入
  `dataSynced` MANIFEST 记录前，先发布该段的 `.att`（与 `recovery_seal.go` 同序）。
  此前开启元数据 MAC 的目录在崩溃恢复后可能因粘性 `metaFlagAttested` 检查以
  “sealed segment N is missing a valid .att” 拒绝再次打开；已确认记录本身未丢失。
  回归测试 `TestRecoveredLastSegmentWritesAttestation`。
- **Windows 原子 rename 重试**：并发读取或杀毒扫描可能短暂以
  `ERROR_ACCESS_DENIED/SHARING_VIOLATION` 拒绝 checkpoint 侧车替换；现在对这类瞬态
  拒绝做最长约 200 ms 的有界重试，其它错误立即返回。检查点仍只是派生索引，失败不含
  静默降级。

## 2026-12-23d 后台 sealer 与读/启动路径优化

- **后台封段（默认开启）**：轮转在 `commitMu` 下只保留 flush、同步策略、META 与
  创建新段；`.idx`、`.att` 与 sealed MANIFEST 记录由有界单协程 sealer 完成
  （默认 4 个 pending/256 MiB，满时回落同步）。64 MiB 段轮转写阻塞
  **14.10→8.25 ms（−41%）**；`Sync`/`Close`/`Truncate`/备份/`SetActiveKey` 仍
  等待在途封段，未同步封段不写 `.att`。选项：`WithBackgroundSeal(false)` 恢复
  旧行为、`WithSealQueueLimit` 调整队列。
- **预分配**：新增 `WithPreallocate`（默认关闭）。Linux A/B 吞吐无明确收益
  （噪声内），已分配空间 +24%，因此不默认开启；`FastPathCustom.Preallocate`
  上限调整为 64 MiB。
- **Open/QueryKey 低指标修复**：单缓冲 `getdents` 目录扫描、锚点只读槽头与缺口
  正文（不读满 32 KiB）、TAIL 关闭时跳过 open、MANIFEST 摘要免深拷贝、原生小文件
  读、QueryKey 去掉嵌套读租约与每查询 64 KiB 栈窗口。c02 NVMe：
  `Open1000` **31.9→22.4 µs、193→130 allocs（−30%/−33%）**；
  `QueryKeyActive` **829→462–467 ns（−44%）**，封段 473–482 ns；ReadRandom
  486–491 ns 无回退。

## 2026-12-23c FormatVersion 10 与并行压缩

磁盘格式提升到 **FormatVersion 10**，读窗口 `[7,10]`，备份数据版本
`BackupDataVersion 3`：

- 每个封段新增 128 字节 `.att`（HMAC 覆盖 seq/baseLSN/size/walID/段 CRC/头部
  CRC）；`metaFlagAttested` 粘性位要求全部封段通过校验，可写打开迁移 v7–v9 时
  逐段扫描一次、写 `.att` 并读回校验后才置位。
- MANIFEST `.mac` 头扩展为 256 字节双槽，记录标签链接前一条标签，`sealTag`
  覆盖分片计数、root 与最后标签；截断、重排、整分片删除与跨 walID 重放失败关闭。
- `BACKUP.snap` 段条目增加 32 字节 `SegmentHMAC`（walID||seq||size||完整段字节）；
  v3 快照缺标签失败关闭，v1/v2 需显式 `WithAllowLegacyBackupSegments`。

写路径并行化（`batch_parallel.go`）：4 KiB×128 条批次的压缩从约 **1684 µs 降到
614 µs（−63%）**，加密约 −7–15%（AEAD 已接近内存带宽）；256 B 小批次保持串行。
并行结果与串行逐字节一致，`-race`、错误隔离、nonce 失败 poison 与 arena 边界
均有测试；默认阈值 32 条/256 KiB。

## 2026-12-23 追加安全热修与单条追加快路径

本轮针对第二轮审计的 P0/P1 再次加固（均有回归测试）：

- 已认证目录中，**仅 CRC 的 META 不再提供任何权威字段**。此前删除锚点并写入伪造
  `firstLSN=nextLSN` 的 META，可让恢复在没有元数据密钥的情况下退休并删除全部封段；
  现在该 META 被视为不存在，由已认证 MANIFEST/锚点或目录扫描提供状态。
  `TestUnauthenticatedMetaCannotRetireAuthenticatedSegments` 复现原始攻击。
- 声明逐记录 MAC 的 MANIFEST 分片在没有元数据密钥时返回 `ErrAuth`，不再被当作仅
  CRC 见证接受；未认证 META 与已认证锚点并存时仍按降级尝试拒绝。
- 损坏字节之后若存在更新版本的 CRC 有效 MANIFEST 记录，可写打开失败关闭，不再
  截断并销毁向前兼容证据（`TestFutureManifestRecordAfterCorruptTailFailsClosed`）。
- `v6`–`v8` 记录/快照的保留数据版本槽为零时按 `BackupDataVersion 1` 解释，兼容
  窗口与文档一致；备份快照改为 CRC 先于版本解释，撕裂版本字节报告 `ErrCorrupt`。
- 侧车未知 flags 与窗口外版本在 `Open`/迁移中一律 `ErrUnsupported`，不再静默重建；
  旧版本空活动段在可写打开时升级段头，后续追加不会再写旧格式版本。

写路径：`Append` 在无竞争时用 `commitMu.TryLock` 直接在调用方协程提交，绕过队列
唤醒与结果通道；有竞争时自动回落到原组提交。Linux NVMe、`SyncNever`、固定
1,000,000 次的中位数为 **930 ns/op、0 allocs/op**（并发 8 协程 947–958 ns/op）；
`SyncAlways` 仍由设备 fsync 主导（本机约 1.1 ms/批），不以关闭持久化换取数字。

读路径：默认读文件描述符缓存从 32 提升到 **128**。默认 64 MiB 段下旧值只覆盖
2 GiB WAL，超过后每次随机读都要开关文件；审计实测 108 段随机读由 140–199 µs
降到 12.6 µs 量级（128/256 缓存）。需要更高并发时可继续用
`WithReadFDCacheSize` 调整。NoSync/按间隔同步的小批量写还可显式启用
`WithWriteBuffer(-1)`：审计在 Windows 上测得单条 `Append` 4.2 µs→0.85 µs
（约 5×）；该缓冲在读取、Sync、轮转与关闭时强制刷新，默认仍关闭，以免改变
NoSync 的进程崩溃语义。

## 2026-12-22 真实 NVMe fsync 复测（同一台 32 核 AMD 主机）

上一轮把临时目录放在 `/tmp`（tmpfs）时 `fdatasync` 近乎免费，数字主要反映用户态
CPU。本轮把 `TMPDIR` 放到 `/data`（NVMe），每组 `-count=5`、`-benchtime=2s`，取
中位数，写路径包含真实设备同步：

| 场景 | ydx/wal | tidwall/wal | rosedblabs/wal | 备注 |
|---|---:|---:|---:|---|
| Append（256 B，显式 Sync） | 1.25 ms | — | — | 单条一 fsync |
| AppendBatch512（同步） | **1.34 ms（98 MB/s）** | 2.33 ms（56 MB/s） | 1.27 ms（103 MB/s） | ydx/tidwall 0 alloc；rosedb 513 allocs |
| AppendBatch512（NoSync） | 102 µs（1.29 GB/s） | — | — | 0 alloc |
| AppendParallel8 | 61–67 µs | — | — | 8 协程组提交合并 fsync |
| ReadRandom（10000 条） | 507 ns | — | — | 1 alloc |
| QueryKey（活动段索引） | 531 ns | — | — | 1 alloc；本轮修复后活动段直接使用精确偏移 |
| QueryKey（封段索引） | 546 ns | — | — | 1 alloc |
| Scan10000 | 1.31 ms | — | — | 11 allocs |
| Open1000 | 31 µs | — | — | 145 allocs |

结论：真实 fsync 主导时 ydx 与 rosedb 同量级并明显快于 tidwall；NoSync/读路径仍是
微秒级。跨主机对比必须固定 `TMPDIR` 与存储设备，否则 fsync 成本差异会淹没实现差异。

## 2026-12-21 Linux 32 核复测（本地源码）

环境：AMD Ryzen AI MAX+ 395（32 逻辑核）、Linux、Go 1.27.5、NVMe、`GOMAXPROCS=32`。
通过仓库外 `go.work` 直接使用本地 `wal` 源码；每个场景 `-count=5`、固定次数，取
中位数。

| 场景 | ydx/wal | tidwall/wal | rosedblabs/wal | 说明 |
|---|---:|---:|---:|---|
| Append（256 B，显式 Sync） | 1.46 µs | 0.59 µs | 0.49 µs | ydx 0 alloc；后两者 `Sync` 在本平台近似异步/无实际落盘成本，耐久语义不等价 |
| AppendBatch512（同步） | **74.5 µs（1.76 GB/s）** | 161.5 µs（0.81 GB/s） | 46.0 µs（2.86 GB/s） | ydx **0 allocs**、35 KB/op；tidwall 29 allocs、1.25 MB/op；rosedb 513 allocs |
| AppendBatch512（NoSync） | 75.1 µs | — | — | 0 allocs |
| AppendBatch512（NoSync+写缓冲） | 77.2 µs | — | — | 1 alloc；大批次已由引擎暂存合并，写缓冲不再带来收益 |
| ReadRandom（10000 条） | **686 ns** | — | 919 ns | ydx 1 alloc；rosedb 3 allocs |
| QueryKey（封段索引） | **860 ns** | — | — | 11 allocs |
| QueryKey（活动段索引） | **1.61 µs** | — | — | 6 allocs；修复前该路径退化为逐段扫描（约 3.4 ms） |
| QueryKeyLinear | 1.355 ms | — | — | 与扫描同量级，符合线性回退预期 |
| Scan10000 | **1.32 ms** | — | 6.90 ms | ydx 11 allocs；rosedb 30075 allocs |
| Open1000 | 30.3 µs | — | 5.2 µs | ydx 做完整元数据/锚点校验；rosedb 只读自身元数据 |

本轮改动带来的关键变化：

- Linux 多分片批次（≥64 个 part 且 ≤256 KiB）先合并为一次 `pwrite`：`AppendBatch512`
  从 92–98 µs 降到 71–80 µs，分配从 12 allocs/69 KB 降到 **0 allocs/34 KB**。
- 活动段 Key 索引直接服务精确查询；修复前 v0.3.12 的活动段查询会退化为逐记录扫描
  （10000 条约 3.4 ms），现在为 1.4–1.7 µs。
- 恢复与索引重建改为 256 KiB 缓冲顺序扫描，不再每条记录两次位置读；recovery/I/O
  错误严格分类，绝不会因瞬时读失败截断已 fsync 数据。

> **耐久性口径**：tidwall 默认 `SyncWrites=false`；rosedb 的 `Sync` 在本机实测接近
> 零成本。即使基准显式调用其 `Sync`，也无法证明它们与 ydx 默认 `SyncAlways` 一样
> 在每批返回前完成设备级同步。上表的写吞吐只用于同量级参考；ydx 的数字包含真实
> `fdatasync`，并保持 0 alloc。

## 关键结果（2026-11-07 第五轮加固后，i9-10980HK + Windows 11 + Go 1.27.3）

每个场景 3 轮、每轮 `-benchtime 1s`，取中位数。本轮机器同时存在其它负载，
绝对值高于空载；同轮横向比较仍有效。

| 场景 | ydx/wal | tidwall/wal | rosedblabs/wal | 备注 |
|---|---:|---:|---:|---|
| Append（256 B，单条） | 944 µs | 956 µs | 945 µs | 三者均含一次 fsync；同量级 |
| AppendBatch512 | 1203 µs（109 MB/s） | 1531 µs（86 MB/s） | 1245 µs（105 MB/s） | 本轮 ydx 略快；记录头仍比 rosedb 长约 10%，受负载方差影响 |
| AppendBatch512（NoSync） | 293 µs（448 MB/s） | — | — | 纯编码 + 写入路径 |
| AppendParallel8 | 121 µs | — | — | 8 协程组提交 |
| ReadRandom（10000 条） | 15.5 µs | 0.21 µs* | 17.8 µs | 比 rosedb 快约 13%；两轮绝对值受负载影响 |
| ReadRandomSealed | 18.4 µs | — | — | 冷启动后按需建最新段稠密索引 |
| Scan10000 | 2.99 ms | 1.22 ms* | 77.6 ms | ydx 比 rosedb 快约 26 倍 |
| QueryKey（10000 条/单 Key） | 10.1 µs（KeyIndex） | — | — | 线性回退 3.16 ms；旧侧车只扫描单段并升级，不再全 WAL 回退 |
| Open1000（打开+关闭） | 0.90 ms | 1.27 ms | 0.48 ms | 干净打开不读写锚点（META 锚点标志命中）；ydx 做完整元数据恢复 |
| Append 分配 | **0** allocs/op | 0 allocs/op | 1 allocs/op | 请求、结果通道、批次缓冲全部池化 |
| Batch512 分配 | **0** allocs/op | 29 allocs/op | 513 allocs/op | 批量越大优势越明显 |
| ReadRandom 分配 | 1 allocs/op | 1 allocs/op | 3 allocs/op | 记录副本；`ReadInto` 直接写入调用方缓冲 |
| Scan 分配 | 11 allocs/op | 10000 allocs/op | 30080 allocs/op | 顺序读全程复用缓冲 |
| Open 分配 | 97 allocs/op | 35 allocs/op | 26 allocs/op | 路径、元数据与恢复结构 |

\* tidwall/wal 默认把整个段缓存在内存中（`SegmentCacheSize=2`，基准段远小于段上限），
它的随机读与顺序读是内存命中，不与磁盘读路径直接等价；rosedb 与 ydx 都走真实文件读。
同一口径下应与 rosedb 横比：随机读 15.5 µs vs 17.8 µs，顺序扫描 2.99 ms vs 77.6 ms。

补充口径：`AppendBatch512` 中 fsync 约占 0.85–0.95 ms；关闭同步后的纯编码 + 写入路径
约 0.29–0.30 ms（约 430–450 MB/s），说明批量吞吐已接近该机器单次
`FlushFileBuffers` 的下限，用户态开销不是瓶颈。

## 第五轮加固后复测（2026-11-07）

工作树新增恢复锚点、快照备份、旧侧车索引重建与数据读引擎路由。同机同负载口径下：

| 场景 | 复测中位数 | 变化 |
|---|---:|---|
| `Open1000` | 0.90 ms | 干净 Open 不读写锚点（META 锚点标志命中）；97 allocs/op（原 105、约 88 KB） |
| `Scan10000` | 2.99 ms | 原 5.50 ms；顺序读复用解压/去重缓冲 |
| `QueryKeyIndex` | 10.1 µs | 原 21.9 µs；批量 fd/缓冲读取，不再逐条 `Read` |
| `QueryKeyLinear` | 3.16 ms | 原 3.98 ms；线性扫描路径复用 Reader |
| `ReadRandom` | 15.5 µs | 机器存在其它负载；同轮仍快于 rosedb 17.8 µs |
| `AppendBatch512` | 1.20 ms（109 MB/s） | 受 fsync 主导；记录头 48 B 比 rosedb 长，但本轮略快于 1.24 ms |

旧侧车（v0.1.0 无 `keyIndexComplete`）不再触发全 WAL 线性扫描：首次查询只扫描
缺索引的**单段**并原子升级 `.idx`，之后直接走索引；索引溢出的段按目标 Key 做
单段定向扫描。`Stats.KeyIndexRebuilds`/`KeyIndexScans` 可观测。

## 第六轮读取路径优化（2026-11-07）

`wal v0.2.0`（发布前以临时 `replace` 联调）在第六轮移除了随机读路径上一次性的
`Reader` 结构体分配，并把记录头暂存块改为按 WAL 池化：

| 场景 | 第六轮 | 第五轮 | 说明 |
|---|---:|---:|---|
| `ReadRandom` 分配 | **1 allocs/op（261 B）** | 3 allocs/op（615 B） | 仅剩 `Record.Clone` 的记录副本；同轮 rosedb 3 allocs |
| `QueryKeyIndex` 分配 | **1 allocs/op（18 B）** | 3 allocs/op（373 B） | 批量索引读取不再逐条构造 `Reader` |
| `ReadInto` | 0 次新增分配（热身后） | 先克隆再复制 | 直接解码到池化缓冲并复制进调用方 `dst` |
| `ReadRandom` 耗时 | 8.9–9.2 µs | 15.5 µs | 同轮 rosedb 11.3–12.3 µs |
| `QueryKeyIndex` 耗时 | 6.3–7.6 µs | 10.1 µs | 同轮对比 |
| `Append` / `Batch512` / `Scan` | 0 / 0 / 11 allocs | 同左 | 写路径与顺序扫描无回退 |

同轮复测：`ReadRandom` 约 9 µs（rosedb 约 11–12 µs，3 allocs），`Append` 约
1.1–1.4 ms（fsync 主导，0 allocs），`AppendBatch512` 约 1.24–1.64 ms
（80–106 MB/s，0 allocs），`Scan10000` 约 2.9–3.2 ms（11 allocs），
`Open1000` 约 0.63–0.92 ms（97 allocs）。本轮机器仍有其它负载，绝对值有波动；
相对比较取同一轮。

`wal/zstd` 与 `wal/uring` 是可选的独立模块，不在本基准模块的默认依赖图中。需要
对比时，把本目录复制到两个仓库之外，在副本 `go.mod` 中添加到 `wal`、`wal/zstd`、
`wal/uring` 的临时 `replace`（不要提交）。WSL2（Linux 6.18）实测：uring 的批量
写分配更低（1 vs 13 allocs/op），但单 ring 串行化使随机读略慢于 pread；zstd 对
小记录有 CPU 开销，适合较大或高重复记录。两者均定位为可选后端，不改变默认路径。

## 结论

- **单条追加**：三者都被 fsync 主导；ydx 的中位数略低于另外两者，且稳态 **0 allocs/op**。
  ydx 额外提供提交标记、META 双槽与恢复截断，这些成本没有体现在稳态追加路径上。
- **批量写**：ydx 快于 tidwall，与本轮 rosedb 同量级或略快（1203 µs vs 1245 µs）；
  rosedb 的记录头更短（无提交标记与 48 B 头），每批少写约 10% 字节，因此 ydx 在
  空载/低负载时可能落后约 10%。ydx 批量写 0 allocs/op，rosedb 为 513。
- **随机读**：第六轮同轮 8.9–9.2 µs，快于 rosedb 11.3–12.3 µs；固定
  **1 allocs/op**（仅记录副本）+ 池化读缓冲，需要完全避免副本时用 `ReadInto`
  写入调用方缓冲；并在 Windows 上绕过 `os.File.ReadAt` 的文件指针保存/恢复。
- **顺序扫描**：ydx 2.99 ms 比 rosedb 77.6 ms 快约 26 倍，且全程 11 次分配；
  tidwall 更快是因为整段在内存。
- **Key 查询**：开启 `WithKeyIndex` 且相关分段索引完整时走 LSN 列表，比线性扫描快
  约两个数量级；旧侧车/检查点前缀/溢出时只扫描并升级**单个分段**，不再回退全 WAL
  线性扫描，结果不变。
- **打开**：干净打开不再读写恢复锚点（META 锚点标志命中），`Open1000` 约
  0.6–0.9 ms（快于 tidwall 1.27 ms）；仍慢于 rosedb 0.48 ms，因为 ydx 恢复并
  校验 META/MANIFEST、决定截断与加密策略。不得为跑分牺牲恢复语义。
- **批量写**：fsync 仍占 0.85–0.95 ms；ydx 的记录头（48 B）与提交标记比 rosedb
  长，批量字节数多约 10%。这是格式完整性（LSN/时间/事务/CRC）的成本，不通过
  删减恢复所需字段来换取跑分。
- **资源边界**：写路径 0 分配；稀疏/Key 索引走 `WithIndexCacheBytes` 的 LRU，稠密偏移表
  只为最新段构建，备份完成项及时释放，cleaner 删除失败会重试并上报；
  并发突发把索引/fd 缓存推过上限时，租约结束即回收，预算不会被永久突破。

## 运行方式

本模块是运行门禁：`go.mod` 锁定已发布的 `github.com/shibingli/ydx/wal v0.3.15`，
**不得提交本地 `replace`**。直接运行：

```bash
cd benchmarks/wal
GOWORK=off go test -run '^$' -bench . -benchtime 2s -count 5
```

发布前需要本地联调时，把本目录复制到两个仓库之外的临时目录，并在副本的 `go.mod` 里加一条
开发用 `replace`（不要提交）：

```text
replace github.com/shibingli/ydx/wal => <本仓库>/wal
```

也可用 `go work` 指向两个模块，但消费方 `go.mod` 不能同时按版本号要求 `ydx/wal`，
否则工作区仍会尝试解析已发布版本。
