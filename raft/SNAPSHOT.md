# 整状态快照与 fsync 性能分析

本文聚焦 `ydx/raft` 的整状态快照（FSM 全量镜像）与持久化 fsync 路径，说明当前实现、实测数据、已完成的异步优化以及后续可继续推进的方向。

## 1. 快照路径

一次本地全量快照包含：

1. apply 协程调用 `FSM.Snapshot()`，在暂停 apply 的窗口内生成完整 `[]byte`。
2. `handleSnapshotReady` 创建 `Snapshot{Index,Term,ConfState,Data}`。
3. `FileStorage` 将镜像写入快照目录：临时文件 → 写入数据 → 计算 CRC32C 与 SHA-256 → `fdatasync` → 原子 rename → 目录 fsync。
4. 追加一条小型 WAL 快照标记并 `fdatasync`；恢复只信任带标记的镜像。
5. 压缩 WAL、清理旧快照、发布 `latestSnapshot`，供落后跟随者追赶。

整状态快照的成本主要不在编码/校验，而在：

- `FSM.Snapshot()` 的序列化时间与整份镜像驻留内存。
- 镜像文件写入与 fsync。
- 快照标记 WAL fsync。
- 快照期间 WAL 提交不能被阻塞，否则提案延迟和提交吞吐同时下降。

## 2. fsync 路径盘点

| 路径 | 频率 | 当前措施 | 可否消除 |
|---|---|---|---|
| 选举 term/vote HardState | 选举时 | 组提交；先持久化后响应 | 不可，安全性要求 |
| 提案/追加 WAL | 每批提交 | 单次 write + `fdatasync`；组提交合并 | 不可，提交需持久 |
| 快照镜像文件 | 每 N 条 | 一次遍历 CRC/SHA；`fdatasync`；rename 后目录 fsync | 不可，恢复需要 |
| 快照 WAL 标记 | 每次快照 | 小型追加 + `fdatasync` | 不可，恢复只信任标记 |
| WAL 轮转/目录 | 每段 | 新段 fsync + 目录 fsync | 不可，崩溃一致性需要 |
| 快照删除/保留 | 每次快照 | 目录操作，通常不逐文件 fsync | 可继续优化清理策略 |

Linux 上 `syncFile` 使用 `fdatasync`，避免 fsync 的元数据日志开销；快照文件同样使用 `fdatasync`，随后对目录执行 fsync 以保证 rename 持久化。

## 3. 已完成的优化

### 3.1 大型快照镜像移出 WAL 持久化关键路径

`FileStorage` 实现了可选的延迟标记路径：

- `WriteSnapshotFile` 在独立 goroutine 中写镜像并 fsync，不持有存储互斥锁，也不占用 WAL persist 协程。
- 镜像 fsync 完成后，事件循环才分配新的持久序号，并向 WAL persist 协程排队一条**仅含元数据**的小标记。
- 标记与后续 WAL 批次仍按序 fsync；快照镜像大 fsync 与 WAL 组提交重叠。
- `InstallSnapshot` 仍走同步路径：其标记会重置旧日志，不能和镜像后持久化的日志项竞争。

`TestAsyncSnapshotDoesNotBlockProposals` 验证快照文件 fsync 被阻塞时，提案仍能提交和应用。

### 3.2 WAL 组提交与 ydx/wal 委托

- 每个 `PersistBatch` 编码为一条 `ydx/wal` 记录；`Append` 在记录与提交标记
  同步完成后返回，默认策略即零 RPO。
- `PersistBatchDelay` 可开启额外组提交窗口；并发请求在 raft 持久化协程合并为
  一组，再由一次 `ydx/wal` 追加写入。
- `FileStorage` 通过 `wal.AppendDirect` 在持久化协程内直接提交，省去写队列往返；
  `ydx/wal` 的 `commitMu` 保证它与轮转、截断、关闭串行。
- `NoSync` 映射为 `SyncNever` 并设置 `WithSyncOnRotate(false)`，避免每次轮转
  刷新整个封段；raft 同时把活动段检查点间隔设得足够大（实际关闭），因为恢复
  总是全量重放记录。
- `walStore.append` 复用编码缓冲区；`ydx/wal` 负责分段轮转、组提交、稀疏索引、
  META/MANIFEST/RECOVERY 与尾部撕裂截断。
- Windows 引擎只在文件或预期偏移变化时 `Seek` 一次，随后用 `Write` 追加：
  ≤64 KiB 的批次合并为一次 `Write`，更大批次顺序 `Write` 分片。这避免了
  `os.File.WriteAt` 在阻塞句柄上每次写入保存/恢复文件指针的两次 `Seek`。
  ≥128 KiB 的记录复用负载 CRC 计算分段校验，省去第二次扫描。
- 恢复最初分两遍：第一遍只查找最新快照标记，第二遍按 LSN 重放。异步本地快照的
  标记可能晚于其基点之后的日志项，预设基点可避免把有效 WAL 误判为缺口。

当前版本恢复改为**单次读取**：同一遍内提取记录元数据与最新标记，并把日志项
负载复制进自有缓冲区（只复制负载，不复制记录头）；确定基点后再按序合并缓存的批次。
这消除了此前“标记扫描 + 全量解码”的两次读取和每条记录的整条 `Clone`，同时保持
异步标记晚于日志项时的基点预设语义。

### 3.3 快照文件读写

- 写入时用 `io.MultiWriter` 一次遍历同时计算 CRC32C 与 SHA-256，避免两次全量扫描。
- 读取时流式校验，按头部长度精确分配，不把整个文件先读入再复制。
- `FileStorage` 内存中只保留最新快照的 `Index/Term` 元数据；镜像数据通过文件发送或由调用方持有。
- `MemStorage` 持久化快照时直接接管不可变指针，不复制大负载。

### 3.4 快照追赶

- 本地压缩后内存保留 `SnapshotCatchUpEntries` 条已覆盖日志，略落后的跟随者用 AppendEntries 追赶，避免频繁整份快照传输。
- 快照超过传输帧上限时通过 `Status.Peers[].SnapshotError` 暴露，而不是静默重试。

### 3.5 标记与后续 WAL 批次合并 fsync

异步镜像完成后，事件循环分配的标记不再总是单独写一条记录。若持久化队列中紧跟着
从快照基点开始的连续日志项，`persistMarkerGroup` 把它们合并为一条 WAL 记录：

- 编码顺序保持标记在前、日志项在后；恢复先应用标记再追加剧志项。
- 合并后仍只有一次 `fdatasync`，每个本地快照少一次独立 fsync。
- 只有连续性可证明时才合并；存在索引缺口、另一个快照或标记时保持分开。
- 压缩（`Storage.Compact`）仍在合并写持久化后执行。

### 3.6 流式 FSM 与文件支持镜像

新增可选接口：

```go
type StreamingFSM interface {
    FSM
    SnapshotTo(w io.Writer) error
}
```

与 `FileStorage` 配合时：

- apply 协程创建临时镜像文件并调用 `SnapshotTo`，不再生成完整 `[]byte`。
- 临时文件写入只进入页缓存；头部写入、`fdatasync`、rename、目录 fsync 与 WAL
  标记都在事件循环之外的协程完成。
- 大镜像发布后只保留 `file`、`dataSize`、`dataOffset`；发送时按需读取。
- 小镜像或未启用分块时仍保留内存副本；文件镜像整条发送时由有界加载协程读取，
  不在事件循环上访问文件（见 3.15）。
- 失败路径删除临时文件；停止时由 WaitGroup 保证定稿协程先结束，再关闭存储。
- `InstallSnapshot` 的标记仍走同步路径以保证整段旧日志重置的顺序；加密入站镜像
  直接以最终格式暂存（见 3.14），明文入站负载暂存后经正常写入器重写。

### 3.7 分块快照传输

`Config.SnapshotChunkBytes > 0` 时，超过配置或传输帧上限的快照使用
`MsgSnapChunk` / `MsgSnapChunkResp`；为零时 `SnapshotAutoChunkBytes` 默认
4 MiB，超过该值或传输帧上限的镜像自动分块：

- 每条分块是独立传输批次，避免与其他控制消息合并后再次超过帧上限。
- 有界窗口：发送端最多同时保留 8 块 / 32 MiB 在途分块。窗口从 1 块开始，只有
  确认证明连续进展时才扩大；乱序、重复与过期确认都可恢复，确认全部丢失时按跟随者
  报告的连续偏移重启。
- 接收端允许乱序块进入有界暂存（最多 8 块 / 32 MiB）：内存镜像直接按偏移写入预
  分配负载，磁盘暂存由单个写协程按偏移顺序落盘，写完一块才确认；超过窗口的块被
  拒绝并由领导者稍后重传，不会无界分配。
- 最后一块的安装响应丢失时，领导者发送零长度探测消息；跟随者已安装则重发
  `MsgSnapResp`，未安装则从缺失偏移继续。
- 部分重组连续 60 个 tick（至少 5 秒、至多 60 秒）没有进展时丢弃并释放主机级安装
  名额；换领导者或停机同样清理。
- 文件支持的镜像逐块 `ReadAt`/`Seek` 读取，领导者峰值内存仅为一块负载。
- 接收端按存储实现选择路径：`FileStorage` 将负载暂存到磁盘并交给流式还原，内存存储
  才整体重组；乱序窗口与暂存字节都有界，协议总上限仍为 256 MiB，分块解除的是传输帧
  上限。启用快照加密时，接收端边收边写最终加密镜像，暂存文件不落明文（见 3.14）。
- 分块消息是线格式扩展，要求所有对端支持；默认自动分块（4 MiB）意味着升级前的
  旧节点无法接收大于 4 MiB 的镜像，混合版本集群应先升级全部成员，或设置
  `Config.DisableSnapshotAutoChunk` 并显式配置 `SnapshotChunkBytes`/
  `SnapshotAutoChunkBytes`。

### 3.8 安装快照期间的选票持久化

FileStorage 新增独立 `HARDSTATE` 文件，保存 term/vote/commit：

- term/vote 的持久化不再排队在 WAL 批次之后；跟随者安装大型快照时，镜像文件写入
  占用持久化协程，选票仍能直接落盘并立即应答。
- 恢复时把 HARDSTATE 与 WAL 中的硬状态合并：取最高任期，同任期保留非零选票；
  提交索引取较大值。
- 文件带 CRC，使用临时文件 + `fdatasync` + rename + 目录 fsync 原子更新；损坏
  会让恢复返回 `ErrCorrupt`，不会静默回退到更旧任期。
- 回归测试 `TestSnapshotInstallDoesNotBlockVotePersist` 在快照持久化被阻塞时
  杀死旧 leader，要求剩余节点仍能选出新 leader；修复前该测试会一直无 leader。
- 兼容性：`HARDSTATE` 自 `raft/v0.1.8` 起参与恢复。升级后不得回退到不读取该文件
  的旧版本，否则可能只加载 WAL 中更旧的 term/vote；必须回退时需保留目录并单独评估。

### 3.9 独立快照目录

`FileStorageOptions.SnapshotDir` 可把镜像放到与 WAL 不同的卷：

- WAL 仍在 `Dir/wal`，锁仍在 `Dir/LOCK`。
- 镜像写入、fsync、rename 与目录同步全部作用于 `SnapshotDir`。
- 恢复仍通过 WAL 标记找到镜像；目录不同不影响关联。
- `SnapshotDir` 应由单个存储实例独占（锁不覆盖该目录）。

### 3.10 自适应组提交窗口

`PersistBatchDelay` 现在是基础窗口而非固定值。`persistWindow` 根据：

- 实测持久批次耗时的指数移动平均（目标窗口约为 fsync 耗时的一半）；
- 当前持久化队列深度（8/32 个排队请求触发 2×/4×）；

自适应扩大窗口，并限制在 `[base, min(8*base, 5ms)]`。零值仍完全关闭额外等待。
它只影响提交确认延迟，不阻塞事件循环。

### 3.11 WAL 向量写

大日志项的写入路径由 `ydx/wal` 的平台 I/O 引擎实现：

- Unix 上未加密、未压缩的记录直接引用调用方字节，经 `writev`/`pwritev2`
  写出，避免把负载复制进 WAL 缓冲区。
- Windows 引擎把不超过 4 MiB 的分片合并到池化暂存缓冲区后一次写出；更大批次
  按分片顺序写出。
- 具体阈值与平台能力由 `ydx/wal` 维护，raft 不再保留独立的向量写实现。

### 3.12 快照校验策略

`FileStorageOptions.SnapshotChecksum`：

- 默认 `SnapshotChecksumCRC32CSHA256`：新明文镜像写为版本 4，CRC32C + SHA-256。
- `SnapshotChecksumCRC32C`：同样写版本 4，校验标志字节置零、SHA-256 字段保留为零，
  但仍写头部摘要；恢复校验 CRC 与头部摘要，检测意外损坏。
- 版本 4 明文头部由魔数、版本、索引、任期、配置长度与配置、负载长度、CRC32C、
  校验标志、32 字节负载摘要与 32 字节头部摘要组成。头部摘要覆盖此前全部头部字节
  （索引、任期、配置、标志与负载校验和），因此仅篡改头部也会被拒绝。
- 启用快照加密时写版本 5：在版本 3 加密布局上增加四字节密钥校验值（KCV）与 32 字节
  头部摘要。负载按固定明文分块逐块 AEAD，附加认证数据绑定头部前缀摘要（索引、任期、
  密钥 ID、套件、标志、salt、分块大小、KCV 与配置）、块序号、长度与结束标记，结束
  标记还绑定明文总长度。KCV 不匹配在打开任何分块前返回 `ErrInvalidKey`，缺密钥返回
  `ErrKeyNotFound`。
- 读取同时支持版本 1、2、3、4、5：版本 1 为原始 CRC+SHA 布局，版本 2 为仅 CRC 布局，
  版本 3 为无 KCV/头部摘要的加密布局；切换校验配置或升级后旧文件仍可恢复。
- 启用快照加密后，旧明文镜像只有在设置 `AllowPlaintextFiles` 的迁移期才可读取，
  避免明文降级替换。
- 代价是失去 SHA-256 的更强完整性/篡改检测（仅 CRC 模式），不改变崩溃一致性边界。

### 3.13 文件支持的堆外恢复

`FileStorage.Load` 不再把本地镜像整体读入堆：

- 返回的 `Recovery.Snapshot` 只携带 `file`、`dataSize`、`dataOffset` 与加密元数据，
  `Data` 为空；读取时仍完整校验头部摘要、负载 CRC32C/SHA-256 与每个加密分块。
- `New` 还原时，若 FSM 实现 `StreamingRestoreFSM`，直接从镜像文件（加密镜像经认证
  解密读取器）流式调用 `RestoreFrom`；否则按声明的负载长度做一次有界分配并调用
  `Restore`，不再无界 `io.ReadAll`。
- 目录锁保证同一目录只有一个进程写入，恢复期间镜像文件不会被其它进程删除或替换。
- 分块发送与整镜像发送仍按需读取同一文件；本地快照的 `SnapshotKeep` 保留策略不变。
- 导出调用方通过 `Snapshot.OpenPayload()`（`io.ReadCloser`）或 `Snapshot.Bytes()`
  读取逻辑负载，无需访问未导出字段；文件镜像就地读取，加密镜像逐块认证解密。
- FSM 返回 `(nil, nil)` 的空镜像合法：既无 `Data` 也无文件的快照按空镜像还原，
  `Snapshot.clone` 保留非空长度为零的 `Data`，因此 FileStorage 与 MemStorage 重启都
  不会把空快照误判为损坏。
- 已定稿的文件镜像可以再次 `Persist` 或 `WriteSnapshotFile`：负载经认证读取器读出后
  由目标存储重新编码为规范镜像，可用于存储迁移；就地重新编码会在重命名前释放来源句柄
  （Windows 文件句柄不带 `FILE_SHARE_DELETE`）。

### 3.14 加密分块安装直接写最终镜像

启用 `EncryptSnapshots` 时，入站分块快照不再先以明文暂存再重写：

- `FileStorage` 实现 `SnapshotImageStager`：收到第一个分块时创建最终格式的加密镜像
  写入器，每个分块到达即经 `snapshotSealWriter` 封装进临时文件，暂存文件从磁盘层面
  不含明文；写入器关闭时清空明文缓冲。
- 最后一块到达后 `Commit` 在独立协程完成封存、`fdatasync`、重命名；fsync 不占用
  Raft 事件循环，完成结果经 `snapshotFileCh` 回到事件循环再写标记。
- 标记写入前，镜像已登记到存储；`Persist` 通过登记表识别该镜像并跳过重写。若标记
  写入失败，未引用镜像会被删除。`Close` 还会删除所有仍登记但永远等不到标记的镜像
  （粘性持久化失败、关闭与定稿竞争等场景）。
- 中止、槽位释放、`MaxSnapshotReceiveBytes` 与 `NodeHost` 安装名额上限保持不变；
  崩溃遗留的临时文件仍由启动清理处理。
- 明文存储继续使用原有暂存路径；只有新安装使用加密暂存。

### 3.15 整镜像发送移出事件循环

未启用分块、但可整条发送的文件镜像不再在 Raft 事件循环上读取与哈希：

- 事件循环先在元数据层面拒绝无法适配传输帧上限的镜像，然后把读取请求交给单个有界
  加载协程；心跳、选举与 `ReadIndex` 不再被大文件读取阻塞。
- 加载完成后事件循环校验领导者任期、传输状态与 `latestSnapshot`；被更新安装取代的
  过期结果直接丢弃，不会把跟随者回退到更旧基点。
- 读取/校验失败写入 `Status.Peers[].SnapshotError`，由正常重试间隔再次尝试；内存
  镜像仍同步发送，避免小镜像增加一次协程往返。

### 3.16 分块上限的固定开销缓存

`snapshotChunkLimit` 需要把 `ConfState` 编码为保守的帧开销。该编码现在按镜像身份
（索引 + 任期）缓存：一次传输开始时计算一次，后续每个分块只读取缓存值。大配置与
大量分块时不再重复分配与扫描配置字节，行为与之前完全一致。

### 3.17 Windows 目录同步

`syncdir_windows.go` 使用 `FILE_FLAG_BACKUP_SEMANTICS` 打开目录并调用
`FlushFileBuffers`，使快照/HARDSTATE 的 rename 元数据在 NTFS 上持久化：

- 优先以 `GENERIC_READ|GENERIC_WRITE` 打开；只读卷或受限 ACL 回退到只读句柄。
- `ERROR_INVALID_FUNCTION`、`ERROR_NOT_SUPPORTED` 以及只读句柄的
  `ERROR_ACCESS_DENIED` 按尽力而为处理，与 Unix 的 `EINVAL`/`ENOTSUP` 策略一致；
  其它错误仍上报为存储失败。

## 4. 实测（Windows/i9-10980HK，Go 1.27.3）

### WAL fsync（旧实现 vs ydx/wal + 联动优化）

`benchmarks/raft`，交替运行新旧实现，`-benchtime=1s -count=4`，benchstat 中位数。
同机同期对比，避免 SSD 状态漂移：

| 模式 | 批大小 | 旧实现 ns/op | 新实现 ns/op | 变化 |
|---|---:|---:|---:|---:|
| sync | 1 | 1,671,000 | 1,673,000 | ~0% |
| sync | 128 | 1,728,000 | 1,932,000 | +12% |
| nosync | 1 | 4,093 | 800 | **-80%** |
| nosync | 128 | 13,310 | 6,400 | **-52%** |

同步路径由设备同步主导；本机 SSD 在压测期间波动可达 2×，sync 批 1 持平，
批 128 的差异不具统计显著性（p=0.886）。第二轮优化为 NoSync 增加自适应写缓冲：
`wal.SizePolicy` 自动模式按 CRC 扫描/合并成本、观测写延迟与批次大小直方图决定
CRC 合并阈值、暂存合并阈值与写缓冲大小，所有阈值也可用 `wal.WithSizePolicy`
手动固定。缓冲让未同步追加先复制进用户态缓冲，并按“复制成本对比写系统调用成本”
限制吸收的最大批次，仅在 Sync、轮转、截断、备份捕获、打开读取器或 Close 时写出；
读取器存在期间暂停缓冲。此前 4.1 µs 的 batch1 成本中 86% 是 `WriteFile` 系统
调用，缓冲后降到约 0.8 µs。`SyncAlways` 绕过缓冲区。上表 nosync 行采用当前
Windows 16 逻辑核主机的 `-count=3` 中位数。

### 快照文件

| 场景 | 8 MiB |
|---|---:|
| 写入 sync | ~33.9 ms（约 247 MB/s） |
| 写入 nosync | ~31.2 ms（约 269 MB/s） |
| 读取并校验 | ~32.4 ms（约 259 MB/s） |
| 写入分配 | 47 allocs/op |
| 读取分配 | 69 allocs/op |

这些数值受本机磁盘与页缓存影响，仅用于比较路径；正式发布应使用 Linux NVMe 与 benchstat。

### 大日志项

`BenchmarkYdxFileStorageLargeEntry`，同一组交替运行（n=4 中位数）：

| 模式 | 大小 | 旧实现 | 新实现 | 变化 |
|---|---:|---:|---:|---:|
| nosync | 256 KiB | 164.1 µs | 144.7 µs | **-12%** |
| nosync | 1 MiB | 680.0 µs | 653.2 µs | **-4%** |
| sync | 256 KiB | 1.957 ms | 1.774 ms | **-9%** |
| sync | 1 MiB | 2.848 ms | 3.607 ms | +27%（fsync 波动） |

Windows 引擎在文件或预期偏移变化时只 `Seek` 一次，随后用 `Write` 追加；≤64 KiB
合并为一次写，更大批次顺序写分片。≥128 KiB 的记录复用负载 CRC 计算分段校验，
省去第二次扫描。Unix 上未加密/未压缩记录直接引用调用方字节并经 writev 写出。
大日志项整体已与旧实现持平或更快。

### 恢复

`BenchmarkYdxFileStorageRecovery`（新增，NoSync，64 B 日志项，单条记录/批）：

| 批数 | 恢复耗时 | 分配 |
|---:|---:|---:|
| 1,000 | 2.63 ms | 5,174 allocs |
| 10,000 | 14.9 ms | 50,197 allocs |
| 50,000 | 57.8 ms | 250,221 allocs |

恢复分两遍扫描：第一遍只定位最新快照标记，第二遍重放；第二遍每条记录一次
Clone，供解码后的 `Entry.Data` 安全持有。

### 三节点持久化

`BenchmarkYdxThreeNodeDurable`，1s 采样：

| 模式 | 顺序 ns/op | 并发 ns/op |
|---|---:|---:|
| sync | 2.51 ms（约 398 ops/s） | 1.74 ms（约 576 ops/s） |
| nosync | 51.7 µs（约 19.3k ops/s） | 5.44 µs（约 184k ops/s） |

## 5. 后续可继续优化的方向

1. **流式恢复**：增加可选的 `FSM.RestoreFrom(io.Reader)` 与分块落盘接收，让跟随者
   边收边写临时镜像，而不是在内存重组完整 256 MiB 负载；需要先校验后应用，或引入
   分块校验与临时文件校验。
2. **非分块大镜像的异步单条发送**：当前未启用分块的文件镜像会在事件循环上整体读取；
   可增加读取协程，把单条 `MsgSnap` 的加载移出事件循环。启用分块已避免该问题。
3. **分块读取移出事件循环**：`sendSnapshotChunk` 的文件读取仍在事件循环；可预热
   页缓存或增加专用读取协程，进一步降低超大分块（>8 MiB）对心跳的抖动。
4. **更大的分块重组上限**：当前接收端仍受 256 MiB 协议上限约束；可增加
   `MaxSnapshotBytes` 配置并把重组缓冲落到临时文件。
5. **mmap / 页对齐读取**：对只读镜像使用 mmap 或 `O_DIRECT` 对齐读取，减少一次
   内核到用户态复制；需要处理文件截断、页对齐和跨平台差异。
6. **快照镜像 writev**：镜像头部与负载已在一次 `write` 中写出；可评估 `writev`
   或 `copy_file_range` 对超大镜像的收益，但当前实测主要受 `fdatasync` 限制。
7. **独立快照目录的多实例锁**：当前锁只覆盖 `Dir`；若多个存储实例共享同一个
   `SnapshotDir`，需要额外的目录锁或配置校验。
8. **自适应快照间隔**：根据 WAL 增长率、恢复时间目标与状态大小动态选择
   `SnapshotEntries`，而不是固定条数。

## 6. 参数建议

- 生产启用 fsync；`NoSync` 仅用于基准/临时测试。
- 高并发提交优先增大批处理收益：`PersistBatchDelay` 可从 50–200µs 开始压测，观察
  p99 提案延迟与 fsync 次数；新的自适应窗口会在 fsync 较慢时自动向上扩展。
- 快照间隔 `SnapshotEntries` 过小会造成频繁整份镜像 fsync；过大则恢复时间和 WAL
  体积增加。按状态大小与可接受 RTO 选择。
- 大状态优先实现 `StreamingFSM.SnapshotTo`，并显式设置
  `SnapshotChunkBytes`（建议 1–8 MiB）；不设置时 `SnapshotAutoChunkBytes`
  默认 4 MiB 自动分块。分块要求所有对端升级到支持 `MsgSnapChunk` 的版本。
- 对 GB 级状态，优先采用流式快照、分块传输与独立快照磁盘；仅 CRC 校验可在 CPU
  成为瓶颈时启用，但会失去 SHA-256 的更强完整性。

## 7. 新增配置速查

| 配置 | 默认 | 作用 |
|---|---|---|
| `Config.SnapshotChunkBytes` | 0 | 显式启用分块快照，值为单块目标负载字节数 |
| `Config.SnapshotAutoChunkBytes` | 4 MiB | 自动分块阈值与负载大小；仅在 `SnapshotChunkBytes` 为零时生效 |
| `GroupConfig.SnapshotChunkBytes` | 0 | NodeHost 组的对应配置 |
| `Config.PersistBatchDelay` | 0 | 组提交基础窗口；零关闭，实际窗口自适应 |
| `FileStorageOptions.SnapshotDir` | 空 | 快照镜像独立目录，空为 `Dir/snapshots` |
| `FileStorageOptions.SnapshotChecksum` | CRC32C+SHA256 | 选择新镜像的校验组合（CRC32C 仅校验或 CRC32C+SHA256） |
| `FileStorageOptions.Encryption` | 关闭 | 快照/WAL/HARDSTATE 静态加密与密钥轮换 |
| `FileStorageOptions.SnapshotKeep` | 2 | 保留的快照文件数量 |
| `Config.SnapshotCatchUpEntries` | 256 | 内存中保留的追赶日志条数 |

兼容性提示：`SnapshotChunkBytes > 0` 或默认自动分块（`SnapshotAutoChunkBytes`
默认 4 MiB）会发送新的 `MsgSnapChunk` / `MsgSnapChunkResp` 消息类型，所有对端必须
先升级；显式把 `SnapshotChunkBytes` 设为不小于镜像的值可避免额外分块，但无法放入
单个传输帧的镜像仍会被拆分。明文快照
新文件使用版本 4，加密快照使用版本 5；读取端仍兼容版本 1/2/3，但旧版本节点无法
读取版本 4/5。需要回退旧版本时应在升级前保留 CRC+SHA 配置、关闭加密或先创建兼容
快照。
