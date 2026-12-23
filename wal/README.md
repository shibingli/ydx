# ydx/wal

通用、分段、可崩溃恢复的 Go 预写日志（WAL）。单目录、零外部服务、纯 Go、无 cgo。

- 模块路径：`github.com/shibingli/ydx/wal`
- 包名：`wal`
- 默认持久性：`SyncAlways`（零 RPO）
- 默认算法：AES-256-GCM（可选）+ SHA-256（默认）
- 支持平台：Linux / macOS / Windows（amd64 / arm64）

## 快速开始

```go
package main

import (
    "context"
    "log"

    "github.com/shibingli/ydx/wal"
)

func main() {
    w, err := wal.Open("/var/lib/app/wal")
    if err != nil {
        log.Fatal(err)
    }
    defer w.Close()

    ctx := context.Background()
    lsn, err := w.Append(ctx, wal.Record{
        Key:  []byte("user:1"),
        Data: []byte(`{"name":"alice"}`),
    })
    if err != nil {
        log.Fatal(err)
    }

    rec, err := w.Read(lsn)
    if err != nil {
        log.Fatal(err)
    }
    log.Printf("read %d: %s", rec.LSN, rec.Data)
}
```

## 核心能力

| 能力 | 说明 |
|---|---|
| 组提交 | 单写协程把并发 `Append` 合并为一次位置写 + 一次同步 |
| 提交标记 | 每批末尾一条标记；恢复按已确认水位截断撕裂尾 |
| 分段 | 按大小/时间/记录数轮转；封段写 `.idx` 侧车 |
| 低 RTO | MANIFEST 分片 + 段摘要 + 检查点侧车，启动不扫描全部历史；恢复与索引重建使用 256 KiB 缓冲顺序扫描，而非每条记录两次位置读 |
| 事务 | 日志级 ACID；快照隔离；声明键的 Serializable OCC |
| 加密 | AES-256-GCM / SM4-GCM；HKDF 派生；KCV 检测同 ID 换钥 |
| 元数据认证 | 可选显式密钥或加密密钥环派生；META/锚点/TAIL/`.idx`/`.bak`/`BACKUP.snap`、v10 MANIFEST `.mac`（链式+封印）与段 `.att` 的 HMAC-SHA256；备份段另有内容 HMAC |
| 持久高水位 | 可选独立双槽 `TAIL`；外部截断或旧副本回滚返回 `ErrLSNRollback`，默认关闭 |
| 压缩 | 内置记录级 flate；可通过 `Codec` 接口注册 zstd 等其他算法 |
| 去重 | 段内内容去重 + `AppendOnce` 幂等 LRU |
| 流式 | `AppendStream` / `StreamReader`，恒定内存 |
| 备份 | 异步封段备份、`.bak` 标记、`BackupVerifier`、本地 `DirBackup`；`BackupNow` 发布含元数据的 `BACKUP.snap` |
| 定时备份 | 可选独立模块 `wal/cronbackup`：用 ydx/cron 调度 `BackupNow`，校验备份目标、默认跳过重入 |
| 恢复 | `RestoreDir`/`RestoreBackup` 原子还原完整备份集 |
| 自愈 | 独立恢复锚点（双槽原位写）+ 段头/侧车扫描；清理创建期残缺段；可写打开清理无对应 `.wal` 的孤儿 `.idx`/`.bak`；空段头原子替换；META、MANIFEST、锚点全失时默认重建 |
| 缺口 | 有序缺口区间集合持久化到锚点；默认自动接受并报告，可关闭自动修复 |
| 保留 | 自动保留（年龄/总量），严格从最旧段开始 |
| 读取 | `Reader`/`Follow`/`Scan`/`Query`/`ReadInto`，并发读；随机读 1 alloc；封段与活动段的 Key 索引都会直接服务精确查询，旧侧车按需重建 |
| 只读 | 共享目录锁；除缺失锁文件外不写入、不截断、不删除 |

## 磁盘格式版本（统一，强制）

所有磁盘产物——段头、MANIFEST 记录、META 槽、恢复锚点、TAIL 槽、`.idx` 侧车、
`.bak` 标记、`BACKUP.snap` 与段认证旁挂 `.att`——共享同一个 `FormatVersion`
（当前 **10**），并在各自 `flags` 的最高位写统一标记 `formatFlagUnified`。不再有
按产物各自编号的版本号。

- **写方**总是写当前最高版本；无 MAC 时只清认证标志，不降版本。
- **读方**接受 `[FormatVersion-3, FormatVersion]`（当前 `[7, 10]`）；窗口之外、
  缺少统一标记或未知 `flags` 一律 `ErrUnsupported` 失败关闭。
- 统一之前的分散版本（META v3、侧车 v3、锚点 v2、`BACKUP.snap` v8 等）不在读取
  范围内：本仓库不携带历史数据，旧目录需用旧版本导出后重建。
- 任何格式变更必须提升 `FormatVersion`、为窗口内每个旧版本保留解码分支、新增
  “旧版本可读、窗口外拒绝、写方写最高版本”的测试，并同步本文档与 `docs.go`。
- 实现与常量见 `format.go`；框架级规则见仓库根 `CLAUDE.md` §3。

### 备份双版本

`BACKUP.snap`、`.bak` 标记与 MANIFEST 记录同时携带两个版本：

- **`FormatVersion`**（容器格式版本）：描述字节布局、尾部与标志位置；当前 **10**。
- **`BackupDataVersion`**（备份数据语义版本）：描述分段/LSN/高水位/缺口字段的含义
  与恢复规则；当前 **3**，存放在快照头部保留区（`bsOffReserved`）、`.bak` 标记的
  保留字段与每条 MANIFEST 记录的保留字段。同一 MANIFEST 内所有记录的数据版本必须
  一致。v3 在备份段条目末尾增加 32 字节 `SegmentHMAC`（覆盖
  `walID||seq||size||完整段字节`），使能改写备份段文件的攻击者无法再用 CRC32
  线性方程伪造内容。

两者独立演进：布局变化提升 `FormatVersion`，数据语义变化提升 `BackupDataVersion`，
两者都变则同时提升。写方总是写两者最高值；读方分别接受
`[FormatVersion-3, FormatVersion]` 与
`[max(1, BackupDataVersion-3), BackupDataVersion]`，任一越界都以 `ErrUnsupported`
失败关闭。不得用其中一个版本代替另一个。

数据版本迁移：提升 `BackupDataVersion` 时必须为兼容窗口内的每个旧版本保留转换器
（`convertManifestDataVersion` / `convertBackupSetDataVersion`），且只允许提升到
当前版本；目标为其它版本、来源为窗口外或未来版本都返回 `ErrUnsupported`，不得
panic。`v1→v2` 与 `v2→v3` 都是恒等转换：字段含义与恢复规则不变，v2 增加持久见证
与强制校验，v3 增加段级 HMAC。可写 `Open` 对旧数据版本先转换、再随格式版本重写
全部分片（迁移摘要必须与转换后的视图一致）；只读 `Open` 允许读取旧数据版本且不
重写。`EncodeBackupSet` 先转换显式旧数据版本再写当前版本，未设置（0）按当前版本
处理；恢复接受窗口内的旧数据版本并在发布前转换。捕获要求 MANIFEST 视图已是当前
数据版本，否则 poison 并拒绝发布。

旧快照（v1/v2）没有段级 HMAC，恢复时必须显式传入
`WithAllowLegacyBackupSegments`，否则返回 `ErrAuth`；显式允许时仍会校验 CRC 并
重建段 `.att`。v3 快照缺少段 HMAC 直接失败关闭，不得静默降级。

严格性例外：`.bak` 标记只接受**当前**容器版本与当前数据版本，旧标记视为过期并触发
安全重传（标记是可再生成的凭据，不做就地迁移）。恢复会把窗口内的旧段头迁移为当前
版本、丢弃无法在恢复密钥策略下认证/解码的旧侧车，并写出当前版本的 META、锚点与
TAIL。

### 低版本升级迁移

提升 `FormatVersion` 时，必须在对外提供写入前完成迁移：

1. 读取并校验旧版本全部产物（仅在兼容窗口内）。
2. 重写可变元数据与索引（META、锚点、TAIL、MANIFEST、侧车）到新版本；`.bak` 标记
   是可再生成的凭据，按当前版本重新生成（旧标记先安全失效并触发重传）；
   不可变封段保持只读，并在窗口内继续按旧版本读取，不做原地改写。
3. 迁移后做本地全量校验：`walID`、`firstLSN`/`nextLSN`/`nextSeq`/`commitSeq`、分段
   摘要与侧车索引必须与迁移前一致。实现先校验编码结果再替换：MANIFEST 使用暂存分片，
   重写后重读规范摘要并校验每个 `.mac` 标签，摘要或标签不一致会恢复旧分片；META/
   锚点/TAIL/侧车在写入前校验编码字节。校验失败时保持旧数据并拒绝服务；若进程在替换
   过程中崩溃，遗留的 `.rebuild` 标记会让下一次 `Open` 回退目录扫描重建。
4. 多副本组件（如 raft）必须在每个副本完成迁移后收集 `MigrationReport`，用
   `CompareMigrationReports`/`CompareMigrationReportGroups` 确认所有副本的
   `ToFormatVersion`/`ToBackupDataVersion` 一致且没有 `Pending` 迁移后才切换。
   WAL 内容摘要、walID、LSN 与分段布局在独立副本间天然不同，不能用于跨副本相等
   判断；数据一致性由上层共识/状态机负责。
5. 切换后不再写旧版本；旧版本产物只读，直到被保留策略回收。

当前统一版本为 10，兼容窗口为 `[7, 10]`。v7–v9→v10 的迁移已实现：读取并校验旧
记录后，以 v10 重写全部分片并生成链式 `.mac`，再重读规范摘要、逐条校验链与封印；
封段逐段扫描一次并写 `.att`，重读校验后置 `metaFlagAttested` 粘性位。任何摘要、
标签或 `.att` 不一致都恢复旧数据并拒绝服务。v9 的 24 字节 `.mac` 头在窗口内仍可
读取（无链、无封印），下次可写打开迁移为 v10。迁移测试覆盖 7/8/9→10、v9 MAC
窗口、检查点摘要、备份数据版本 1/2→3、只读不重写与窗口外拒绝。

### 迁移报告与多副本校验

`Open` 成功后可通过 `(*WAL).MigrationReport()` 取得 `MigrationReport`：

```go
r := w.MigrationReport()
fmt.Println(r.FromFormatVersion, r.ToFormatVersion,
    r.FromBackupDataVersion, r.ToBackupDataVersion,
    r.Migrated, r.Pending, r.ManifestDigest)
```

- `From*` 是本次 Open 观测到的最低旧版本；没有旧产物时为 0。
- `ToFormatVersion` 恒为本构建的 `FormatVersion`；`ToBackupDataVersion` 是目录
  当前的数据语义版本（只读打开旧数据时可能仍是旧版本）。
- `Migrated` 表示可写 Open 实际重写了旧产物或转换了数据版本；`Pending` 表示
  观测到旧产物但因只读打开未迁移。`Pending` 的目录不能参与副本切换。
- `ManifestDigest` 是 Open 完成时 MANIFEST 视图 + META + TAIL + 分段摘要的规范
  SHA-256，只用于同一目录迁移前后或副本拷贝的本地校验；不同副本独立创建时
  walID、LSN、分段布局不同，摘要天然不同，**不得**用于跨副本相等判断。
- 多副本升级流程：逐个副本以可写方式 Open → 收集每个副本的报告 →
  `CompareMigrationReports` 校验目标版本一致且没有待迁移 → 全部一致后切换。
  数据一致性由上层（如 Raft 日志/状态机）校验；本 API 只证明“所有副本都已升级
  到同一格式/数据版本”。

```go
reports := []wal.MigrationReport{report1, report2, report3}
if err := wal.CompareMigrationReports(reports); err != nil {
    // errors.Is(err, wal.ErrMigrationMismatch)
}
```

`CompareMigrationReports` 只比较 `ToFormatVersion`/`ToBackupDataVersion` 并确认
每份报告已完成迁移（`Pending=false`，观测到旧版本时必须 `Migrated=true`）；
`ManifestDigest`、walID、LSN 与分段布局不参与比较。多组场景使用
`CompareMigrationReportGroups`：每个副本一份“组 → 报告”映射，任一副本缺组即报错。

```go
if err := wal.CompareMigrationReportGroups(replica1, replica2, replica3); err != nil {
    // 缺组或版本不一致
}
```

## 持久性语义

`SyncAlways` 下，`Append` 返回成功意味着：

1. 记录字节已写入活动段；
2. 文件已执行平台对应的同步调用（Linux `fdatasync`/`RWF_DSYNC`、macOS
   `F_FULLFSYNC`、Windows `FlushFileBuffers`）；
3. 若本批涉及新段，段头与目录项已同步（Windows 目录项为尽力而为）。

`SyncInterval` / `SyncNever` 明确降低保证：在对应 `Sync()` 成功前，已返回但未同步的记录可能丢失。
例外是 `Truncate`/自动保留：在持久化截断水位前会先同步已确认记录，避免掉电后 META
高水位超前于实际数据。

**边界**：提交标记的 CRC 链用于区分“尾部撕裂”和“已确认前缀损坏”。扫描到坏记录后会继续检查其后是否存在自身 CRC 有效的提交标记：存在则返回 `ErrCorrupt`，不再把已确认批次当作未确认尾部截断；该判断同样覆盖检查点前缀之后的损坏。只有坏记录之后没有任何有效标记时才按撕裂尾处理。结构合法但摘要不一致的提交标记若其后还有有效标记，同样报告 `ErrCorrupt`。**恢复中的存储 I/O 错误（EIO、驱动重试等）与格式错误严格区分**：I/O 错误立即以 `ErrStorage` 中止打开，绝不触发截断；只有 `EOF`/短读才视为未确认尾部。检查点摘要只证明其已同步前缀，前缀之后的未同步尾仍可被截断；完整封段的可信性只来自持久化的 `DataSynced` 证据，不再取决于打开方的 `WithSyncOnRotate` 选项。`Verify` 会重新校验每条记录。零 RPO 承诺针对遵守 flush 语义的存储上的进程/主机崩溃，不针对任意介质位腐。加密记录的单条 AEAD 能检测篡改，但不保证日志不可截断/不可删除。

## 事务

```go
tx, err := w.Begin(ctx, wal.WithTxnIsolation(wal.IsolationSerializable))
if err != nil { return err }
if err := tx.Append(ctx, wal.Record{Key: []byte("a"), Data: v}); err != nil {
    _ = tx.Rollback()
    return err
}
if err := tx.WriteKey([]byte("a")); err != nil {
    _ = tx.Rollback()
    return err
}
info, err := tx.Commit(ctx)
```

- 未提交数据永不进入 WAL；`Commit` 是一个逻辑提交批（数据 + 事务控制 + 批提交标记 + 一次同步）。
- 默认 `IsolationSnapshot`；`IsolationSerializable` 需要 `ReadKey`/`WriteKey` 声明键，做有界 OCC。
- `WithSerializableDurability(true)` 把写键摘要持久化到事务控制记录，重启后可重建冲突窗口。
- `TxnMaxBytes` 默认 4 MiB（每条记录另计 96 字节缓冲开销）；`TxnMaxRecords` 默认 1,000,000。
- `Tx` 不是多协程安全的；一个 `Tx` 同一时刻只应由一个 goroutine 使用。

## 加密

```go
ring, err := wal.NewKeyRing(1,
    wal.Key{ID: 1, Suite: wal.SuiteAESGCM, Bytes: aesKey32},
    wal.Key{ID: 2, Suite: wal.SuiteSM4GCM, Bytes: sm4Key16},
)
w, err := wal.Open(dir, wal.WithEncryption(ring))

// 轮换：先封段，再切换后续记录的密钥
err = w.SetActiveKey(2)
```

- 同一 WAL 禁止明文/密文混用；加密策略由 META 权威决定。
- 记录头保持明文（LSN/时间/长度/flags/keyID/nonce）；Key/Data 内容加密。
- `WithKeyIndex(true)` 与加密组合默认拒绝，需显式 `WithPlaintextKeyIndex(true)`。
- ASCII 密钥环会深拷贝；派生密钥在最后一个读租约退出后清零。

## 压缩、去重、幂等

```go
w, _ := wal.Open(dir,
    wal.WithCompression(wal.Compression{
        Active:   1,
        Codecs:   []wal.Codec{wal.FlateCodec(6)},
        MinBytes: 1 << 10,
    }),
    wal.WithContentDedup(wal.DedupOptions{MinBytes: 1 << 10}),
    wal.WithIdempotency(wal.IdempotencyOptions{MaxEntries: 65536}),
)
```

- 压缩率不足时自动存原文；解压输出必须精确等于原始 `keyLen+dataLen`。
- 内容去重只引用**同一活动段内**更早的普通记录，轮转/截断天然安全。
- 当前统一格式禁止事务内写去重引用；事务记录按普通记录存储，之后未开启事务的
  `Append` 仍可把已提交的事务记录作为去重目标。
- `AppendOnce` 命中相同内容返回原 LSN 与 `duplicate=true`；内容不同返回
  `ErrIdempotencyConflict`。幂等窗口仅内存，重启清空。

## 流式

```go
info, err := w.AppendStream(ctx, r)
sr, err := w.NewStreamReader(info)
defer sr.Close()
_, err = io.Copy(dst, sr)
```

- 默认 1 MiB/块；每块是一条普通记录；end 记录标记完整。
- 不承诺单条流原子可见；中途失败留下无 end 的块，读取返回
  `ErrStreamIncomplete`。
- `Tx.AppendStream` 把块复制进事务缓冲，受 `TxnMaxBytes` 限制。

## 备份与保留

```go
w, _ := wal.Open(dir,
    wal.WithBackup(wal.DirBackup("/backup/wal")),
    wal.WithRetention(wal.Retention{MaxBytes: 100 << 30}),
)
err := w.BackupNow(ctx) // 轮转活动段并等待其备份完成
```

- `FlushBackups(ctx)` 只排空封段上传，不发布元数据快照。
- `BackupNow(ctx)` 轮转活动段、等待全部引用分段，并调用目标的
  `SnapshotBackup` 原子发布 `BACKUP.snap`；该文件是完整恢复集的提交点，包含
  `walID`、`firstLSN`/`lastLSN`/`nextLSN`、`nextSeq`、`commitSeq`、加密策略、
  KCV、缺口区间与全部 `SegmentMeta`。未实现 `SnapshotBackup` 的目标返回
  `ErrUnsupported`。
- `.bak` 是“已备份”的持久证据；`DirBackup` 同时实现 `BackupVerifier` 与
  `SnapshotBackup`。发布快照前会校验每个分段的大小与 CRC；任何分段未完整上传
  都不会被快照引用。已有 `.bak` 但目标实现 `BackupVerifier` 且校验失败时，该
  标记不被信任：worker 会重新上传分段并重写标记，避免远端对象丢失后永远不再
  上传。默认每次 `BackupNow`/保留检查都会完整重读并重算目标 CRC（只有完整读取
  才能发现保持大小与修改时间的就地损坏）；单次 `BackupNow` 内校验与快照阶段
  共享结果（目标实现 `VerifyBatcher`），每个引用目标每次调用最多读一次。新上传的
  副本会先按目标字节重算 CRC，与封段摘要不一致时上传失败、不进入校验缓存，也
  不会被快照引用（损坏的源段不会发布为完整恢复集）。
  `WithBackupVerifyCacheTTL(d)` 可显式允许跨调用复用校验结果，以检测窗口换取
  更少目标 I/O；`Stats.BackupVerifyCRCReads` 与 `Stats.BackupVerifyCacheHits`
  暴露完整读取与复用次数。
- 当源的 `nextLSN`/`commitSeq` 高于最后封段（NoSync 尾部丢失或已接受缺口）时，
  `BACKUP.snap` 在统一版本下用 flags 记录 tail 高水位、把尾区间写入 `Gaps`。恢复后的
  META/TAIL 从该高水位继续，绝不复用已确认 LSN；窗口外版本返回 `ErrUnsupported`，
  不会静默恢复到较低水位。没有尾缺口时字段为零，不改变版本。
- 备份待办使用按到期时间排序的堆与 O(1) 待办计数，封段与唤醒不再扫描全部条目。
- 自动保留必须看到匹配当前 `Backup.Target()` 的有效 `.bak`；目标实现
  `BackupVerifier` 时还要通过 `Verify`（目标对象存在且大小/CRC/walID 匹配）才
  删除。严格从最旧段开始，遇到未备份段停止。远程目标未实现 `BackupVerifier`
  时，自动保留的可靠性仅与远端一致，建议删除前人工或外部校验。
- 待办分段被 `Truncate` 退休时标记为 deleted 并立即移出待办；worker 在打开
  前检查该标记，已删除/ENOENT 视为终态跳过，不重试、不调用 `ErrorHandler`。
  `FlushBackups` 是非严格排空：等待期间被退休的分段直接忽略。`BackupNow` 是
  严格语义：集合中的每个分段若已离开队列，必须有匹配的有效 `.bak` 标记，否则
  返回 `ErrNotFound`；发布前再次校验标记与目标对象，绝不会发布缺段的恢复集。
- `RestoreDir(ctx, backupDir, walDir)` 在私有临时目录中校验并复制全部分段、
  重建 META/恢复锚点，最后用一次 rename 发布；目标已存在且非空时拒绝。复制时
  除大小/CRC 外还校验段头的 `seq`/`baseLSN`/`walID` 与集合条目一致。备份集解码
  同时拒绝重叠的分段 LSN 区间与缺少活动 KCV 的加密集合，避免发布无法打开或
  记录归属含糊的恢复集。
  `RestoreBackup` 在还原后直接 `Open`。加密备份不需要在还原阶段提供密钥，
  打开时用 KCV 校验密钥是否正确。启用元数据 MAC 时 `BACKUP.snap` 置认证标志并带
  认证标签：`DecodeBackupSet`/`RestoreDir` 失败关闭，需使用
  `DecodeBackupSetWithMetadataKey`/`RestoreDirWithMetadataKey`，或给
  `RestoreBackup` 传入相同密钥选项。

## 只读与并发

- 一个目录只允许一个写者（目录锁）；只读打开使用共享锁。锁文件不存在且未设置
  `WithNoLock(true)` 时，只读打开会创建空锁文件作为读写双方的汇合点；这是只读打开
  唯一的写入，WAL 数据文件绝不会被写入。不允许创建文件的目录需显式 `WithNoLock(true)`。
- 需要旁路检查活动 WAL 时使用 `WithReadOnly(true)` + `WithNoLock(true)`，并接受可能读到尾部残缺。
- 读者各有独立只读句柄；`Scan`/`Query`（以及显式 `pinRange` 的 Reader）在创建时
  原子捕获分段视图与快照 FirstLSN，并持有段引用。并发 `Truncate` 之后，读者仍会
  返回启动时存在的记录，而不是按实时 `w.segments`/FirstLSN 静默跳过。
- `Reader.Next`、`Scan`、`Query` 返回的 `Record.Key`/`Data` 指向复用读取缓冲，
  仅在下次 `Next` 或回调返回前有效；需要保留请调用 `Record.Clone()`。
- WAL.Close 不等待读者；Reader 在 Close 前创建仍可读完。若跨进程删除不得影响它们，请先关闭 Reader。
- 每个 `Tx` 单协程使用；`Reader.Next` 串行化，不作为多协程并发读对象。
- 写路径 worker（writer/checkpoint/cleaner/retention）在首次写请求时按需启动；
  仅配置备份时在 Open 阶段启动备份对账。干净关闭不会为从未写入的 WAL 启动协程。

## 元数据认证与持久高水位

两项能力默认关闭，以保持 v0.3.13 的格式、读者兼容与写路径成本；启用后才会改变
磁盘格式或增加 I/O。

### 持久高水位（`WithDurableHighWater`）

- 新增独立双槽 `TAIL` 文件（`YDXHWM01`），记录 generation、`walID`、`firstLSN`、
  `nextLSN`、`commitSeq` 与 CRC。原位交替写两个槽，槽代次更高者胜，写入后 fsync；
  撕裂更新保留上一代。
- `SyncAlways` 下每个组提交在数据 fsync 之后额外做一次小型 fsync。显式 `Sync`、
  轮转、截断与 `Close` 也更新；`NoSync` 与 `SyncInterval` 下不会按批或按定时器
  更新。
- `Open` 把恢复出的 `nextLSN`/`commitSeq`/`firstLSN` 与 TAIL 比较，低于持久高水位
  时返回新的 `ErrLSNRollback`，可写与只读打开都会拒绝，绝不复用已确认 LSN。这覆盖
  “目录被外部截断到提交标记边界”以及“除 TAIL 外的目录用旧副本回滚”。**TAIL 本身
  也随旧副本一起回退时，本地见证无法区分**，必须结合远端 `BACKUP.snap` 的
  `NextLSN`、审计日志或共识存储。
- 删除全部数据与元数据文件但保留 TAIL 时，Open 以 `ErrLSNRollback` 失败关闭，绝不
  从 LSN 1 重新开始；确实要回收旧空目录时必须显式传入
  `WithResetStaleHighWater(true)`。
- `WithRollbackGuard(func(RollbackWitness) error)` 安装外部单调性见证：Open 在本地
  恢复之后、任何修复写入之前收到 `{WALID, FirstLSN, NextLSN, CommitSeq,
  DurableHighWater}`。回调可比对远端 `BACKUP.snap` 的 `NextLSN`、审计日志或共识
  存储；返回错误时 Open 以 `ErrLSNRollback` 失败。它覆盖“包括 TAIL 在内的整目录
  被替换为较旧一致副本”这一本地无法检测的场景。守卫只应拒绝**回退**；对异常**前进**
  的水位，应同时校验 `NextLSN` 不超过已知日志尾部或启用元数据 MAC。
- META 新增粘性 `DurableHWM` 标志：启用过的 WAL 即使后续 `Open` 省略该选项仍继续
  强制；旧 v0.3.13 读者看到新标志返回 `ErrUnsupported`，不会忽略 TAIL 后复用 LSN。
- 没有 TAIL 的旧目录（升级路径）允许打开，通过 `ErrorHandler` 告警并在当前恢复
  高水位建立基线；META 已记录启用却缺少 TAIL 时以 `ErrCorrupt` 失败关闭。TAIL
  双槽都不可读为 `ErrCorrupt`；TAIL 写入失败会 poison WAL，后续操作与 `Close` 返回
  该存储错误。
- `TAIL` 是本地单调见证。攻击者若同时删除 TAIL 与所有记录该功能的元数据，本地副本
  无法区分“从未启用”与“被降级”；需要跨主机保证时应结合远端备份的
  `BACKUP.snap` `NextLSN`、审计日志或共识存储。

### 元数据 MAC（`WithMetadataKey` / `WithMetadataMAC`）

- `WithMetadataKey([]byte)` 提供至少 16 字节显式密钥，经 HKDF-SHA256（info
  `ydx/wal/metadata`）扩展后启用认证；`WithMetadataMAC(true)` 为加密 WAL 从每个
  主密钥经同一 HKDF 派生元数据密钥。密钥绝不持久化。
- 认证对象：MANIFEST（v9 每分片 `.mac`）、META 槽、恢复锚点、TAIL、`.idx` 侧车、
  `.bak` 标记与 `BACKUP.snap` 共享统一 `FormatVersion`；是否带 MAC 由各产物 `flags`
  的认证位表示，不再用版本号区分。标签为截断到 24 字节的 HMAC-SHA256：META 标签放在
  原保留区 100..124，锚点、快照与侧车标签追加在 CRC 之后，`.bak` 把标签放在 CRC 之前
  并让 CRC 覆盖标签，MANIFEST 标签写入独立 `.mac` 旁挂文件；**既有槽、120 字节记录
  步长与文件大小不变**。
- MANIFEST v10 `.mac`：每个 `NNNNNNNN.mf` 对应 `NNNNNNNN.mac`，头部为 **256 字节
  双 128 字节槽**（magic `YDXMFM01`、版本/标志、walID、分片索引、记录数、rootTag、
  sealTag、活动密钥 ID、槽 CRC；崩溃只撕裂一个槽）。其后每条记录一个 24 字节标签。
  标签域分离为 `ydx/wal/manifest/mac/v2`，输入绑定
  `walID || 前一条 tag || 分片索引 || 记录索引 || 活动密钥 ID || 记录字节`，形成
  链；`sealTag` 覆盖 `walID + 分片 + 记录数 + keyID + rootTag + 最后一条 tag`。
  因此重排、跨分片搬移、尾部截断、整分片删除或改写头部字段都会失败关闭。记录
  `flags` 的 bit 6 表示该分片带 `.mac`；写方仅在启用元数据 MAC 时置位并写旁挂
  文件。追加、轮转、压缩、重写、迁移与 `SetActiveKey` 全部生成/重签链与封印。
- 读方：启用 MAC 时逐分片校验槽 CRC、链、rootTag 与 sealTag。CRC、分片索引、
  密钥 ID、链或封印不符，或标签数量多于封印计数时以 `ErrAuth` 失败关闭；写方在
  分片 fsync 与 `.mac` fsync 之间崩溃留下的短标签流、非 24 字节边界的撕裂槽只让
  MANIFEST 未认证，回退目录扫描并由可写打开重建。`.mac` 完全缺失同样只使 MANIFEST
  未认证，绝不误判为损坏。认证成功的 MANIFEST 是可信见证：分段成员、退休水位、
  封印同步证据与 `firstLSN`/`commitSeq` 可来自它并驱动恢复快路径；未认证的
  MANIFEST 仍不得驱动成员、退休、删除或水位。v9 的 24 字节头无链分支在窗口内只读
  兼容，写方不再生成。
- 段认证 `.att`：每个封段 `NNNNNNNN.wal` 对应 128 字节 `NNNNNNNN.att`（magic
  `YDXSAT01`、版本/标志、seq、baseLSN、createdNano、size、walID、segmentCRC、
  headerCRC、keyID、32 字节 HMAC，域 `ydx/wal/segment/v1`）。封段在数据 fsync 后、
  侧车与 MANIFEST 之前写入并同步；`metaFlagAttested` 粘性位表示全部封段已认证，
  置位后缺失/不匹配的 `.att` 以 `ErrAuth` 失败关闭。可写打开迁移 v7–v9 封段时
  逐段扫描一次、写 `.att`、读回校验并置位；只读打开不写。备份复制 `.att`，恢复
  重新生成；清理/退休删除；NoSync 下未同步封段不写 `.att`，恢复重扫同步后补写。
- 覆盖字段：`walID`、`firstLSN`、`nextLSN`、`commitSeq`、`gapFloor`、
  `generation`、`activeKeyID`、KCV、加密/可序列化/哈希标志、TAIL 的全部字段，
  以及备份集的 LSN/seq/walID/分段摘要。锚点标签覆盖头部、缺口列表与 CRC。
- 版本兼容：读写遵循统一规则——写方写 `FormatVersion`，读方接受
  `[FormatVersion-3, FormatVersion]`。窗口外、缺少统一标记或未知 `flags` 一律
  `ErrUnsupported`；已认证槽缺少密钥、标签错误，或同一版本上出现未认证的更新槽，
  均以 `ErrAuth` 失败关闭，绝不回退到仅 CRC。
- 边界与缓解：v10 MANIFEST 记录与链式 `.mac` 标签、封印绑定，逐条 HMAC 校验；无 `.mac` 的分片
  视为未认证，其成员、退休、封印同步证据与水位一概来自目录扫描与已认证
  META/锚点，因此伪造的仅含退休记录的分片既不能隐藏分段、也不能驱动删除或抬高水位。
  已认证 MANIFEST 本身可作为无 META/锚点时的见证，但它不提供单调性：重放旧但合法的
  MANIFEST 仍需与 `WithDurableHighWater(true)` 搭配检测。窗口外版本、未知记录或头部
  flags、截断的旧 YDRWAL01 分段均以 `ErrUnsupported` 失败关闭，不会被删除或按当前
  格式重建；`SetActiveKey` 会把全部已认证侧车与 MANIFEST 的 `.mac` 标签流立即重签为
  新活动密钥，使旧密钥可在轮换后立即退役。未认证的锚点会被视为空槽
  并在下一次持久化时用两个已认证槽覆盖，绝不把伪造水位签入认证槽；已认证锚点上的
  DurableHighWater 粘性位在重放旧 META 时仍保留，TAIL 被删除会失败关闭。单槽标签/CRC
  撕裂会回退到另一已认证槽，只有两个槽都不可用才拒绝。`WithMetadataKey` 只认证元数据，
  不认证明文记录体；需要内容完整性时必须启用 `WithEncryption` 并配合
  `WithMetadataMAC(true)`。
- `.bak` 在启用元数据 MAC 时置认证标志并写标签；MAC 目录中无认证标志的标记被视为
  过期并触发安全重传。标记只证明本 WAL 曾观察到上传成功，目标对象是否仍存在仍需
  `BackupVerifier`。
- 提供密钥时，META 与锚点同时校验；锚点缺失不降低 META 的认证要求；删除全部已认证
  元数据副本会拒绝自动修复（`ErrAuth`）。**把全部 META 槽替换为自洽的仅 CRC 槽
  （同一版本、无认证标志）同样失败关闭**，不会进入恢复删段或把伪造状态重签为认证
  槽。需要一次性升级无 MAC 的非空目录时，必须显式传入
  `WithAllowUnauthenticatedMetadata(true)`。
- 提供密钥时，`DecodeBackupSetWithMetadataKey`、`RestoreDirWithMetadataKey` 与
  `RestoreBackup` 拒绝未认证的 `BACKUP.snap`，返回 `ErrAuth`；显式无密钥恢复必须
  使用不带密钥的 `DecodeBackupSet`/`RestoreDir`。启用 MAC 的备份快照会携带
  `DurableHighWater` 与认证标志，恢复后写统一版本的 META/锚点/TAIL。
- 启用 MAC 后，无认证标志的 `.idx` 侧车视为不可信并从分段重建，认证标签错误同样
  拒绝，避免合法 CRC 的侧车静默隐藏 `Query` 结果。
- MAC 本身不提供单调性，检测“旧但合法的元数据重放”需要同时启用
  `WithDurableHighWater(true)`。密钥轮换会重写两个 META 槽、两个锚点槽、两个
  TAIL 槽与全部已认证侧车；在同时加载新旧密钥打开后，用 `SetActiveKey(当前 ID)`
  可强制完成重写，之后才能退役旧密钥。
- `BackupNow` 在启用 MAC 时写出带认证标志的 `BACKUP.snap`。`DecodeBackupSet`
  对此类快照失败关闭；使用 `DecodeBackupSetWithMetadataKey`、
  `RestoreDirWithMetadataKey`，或给 `RestoreBackup` 传入相同密钥选项
  （`WithMetadataKey`，或 `WithEncryption` + `WithMetadataMAC(true)`）完成校验与
  还原。错误密钥返回 `ErrAuth`。

## 主要选项

| 选项 | 默认 | 说明 |
|---|---|---|
| `WithSyncPolicy` | `SyncAlways()` | 持久性策略 |
| `WithSyncOnRotate` | true | 轮转前刷新待同步数据；false 时封段记录同步证据，NoSync 恢复重扫未证明的封段 |
| `WithSegmentMaxBytes` | 64 MiB | 分段大小 |
| `WithSegmentMaxAge` | 0 | 分段年龄；0 关闭 |
| `WithSegmentMaxRecords` | 0 | 分段记录数；0 关闭 |
| `WithMaxRecordBytes` | 16 MiB | 单记录上限（硬上限 1 GiB） |
| `WithQueueSize` | 4096 | 写入队列 |
| `WithMaxBatchRecords` | 4096 | 组提交记录上限（默认大于常见 512 条调用方批次，使多个并发批次共享一次 fsync；单请求仍受 `MaxBatchBytes` 约束） |
| `WithMaxBatchBytes` | 4 MiB | 组提交字节上限 |
| `WithAppendBatchLimit` | 1,048,576 条 / 64 MiB | 单次 `AppendBatch` 请求上限；超限在分配前返回 `ErrTooLarge` |
| `WithCheckpointBytes` | 8 MiB | 活动段检查点间隔 |
| `WithIndexCacheBytes` | 64 MiB | 稀疏/Key 索引 LRU 上限 |
| `WithReadFDCacheSize` | 32 | 随机读 fd 缓存 |
| `WithManifest` | true | 分片 MANIFEST |
| `WithStreamChunkSize` | 1 MiB | 流分块 |
| `WithTxnMaxBytes` | 4 MiB | 事务缓冲上限 |
| `WithTxnConflictWindow` | 65536 | Serializable 窗口 |
| `WithSerializableDurability` | false | 持久化写键摘要 |
| `WithKeyIndex` | false | 内存 Key 索引 |
| `WithEncryption` | nil | 密钥环 |
| `WithMetadataKey` | nil | 显式元数据认证密钥（≥16 字节）；提供即启用 MAC |
| `WithMetadataMAC` | false | 加密 WAL 经 HKDF 派生元数据密钥并启用 MAC |
| `WithDurableHighWater` | false | 独立双槽 `TAIL` 持久高水位，检测外部截断/旧副本回滚 |
| `WithRollbackGuard` | nil | 外部单调性见证；检测包括 TAIL 在内的整目录回退 |
| `WithAllowUnauthenticatedMetadata` | false | 仅用于一次性升级无 MAC 的旧目录；默认失败关闭 |
| `WithResetStaleHighWater` | false | 允许回收带陈旧 TAIL 的空目录；默认 `ErrLSNRollback` |
| `WithMaxSegmentReadBytes` | 0（≥1 GiB） | 读取/恢复单段大小上限，防超大稀疏文件扫描 |
| `WithWriteBuffer` | 0（关闭） | 用户态写缓冲；`-1` 启用自适应缓冲，适用于非 SyncAlways |
| `WithCompression` | 关闭 | 记录级压缩 |
| `WithContentDedup` | 关闭 | 段内内容去重 |
| `WithIdempotency` | 关闭 | `AppendOnce` 幂等窗口 |
| `WithBackup` | nil | 异步备份 |
| `WithBackupVerifyCacheTTL` | 0 | 跨调用校验缓存时长；0 表示每次完整重算 CRC |
| `WithRetention` | 关闭 | 自动保留 |
| `WithReadOnly` | false | 只读 |
| `WithAllowLSNGaps` | false | 有损恢复 |
| `WithAutoRepair` | true | 元数据丢失时从段头/侧车/锚点自动重建并记录缺口 |

完整列表见 `options.go`。

## 平台能力

| 能力 | Linux | macOS | Windows |
|---|---|---|---|
| 数据写入 | `pwritev2`/`pwritev` | `pwritev` | 池化暂存 + `WriteAt` |
| 数据同步 | `fdatasync` / `RWF_DSYNC` | `F_FULLFSYNC` | `FlushFileBuffers` |
| 目录项同步 | `fsync(dir)` | `File.Sync`（ENOTSUP 容忍） | 尽力而为 |
| 目录锁 | `flock` | `flock` | `LockFileEx` |
| 备份加速 | `FICLONE` | `clonefile` | 无 |
| 预分配 | `fallocate(KEEP_SIZE)` | 无 | 无 |
| 页缓存回收 | `fadvise(DONTNEED)` | 无 | 无 |
| 可选 `wal/uring` | 原始 io_uring 系统调用（amd64/arm64） | 桩 `ErrUnsupported` | 桩 `ErrUnsupported` |

`EngineInfo()` 暴露探测结果。

## 已知限制

> 本节编号条目保留历史演进说明；其中出现的 META v2、侧车 v1/v2、`BACKUP.snap`
> v5–v8 等版本号均早于格式统一，仅用于理解旧目录，当前写方只写统一
> `FormatVersion`。

1. **最高创建段缺失且没有持久 lastLSN**：即使默认自愈，若最高创建分段只有
   kind=5（存在性）而没有 kind=1 的 `lastLSN` 证据，继续写入可能复用已分配的
   LSN，因此仍返回 `ErrMissingSegment`。请从备份恢复或提供外部高水位证据。
2. **全部元数据副本同时丢失**：恢复锚点、META 双副本、MANIFEST 与侧车全部丢失时，
   段头 + 记录扫描仍能恢复数据与 nextLSN/nextSeq；但“已截断但文件尚未删除”的
   旧段可能重新出现，因为没有任何持久化截断意图可读。常规的
   META+MANIFEST 同时丢失由锚点覆盖，不会触发此边界。
3. **介质位腐**：默认 `SyncOnRotate(true)` 下，坏记录之后任何自洽提交标记都视为
   已确认损坏并返回 `ErrCorrupt`（META.nextLSN 只在 Open/轮转/截断/Close 写入，
   对活动段是陈旧的，不能据此把已 fsync 批次当作撕裂尾）；有持久同步证据
   （已同步封段摘要/锚点）时同样如此。只有无同步封印证据的显式 NoSync 分段才会把
   未覆盖标记（包括同一撕裂批次或负载字节中的伪标记）按未确认尾部截断。检查点前缀
   扫描在尾部链失败时会先重扫前缀；前缀自身损坏返回 `ErrCorrupt`，绝不在检查点处
   截断已确认尾部。`Verify` 可全量校验。
4. **META 同扇区**：两个 128 字节槽位于同一文件；同文件另一槽不作为独立原子单元，
   依靠 `META.mirror` 与恢复锚点兜底。
5. **缺口集合上限**：恢复锚点最多保存 1024 个缺口区间，超出后坍缩为水位并置
   `Stats.RecoveryGapDegraded`。默认 `WithAutoRepair(true)` 会接受新缺口并通过
   `Stats.RecoveryMissingLSNs`/`ErrorHandler` 报告；严格审计可设置
   `WithAutoRepair(false)` 恢复严格拒绝行为，或显式 `WithAllowLSNGaps(true)`。
6. **Windows 目录项持久性**：平台不提供目录 fsync；依赖 MANIFEST kind=5/kind=1、
   META 双副本与恢复锚点。
7. **Close 与读者**：Close 释放目录锁但不等待读者；跨进程删除可能影响存活 Reader。
8. **控制请求**：`Sync`/`Rotate`/`SetActiveKey`/`Truncate` 无 ctx 参数，队列满时按背压等待。
9. **KeyIndex**：可选内存索引。完整、未溢出的索引直接按 LSN 列表读取；索引缺失、
   旧格式、检查点前缀或溢出时只扫描/重建**该分段**，不再回退全 WAL 线性扫描。
   重建成功会原子升级 `.idx`；溢出段按查询目标 Key 做单段扫描。侧车在统一版本下持久化
   每段用户记录的稠密偏移表（受 `maxDenseRecords` 限制），精确 Key 命中优先按
   精确偏移一次位置读取；查询按有界窗口复制 LSN，不会整表复制。缺失或不可用的
   侧车按分段负缓存，随机读不会重复 `open/stat/decode`；索引重建或侧车重写会清除
   该缓存。窗口内统一版本、带统一标记的侧车均可读取；启用 MAC 时只信任带认证
  标志且标签校验通过的侧车，其余从分段重建。
   **检查点侧车只携带稀疏索引与稠密偏移，不复制 Key 索引**：检查点不再为复制整个
   键映射而阻塞写入方，侧车也不再随唯一键数量放大；活动段查询仍直接使用内存索引，
   从检查点侧车恢复的封段查询按需重建该分段索引，绝不静默少返回。
   `WithIndexCacheBytes` 限制按需索引内存；`KeyIndexRebuilds`/`KeyIndexScans`
   暴露升级与扫描次数。
10. **临时文件清理**：崩溃遗留的 `.tmp` 会被恢复忽略，并在目录扫描或同一路径的
    下一次原子写时清理；干净 Open 不再为扫描 `.tmp` 额外遍历目录。
11. **清理失败可观测**：cleaner 删除分段遇到平台级错误（如 Windows 共享冲突）会
    指数退避重试并通过 `ErrorHandler` 上报，`Stats.CleanupErrors` 递增；不再静默
    留下文件。
12. **备份目标能力**：`BackupNow` 需要目标实现 `SnapshotBackup`（内置
    `DirBackup` 已实现）；只实现 `Backup` 的目标仍可用 `FlushBackups` 上传分段，
    但不会发布元数据快照。`RestoreDir` 按 `DirBackup` 布局读取
    `BACKUP.snap`、`%020d.wal`、`%020d.idx`。
13. **wal/zstd 与 wal/uring**：`wal/zstd` 是纯 Go Zstandard codec（codec ID 2，
    依赖 `klauspost/compress`）；`wal/uring` 是 Linux amd64/arm64 的原始
    io_uring `IOEngine`，其它平台为返回 `ErrUnsupported` 的桩。两者都不 import
    `wal`，可独立构建发布；默认引擎仍是可移植同步引擎。uring 单 ring 由互斥量
    保护，并发 `ReadAt` 会串行化。可选的 `wal/cronbackup` 模块用 `ydx/cron`
    定时调用 `BackupNow`，同样不 import `wal`，以结构化 `Target` 接口校验备份
    目标，默认 `Overlap=SkipIfRunning`，错误进入 cron 历史并按策略重试。
14. **META v2**：v0.2.0 写入 META 版本 2（布局不变），读取 v1 并在首次持久化时
    升级；v0.1.x 读者遇到版本 2 返回 `ErrUnsupported`，不会按旧 kind=2 退休语义
    误读压缩后的 MANIFEST。记录、段头、MANIFEST 与侧车布局仍为 v1。
15. **LSN/序号耗尽**：`Append` 在 LSN 空间即将回绕前返回 `ErrTooLarge`，绝不会把 0
    作为 LSN 写入；分段序号耗尽同样返回 `ErrTooLarge`。
16. **创建期与空段头**：`META.nextSeq` 指向的残缺段（短于段头）在恢复时丢弃，
    由后续 Append 重建；空末尾段 base 过期时用原子整文件替换段头，不再原位重写。
    MANIFEST 已知分段短于段头视为损坏（`ErrCorrupt`），不会写退休水位而误伤更低
    序号的存活分段。恢复发现最高序号已退休时不会把退休段当作活动段。
17. **封印同步证据**：封段 MANIFEST 记录的 flags 字节与侧车 v2 标志记录“封印时
    数据已同步”，仅在确实于写元数据前完成 fsync（或默认 `SyncOnRotate(true)` 协议）
    时置位。以 `WithSyncOnRotate(false)` 打开时，缺少该标记的封段会被重扫：未确认
    尾部截断、缺口写入锚点并报告，随后 fsync 并重写带标记的侧车/MANIFEST。旧 WAL
    没有标记时同样安全：无论默认还是 NoSync 打开，只要缺少持久同步证据就从段头
    重新扫描并以 CRC 校验，绝不凭大小直接信任。
18. **幽灵封段与空封段证据**：Open 对每个存活封段做 stat。缺失的封段默认返回
    `ErrMissingSegment`（即使开启自动修复），因为其 LSN 区间曾被持久确认；
    `WithAllowLSNGaps(true)` 把空洞记录为已接受缺口，摘要保留在存活集合中，读取
    该区间仍返回 `ErrMissingSegment`，绝不静默返回空；该有损路径同样覆盖 META 与
    锚点都已丢失、只剩 MANIFEST 的目录（缺失的最后一个封段也被接受）。两条路径都会
    通过 `ErrorHandler` 上报缺失序号与精确 LSN 区间，并由
    `Stats.RecoveryMissingSegments` 计数；严格 Open 在返回错误前投递排队的恢复
    报告。只有 `lastLSN=base-1` 证明为空的封段会被自动接受（不丢记录），
    kind=5 只有存在性证据，缺失仍严格拒绝。有损打开会保留 nextLSN，避免复用
    已确认过的 LSN；缺失字节恢复之前，后续未设置 `WithAllowLSNGaps` 的严格打开
    仍会因持久高水位超前或封段缺失而拒绝。`Close` 会为空活动段写入
    `lastLSN=base-1` 的封段记录（kind=1）：之后丢失该文件不丢记录。侧车 v2 新增
    可选稠密偏移段与“封印已同步”标志；读取方同时接受 v1 与 v2，旧版本读取方
    遇到 v2 会安全地返回 `ErrUnsupported`，不会误读。
19. **备份校验缓存**：默认 TTL 为 0，`DirBackup` 不会跨 `BackupNow`/保留检查
    复用校验结果，每次都会完整重读并重算引用分段 CRC——这是检测“大小与修改时间
    不变的就地损坏”的唯一方式。新上传的副本也只有按目标字节重算 CRC 且与封段
    摘要一致后才会进入缓存，损坏源不会被快照引用。单次 `BackupNow` 内，目标实现
    `VerifyBatcher` 时校验与快照阶段共享结果，因此每个引用目标每次调用最多读一次。
    `WithBackupVerifyCacheTTL(d)` 显式允许跨调用复用，代价是 d 时间窗内的就地
    损坏可能不被发现；`Stats.BackupVerifyCRCReads`/`BackupVerifyCacheHits`
    暴露完整读取与复用次数。备份待办改为按到期时间排序的堆与原子计数，封段/唤醒
    不再 O(N) 重扫；严格 `BackupNow` 对已离开队列的分段要求有效 `.bak` 标记，
    否则返回 `ErrNotFound`。
20. **NoSync 尾部丢失与 LSN**：未同步轮转后崩溃时，META 可能声明了从未落盘的
    LSN。恢复不再把高水位回退到持久前缀，而是保留已宣告的 LSN，并把丢失区间写为
    已接受缺口（锚点持久化）；因此 `Append` 返回过的 LSN 永不复用，下游可安全把
    LSN 当作位置/游标。提交序号同样只保留高水位，不回退。
    **边界**：该承诺覆盖进程/主机崩溃、掉电与 NoSync 尾部丢失。若 WAL 目录被外部
    截断到某个提交标记边界、整段回滚或用旧副本替换，默认配置的本地文件已不包含
    证明缺失批次存在过的任何字节；仅凭 WAL 自身无法区分“外部截断”与“从未写入”。
    `WithDurableHighWater(true)` 通过独立双槽 `TAIL` 记录持久 `nextLSN`/`commitSeq`，
    能在下次 `Open` 返回 `ErrLSNRollback` 而不是复用 LSN（只读打开同样拒绝）。它
    默认关闭以保持 v0.3.13 性能与格式；首次在旧目录启用时没有历史证据，只能在当前
    恢复高水位建立基线。删除 `TAIL` 与全部记录该标志的元数据属于本地单副本无法区分
    的降级，需要更强保证时应结合外部单调高水位（如远端备份的 `BACKUP.snap`
    `NextLSN`）、审计日志或上层共识存储。元数据 MAC 提供认证但不提供单调性，建议与
    `WithDurableHighWater(true)` 同时启用。
21. **旧 `YDRWAL01` 目录**：旧 raft WAL 分段格式不可读取，`Open` 返回
    `ErrUnsupported` 并给出迁移提示，而不是误报 `ErrCorrupt`；需要先用旧版本导出
    再导入新目录。未来格式版本同样以 `ErrUnsupported` 分类。
22. **轮转同步顺序**：一次轮转按“数据同步 → 封段侧车（无自身 fsync）→ 新段头 fsync
    → 一次目录同步 → META 写 → 一次 MANIFEST 批量（封段 + created）→ 锚点
    （摊销）”提交。封段侧车只作为建议性前缀，读取方校验 CRC 并重扫后才采信；META
    先于封段 MANIFEST 记录持久化，恢复不会看到“封段已持久但替代序号未持久”的状态。
    完全同步（包括在轮转内完成数据同步）的轮转只有一次 META 写；以
    `WithSyncOnRotate(false)` 留下未同步已确认字节时，轮转会在任何封段 I/O 之前额外
    写一次 META 与锚点，保留 `Append` 已返回的 LSN/commitSeq 高水位，此时不追求最低
    fsync 数。完全同步的轮转每 8 次写一次锚点。正常轮转的文件 fsync 由约 9 次降为
    5 次，目录同步合并为 1 次；`Close`/恢复路径仍写完整且自同步的侧车。

## 测试与基准

```bash
GOWORK=off go build ./...
GOWORK=off go vet ./...
GOWORK=off CGO_ENABLED=1 CC=clang go test ./... -race

# 可选模块
cd zstd && GOWORK=off go test ./... -race
cd ../uring && GOWORK=off go test ./... -race   # Linux；其它平台运行桩测试
cd ../cronbackup && GOWORK=off go test ./... -race
```

测试矩阵包含原生 fuzz（`FuzzDecodeFormats`、`FuzzOpenMutatedSegment`、
`FuzzManifestReplay`）、IOEngine 故障注入（写/同步失败、并发 poison）、
崩溃目录复制（每次追加/轮转边界）、规模（数百分段、8 MiB 记录、2 万 Key）、
并发生命周期看门狗与 goroutine 泄漏检查。基准位于 `benchmarks/wal`（独立模块），
包含与 `tidwall/wal` 和 `rosedblabs/wal` 的对比；`wal/zstd` 与 `wal/uring`
的对比基准需要在两个仓库之外用临时 `go.work`/`replace` 运行。

## 许可证

Apache-2.0，见仓库根 `LICENSE`。
