// Package wal implements a segmented, crash-recoverable write-ahead log for Go.
// | Package wal 为 Go 实现一个分段的、可崩溃恢复的预写日志。
//
// # Guarantees | 保证
//
// The default policy is SyncAlways: Append returns only after the record and its
// batch commit marker have been synchronized. A clean crash or power loss (on
// storage that honors flush semantics) therefore loses no acknowledged record.
// SyncInterval and SyncNever trade durability for throughput and are explicit
// opt-ins. | 默认策略为 SyncAlways：Append 只在记录与本批提交标记同步完成后
// 返回。因此在遵守 flush 语义的存储上，干净崩溃或掉电不会丢失已确认记录。
// SyncInterval 与 SyncNever 以持久性换吞吐，必须显式选择。
//
// A single writer goroutine performs group commit, so concurrent Append calls
// share one positional write and one synchronization. Readers use independent
// read-only handles and never block the writer. | 单写协程执行组提交，并发 Append
// 共享一次位置写与一次同步。读者使用独立只读句柄，永不阻塞写者。
//
// # Single-writer fast path | 单写者快路径
//
// AppendDirect bypasses the append queue and commits on the caller goroutine.
// It is intended for an integration that already serializes every WAL mutation
// and must not be called concurrently with Append, AppendBatch, Sync, Rotate,
// Truncate, SetActiveKey, or Close. A SyncNever caller that also wants to skip
// the rotation flush can opt out with WithSyncOnRotate(false); that trades
// crash durability for throughput, but a later Sync/Close still flushes the
// sealed segments it skipped. | AppendDirect 绕过追加队列，在调用方协程完成
// 提交。它面向已自行串行化全部 WAL 变更的集成，不得与 Append、AppendBatch、Sync、
// Rotate、Truncate、SetActiveKey 或 Close 并发调用。SyncNever 调用方若还想跳过轮转
// 刷新，可用 WithSyncOnRotate(false) 显式关闭；这会以崩溃持久性换吞吐，但之后的
// Sync/Close 仍会补刷被跳过的已封段。
//
// WithWriteBuffer collects un-synced appends in a userspace buffer so small
// batches do not pay one write syscall each. Opening a reader flushes the
// buffer and suspends buffering for that reader's lifetime; Sync, rotation,
// truncation, backup capture, and Close flush it as well. SyncAlways bypasses
// it. The buffer only changes when bytes reach the file, never which records
// are acknowledged. A negative size lets the size policy grow it with the
// observed batch-size distribution. | WithWriteBuffer 把未同步的追加收集到用户态
// 缓冲区，使小批次不再各自支付一次写系统调用。打开读取器会刷新缓冲区并在其生命周期
// 内暂停缓冲；Sync、轮转、截断、备份捕获与关闭也会刷新。SyncAlways 会绕过它。
// 缓冲区只改变字节何时到达文件，不改变哪些记录会被确认。负数大小让大小策略随观测到的
// 批次大小分布扩展它。
//
// # Size policy | 大小策略
//
// Size-dependent paths are chosen by a SizePolicy instead of compile-time
// constants. In Auto mode (the default) the WAL measures the CRC scan rate and
// the GF(2) combination cost once per process, learns the staging-join
// threshold from observed write latency and copy bandwidth, and sizes an
// adaptive write buffer from the batch-size histogram. Every strategy can be
// pinned manually with WithSizePolicy, and negative values disable it.
// EffectiveSizePolicy reports the values currently in use. |
// 与大小相关的路径由 SizePolicy 而非编译期常量选择。自动模式（默认）在进程内测量
// 一次 CRC 扫描速率与 GF(2) 合并成本，根据观测到的写延迟与复制带宽学习暂存合并
// 阈值，并按批次大小直方图确定自适应写缓冲的大小。所有策略都可用 WithSizePolicy
// 手动固定，负值关闭对应策略。EffectiveSizePolicy 报告当前生效值。
//
// The on-disk format is checksummed with CRC32C. Optional AES-256-GCM or
// SM4-GCM encryption authenticates every record and binds it to the WAL ID,
// segment sequence, and record offset. | 磁盘格式使用 CRC32C 校验。可选的
// AES-256-GCM 或 SM4-GCM 加密会认证每条记录，并绑定 WAL ID、段序号与记录偏移。
//
// # Basic usage | 基本用法
//
//	w, err := wal.Open("/var/lib/app/wal")
//	if err != nil {
//		return err
//	}
//	defer w.Close()
//
//	lsn, err := w.Append(ctx, wal.Record{Key: []byte("user:1"), Data: payload})
//	if err != nil {
//		return err
//	}
//	rec, err := w.Read(lsn)
//
// # Transactions | 事务
//
//	tx, err := w.Begin(ctx, wal.WithTxnIsolation(wal.IsolationSerializable))
//	if err != nil {
//		return err
//	}
//	if err := tx.Append(ctx, wal.Record{Key: []byte("k"), Data: []byte("v")}); err != nil {
//		_ = tx.Rollback()
//		return err
//	}
//	if err := tx.WriteKey([]byte("k")); err != nil {
//		_ = tx.Rollback()
//		return err
//	}
//	info, err := tx.Commit(ctx)
//
// # Streams | 流
//
//	info, err := w.AppendStream(ctx, reader)
//	if err != nil {
//		return err
//	}
//	sr, err := w.NewStreamReader(info)
//	if err != nil {
//		return err
//	}
//	defer sr.Close()
//	_, err = io.Copy(dst, sr)
//
// # Operational notes | 运维说明
//
// The WAL is a single directory with no external service. It uses a directory
// lock so one writer owns the directory; read-only opens take a shared lock and
// create the empty lock file (the reader/writer rendezvous) when it is absent,
// unless WithNoLock is set. Write workers start on first admission, so an
// opened-but-never-written WAL starts no goroutines. Use multiple WAL instances
// for horizontal scaling; there is no cross-instance global LSN ordering. |
// WAL 是单目录、零外部服务的。目录锁保证单写者；只读打开使用共享锁，并在锁文件
// 缺失时创建空锁文件（读写双方的汇合点），除非设置 WithNoLock。写 worker 在首次
// 准入时启动，打开后从未写入的 WAL 不启动协程。水平扩展请使用多个 WAL 实例；不提供
// 跨实例的全局 LSN 排序。
//
// Encryption and compression are record-level. Unencrypted, uncompressed writes
// reference caller bytes directly on Unix. | 加密与压缩均为记录级。未加密、
// 未压缩的写入在 Unix 上直接引用调用方字节。
//
// # Recovery | 恢复
//
// META (two files, two slots), the sharded MANIFEST, and a two-slot recovery
// anchor are independent durable copies of the high-water state. When META,
// MANIFEST, and the anchor are all lost, Open rebuilds them from segment
// headers, sidecars, and a bounded scan; WithAutoRepair(false) restores the
// strict refusal behavior. Discovered LSN gaps are stored as intervals in the
// anchor and reported through Stats and ErrorHandler. |
// META（双文件双槽）、分片 MANIFEST 与双槽恢复锚点是高水位状态的独立副本。
// 三者全部丢失时，Open 从段头、侧车与有界扫描重建；WithAutoRepair(false) 恢复
// 严格拒绝行为。发现的 LSN 缺口以区间形式写入锚点，并通过 Stats 与
// ErrorHandler 报告。
//
// BackupNow publishes a restore-complete BackupSet containing metadata and all
// referenced segment summaries; RestoreDir/RestoreBackup restore it atomically.
// FlushBackups remains the segment-only drain API. A BackupVerifier that also
// implements VerifyBatcher shares verification results between the verify and
// snapshot phases of one BackupNow, so each referenced target is read at most
// once per call. Cross-call verification reuse is off by default: only a full
// CRC re-read detects in-place corruption that keeps a target's size and
// modification time. WithBackupVerifyCacheTTL explicitly trades that detection
// window for fewer target reads; Stats exposes BackupVerifyCRCReads and
// BackupVerifyCacheHits. | BackupNow 发布包含元数据与全部引用分段摘要的完整
// 恢复集；RestoreDir/RestoreBackup 原子还原。FlushBackups 仍是仅排空分段的 API。
// 同时实现 VerifyBatcher 的 BackupVerifier 会在单次 BackupNow 的校验与快照阶段
// 共享校验结果，因此每次调用对每个引用目标最多读取一次。跨调用校验复用默认关闭：
// 只有完整重读 CRC 才能检测保持目标大小与修改时间的就地损坏。
// WithBackupVerifyCacheTTL 显式以该检测窗口换取更少的目标读取；Stats 暴露
// BackupVerifyCRCReads 与 BackupVerifyCacheHits。
//
// # Metadata authentication and durable high water | 元数据认证与持久高水位
//
// WithDurableHighWater(true) maintains a separate two-slot TAIL file recording
// the durable generation, WAL ID, firstLSN, nextLSN, and commitSeq. On the
// SyncAlways path each group commit adds one small fsync after its data fsync;
// explicit Sync, rotation, truncation, and Close also update TAIL, while
// SyncAlways is the only per-commit path. NoSync and SyncInterval never add
// per-batch I/O. Open compares the recovered state with TAIL and returns
// ErrLSNRollback when an external truncation to an earlier commit-marker
// boundary or an old-copy rollback would reuse an acknowledged LSN; read-only
// opens fail the same way. A rollback that also restores an older TAIL cannot
// be distinguished locally; pair this witness with remote BACKUP.snap NextLSN,
// audit logs, or consensus storage. Deleting every data and metadata file while
// leaving TAIL fails closed with ErrLSNRollback; WithResetStaleHighWater(true)
// is the explicit escape hatch for recycling an old empty directory. The META
// durable-high-water bit is sticky, so a WAL that enabled the feature keeps
// enforcing it even if a later Open omits the option. Opening a legacy
// directory without TAIL succeeds with a warning and establishes a baseline; a
// TAIL deleted after META recorded the feature fails closed with ErrCorrupt. A
// TAIL write failure poisons the WAL and is reported through ErrorHandler.
// WithRollbackGuard installs an external witness called at Open after local
// recovery and before any repair write; it receives the recovered WAL ID,
// firstLSN, nextLSN, commitSeq, and whether TAIL was enforced, and returning an
// error fails Open with ErrLSNRollback. This is the supported way to detect a
// rollback that replaced every file, including TAIL. |
// WithRollbackGuard 安装外部见证：Open 在本地恢复之后、任何修复写入之前调用，收到
// 恢复出的 WAL ID、firstLSN、nextLSN、commitSeq 与是否强制 TAIL；返回错误时 Open
// 以 ErrLSNRollback 失败。这是检测“包括 TAIL 在内的全部文件被替换”的受支持方式。
// WithDurableHighWater(true) 维护独立的双槽 TAIL 文件，记录持久 generation、WAL
// ID、firstLSN、nextLSN 与 commitSeq。SyncAlways 路径上每个组提交在数据 fsync 后
// 增加一次小型 fsync；显式 Sync、轮转、截断与 Close 同样更新 TAIL，且 SyncAlways
// 是唯逐提交路径。NoSync 与 SyncInterval 绝不增加逐批 I/O。Open 把恢复状态与 TAIL
// 比较，外部截断到更早提交标记边界或旧副本回滚会复用已确认 LSN 时返回
// ErrLSNRollback；只读打开同样失败。若旧副本连 TAIL 一起回退，本地无法区分；应结合
// 远端 BACKUP.snap 的 NextLSN、审计日志或共识存储。删除全部数据与元数据文件但保留
// TAIL 会以 ErrLSNRollback 失败关闭；回收旧空目录需显式
// WithResetStaleHighWater(true)。META 的持久高水位位具有粘性，启用过的 WAL 即使
// 后续 Open 省略选项仍继续强制。打开没有 TAIL 的旧目录会成功并告警，同时建立基线；
// META 已记录该功能后 TAIL 被删除则以 ErrCorrupt 失败关闭。TAIL 写入失败会 poison
// WAL 并通过 ErrorHandler 上报。
//
// WithMetadataKey supplies an explicit key of at least 16 bytes, expands it
// with HKDF-SHA256 (info "ydx/wal/metadata"), and enables HMAC-SHA256
// authentication of META slots, the recovery anchor, TAIL, and BACKUP.snap.
// WithMetadataMAC(true) enables the same protection for an encrypted WAL by
// deriving a metadata key from every master key with the same HKDF step. Tags
// are truncated to 24 bytes inside the existing META slot reserved area and
// appended to the anchor, snapshot, and sidecar trailers, so no published field
// offset moves. New readers accept old CRC-only v1/v2 metadata only for a
// one-time upgrade: a non-empty directory with no authenticated witness needs
// WithAllowUnauthenticatedMetadata(true), otherwise Open fails closed with
// ErrAuth. Replacing every META slot with a self-consistent CRC-only v2 slot is
// therefore rejected before recovery can retire segments. Keyed backup decode
// and restore reject v1 CRC-only snapshots with ErrAuth, and an authenticated
// directory refuses unauthenticated v1/v2 sidecars (they are rebuilt from the
// segment). A v3 META or sidecar without a key, a failed tag, or a newer
// unauthenticated slot over an authenticated one fails closed; there is no
// CRC-only fallback. When a key is supplied, deleting every authenticated
// metadata copy also refuses auto-repair. SetActiveKey rewrites both META,
// anchor, and TAIL slots with the active key, so calling it with the current ID
// after opening with both old and new keys retires the old key. The MAC key is
// never persisted. Because MACs do not themselves provide monotonicity, pair
// them with WithDurableHighWater(true) to detect replay of an old but valid
// META/anchor generation. | WithMetadataKey 提供至少 16 字节的显式密钥，经
// HKDF-SHA256（info "ydx/wal/metadata"）扩展，启用 META 槽、恢复锚点、TAIL 与
// BACKUP.snap 的 HMAC-SHA256 认证。WithMetadataMAC(true) 为加密 WAL 以同一 HKDF
// 步骤从每个主密钥派生元数据密钥，启用同等保护。标签截断为 24 字节，放在 META 槽
// 既有保留区，并追加到锚点、快照与侧车尾部，因此没有任何已发布字段偏移移动。新读者
// 只允许一次性升级旧的仅 CRC v1/v2 元数据：非空目录没有已认证见证时必须显式传入
// WithAllowUnauthenticatedMetadata(true)，否则 Open 以 ErrAuth 失败关闭。因此把全部
// META 槽替换为自洽的仅 CRC v2 槽会在恢复删段之前被拒绝。带密钥的备份解码/恢复拒绝
// v1 仅 CRC 快照并返回 ErrAuth；已认证目录拒绝未认证的 v1/v2 侧车（从分段重建）。
// v3 META/侧车缺少密钥、标签失败，或已认证槽之上出现更新却未认证的槽，都以 ErrAuth
// 失败关闭，绝不回退到仅 CRC。提供密钥时，删除全部已认证元数据副本也会拒绝自动修复。
// SetActiveKey 会用活动密钥重写两个 META、锚点与 TAIL 槽；同时加载新旧密钥打开后，
// 以当前 ID 调用它即可完成重写并退役旧密钥。MAC 密钥绝不持久化。MAC 本身不提供
// 单调性，应与 WithDurableHighWater(true) 搭配以检测旧但合法的 META/锚点代次重放。
//
// BackupNow writes a v2 (or v4 with durable high water, v6/v8 with a tail
// high water) BACKUP.snap with a tag when metadata MACs are enabled. When the
// source nextLSN/commitSeq is above
// the last sealed segment, the tail variants v5-v8 preserve that high water and
// record the tail gap, so a restore never reuses an acknowledged LSN.
// DecodeBackupSet fails closed on such a snapshot;
// DecodeBackupSetWithMetadataKey, RestoreDirWithMetadataKey, and
// RestoreBackup with the same key options verify it. A caller that supplies a
// key but presents a v1 CRC-only snapshot gets ErrAuth; unauthenticated legacy
// restores must explicitly use DecodeBackupSet/RestoreDir without a key. The
// v3/v4 snapshots carry the sticky durable-high-water marker, and restore writes
// authenticated v3 META, v2 anchor, and TAIL directly. |
// 启用元数据 MAC 时，BackupNow 写出带标签的 v2（启用持久高水位时为 v4）
// BACKUP.snap；当源 nextLSN/commitSeq 高于最后封段时，tail 变体 v5–v8 保留该高水位
// 并记录尾部缺口，使恢复绝不复用已确认 LSN。DecodeBackupSet 对此类快照失败关闭；DecodeBackupSetWithMetadataKey、
// RestoreDirWithMetadataKey 以及带相同密钥选项的 RestoreBackup 会校验它。提供密钥
// 却收到 v1 仅 CRC 快照时返回 ErrAuth；未认证旧式恢复必须显式使用不带密钥的
// DecodeBackupSet/RestoreDir。v3/v4 快照携带粘性持久高水位标记，恢复直接写出已认证
// 的 v3 META、v2 锚点与 TAIL。
//
// # Limits | 限制
//
// If the highest created segment is missing and no persisted lastLSN proves
// its high water, Open returns ErrMissingSegment even with auto repair, because
// continuing could reuse an acknowledged LSN. If every metadata copy and
// sidecar is lost, segment scanning cannot reconstruct a truncation watermark
// that occurred after the last surviving anchor write. | 最高创建分段缺失且没有
// 持久 lastLSN 证明其高水位时，即使开启自动修复也返回 ErrMissingSegment，因为
// 继续写入可能复用已确认 LSN。若所有元数据副本与侧车全部丢失，段扫描无法重建
// 最后一次存活锚点写入之后发生的截断水位。
//
// A damaged record followed by a commit marker is reported as ErrCorrupt when
// the opener expects rotation-time syncing (the default) or when durable
// evidence (META/anchor high-water, a synced segment summary) covers the
// marker; under the default policy every self-consistent marker in the file is
// acknowledged, so META's rotation-time nextLSN never turns fsynced batches
// into a torn tail. Only an explicit NoSync segment without synced-seal
// evidence treats an uncovered marker, including one from the same torn batch,
// as an unconfirmed tail to truncate. A checkpoint-prefix scan first rescans
// the prefix so damaged prefix bytes can never masquerade as a torn tail.
// Verify re-checks every record and proves each segment summary describes its
// file. Zero RPO is promised for crashes on storage that honors flush
// semantics, not for arbitrary media corruption. | 损坏记录之后的提交标记在打开方
// 要求轮转同步（默认）或持久证据（META/锚点高水位、已同步封段摘要）覆盖该标记时
// 返回 ErrCorrupt；默认策略下文件中任何自洽标记都属于已确认数据，因此 META 的
// 轮转时 nextLSN 绝不会把已 fsync 的批次当作撕裂尾。只有无同步封印证据的显式
// NoSync 分段才会把未覆盖的标记（包括同一撕裂批次中的标记）当作未确认尾部截断。
// 检查点前缀扫描会先重扫前缀，损坏的前缀字节绝不能伪装成撕裂尾。Verify 会重新
// 校验每条记录，并证明每个分段摘要描述的就是该文件。零 RPO 承诺针对遵守 flush
// 语义的存储上的崩溃，不针对任意介质位腐。
//
// Sealed metadata carries a durable synced-at-seal marker (MANIFEST flag and
// sidecar flag). With WithSyncOnRotate(false), Open rescans sealed segments that
// lack the marker, truncating an unsynchronized tail and recording it as gap
// evidence rather than trusting bytes that may never have reached the disk.
// Old WALs without the marker stay safe: the default SyncOnRotate=true open
// keeps the historical fast trust, while any NoSync open rescans them. Open
// also stats every live sealed segment so a deleted file becomes
// ErrMissingSegment (or accepted gap evidence with WithAllowLSNGaps) instead of
// a silently unreadable live LSN range; the lossy path also covers a
// MANIFEST-only directory whose META and anchor are gone. Losing a segment that
// durable sealed evidence proves empty (lastLSN=base-1) loses no data and is
// adopted. Every missing sealed segment is reported through ErrorHandler;
// accepted losses add gap intervals, and Stats.RecoveryMissingSegments counts
// detected ghosts. A strict Open flushes queued recovery reports before
// returning its error, so the sequence and exact LSN range stay observable. |
// 封段元数据携带持久化的“封印已同步”标记（MANIFEST 标志与侧车标志）。
// WithSyncOnRotate(false) 打开时，缺少该标记的封段会被重扫，未同步尾部被截断并记为
// 缺口证据，而不是信任可能从未落盘的字节。没有标记的旧 WAL 仍然安全：默认
// SyncOnRotate=true 打开保留历史上的快速信任，任何 NoSync 打开都会重扫。Open 还会对
// 每个存活封段做 stat，使文件被删除时返回 ErrMissingSegment（WithAllowLSNGaps 下
// 转为已接受缺口证据），而不是留下静默不可读的存活 LSN 区间；有损路径同样覆盖
// META 与锚点都已丢失、只剩 MANIFEST 的目录。持久封段证据证明为空
// （lastLSN=base-1）的分段丢失不丢数据，会被接受。每个缺失封段都会通过
// ErrorHandler 上报；已接受损失写入缺口区间，Stats.RecoveryMissingSegments 统计
// 检测到的幽灵段。严格 Open 在返回错误前会投递排队的恢复报告，使序号与精确 LSN
// 区间保持可观测。
//
// Sidecars are versioned: readers accept v1 (sparse/key index only) and v2
// (dense per-record offsets plus the synced-at-seal flag). Exact-key queries use
// the dense table when present so a hit is one positional read; a missing or
// unusable sidecar is negatively cached per segment so random reads do not
// repeat open/stat/decode. Checkpoint sidecars deliberately omit the Key index
// (they carry only the sparse index and dense offsets), so a checkpoint never
// copies the writer's whole map; a sealed segment recovered from such a sidecar
// rebuilds its Key index on demand instead of returning partial results. Pinned
// Scan/Query readers keep the segment view and FirstLSN captured at creation, so
// a concurrent Truncate cannot omit records that existed when the read started. |
// 侧车带版本：读取方接受 v1（仅稀疏/Key 索引）与 v2（每条记录的稠密偏移加
// “封印已同步”标志）。精确 Key 查询在稠密表可用时每次命中只需一次位置读；缺失或
// 不可用的侧车按分段负缓存，随机读不会重复 open/stat/decode。检查点侧车刻意省略
// Key 索引（只携带稀疏索引与稠密偏移），因此检查点永不复制写入方的整个映射；从
// 这类侧车恢复的封段会按需重建 Key 索引，而不是返回部分结果。固定范围的
// Scan/Query 读者保留创建时捕获的分段视图与 FirstLSN，并发 Truncate 不会跳过读取
// 开始时仍存在的记录。
//
// Append returns ErrTooLarge before the LSN or segment-sequence counter can
// wrap to zero. | Append 在 LSN 或分段序号计数器回绕为零之前返回 ErrTooLarge。
//
// WithReadOnly opens never write, truncate, or delete WAL data files. If the
// directory lock file is absent they create that empty file (the reader/writer
// rendezvous) so a writer starting later conflicts with the reader; media where
// it cannot be created require WithNoLock explicitly. Readers created before
// Close may continue reading, and Close keeps the directory lock held until the
// last Reader closes, so another process cannot rotate or delete segments under
// a live reader. | WithReadOnly 打开不写入、截断或删除 WAL 数据文件。若目录锁文件
// 不存在，会创建这个空文件（读写双方的汇合点），使随后启动的写者与读者冲突；无法创建
// 它的介质必须显式使用 WithNoLock。Close 前创建的 Reader 可以继续读，Close 会保持
// 目录锁直到最后一个 Reader 关闭，因此其它进程无法在活跃读取器之下轮转或删除分段。
package wal
