package wal

import (
	"os"
	"reflect"
	"time"

	"github.com/shibingli/ydx/errs"
)

// Default configuration values. | 默认配置值。
const (
	defaultSegmentMaxBytes = int64(64 << 20)
	defaultMaxRecordBytes  = 16 << 20
	// defaultSealQueueJobs bounds how many rotated segments may wait for
	// background sealing. One seal may always be in flight; this keeps the
	// writer's rotation path from ever dropping seal metadata while preventing
	// unbounded index memory growth when rotations outpace the sealer. |
	// defaultSealQueueJobs 限制等待后台封段的分段数。始终允许一个封段在途；
	// 它避免写入方轮转路径丢弃封段元数据，同时防止轮转快于封段者时索引内存无界增长。
	defaultSealQueueJobs = 4
	// defaultSealQueueBytes bounds the total logical bytes of segments waiting for
	// background sealing. A queued segment retains its in-memory index until the
	// seal completes, so the byte budget stands in for that memory. |
	// defaultSealQueueBytes 限制等待后台封段的分段逻辑字节总数。排队分段在封段完成前
	// 保留内存索引，因此该字节预算代表这部分内存。
	defaultSealQueueBytes = int64(256 << 20)
	// defaultPreallocateBytes caps optional space preallocation for a new
	// segment. Reserving more than the rotation threshold would waste disk for
	// segments that never reach it, so the cap tracks the default segment size. |
	// defaultPreallocateBytes 限制新分段的可选空间预分配。预留超过轮转阈值会为永远
	// 到不了该大小的分段浪费磁盘，因此上限取默认分段大小。
	defaultPreallocateBytes = int64(64 << 20)
	// defaultMaxSegmentReadBytes bounds recovery and read-side scans of one
	// segment file. The write path never needs more than SegmentMaxBytes plus one
	// maximum record, so a much larger file can only be a corrupt, sparse, or
	// hostile directory entry that would otherwise force an unbounded scan. |
	// defaultMaxSegmentReadBytes 限制恢复与读取时对单个分段文件的扫描。写入路径
	// 最多只需 SegmentMaxBytes 加一条最大记录，远超该值的文件只能是损坏、稀疏或
	// 恶意的目录项，否则会强制无界扫描。
	defaultMaxSegmentReadBytes = int64(1 << 30)
	defaultQueueSize           = 4096
	// defaultMaxBatchRecords must be larger than one common caller batch
	// (raft sends 512 entries). At 512 a single AppendBatch512 fills the group
	// exactly, so concurrent batches cannot share one fsync; 4096 lets up to
	// eight such requests commit together while MaxBatchBytes still caps memory.
	// | defaultMaxBatchRecords 必须大于常见的调用方批次（raft 为 512 条）。
	// 512 会让单个 AppendBatch512 恰好填满组，并发批次无法共享一次 fsync；
	// 4096 允许最多八个此类请求一起提交，同时仍由 MaxBatchBytes 限制内存。
	defaultMaxBatchRecords = 4096
	defaultMaxBatchBytes   = 4 << 20
	// A single AppendBatch request buffers its own arena before the writer can
	// group it. Bound that request independently of the grouping limits so a
	// caller handing over a network-sized batch cannot allocate unbounded memory. |
	// 单个 AppendBatch 请求在写入方分组前就分配自己的 arena。用独立于分组上限的
	// 请求上限约束它，避免调用方直接传入网络级大批次导致无界内存分配。
	defaultAppendBatchMaxRecords = 1 << 20
	defaultAppendBatchMaxBytes   = int64(64 << 20)
	defaultMaxWritevParts        = 512
	defaultIndexIntervalBytes    = 32 << 10
	defaultIndexRecordsPerEntry  = 64
	defaultCheckpointBytes       = int64(8 << 20)
	defaultIndexCacheBytes       = int64(64 << 20)
	// defaultReadFDCacheSize keeps enough sealed segments open that a random
	// reader does not evict on every access. At the default 64 MiB segment size,
	// 32 entries covered only 2 GiB, so larger WALs paid an open/close per read;
	// 128 covers 8 GiB while staying well below typical descriptor limits. |
	// defaultReadFDCacheSize 让足够多的封段保持打开，避免随机读每次访问都淘汰。默认
	// 64 MiB 段下 32 个条目只覆盖 2 GiB，更大的 WAL 每次读取都要开关文件；128 覆盖
	// 8 GiB，同时远低于常见描述符上限。
	defaultReadFDCacheSize                   = 128
	defaultManifestShardRecords              = 4096
	defaultManifestCompactRatio              = 0.5
	defaultManifestGapProbeMax               = 64
	defaultStreamChunkSize                   = 1 << 20
	defaultTxnMaxBytes                       = int64(4 << 20)
	defaultTxnMaxRecords                     = uint64(1_000_000)
	defaultTxnConflictWindow                 = uint64(65536)
	defaultTxnMaxKeys                        = 4096
	defaultTxnConflictMaxEntries             = 1_048_576
	defaultTxnConflictScanBytes              = int64(64 << 20)
	defaultKeyIndexMaxEntries                = 1_000_000
	defaultKeyIndexMaxKeyBytes               = 4096
	defaultDedupMinBytes                     = 1 << 10
	defaultDedupMaxEntries                   = 1_048_576
	defaultIdemMaxEntries                    = 65536
	defaultBackupWorkers                     = 2
	defaultVerifyTimeout                     = 30 * time.Second
	defaultSyncInterval                      = 10 * time.Millisecond
	defaultReaderBuffer                      = 64 << 10
	defaultFileMode              os.FileMode = 0o600
	defaultDirMode               os.FileMode = 0o700
	formatHardLimit                          = 1 << 30
	recordHeaderSize                         = 48
	recordHeaderSizeEncrypted                = 60
	aeadTagSize                              = 16
	nonceSize                                = 12
	// maxDenseRecords bounds the optional dense LSN-to-offset index. | maxDenseRecords 限制可选的稠密 LSN→偏移索引。
	maxDenseRecords = 1 << 20
)

// options is the normalized, private Open configuration. | options 是归一化后的私有 Open 配置。
type options struct {
	backup                 Backup
	indexer                Indexer
	ioEngine               IOEngine
	keyRing                *KeyRing
	errorHandler           func(error)
	compression            Compression
	syncPolicy             SyncPolicy
	dedup                  DedupOptions
	idempotency            IdempotencyOptions
	retention              Retention
	metadataKey            []byte
	rollbackGuard          RollbackGuard
	segmentMaxBytes        int64
	segmentMaxAge          time.Duration
	segmentMaxRecords      uint64
	maxRecordBytes         int
	maxSegmentReadBytes    int64
	queueSize              int
	maxBatchRecords        int
	maxBatchBytes          int
	appendBatchMaxRecords  int
	appendBatchMaxBytes    int64
	maxWritevParts         int
	writeBufferBytes       int
	sizePolicy             SizePolicy
	indexIntervalBytes     int
	checkpointBytes        int64
	sealQueueBytes         int64
	indexCacheBytes        int64
	readFDCacheSize        int
	manifestShardRecords   int
	manifestCompactRatio   float64
	manifestGapProbeMax    int
	streamChunkSize        int
	txnMaxBytes            int64
	txnMaxRecords          uint64
	txnConflictWindow      uint64
	txnMaxKeys             int
	txnConflictMaxEntries  int
	txnConflictScanBytes   int64
	keyIndexMaxEntries     int
	keyIndexMaxKeyBytes    int
	backupWorkers          int
	backupMaxPending       int
	backupVerifyTimeout    time.Duration
	backupVerifyCacheTTL   time.Duration
	retentionVerifyTimeout time.Duration
	fileMode               os.FileMode
	dirMode                os.FileMode
	fastPath               FastPathOptions
	// sealHook is a test-only observation seam on the background sealer
	// goroutine; it is never set by the public options. |
	// sealHook 是后台 sealer 协程上的测试专用观察接缝，公共选项绝不设置它。
	sealHook                     func(*segment) error
	sealQueueJobs                int
	manifestEnabled              bool
	defaultIsolation             IsolationLevel
	serializableDurability       bool
	keyIndex                     bool
	plaintextKeyIndex            bool
	allowPlaintext               bool
	skipKeyCheck                 bool
	hashAlgorithm                HashAlgorithm
	hashAlgorithmSet             bool
	dedupEnabled                 bool
	idempotencyEnabled           bool
	retentionEnabled             bool
	monotonicTimestamps          bool
	macFullFsync                 bool
	syncOnRotate                 bool
	backgroundSeal               bool
	preallocate                  bool
	readOnly                     bool
	noLock                       bool
	allowLSNGaps                 bool
	autoRepair                   bool
	metadataMAC                  bool
	durableHighWater             bool
	allowUnauthenticatedMetadata bool
	resetStaleHighWater          bool
	// allowLegacyBackupSegments relaxes the restore requirement that every
	// segment entry carries a data-version 3 HMAC. It exists only for an explicit
	// one-time restore of a v1/v2 snapshot and must never be set implicitly. |
	// allowLegacyBackupSegments 放宽“每个分段条目必须携带数据版本 3 HMAC”的恢复
	// 要求。它只用于显式的一次性 v1/v2 快照恢复，绝不能被隐式设置。
	allowLegacyBackupSegments bool
}

// Option customizes Open. | Option 定制 Open 行为。
type Option func(*options)

func defaultOptions() options {
	return options{
		syncPolicy:             SyncAlways(),
		segmentMaxBytes:        defaultSegmentMaxBytes,
		maxRecordBytes:         defaultMaxRecordBytes,
		queueSize:              defaultQueueSize,
		maxBatchRecords:        defaultMaxBatchRecords,
		maxBatchBytes:          defaultMaxBatchBytes,
		appendBatchMaxRecords:  defaultAppendBatchMaxRecords,
		appendBatchMaxBytes:    defaultAppendBatchMaxBytes,
		maxWritevParts:         defaultMaxWritevParts,
		indexIntervalBytes:     defaultIndexIntervalBytes,
		checkpointBytes:        defaultCheckpointBytes,
		indexCacheBytes:        defaultIndexCacheBytes,
		readFDCacheSize:        defaultReadFDCacheSize,
		manifestEnabled:        true,
		manifestShardRecords:   defaultManifestShardRecords,
		manifestCompactRatio:   defaultManifestCompactRatio,
		manifestGapProbeMax:    defaultManifestGapProbeMax,
		streamChunkSize:        defaultStreamChunkSize,
		defaultIsolation:       IsolationSnapshot,
		txnMaxBytes:            defaultTxnMaxBytes,
		txnMaxRecords:          defaultTxnMaxRecords,
		txnConflictWindow:      defaultTxnConflictWindow,
		txnMaxKeys:             defaultTxnMaxKeys,
		txnConflictMaxEntries:  defaultTxnConflictMaxEntries,
		txnConflictScanBytes:   defaultTxnConflictScanBytes,
		keyIndexMaxEntries:     defaultKeyIndexMaxEntries,
		keyIndexMaxKeyBytes:    defaultKeyIndexMaxKeyBytes,
		hashAlgorithm:          HashSHA256,
		backupWorkers:          defaultBackupWorkers,
		backupVerifyTimeout:    defaultVerifyTimeout,
		retentionVerifyTimeout: defaultVerifyTimeout,
		fastPath:               FastPathOptions{Mode: FastPathAuto, Pwritev2DSync: true},
		macFullFsync:           true,
		syncOnRotate:           true,
		backgroundSeal:         true,
		sealQueueJobs:          defaultSealQueueJobs,
		sealQueueBytes:         defaultSealQueueBytes,
		autoRepair:             true,
		fileMode:               defaultFileMode,
		dirMode:                defaultDirMode,
	}
}

// WithSyncPolicy sets the durability policy. | WithSyncPolicy 设置持久化策略。
func WithSyncPolicy(p SyncPolicy) Option { return func(o *options) { o.syncPolicy = p } }

// WithSegmentMaxBytes sets the rotation size threshold. | WithSegmentMaxBytes 设置按大小轮转的阈值。
func WithSegmentMaxBytes(n int64) Option { return func(o *options) { o.segmentMaxBytes = n } }

// WithSegmentMaxAge sets the rotation age threshold; zero disables it. | WithSegmentMaxAge 设置按时间轮转的阈值，0 表示关闭。
func WithSegmentMaxAge(d time.Duration) Option { return func(o *options) { o.segmentMaxAge = d } }

// WithSegmentMaxRecords sets the rotation record threshold; zero disables it. | WithSegmentMaxRecords 设置按记录数轮转的阈值，0 表示关闭。
func WithSegmentMaxRecords(n uint64) Option { return func(o *options) { o.segmentMaxRecords = n } }

// WithMaxRecordBytes sets the maximum size of a newly written record and the
// read-side decode bound for a record's declared key+data length. Reading a
// record that exceeds the bound returns ErrTooLarge without allocating the
// declared size. | WithMaxRecordBytes 设置新写入记录的最大字节数，以及读取时对记录
// 声明的 key+data 长度的解码上限。读取超过上限的记录返回 ErrTooLarge，且不会按声明
// 长度分配内存。
func WithMaxRecordBytes(n int) Option { return func(o *options) { o.maxRecordBytes = n } }

// WithQueueSize sets the bounded append queue capacity. | WithQueueSize 设置有界追加队列容量。
func WithQueueSize(n int) Option { return func(o *options) { o.queueSize = n } }

// WithMaxBatchRecords sets the group-commit record limit. | WithMaxBatchRecords 设置组提交的记录数上限。
func WithMaxBatchRecords(n int) Option { return func(o *options) { o.maxBatchRecords = n } }

// WithMaxBatchBytes sets the group-commit byte limit. | WithMaxBatchBytes 设置组提交的字节数上限。
func WithMaxBatchBytes(n int) Option { return func(o *options) { o.maxBatchBytes = n } }

// WithAppendBatchLimit bounds one AppendBatch request by record count and by
// the sum of Key+Data bytes. It is a memory-safety guard, separate from the
// group-commit limits, and defaults to 1,048,576 records / 64 MiB. A request
// above the limit fails with ErrTooLarge before any arena is allocated. |
// WithAppendBatchLimit 按记录数与 Key+Data 字节总数限制单次 AppendBatch 请求。
// 它是独立于组提交上限的内存安全守卫，默认 1,048,576 条 / 64 MiB；超过上限的请求
// 在分配任何 arena 前返回 ErrTooLarge。
func WithAppendBatchLimit(maxRecords int, maxBytes int64) Option {
	return func(o *options) {
		o.appendBatchMaxRecords = maxRecords
		o.appendBatchMaxBytes = maxBytes
	}
}

// WithMaxWritevParts sets the maximum iovec parts per write call. | WithMaxWritevParts 设置单次写入的 iovec 分片上限。
func WithMaxWritevParts(n int) Option { return func(o *options) { o.maxWritevParts = n } }

// WithIndexIntervalBytes sets the sparse-index byte interval. | WithIndexIntervalBytes 设置稀疏索引的字节间隔。
func WithIndexIntervalBytes(n int) Option { return func(o *options) { o.indexIntervalBytes = n } }

// WithCheckpointBytes sets the active-segment checkpoint interval. | WithCheckpointBytes 设置活动段检查点间隔。
func WithCheckpointBytes(n int64) Option { return func(o *options) { o.checkpointBytes = n } }

// WithIndexCacheBytes sets the sparse-index cache budget. | WithIndexCacheBytes 设置稀疏索引缓存上限。
func WithIndexCacheBytes(n int64) Option { return func(o *options) { o.indexCacheBytes = n } }

// WithReadFDCacheSize sets the random-read fd cache size. | WithReadFDCacheSize 设置随机读 fd 缓存数量。
func WithReadFDCacheSize(n int) Option { return func(o *options) { o.readFDCacheSize = n } }

// WithManifest enables or disables the sharded segment manifest. | WithManifest 启用或关闭分片段目录。
func WithManifest(enabled bool) Option { return func(o *options) { o.manifestEnabled = enabled } }

// WithManifestShardRecords sets the record count per manifest shard, up to
// maxManifestShardRecords (32768). Reads use an independent 64 MiB cap, so
// directories written by older releases with a larger value remain readable.
// | WithManifestShardRecords 设置每个 MANIFEST 分片的记录数，最高
// maxManifestShardRecords（32768）。读取端使用独立的 64 MiB 上限，因此旧版本用
// 更大值写出的目录仍可读取。
func WithManifestShardRecords(n int) Option { return func(o *options) { o.manifestShardRecords = n } }

// WithManifestCompactRatio sets the stale ratio that triggers shard compaction. | WithManifestCompactRatio 设置触发分片压缩的陈旧比例。
func WithManifestCompactRatio(r float64) Option {
	return func(o *options) { o.manifestCompactRatio = r }
}

// WithManifestGapProbeMax sets the per-sequence stat probe limit. | WithManifestGapProbeMax 设置逐序号 stat 探测上限。
func WithManifestGapProbeMax(n int) Option { return func(o *options) { o.manifestGapProbeMax = n } }

// WithStreamChunkSize sets the AppendStream chunk size. | WithStreamChunkSize 设置 AppendStream 分块大小。
func WithStreamChunkSize(n int) Option { return func(o *options) { o.streamChunkSize = n } }

// WithDefaultIsolation sets the default transaction isolation level. | WithDefaultIsolation 设置默认事务隔离级别。
func WithDefaultIsolation(l IsolationLevel) Option {
	return func(o *options) { o.defaultIsolation = l }
}

// WithTxnMaxBytes sets the transaction buffer byte limit. | WithTxnMaxBytes 设置事务缓冲字节上限。
func WithTxnMaxBytes(n int64) Option { return func(o *options) { o.txnMaxBytes = n } }

// WithTxnMaxRecords sets the transaction record limit. | WithTxnMaxRecords 设置事务记录数上限。
func WithTxnMaxRecords(n uint64) Option { return func(o *options) { o.txnMaxRecords = n } }

// WithTxnConflictWindow sets the serializable conflict window. | WithTxnConflictWindow 设置可串行化冲突窗口。
func WithTxnConflictWindow(n uint64) Option { return func(o *options) { o.txnConflictWindow = n } }

// WithSerializableDurability persists declared write-key digests in transaction
// control records. It must be enabled when the WAL is created. | WithSerializableDurability
// 在事务控制记录中持久化声明的写键摘要；必须在创建 WAL 时启用。
func WithSerializableDurability(enabled bool) Option {
	return func(o *options) { o.serializableDurability = enabled }
}

// WithTxnMaxKeys sets the read+write key limit per transaction. | WithTxnMaxKeys 设置单事务读+写键合计上限。
func WithTxnMaxKeys(n int) Option { return func(o *options) { o.txnMaxKeys = n } }

// WithTxnConflictMaxEntries sets the keyVersion table limit. | WithTxnConflictMaxEntries 设置 keyVersion 表上限。
func WithTxnConflictMaxEntries(n int) Option {
	return func(o *options) { o.txnConflictMaxEntries = n }
}

// WithTxnConflictScanBytes sets the Open-time conflict-window rebuild budget. | WithTxnConflictScanBytes 设置 Open 重建冲突窗口的扫描预算。
func WithTxnConflictScanBytes(n int64) Option {
	return func(o *options) { o.txnConflictScanBytes = n }
}

// WithKeyIndex enables the in-memory Key index. Sealed sidecars persist a dense
// per-record offset table (when the segment fits the bounded table) so an exact
// Key hit is one positional read; queries copy at most a bounded window of LSNs
// at a time. Segments without a usable sidecar are negatively cached and
// rebuilt once on demand. | WithKeyIndex 启用内存 Key 索引。封段侧车会持久化
// 稠密逐记录偏移表（分段在受限表容量内时），使精确 Key 命中只需一次位置读；查询
// 每次至多复制一个有界 LSN 窗口。没有可用侧车的分段会被负缓存，并按需重建一次。
func WithKeyIndex(enabled bool) Option { return func(o *options) { o.keyIndex = enabled } }

// WithKeyIndexMaxEntries sets the Key index entry limit. | WithKeyIndexMaxEntries 设置 Key 索引条目上限。
func WithKeyIndexMaxEntries(n int) Option { return func(o *options) { o.keyIndexMaxEntries = n } }

// WithKeyIndexMaxKeyBytes sets the maximum key length stored in the Key index. | WithKeyIndexMaxKeyBytes 设置进入 Key 索引的最大键长度。
func WithKeyIndexMaxKeyBytes(n int) Option { return func(o *options) { o.keyIndexMaxKeyBytes = n } }

// WithPlaintextKeyIndex explicitly accepts plaintext keys in .idx files for an
// encrypted WAL. | WithPlaintextKeyIndex 明确接受加密 WAL 的 .idx 中保存明文 Key。
func WithPlaintextKeyIndex(enabled bool) Option {
	return func(o *options) { o.plaintextKeyIndex = enabled }
}

// WithEncryption enables record encryption with the given key ring. | WithEncryption 使用给定密钥环启用记录级加密。
func WithEncryption(ring *KeyRing) Option { return func(o *options) { o.keyRing = ring } }

// WithAllowPlaintext allows opening a non-empty plaintext WAL with a key ring. | WithAllowPlaintext 允许带密钥环打开非空明文 WAL。
func WithAllowPlaintext(enabled bool) Option { return func(o *options) { o.allowPlaintext = enabled } }

// WithSkipKeyCheck skips the META KCV check for recovery tools. | WithSkipKeyCheck 为恢复工具跳过 META KCV 校验。
func WithSkipKeyCheck(enabled bool) Option { return func(o *options) { o.skipKeyCheck = enabled } }

// WithCompression configures record compression. | WithCompression 配置记录级压缩。
func WithCompression(c Compression) Option {
	return func(o *options) {
		c.Codecs = append([]Codec(nil), c.Codecs...)
		o.compression = c
	}
}

// WithHashAlgorithm selects the content and idempotency digest. When omitted,
// a persisted Serializable hash algorithm is adopted from META; an explicit
// value must match it. | WithHashAlgorithm 选择内容与幂等摘要算法。未显式设置时
// 采用 META 中持久化的 Serializable 哈希算法；显式值必须与之一致。
func WithHashAlgorithm(h HashAlgorithm) Option {
	return func(o *options) {
		o.hashAlgorithm = h
		o.hashAlgorithmSet = true
	}
}

// WithContentDedup enables in-segment content deduplication. | WithContentDedup 启用段内内容去重。
func WithContentDedup(d DedupOptions) Option {
	return func(o *options) {
		o.dedup = d
		o.dedupEnabled = true
	}
}

// WithIdempotency enables the AppendOnce idempotency window. | WithIdempotency 启用 AppendOnce 幂等窗口。
func WithIdempotency(i IdempotencyOptions) Option {
	return func(o *options) {
		o.idempotency = i
		o.idempotencyEnabled = true
	}
}

// WithBackup enables asynchronous backup. | WithBackup 启用异步备份。
func WithBackup(b Backup) Option { return func(o *options) { o.backup = b } }

// WithBackupWorkers sets the backup worker count. | WithBackupWorkers 设置备份协程数量。
func WithBackupWorkers(n int) Option { return func(o *options) { o.backupWorkers = n } }

// WithBackupMaxPending sets the soft backup backlog warning threshold. | WithBackupMaxPending 设置备份积压软告警阈值。
func WithBackupMaxPending(n int) Option { return func(o *options) { o.backupMaxPending = n } }

// WithBackupVerifyTimeout sets the BackupVerifier timeout used by retention. | WithBackupVerifyTimeout 设置保留策略调用 BackupVerifier 的超时。
func WithBackupVerifyTimeout(d time.Duration) Option {
	return func(o *options) { o.backupVerifyTimeout = d }
}

// WithBackupVerifyCacheTTL lets a backup target reuse a full target verification
// across BackupNow/retention calls for up to d. The default is zero: every new
// BackupNow or retention pass re-reads and re-CRCs each referenced segment,
// which is the only way to detect in-place corruption that preserves size and
// modification time. Within one BackupNow the verification is always shared
// between the verify and snapshot phases, so setting a TTL only affects
// cross-call reuse. A positive value trades that detection window for less
// target I/O; negative values are rejected. | WithBackupVerifyCacheTTL 允许
// 备份目标在最多 d 内跨 BackupNow/保留调用复用一次完整目标校验。默认值为零：
// 每次新的 BackupNow 或保留检查都会重新读取并重算每个引用分段的 CRC，这是检测
// “大小与修改时间不变的就地损坏”的唯一方式。单次 BackupNow 内校验总会在校验与
// 快照阶段共享，因此设置 TTL 只影响跨调用复用。正值以该检测窗口换取更少的目标
// I/O；负值被拒绝。
func WithBackupVerifyCacheTTL(d time.Duration) Option {
	return func(o *options) { o.backupVerifyCacheTTL = d }
}

// WithRetention enables automatic retention. | WithRetention 启用自动保留。
func WithRetention(r Retention) Option {
	return func(o *options) {
		o.retention = r
		o.retentionEnabled = true
	}
}

// WithRetentionVerifyTimeout sets the auto-retention verification timeout. | WithRetentionVerifyTimeout 设置自动保留的校验超时。
func WithRetentionVerifyTimeout(d time.Duration) Option {
	return func(o *options) { o.retentionVerifyTimeout = d }
}

// WithIndexer installs the post-commit index hook. | WithIndexer 安装提交后索引钩子。
func WithIndexer(i Indexer) Option { return func(o *options) { o.indexer = i } }

// WithErrorHandler installs the asynchronous error callback. The callback runs
// on a WAL worker and must not block or call back into blocking WAL methods. | WithErrorHandler
// 安装异步错误回调；回调在 WAL worker 上执行，必须非阻塞且不得回调阻塞的 WAL 方法。
func WithErrorHandler(fn func(error)) Option { return func(o *options) { o.errorHandler = fn } }

// WithMonotonicTimestamps promises that record timestamps never decrease; it
// enables time-based sparse-index binary search and rejects decreasing values. | WithMonotonicTimestamps
// 承诺记录时间戳不递减；启用基于时间的稀疏索引二分，并拒绝递减的时间戳。
func WithMonotonicTimestamps(enabled bool) Option {
	return func(o *options) { o.monotonicTimestamps = enabled }
}

// WithLinuxFastPath configures optional Linux fast paths. | WithLinuxFastPath 配置可选的 Linux 快路径。
func WithLinuxFastPath(f FastPathOptions) Option { return func(o *options) { o.fastPath = f } }

// WithPreallocate reserves space for a new segment with fallocate on Linux,
// capped at 64 MiB or SegmentMaxBytes, whichever is smaller. The logical file
// size is unchanged (FALLOC_FL_KEEP_SIZE) and platforms or filesystems without
// fallocate ignore it, so the option never changes on-disk semantics. It only
// trades disk space for fewer block-allocation stalls while appending; the
// default is off because measurements on NVMe show no clear throughput win. |
// WithPreallocate 在 Linux 上用 fallocate 为新分段预留空间，上限取 64 MiB 与
// SegmentMaxBytes 的较小值。逻辑文件大小不变（FALLOC_FL_KEEP_SIZE），不支持 fallocate
// 的平台或文件系统会忽略它，因此该选项绝不改变磁盘语义。它只用磁盘空间换取追加时更少的
// 块分配停顿；NVMe 实测没有明确吞吐收益，因此默认关闭。
func WithPreallocate(enabled bool) Option { return func(o *options) { o.preallocate = enabled } }

// WithIOEngine installs a custom positional I/O engine. | WithIOEngine 安装自定义位置写 I/O 引擎。
func WithIOEngine(e IOEngine) Option { return func(o *options) { o.ioEngine = e } }

// WithWriteBuffer enables a userspace append buffer of n bytes. Un-synced
// appends collect in memory and are written when the buffer fills, on Sync,
// rotation, truncation, backup capture, read, or close. It is intended for
// NoSync and interval-sync workloads where the per-append syscall dominates
// small batches; SyncAlways bypasses the buffer. A negative size enables
// adaptive sizing from the observed batch-size distribution; zero disables
// buffering. | WithWriteBuffer 启用 n 字节的用户态追写缓冲。未同步的追加先收集在
// 内存中，在缓冲填满、Sync、轮转、截断、备份捕获、读取或关闭时写出。它面向
// NoSync 与按间隔同步的场景，这些场景下每次追加的系统调用主导小批次成本；
// SyncAlways 会绕过缓冲区。负数表示按观测到的批次大小分布自适应确定大小；零表示
// 关闭缓冲。
func WithWriteBuffer(n int) Option { return func(o *options) { o.writeBufferBytes = n } }

// WithSizePolicy sets the size-dependent write strategy. It covers the
// CRC-combination crossover, the staging-join threshold, and the write buffer;
// individual non-zero fields override the corresponding learned value. |
// WithSizePolicy 设置与数据大小相关的写策略，覆盖 CRC 合并阈值、暂存合并阈值与写
// 缓冲；各字段非零时覆盖对应的学习值。
func WithSizePolicy(p SizePolicy) Option { return func(o *options) { o.sizePolicy = p } }

// WithSyncOnRotate controls whether rotation flushes pending data before it
// writes segment metadata. Default true. Disable it only together with
// SyncNever and when losing unsynced records on a crash is acceptable; raft
// uses it for its NoSync test mode to avoid a full-segment flush at every
// rotation. A later Sync/Close still flushes every sealed segment it skipped.
// Sealed metadata records whether its bytes were actually synchronized at
// seal: a WAL opened with this option disabled rescans any sealed segment
// without that marker instead of trusting metadata that may describe bytes
// which never reached the disk. Corroboration follows the same expectation:
// enabled (the default) treats any self-consistent commit marker after damage
// as confirmed corruption, while disabled only confirms markers covered by
// durable evidence and truncates uncovered ones as an unconfirmed tail. |
// WithSyncOnRotate 控制轮转在写分段元数据前是否刷新待同步数据，默认 true。仅在与
// SyncNever 搭配且接受崩溃丢失未同步记录时关闭；之后的 Sync/Close 仍会补刷被跳过的
// 已封段。封段元数据会记录其字节在封印时是否确实已同步：以关闭该选项的方式打开时，
// 缺少该标记的封段会被重扫，而不是信任可能描述从未落盘字节的元数据。标记佐证遵循
// 同一预期：启用（默认）时损坏之后的任何自洽提交标记都视为已确认损坏；禁用时只有
// 持久证据覆盖的标记才被确认，未覆盖的按未确认尾部截断。
func WithSyncOnRotate(enabled bool) Option { return func(o *options) { o.syncOnRotate = enabled } }

// WithBackgroundSeal enables sealing rotated segments on the background sealer.
// Rotation still flushes, synchronizes, creates the new segment, and writes
// META/created metadata on the writer goroutine; the full sidecar, the segment
// attestation, and the sealed MANIFEST record are written by the sealer after
// META is durable. Sync, Close, Truncate, SetActiveKey, explicit Rotate, backup
// capture, and cleanup wait for the queue to drain, and a full queue falls back
// to sealing inline. Disabling it restores fully synchronous rotation, which is
// useful when rotation latency matters less than deterministic directory state
// at every Rotate return. Default true. |
// WithBackgroundSeal 启用后台 sealer 封存轮转后的分段。轮转仍在写入协程完成刷新、
// 同步、创建新段与 META/created 元数据；完整侧车、分段认证与封段 MANIFEST 记录由
// sealer 在 META 持久后写出。Sync、Close、Truncate、SetActiveKey、显式 Rotate、
// 备份捕获与清理都会等待队列排空，队列已满时回落为同步封段。关闭该选项恢复完全同步
// 的轮转，适合“每次 Rotate 返回时目录状态必须确定”优先于轮转延迟的场景。默认 true。
func WithBackgroundSeal(enabled bool) Option { return func(o *options) { o.backgroundSeal = enabled } }

// WithSealQueueLimit bounds the background seal queue by segment count and by
// the sum of queued segment bytes. One seal is always allowed to be in flight;
// a rotation that finds no room seals inline instead of dropping metadata. A
// non-positive value keeps the default (4 segments, 256 MiB). |
// WithSealQueueLimit 按分段数与排队分段字节总和限制后台封段队列。始终允许一个封段
// 在途；找不到空间的轮转改为同步封段，绝不丢弃元数据。非正值保持默认（4 段、
// 256 MiB）。
func WithSealQueueLimit(jobs int, maxBytes int64) Option {
	return func(o *options) {
		if jobs > 0 {
			o.sealQueueJobs = jobs
		}
		if maxBytes > 0 {
			o.sealQueueBytes = maxBytes
		}
	}
}

// WithMacOSFullFsync selects F_FULLFSYNC on macOS. | WithMacOSFullFsync 选择 macOS 上使用 F_FULLFSYNC。
func WithMacOSFullFsync(enabled bool) Option { return func(o *options) { o.macFullFsync = enabled } }

// WithReadOnly opens the WAL without any writer, backup, or mutation. A missing
// lock file is created as the reader/writer rendezvous unless WithNoLock is set;
// WAL data files are never written. | WithReadOnly 以只读方式打开，不启动写入、备份或修改。
// 除设置 WithNoLock 外，缺失的锁文件会作为读写双方的汇合点被创建；WAL 数据文件绝不写入。
func WithReadOnly(enabled bool) Option { return func(o *options) { o.readOnly = enabled } }

// WithMetadataKey installs an explicit metadata authentication key of at least
// 16 bytes. The key is expanded with HKDF-SHA256 (info "ydx/wal/metadata") and
// enables HMAC-SHA256 authentication of META slots, the recovery anchor, the
// durable high-water file, and BACKUP.snap on its own; WithMetadataMAC(false)
// cannot turn it off. The key is never persisted. | WithMetadataKey 安装至少
// 16 字节的显式元数据认证密钥。密钥经 HKDF-SHA256（info "ydx/wal/metadata"）
// 扩展，并自行启用 META 槽、恢复锚点、持久高水位文件与 BACKUP.snap 的
// HMAC-SHA256 认证，WithMetadataMAC(false) 无法关闭；密钥本身绝不持久化。
func WithMetadataKey(key []byte) Option {
	return func(o *options) { o.metadataKey = append([]byte(nil), key...) }
}

// WithMetadataMAC enables metadata authentication for an encrypted WAL by
// deriving a metadata key from every master key with HKDF-SHA256. It requires
// WithEncryption unless WithMetadataKey supplies an explicit key, and it is off
// by default so v0.3.13 readers and directories keep working unchanged. Once a
// WAL has been written with MACs, opening it without a usable key fails closed. |
// WithMetadataMAC 通过 HKDF-SHA256 从每个主密钥派生元数据密钥，为加密 WAL 启用
// 元数据认证。除 WithMetadataKey 提供显式密钥外，它需要 WithEncryption；默认关闭，
// 使 v0.3.13 读者与目录保持原样可用。WAL 一旦带 MAC 写入，缺少可用密钥的打开会
// 失败关闭。
func WithMetadataMAC(enabled bool) Option { return func(o *options) { o.metadataMAC = enabled } }

// WithDurableHighWater maintains a small two-slot TAIL file that records the
// durable generation, WAL ID, firstLSN, nextLSN, and commitSeq. When enabled,
// every SyncAlways group commit performs one extra small fsync after its data
// fsync; explicit Sync, rotation, truncation, and Close also update it, while
// NoSync and SyncInterval never add per-batch I/O. Open refuses with
// ErrLSNRollback when recovered state is below the recorded high water, which
// defeats external truncation to a commit-marker boundary and old-copy
// rollbacks that would otherwise reuse LSNs. The flag is sticky: a WAL whose
// META records the feature keeps enforcing it even if a later Open omits this
// option. Default false preserves the v0.3.13 format and write path. |
// WithDurableHighWater 维护一个小型双槽 TAIL 文件，记录持久 generation、WAL ID、
// firstLSN、nextLSN 与 commitSeq。启用后，每个 SyncAlways 组提交在数据 fsync 之后
// 额外执行一次小型 fsync；显式 Sync、轮转、截断与 Close 同样更新，NoSync 与
// SyncInterval 绝不增加逐批 I/O。恢复状态低于记录高水位时 Open 返回
// ErrLSNRollback，抵御把目录外部截断到提交标记边界或用旧副本回滚后复用 LSN。
// 该标志具有粘性：META 记录已启用的 WAL 即使之后的 Open 省略本选项仍继续强制。
// 默认 false，保持 v0.3.13 的格式与写路径。
func WithDurableHighWater(enabled bool) Option {
	return func(o *options) { o.durableHighWater = enabled }
}

// WithRollbackGuard installs an external monotonicity witness checked at Open
// after local recovery and before any repair write. WithDurableHighWater covers
// truncation and old-copy rollback while TAIL survives; a guard covers the case
// where every file in the directory, including TAIL, is replaced by an older
// consistent copy. The callback receives the recovered WAL ID and high-water
// marks and should return a non-nil error when an external record (remote
// backup manifest, audit log, consensus store) proves they moved backwards.
// Any returned error is classified as ErrLSNRollback and fails the Open. |
// WithRollbackGuard 安装外部单调性见证，在本地恢复之后、任何修复写入之前由 Open
// 调用。WithDurableHighWater 覆盖 TAIL 仍幸存时的截断与旧副本回退；守卫覆盖目录内
// 全部文件（包括 TAIL）都被替换为较旧一致副本的情况。回调收到恢复出的 WAL ID 与
// 高水位；当外部记录（远端备份清单、审计日志、共识存储）证明其回退时应返回非 nil
// 错误。任何错误都会被归类为 ErrLSNRollback 并使 Open 失败。
func WithRollbackGuard(guard RollbackGuard) Option {
	return func(o *options) { o.rollbackGuard = guard }
}

// WithAllowUnauthenticatedMetadata permits opening a non-empty WAL that has no
// authenticated metadata witness while a metadata key is configured. It exists
// only for a one-time upgrade of directories written before WithMetadataKey or
// WithMetadataMAC was introduced; the Open rewrites META, the anchor, and TAIL
// with v3/v2 authentication. Leaving it off fails closed with ErrAuth, because
// otherwise replacing every META slot with a self-consistent CRC-only v2 slot
// would let an attacker rewrite firstLSN and trigger recovery-time segment
// deletion. | WithAllowUnauthenticatedMetadata 允许在配置元数据密钥时打开没有
// 已认证元数据见证的非空 WAL。它仅用于一次性升级启用 WithMetadataKey 或
// WithMetadataMAC 之前写入的目录；打开后会用 v3/v2 认证重写 META、锚点与 TAIL。
// 默认关闭并以 ErrAuth 失败关闭，否则攻击者可用自洽的仅 CRC v2 槽替换全部 META，
// 改写 firstLSN 并触发恢复期删段。
func WithAllowUnauthenticatedMetadata(enabled bool) Option {
	return func(o *options) { o.allowUnauthenticatedMetadata = enabled }
}

// WithAllowLegacyBackupSegments permits RestoreBackup to restore a BACKUP.snap
// whose data version predates 3, when the snapshot carries no per-segment HMAC.
// It is a deliberate one-time downgrade for migrating old backups: the snapshot
// itself must still authenticate under the metadata key, and every segment is
// CRC-verified before publication. It never applies to RestoreDir (which has no
// key policy) and should not stay enabled after the old backups are restored. |
// WithAllowLegacyBackupSegments 允许 RestoreBackup 恢复数据版本早于 3、没有逐段
// HMAC 的 BACKUP.snap。这是为迁移旧备份而显式选择的一次性降级：快照本身仍必须在
// 元数据密钥下认证，每个分段在发布前仍做 CRC 校验。它不适用于 RestoreDir（没有
// 密钥策略），旧备份恢复完成后不应继续启用。
func WithAllowLegacyBackupSegments(enabled bool) Option {
	return func(o *options) { o.allowLegacyBackupSegments = enabled }
}

// WithResetStaleHighWater permits discarding a structurally valid TAIL that
// belongs to a different WAL when the recovered directory is completely empty
// and has no valid META. Without it Open fails with ErrLSNRollback, because an
// attacker or an accidental cleanup that deletes every data file and metadata
// copy but leaves TAIL would otherwise restart at LSN 1 and reuse acknowledged
// LSNs. Enable it only when deliberately recycling an old empty directory. |
// WithResetStaleHighWater 允许在恢复目录完全为空且没有有效 META 时丢弃属于另一个
// WAL 的结构有效 TAIL。默认返回 ErrLSNRollback，否则删除全部数据文件与元数据副本
// 却保留 TAIL 的攻击或误清理会让 WAL 从 LSN 1 重新开始并复用已确认 LSN。仅在明确
// 回收旧空目录时启用。
func WithResetStaleHighWater(enabled bool) Option {
	return func(o *options) { o.resetStaleHighWater = enabled }
}

// WithMaxSegmentReadBytes bounds recovery and read-side scans of one segment
// file. Zero derives a limit from SegmentMaxBytes (at least 1 GiB); an explicit
// value below SegmentMaxBytes plus one maximum record is rejected. |
// WithMaxSegmentReadBytes 限制恢复与读取时对单个分段文件的扫描。零值由
// SegmentMaxBytes 推导（至少 1 GiB）；显式值小于 SegmentMaxBytes 加一条最大记录
// 时会被拒绝。
func WithMaxSegmentReadBytes(n int64) Option {
	return func(o *options) { o.maxSegmentReadBytes = n }
}

// WithNoLock skips the directory lock; the caller must guarantee a single
// writer. | WithNoLock 跳过目录锁；调用方必须自行保证单写者。
func WithNoLock(enabled bool) Option { return func(o *options) { o.noLock = enabled } }

// WithAllowLSNGaps allows lossy recovery when segments or directory entries were
// lost. Open stat-checks live sealed segments; without this option a missing
// sealed segment returns ErrMissingSegment even when automatic metadata repair
// is enabled, because the lost LSN range was durably acknowledged. With it, the
// hole is recorded as accepted gap evidence and the summary stays live so reads
// of the lost range return ErrMissingSegment instead of silently returning
// nothing. Every missing sealed segment is reported through ErrorHandler and
// counted by Stats.RecoveryMissingSegments; empty sealed ghosts proven by
// lastLSN=base-1 are adopted automatically because no records were lost. |
// WithAllowLSNGaps 在分段或目录项丢失时允许有损恢复。Open 会对存活封段做
// stat；未设置该选项时，即使开启自动元数据修复，缺失的封段仍返回
// ErrMissingSegment，因为丢失的 LSN 区间曾被持久确认。设置后，空洞会记录为已接受
// 缺口证据，摘要保留在存活集合中，使丢失区间的读取返回 ErrMissingSegment，而不是
// 静默返回空结果。每个缺失封段都会通过 ErrorHandler 上报并由
// Stats.RecoveryMissingSegments 计数；lastLSN=base-1 证明的空封段不丢记录，会被
// 自动接受。
func WithAllowLSNGaps(enabled bool) Option { return func(o *options) { o.allowLSNGaps = enabled } }

// WithAutoRepair controls automatic metadata repair (default true). When META,
// MANIFEST, and the recovery anchor are all lost, Open rebuilds them from
// segment headers, sidecars, and a bounded scan. Discovered LSN gaps are
// recorded in the recovery anchor and reported through Stats and ErrorHandler.
// Set it to false to restore the strict v1 behavior that refuses to open. |
// WithAutoRepair 控制元数据自动修复（默认 true）。META、MANIFEST 与恢复锚点
// 全部丢失时，Open 从段头、侧车与有界扫描重建；发现的 LSN 缺口写入恢复锚点，
// 并通过 Stats 与 ErrorHandler 报告。设为 false 可恢复 v1 的严格拒绝行为。
func WithAutoRepair(enabled bool) Option { return func(o *options) { o.autoRepair = enabled } }

// WithFileMode sets the mode of newly created files. | WithFileMode 设置新建文件的权限。
func WithFileMode(mode os.FileMode) Option { return func(o *options) { o.fileMode = mode } }

// WithDirMode sets the mode of newly created directories. | WithDirMode 设置新建目录的权限。
func WithDirMode(mode os.FileMode) Option { return func(o *options) { o.dirMode = mode } }

// normalize validates and fills defaults. | normalize 校验配置并填充默认值。
func (o *options) normalize() error {
	if o.syncPolicy.Mode > SyncModeNever {
		return errs.Detail(ErrInvalidOptions, "unknown sync mode %[1]d | 未知同步模式 %[1]d", o.syncPolicy.Mode)
	}
	if o.syncPolicy.Mode == SyncModeInterval && o.syncPolicy.Interval <= 0 {
		o.syncPolicy.Interval = defaultSyncInterval
	}
	if o.segmentMaxBytes <= 0 {
		return errs.Detail(ErrInvalidOptions, "SegmentMaxBytes must be positive | SegmentMaxBytes 必须为正数")
	}
	if o.maxRecordBytes <= 0 {
		o.maxRecordBytes = defaultMaxRecordBytes
	}
	if o.maxRecordBytes < recordHeaderSizeEncrypted+aeadTagSize+1 || o.maxRecordBytes > formatHardLimit {
		return errs.Detail(ErrInvalidOptions, "MaxRecordBytes must be in [%[1]d, %[2]d] | MaxRecordBytes 必须在 [%[1]d, %[2]d] 内",
			recordHeaderSizeEncrypted+aeadTagSize+1, formatHardLimit)
	}
	if o.segmentMaxBytes > int64(1)<<60 {
		return errs.Detail(ErrInvalidOptions, "SegmentMaxBytes %[1]d is too large | SegmentMaxBytes %[1]d 过大", o.segmentMaxBytes)
	}
	if o.sealQueueJobs <= 0 {
		o.sealQueueJobs = defaultSealQueueJobs
	}
	if o.sealQueueBytes <= 0 {
		o.sealQueueBytes = defaultSealQueueBytes
	}
	minRead := o.segmentMaxBytes + int64(o.maxRecordBytes) + int64(segmentHeaderSize)
	if o.maxSegmentReadBytes == 0 {
		o.maxSegmentReadBytes = 4 * o.segmentMaxBytes
		if o.maxSegmentReadBytes < defaultMaxSegmentReadBytes {
			o.maxSegmentReadBytes = defaultMaxSegmentReadBytes
		}
	}
	if o.maxSegmentReadBytes < minRead {
		return errs.Detail(ErrInvalidOptions,
			"MaxSegmentReadBytes %[1]d is below SegmentMaxBytes plus one record (%[2]d) | MaxSegmentReadBytes %[1]d 小于 SegmentMaxBytes 加一条记录（%[2]d）",
			o.maxSegmentReadBytes, minRead)
	}
	if o.queueSize <= 0 {
		o.queueSize = defaultQueueSize
	}
	if o.maxBatchRecords <= 0 {
		o.maxBatchRecords = defaultMaxBatchRecords
	}
	if o.maxBatchBytes <= 0 {
		o.maxBatchBytes = defaultMaxBatchBytes
	}
	if o.appendBatchMaxRecords <= 0 {
		o.appendBatchMaxRecords = defaultAppendBatchMaxRecords
	}
	if o.appendBatchMaxBytes <= 0 {
		o.appendBatchMaxBytes = defaultAppendBatchMaxBytes
	}
	if o.maxWritevParts <= 0 {
		o.maxWritevParts = defaultMaxWritevParts
	}
	if o.indexIntervalBytes <= 0 {
		o.indexIntervalBytes = defaultIndexIntervalBytes
	}
	if o.checkpointBytes <= 0 {
		o.checkpointBytes = defaultCheckpointBytes
	}
	if o.indexCacheBytes < 0 {
		return errs.Detail(ErrInvalidOptions, "IndexCacheBytes must not be negative | IndexCacheBytes 不得为负数")
	}
	if o.readFDCacheSize <= 0 {
		o.readFDCacheSize = defaultReadFDCacheSize
	}
	if o.manifestShardRecords <= 0 {
		o.manifestShardRecords = defaultManifestShardRecords
	}
	if o.manifestShardRecords > maxManifestShardRecords {
		return errs.Detail(ErrInvalidOptions,
			"ManifestShardRecords %[1]d exceeds format maximum %[2]d | ManifestShardRecords %[1]d 超过格式上限 %[2]d",
			o.manifestShardRecords, maxManifestShardRecords)
	}
	if o.manifestCompactRatio < 0 || o.manifestCompactRatio > 1 {
		return errs.Detail(ErrInvalidOptions, "ManifestCompactRatio must be in [0,1] | ManifestCompactRatio 必须在 [0,1] 内")
	}
	if o.manifestGapProbeMax < 0 {
		return errs.Detail(ErrInvalidOptions, "ManifestGapProbeMax must not be negative | ManifestGapProbeMax 不得为负数")
	}
	if o.streamChunkSize <= 0 {
		o.streamChunkSize = defaultStreamChunkSize
	}
	maxChunk := o.maxRecordBytes - recordHeaderSizeEncrypted - aeadTagSize - streamIDSize
	if maxChunk < 1 {
		maxChunk = 1
	}
	if o.streamChunkSize > maxChunk {
		o.streamChunkSize = maxChunk
	}
	if o.defaultIsolation > IsolationSerializable {
		return errs.Detail(ErrInvalidOptions, "unknown isolation level %[1]d | 未知隔离级别 %[1]d", o.defaultIsolation)
	}
	if o.txnMaxBytes <= 0 {
		o.txnMaxBytes = defaultTxnMaxBytes
	}
	if o.txnMaxRecords == 0 {
		o.txnMaxRecords = defaultTxnMaxRecords
	}
	if o.txnConflictWindow == 0 {
		o.txnConflictWindow = defaultTxnConflictWindow
	}
	if o.txnMaxKeys <= 0 {
		o.txnMaxKeys = defaultTxnMaxKeys
	}
	if o.txnConflictMaxEntries <= 0 {
		o.txnConflictMaxEntries = defaultTxnConflictMaxEntries
	}
	if o.txnConflictScanBytes <= 0 {
		o.txnConflictScanBytes = defaultTxnConflictScanBytes
	}
	if o.keyIndexMaxEntries <= 0 {
		o.keyIndexMaxEntries = defaultKeyIndexMaxEntries
	}
	if o.keyIndexMaxKeyBytes <= 0 {
		o.keyIndexMaxKeyBytes = defaultKeyIndexMaxKeyBytes
	}
	if o.keyIndex && o.keyRing != nil && !o.plaintextKeyIndex {
		return errs.Detail(ErrInvalidOptions, "KeyIndex with encryption requires WithPlaintextKeyIndex(true) | 加密 WAL 启用 KeyIndex 需要显式 WithPlaintextKeyIndex(true)")
	}
	if o.hashAlgorithm > HashSM3 {
		return errs.Detail(ErrInvalidOptions, "unknown hash algorithm %[1]d | 未知哈希算法 %[1]d", o.hashAlgorithm)
	}
	if len(o.metadataKey) > 0 && len(o.metadataKey) < metadataMACMinKeyBytes {
		return errs.Detail(ErrInvalidOptions, "metadata key has %[1]d bytes, minimum %[2]d | 元数据密钥 %[1]d 字节，至少需要 %[2]d 字节",
			len(o.metadataKey), metadataMACMinKeyBytes)
	}
	if len(o.metadataKey) == 0 && o.metadataMAC && o.keyRing == nil {
		return errs.Detail(ErrInvalidOptions, "WithMetadataMAC requires WithMetadataKey or WithEncryption | WithMetadataMAC 需要 WithMetadataKey 或 WithEncryption")
	}
	if err := o.compression.validate(); err != nil {
		return err
	}
	if o.dedupEnabled {
		if o.dedup.MinBytes <= 0 {
			o.dedup.MinBytes = defaultDedupMinBytes
		}
		if o.dedup.MaxEntries <= 0 {
			o.dedup.MaxEntries = defaultDedupMaxEntries
		}
	}
	if o.idempotencyEnabled {
		if o.idempotency.MaxEntries <= 0 {
			o.idempotency.MaxEntries = defaultIdemMaxEntries
		}
		if o.idempotency.TTL < 0 {
			return errs.Detail(ErrInvalidOptions, "Idempotency TTL must not be negative | 幂等 TTL 不得为负数")
		}
	}
	if o.backup != nil {
		// Reject a typed-nil target before Option.Target is called on it. |
		// 在调用 Option.Target 前拒绝类型化 nil 目标。
		v := reflect.ValueOf(o.backup)
		switch v.Kind() {
		case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
			if v.IsNil() {
				return errs.Detail(ErrInvalidOptions, "backup target is nil | 备份目标为 nil")
			}
		}
		if o.backupWorkers <= 0 {
			o.backupWorkers = defaultBackupWorkers
		}
		if o.backupMaxPending < 0 {
			return errs.Detail(ErrInvalidOptions, "BackupMaxPending must not be negative | BackupMaxPending 不得为负数")
		}
		if o.backupVerifyTimeout <= 0 {
			o.backupVerifyTimeout = defaultVerifyTimeout
		}
		if o.backupVerifyCacheTTL < 0 {
			return errs.Detail(ErrInvalidOptions, "BackupVerifyCacheTTL must not be negative | BackupVerifyCacheTTL 不得为负数")
		}
	}
	if o.retentionEnabled {
		if o.retention.MaxAge < 0 || o.retention.MaxBytes < 0 {
			return errs.Detail(ErrInvalidOptions, "Retention limits must not be negative | 保留限制不得为负数")
		}
		if o.retentionVerifyTimeout <= 0 {
			o.retentionVerifyTimeout = defaultVerifyTimeout
		}
	}
	if o.fastPath.Mode > FastPathCustom {
		return errs.Detail(ErrInvalidOptions, "unknown fast path mode %[1]d | 未知快路径模式 %[1]d", o.fastPath.Mode)
	}
	if o.fileMode == 0 {
		o.fileMode = defaultFileMode
	}
	if o.dirMode == 0 {
		o.dirMode = defaultDirMode
	}
	return nil
}
