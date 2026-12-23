package wal

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shibingli/ydx/errs"
)

// WAL is one write-ahead log directory. | WAL 是一个预写日志目录。
//
// A WAL is safe for concurrent Append, AppendBatch, AppendOnce, Async, Reader,
// Scan, Query, backup, and truncation calls. A Reader or Tx is not safe for
// concurrent use by multiple goroutines. | WAL 可被并发 Append、AppendBatch、
// AppendOnce、异步写、Reader、Scan、Query、备份与截断调用；Reader 与 Tx 不能被
// 多个协程并发使用。
type WAL struct {
	reqPool  sync.Pool
	ctrlPool sync.Pool

	readBufPool     sync.Pool
	readScratchPool sync.Pool
	readHeaderPool  sync.Pool
	engine          IOEngine
	closeErr        error
	indexer         Indexer
	writerErr       error

	backupCtx    context.Context
	backupVerify BackupVerifier

	retentionCtx context.Context

	lock       *dirLock
	meta       *metaStore
	manifest   *manifest
	anchor     *anchorState
	anchorFile *anchorStore
	gaps       *gapSet
	fdcache    *fdCache
	idxcache   *indexCache
	metaMAC    *metadataMAC
	hwm        *hwmStore
	// sealer runs the bounded background seal queue. It is created at Open so
	// control paths can wait on it even before the worker set starts, and the
	// worker goroutine starts with the other workers. |
	// sealer 运行有界后台封段队列。它在 Open 时创建，使控制路径在 worker 集合启动前
	// 也能等待；其协程随其它 worker 一起启动。
	sealer *sealQueue

	closing  chan struct{}
	closedCh chan struct{}
	poison   atomic.Pointer[error]
	segBySeq map[uint64]*segment
	active   *segment

	keyRing *KeyRing
	bound   *boundRing
	nonce   *nonceGen

	dedup   *dedupTable
	idem    *idemTable
	occ     *occState
	handler func(error)

	appendQ           chan *appendRequest
	writerDone        chan struct{}
	notifyCh          chan struct{}
	checkpointPending *checkpointJob
	checkpointNotify  chan struct{}
	checkpointStop    chan struct{}
	cleanerCh         chan struct{}
	cleanerStop       chan struct{}
	backupCh          chan struct{}
	backupCancel      context.CancelFunc
	backupItems       map[uint64]*backupItem
	backupQ           backupHeap
	backupPendingN    int
	retentionCancel   context.CancelFunc
	retentionStop     chan struct{}
	retentionTrigger  chan struct{}
	dir               string
	backupTarget      string

	recoveryReports []error
	// sawOldSidecars and dirScanned drive sidecar format migration on writable
	// Open. | sawOldSidecars 与 dirScanned 驱动可写 Open 的侧车格式迁移。
	sawOldSidecars bool
	dirScanned     bool

	segments      []*segment
	aadScratch    []byte
	txnCtrlBuf    []byte
	preparedArena []preparedRecord
	planArena     []reqPlan
	// writeCtx is reused by the single writer goroutine so a one-record append
	// does not allocate a batch encoding context. | writeCtx 由单写协程复用，使
	// 单条追加也不会分配批次编码上下文。
	writeCtx    batchWriteCtx
	planPtrs    []*reqPlan
	itemBuf     []*preparedRecord
	userItemBuf []*preparedRecord
	partBuf     [][]byte
	batchBuf    []*appendRequest
	cleanerQ    []*segment
	// unsyncedSealed records sealed segment files whose data was not synced
	// because SyncOnRotate is disabled. A later Sync/Close must flush them before
	// reporting durability. Writer/control goroutine only. | unsyncedSealed 记录因
	// 关闭轮转同步而未 fsync 的已封段文件；之后的 Sync/Close 必须先刷新它们才能报告
	// 持久性。仅写协程/控制路径访问。
	unsyncedSealed []string

	opts options

	counters counters

	checkpointWG sync.WaitGroup
	cleanerWG    sync.WaitGroup
	backupWG     sync.WaitGroup
	retentionWG  sync.WaitGroup
	sealWG       sync.WaitGroup

	createdNano    int64
	firstLSN       uint64
	firstLSNAtomic atomic.Uint64
	nextLSN        uint64
	nextSeq        uint64
	gapFloor       uint64
	commitSeq      uint64
	snapVersion    atomic.Uint64
	snapCommit     atomic.Uint64
	snapLast       atomic.Uint64

	activeKCV     uint64
	lastTimestamp int64
	notifyGen     uint64
	followReaders atomic.Int64

	checkpointBytes   int64
	syncedSize        int64
	syncedLSN         uint64
	syncedRecordCount uint64
	syncedCommitSeq   uint64
	cleanerGen        uint64
	backupGen         uint64
	readLeases        int

	mu sync.RWMutex
	// commitMu serializes every mutation that touches the active segment: the
	// writer loop's data/control requests, age/sync ticks, and AppendDirect.
	// It lets a single-writer integration bypass the append queue without
	// racing rotation, truncation, or close. | commitMu 串行化所有修改活动段的操作：
	// 写协程的数据/控制请求、年龄/同步定时器与 AppendDirect。它使单写者集成可以
	// 绕过追加队列，同时不与轮转、截断或关闭竞争。
	commitMu        sync.Mutex
	writeBufMu      sync.Mutex
	writeBuf        []byte
	writeBufFile    *os.File
	writeBufOff     int64
	readersActive   atomic.Int32
	policy          *sizePolicyState
	closeOnce       sync.Once
	engineCloseOnce sync.Once
	anchorMu        sync.Mutex
	hwmMu           sync.Mutex
	writerErrMu     sync.Mutex

	notifyMu sync.Mutex

	workerMu sync.Mutex

	checkpointMu sync.Mutex

	cleanerMu sync.Mutex

	backupMu sync.Mutex
	// backupNowMu serializes the full BackupNow capture/publish sequence so a
	// later capture cannot publish an older set after an earlier one. | backupNowMu
	// 串行化完整 BackupNow 捕获/发布流程，避免后捕获的较旧集合覆盖已发布的新集合。
	backupNowMu sync.Mutex

	readMu sync.Mutex
	// aeadScratch pools the nonce/AAD buffers used by encrypted record reads. |
	// aeadScratch 池化加密记录读取使用的 nonce/AAD 缓冲。
	aeadScratch sync.Pool
	// idxWriteMu serializes on-demand sidecar upgrades with Close. A Query may
	// rebuild a segment index concurrently with Close; Close waits here before
	// releasing the directory lock so no sidecar write can land after a new
	// process opens the directory. | idxWriteMu 串行化按需侧车升级与 Close：
	// Query 可能在 Close 期间重建段索引，Close 在释放目录锁前先经过此屏障，
	// 避免新进程打开目录后仍有侧车写入落盘。
	idxWriteMu sync.Mutex
	// stateDirty records that nextLSN/commitSeq/nextSeq changed since the last
	// anchor write. Clean open/close without writes then avoids all anchor I/O.
	// | stateDirty 表示自上次锚点写入后 nextLSN/commitSeq/nextSeq 已变化；
	// 无写入的干净打开/关闭因此完全不触碰锚点。
	stateDirty atomic.Bool
	// manifestNeedsRewrite requests a full MANIFEST rebuild after recovery
	// truncated or re-sealed a segment whose old summary is now larger. |
	// manifestNeedsRewrite 表示恢复截断或重封了分段、旧摘要偏大，需要完整重建 MANIFEST。
	manifestNeedsRewrite atomic.Bool
	closedFlag           atomic.Bool
	activeKeyID          uint32
	syncedCRC            uint32
	walID                [16]byte

	recoveredFromAnchor bool
	autoRepaired        bool
	anchorPersisted     bool
	// attested records that every durable sealed segment in this directory has
	// a verified .att attestation at the current format version. It mirrors the
	// sticky META flag and is only published after all files verify. |
	// attested 记录本目录内每个已持久封印的分段都具有当前格式版本且校验通过的
	// .att 认证。它镜像粘性 META 标志，仅在全部文件校验通过后发布。
	attested bool
	// metaRollback records a sanctioned NoSync high-water rollback; the anchor
	// must be clamped instead of max-merged on the next persist. | metaRollback
	// 记录被允许的 NoSync 水位回退；后续持久化锚点时必须收窄而不是取最大值合并。
	metaRollback        bool
	closed              bool
	encrypted           bool
	serializableDurable bool
	hwmEnabled          bool
	hwmReady            bool
	hashAlg             HashAlgorithm

	// migration is captured by Open after every migration step and is immutable
	// afterwards. | migration 由 Open 在全部迁移步骤后捕获，之后不可变。
	migration migrationObservation

	keyIndexOverflow bool
	workersStarted   bool
	// workersReady is the lock-free fast path for ensureWorkers. It is set only
	// by startWorkersLocked under workerMu. | workersReady 是 ensureWorkers 的
	// 无锁快路径，仅由持有 workerMu 的 startWorkersLocked 置位。
	workersReady atomic.Bool

	pendingSync bool

	cleanerBusy bool

	backupWarned bool

	readClosed bool
}

// Open opens or creates a WAL directory. | Open 打开或创建 WAL 目录。
func Open(dir string, opts ...Option) (*WAL, error) {
	if dir == "" {
		return nil, errs.Detail(ErrInvalidOptions, "directory is empty | 目录为空")
	}
	o := defaultOptions()
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}
	if err := o.normalize(); err != nil {
		return nil, err
	}
	// A directory-backup target may reuse verifications across calls only when
	// the caller explicitly configured a positive TTL. | 仅当调用方显式配置正
	// TTL 时，目录备份目标才可跨调用复用校验结果。
	if b, ok := o.backup.(*dirBackup); ok {
		b.setCacheTTL(o.backupVerifyCacheTTL)
	}
	// A backup target equal to the WAL directory is not a backup: retention
	// would delete the only copy and verify against the live segment. Create the
	// WAL directory first, then compare the two paths with filesystem identity so
	// case variants, symlinks and junctions cannot bypass the guard. |
	// 备份目标等于 WAL 目录时不构成备份：保留策略会删除唯一副本，并向活动分段
	// 自校验。先创建 WAL 目录，再用文件系统身份比较两个路径，大小写变体、符号
	// 链接与 junction 都无法绕过该守卫。
	if !o.readOnly {
		if err := ensureDir(dir, o.dirMode); err != nil {
			return nil, err
		}
	} else if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		if err == nil {
			err = errs.Detail(ErrInvalidOptions, "%s is not a directory | %s 不是目录", dir, dir)
		}
		return nil, errs.WrapDetail(err, ErrStorage, "stat directory %s | 检查目录 %s 失败", dir, dir)
	}
	if b, ok := o.backup.(*dirBackup); ok {
		same, err := sameDirectory(dir, b.dir)
		if err != nil {
			return nil, err
		}
		if same {
			return nil, errs.Detail(ErrInvalidOptions,
				"backup directory must differ from the WAL directory | 备份目录不得与 WAL 目录相同")
		}
	}
	metaMAC, err := newMetadataMAC(&o)
	if err != nil {
		return nil, err
	}
	lock, err := acquireDirLock(filepath.Join(dir, lockFileName), o.readOnly, o.noLock)
	if err != nil {
		metaMAC.close()
		return nil, err
	}
	w := &WAL{
		dir:              dir,
		opts:             o,
		lock:             lock,
		gaps:             newGapSet(),
		metaMAC:          metaMAC,
		closing:          make(chan struct{}),
		closedCh:         make(chan struct{}),
		notifyCh:         make(chan struct{}),
		checkpointNotify: make(chan struct{}, 1),
		checkpointStop:   make(chan struct{}),
		cleanerCh:        make(chan struct{}),
		cleanerStop:      make(chan struct{}),
		backupCh:         make(chan struct{}),
		retentionStop:    make(chan struct{}),
		retentionTrigger: make(chan struct{}, 1),
		appendQ:          make(chan *appendRequest, o.queueSize),
		writerDone:       make(chan struct{}),
	}
	w.aeadScratch.New = func() any { return new(aeadScratch) }
	w.sealer = newSealQueue(o.backgroundSeal, o.sealQueueJobs, o.sealQueueBytes)
	if o.backup != nil {
		w.backupItems = make(map[uint64]*backupItem)
	}
	w.engine = defaultIOEngine(&o)
	if o.ioEngine != nil {
		w.engine = o.ioEngine
	}
	w.policy = newSizePolicyState(o.sizePolicy, o.writeBufferBytes)
	w.policy.bindEngine(w.engine)
	w.fdcache = newFDCache(dir, o.readFDCacheSize)
	w.idxcache = newIndexCache(o.indexCacheBytes)
	w.dedup = newDedupTable(o.dedup.MaxEntries)
	if o.idempotencyEnabled {
		w.idem = newIdemTable(o.idempotency.MaxEntries, o.idempotency.TTL)
	}
	w.occ = newOCC(o.txnConflictWindow, o.txnConflictMaxEntries)
	w.indexer = o.indexer
	w.handler = o.errorHandler
	w.hashAlg = o.hashAlgorithm
	w.aadScratch = make([]byte, 0, 32+recordHeaderSizeEncrypted)

	if err := w.recover(); err != nil {
		w.abortOpen()
		return nil, err
	}
	// Old-version flags are cleared by successful migrations, so capture them
	// before the writable block rewrites anything. | 成功迁移会清除旧版本标志，
	// 因此在可写块重写任何产物之前先捕获它们。
	w.captureMigrationEvidence()
	if !o.readOnly {
		// A segment retired by an earlier cleaner may have lost its .wal but kept
		// its .idx/.bak after a crash; remove those orphans before serving reads. |
		// 早先的 cleaner 可能已删除 .wal 却因崩溃留下 .idx/.bak；在提供读取前
		// 清掉这些孤儿文件。
		w.sweepOrphanSidecars()
	}
	if !o.readOnly {
		// A clean default open defers the anchor read. If META already records
		// that the anchor exists, no stat is needed; otherwise check once, and
		// when the anchor is missing write it before META so the new META
		// generation records its presence. | 干净的默认打开延迟读取锚点。META 已
		// 记录锚点存在时无需 stat；否则检查一次，锚点缺失时先写锚点再写 META，
		// 让新 META 代次记录其存在。
		anchorMissing := false
		if !w.anchorPersisted {
			if w.meta != nil && w.meta.hasState && w.meta.state.flags&metaFlagAnchor != 0 {
				// A flag or file existence alone does not prove the anchor is
				// readable; a torn or zeroed file would silently disable the
				// redundancy that heals a lost META or MANIFEST. | 仅凭标志或文件
				// 存在不能证明锚点可读；撕裂或全零文件会静默失去在 META 或 MANIFEST
				// 丢失时自愈的冗余。
				if anchorFileValid(w.dir, w.metaMAC) {
					w.anchorPersisted = true
				} else {
					anchorMissing = true
				}
			} else if _, statErr := os.Stat(anchorPath(w.dir)); statErr == nil {
				if anchorFileValid(w.dir, w.metaMAC) {
					w.anchorPersisted = true
				} else {
					anchorMissing = true
				}
			} else if os.IsNotExist(statErr) {
				anchorMissing = true
			}
		}
		if anchorMissing {
			if err := w.persistAnchorIfChanged(); err != nil {
				w.abortOpen()
				return nil, err
			}
		}
		// Establish the TAIL baseline before META records the sticky flag. If
		// this fails, Open aborts without publishing a flag that a later Open
		// would interpret as a missing witness (the first-enable crash window). |
		// 在 META 记录粘性位之前建立 TAIL 基线。若失败，Open 中止且不发布该标志，
		// 避免后续 Open 把“首次启用”的崩溃窗口误判为见证缺失。
		if err := w.persistDurableHWM(); err != nil {
			w.abortOpen()
			return nil, err
		}
		w.relaxNoSyncMetaBaseline()
		// Attest every eligible sealed segment before META can publish the
		// sticky flag. A crash after META would otherwise claim full attestation
		// while some .att files were never durable. |
		// 在 META 发布粘性标志前认证每个合格封段。否则 META 之后崩溃会在部分 .att
		// 尚未持久时声称完整认证。
		if err := w.reconcileSegmentAttestations(); err != nil {
			w.abortOpen()
			return nil, err
		}
		if err := w.persistMetaIfChanged(); err != nil {
			w.abortOpen()
			return nil, err
		}
		if err := w.verifyMetaFormat(); err != nil {
			w.abortOpen()
			return nil, err
		}
		if err := w.migrateAnchorFormat(); err != nil {
			w.abortOpen()
			return nil, err
		}
		if !w.dirScanned {
			if err := w.detectOldSidecars(); err != nil {
				w.abortOpen()
				return nil, err
			}
		}
		if err := w.migrateSidecars(); err != nil {
			w.abortOpen()
			return nil, err
		}
		writeAnchor := w.anchorFile != nil || w.stateDirty.Load() || anchorMissing
		if writeAnchor {
			if err := w.persistAnchorIfChanged(); err != nil {
				w.abortOpen()
				return nil, err
			}
		}
		// Backup reconciliation must run even before the first write. Other
		// workers start lazily on the first admission. | 备份对账必须在首次写入
		// 前启动；其它 worker 在第一次准入时惰性启动。
		if o.backup != nil {
			w.startWorkers()
		}
	}
	// Fold in evidence discovered by the writable migrations (for example a
	// sidecar version found after recovery's directory scan), then freeze the
	// report before workers can append. | 合并可写迁移发现的证据（例如恢复目录
	// 扫描之后才发现的侧车版本），并在 worker 追加前冻结报告。
	w.captureMigrationEvidence()
	w.finalizeMigrationReport()
	w.flushRecoveryReports()
	return w, nil
}

// abortOpen releases every resource acquired before a failed Open without
// rewriting META or compacting MANIFEST. | abortOpen 在 Open 失败时释放已获取的
// 资源，且不重写 META、不压缩 MANIFEST。
func (w *WAL) abortOpen() {
	// Deliver recovery evidence queued before the failure, so a strict Open that
	// refuses a ghost or damaged segment still reports its exact sequence/LSN
	// range through the configured ErrorHandler. | 投递失败前排队的恢复证据，
	// 使拒绝幽灵或损坏分段的严格 Open 仍通过 ErrorHandler 报告精确的序号/LSN 区间。
	w.flushRecoveryReports()
	if w.active != nil {
		w.active.closeWriter()
		w.active = nil
	}
	for _, seg := range w.segments {
		if seg.f != nil {
			seg.closeWriter()
		}
	}
	if w.fdcache != nil {
		w.fdcache.closeAll()
	}
	if w.idxcache != nil {
		w.idxcache.closeAll()
	}
	if w.engine != nil {
		_ = w.engine.Close()
	}
	if w.bound != nil {
		w.bound.close()
		w.bound = nil
	}
	if w.meta != nil {
		_ = w.meta.close()
	}
	if w.anchorFile != nil {
		_ = w.anchorFile.close()
	}
	if w.hwm != nil {
		_ = w.hwm.close()
		w.hwm = nil
	}
	if w.metaMAC != nil {
		w.metaMAC.close()
	}
	if w.manifest != nil {
		w.manifest.closeHandle()
	}
	if w.lock != nil {
		_ = w.lock.Close()
	}
}

// metaCurrent reports whether persisted META already matches the in-memory
// state. | metaCurrent 报告已持久化 META 是否已与内存状态一致。
func (w *WAL) metaCurrent() bool {
	if w.meta == nil || !w.meta.hasState || w.meta.upgrade || w.meta.forceRewrite {
		return false
	}
	cur := w.metaSnapshot()
	cur.generation = w.meta.state.generation
	return cur == w.meta.state
}

// relaxNoSyncMetaBaseline lowers the in-memory META baseline to the recovered
// prefix after an unsynchronized rotation lost its tail. The monotonic guard
// compares the new generation with this baseline, so without the adjustment the
// repair rewrite would be rejected as a rollback even though it is exactly the
// state the segments prove. | relaxNoSyncMetaBaseline 在未同步轮转丢失尾部后把内存
// META 基线降到恢复出的前缀。单调性保护会用该基线比较新代次，不调整时修复写入会被当成
// 回退而拒绝，尽管它正是分段能够证明的状态。
func (w *WAL) relaxNoSyncMetaBaseline() {
	if w.opts.syncOnRotate || w.meta == nil || !w.meta.hasState {
		return
	}
	if w.meta.state.nextLSN > w.nextLSN {
		w.meta.state.nextLSN = w.nextLSN
		w.meta.forceRewrite = true
		w.metaRollback = true
	}
	if w.meta.state.commitSeq > w.commitSeq {
		w.meta.state.commitSeq = w.commitSeq
		w.meta.forceRewrite = true
		w.metaRollback = true
	}
}

// persistMetaIfChanged writes META only when the recovered or final state
// differs from what is already durable; this removes two fsyncs from every
// clean open and close. | persistMetaIfChanged 仅在恢复或最终状态与已持久化状态不同
// 时写入 META；这样每次干净打开与关闭可省去两次 fsync。
func (w *WAL) persistMetaIfChanged() error {
	if w.metaCurrent() {
		return nil
	}
	if w.meta.forceRewrite {
		if err := w.meta.writeBoth(w.metaSnapshot()); err != nil {
			return err
		}
	} else if err := w.meta.write(w.metaSnapshot()); err != nil {
		return err
	}
	// A META rewrite means the durable state changed; make sure Close mirrors
	// it into the anchor even when no append happened. | META 重写意味着持久
	// 状态变化；即使没有追加，Close 也必须把它镜像到锚点。
	w.stateDirty.Store(true)
	return nil
}

// metaSnapshot builds the current META state. | metaSnapshot 构建当前 META 状态。
func (w *WAL) metaSnapshot() metaState {
	st := metaState{
		nextSeq:      w.nextSeq,
		nextLSN:      w.nextLSN,
		createdNano:  w.createdNano,
		firstLSN:     w.firstLSN,
		commitSeq:    w.commitSeq,
		gapFloor:     w.gapFloor,
		activeKeyKCV: w.activeKCV,
		walID:        w.walID,
		activeKeyID:  w.activeKeyID,
	}
	if w.encrypted {
		st.flags |= metaFlagEncrypted
	}
	if w.serializableDurable {
		st.flags |= metaFlagSerializable
		st.setHashAlgorithm(w.hashAlg)
	}
	if w.anchorPersisted {
		st.flags |= metaFlagAnchor
	}
	if w.hwmEnabled || w.opts.durableHighWater {
		st.flags |= metaFlagDurableHWM
	}
	if w.metaMAC != nil && w.metaMAC.enabled {
		// decodeMetaSlotWithMAC normalizes v3 slots by adding this flag. If the
		// in-memory snapshot omits it, metaCurrent is always false and every
		// clean Open/Close rewrites META and its anchor. | decodeMetaSlotWithMAC
		// 会为 v3 槽补上该标志。若内存快照省略它，metaCurrent 恒为 false，每次干净的
		// Open/Close 都会重写 META 与其锚点。
		st.flags |= metaFlagAuthenticated
	}
	if w.attested {
		// Sticky: published only after every eligible .att verified. |
		// 粘性：仅在全部合格 .att 校验通过后发布。
		st.flags |= metaFlagAttested
	}
	return st
}

// setPoison records the first fatal error. | setPoison 记录首个致命错误。
func (w *WAL) setPoison(err error) {
	if err == nil {
		return
	}
	w.poison.CompareAndSwap(nil, &err)
}

// poisonedErr returns the first fatal error. | poisonedErr 返回首个致命错误。
func (w *WAL) poisonedErr() error {
	if p := w.poison.Load(); p != nil {
		return *p
	}
	return nil
}

// isClosed reports the closed flag. | isClosed 返回关闭标志。
func (w *WAL) isClosed() bool {
	return w.closedFlag.Load()
}

// FirstLSN returns the lowest readable LSN. | FirstLSN 返回最低可读 LSN。
func (w *WAL) FirstLSN() uint64 {
	return w.firstLSNAtomic.Load()
}

// LastLSN returns the committed high-water LSN. | LastLSN 返回已提交高水位 LSN。
func (w *WAL) LastLSN() uint64 {
	return w.Snapshot().LastLSN
}

// Snapshot returns the current committed prefix. A seqlock publishes the pair
// without allocating a pointer per batch. | Snapshot 返回当前已提交前缀。使用
// seqlock 发布成对值，避免每批分配一个指针。
func (w *WAL) Snapshot() Snapshot {
	for {
		v1 := w.snapVersion.Load()
		if v1&1 != 0 {
			runtime.Gosched()
			continue
		}
		commit := w.snapCommit.Load()
		last := w.snapLast.Load()
		if w.snapVersion.Load() == v1 {
			return Snapshot{CommitSeq: commit, LastLSN: last}
		}
	}
}

// publishSnapshot atomically publishes a committed prefix. | publishSnapshot
// 原子发布已提交前缀。On the SyncAlways path the caller has already fsynced
// the batch, so the durable high water advances before any result is delivered;
// a TAIL failure poisons the WAL and is reported through the writer error. |
// 在 SyncAlways 路径上调用方已完成批次 fsync，因此持久高水位在任何结果投递前推进；
// TAIL 失败会 poison WAL 并记入写入错误。
func (w *WAL) publishSnapshot(commit, last uint64) {
	v := w.snapVersion.Load()
	w.snapVersion.Store(v + 1)
	w.snapCommit.Store(commit)
	w.snapLast.Store(last)
	w.snapVersion.Store(v + 2)
	if w.hwmReady && !w.opts.readOnly && w.opts.syncPolicy.Mode == SyncModeAlways && !w.pendingSync {
		if err := w.persistDurableHWM(); err != nil {
			// The data batch is already durable, so the current append still
			// succeeds; the missing witness must still be visible immediately
			// through ErrorHandler instead of only on the next operation. |
			// 数据批次已持久化，因此当前追加仍成功；缺失的见证必须立即通过
			// ErrorHandler 可见，而不是等到下一次操作。
			w.reportAsync(err)
			w.setPoison(err)
			w.setWriterErr(err)
		}
	}
}

// Stats returns a point-in-time counter snapshot. | Stats 返回时间点计数器快照。
func (w *WAL) Stats() Stats {
	s := w.counters.snapshot()
	s.DedupOverflow = w.dedup.overflow.Load()
	w.mu.RLock()
	s.FirstLSN = w.firstLSN
	s.Segments = len(w.segments)
	for _, seg := range w.segments {
		// A segment whose seal metadata is still in the background sealer is
		// already immutable and its bytes are durable, so it counts as sealed for
		// this informational snapshot; only the active segment is writable. |
		// 封段元数据仍在后台 sealer 中的分段已不可变且字节持久，因此在这个信息性快照中
		// 计入已封；只有活动段可写。
		switch seg.currentState() {
		case segmentSealed, segmentSealing:
			s.SealedSegments++
		}
	}
	w.mu.RUnlock()
	snap := w.Snapshot()
	s.LastLSN = snap.LastLSN
	s.CommitSeq = snap.CommitSeq
	if w.manifest != nil {
		s.ManifestSegments = w.manifest.segmentCount()
	}
	entries, indexBytes := w.idxcache.stats()
	s.IndexCacheEntries = uint64(entries)
	s.IndexCacheBytes = uint64(indexBytes)
	if vs, ok := w.opts.backup.(VerifyStats); ok {
		s.BackupVerifyCRCReads, s.BackupVerifyCacheHits = vs.VerifyStats()
	}
	s.BackupPending = w.backupPendingCount()
	if w.gaps != nil {
		s.RecoveryGapIntervals = w.gaps.count()
		s.RecoveryGapDegraded = w.gaps.isDegraded()
	}
	s.RecoveredFromAnchor = w.recoveredFromAnchor
	s.AutoRepaired = w.autoRepaired
	s.Poisoned = w.poisonedErr() != nil
	s.FormatVersion = FormatVersion
	s.BackupDataVersion = BackupDataVersion
	if w.manifest != nil {
		s.BackupDataVersion = w.manifest.dataVersion()
	}
	return s
}

// EngineInfo returns detected platform fast paths. | EngineInfo 返回探测到的平台快路径。
func (w *WAL) EngineInfo() EngineInfo {
	info := detectEngineInfo()
	info.HashAlgorithm = hashName(w.hashAlg)
	if w.engine != nil {
		if de, ok := w.engine.(*defaultEngine); ok {
			info.Pwritev2DSync = de.pwritev2.Load()
			info.DirSyncDurable = de.dirSyncDurable
		}
	}
	if w.opts.compression.Active != 0 {
		info.CompressionCodecs = append(info.CompressionCodecs, codecName(w.opts.compression.Active))
	}
	return info
}

// checkContext rejects an already-canceled context before a request enters the
// writer queue. Cancellation after admission remains best-effort: admitting a
// request that can no longer be canceled would let a canceled Append still
// consume an LSN and return success. | checkContext 在请求进入写队列前拒绝已取消
// 的上下文。入队后的取消仍是尽力而为：接受一个已无法取消的请求会让已取消的
// Append 仍然消耗 LSN 并返回成功。
func checkContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

// Append writes one record and returns its LSN. It returns after the record
// reaches the configured durability policy: durable before returning with the
// default SyncAlways, while SyncInterval and SyncNever return once the writer
// accepted the record. The caller may reuse Key/Data afterwards. | Append 写入
// 一条记录并返回其 LSN；返回时记录已达到配置的持久级别：默认 SyncAlways 在返回前
// 已持久化，SyncInterval 与 SyncNever 则在写入者接受记录后返回。调用方之后可复用
// Key/Data。
func (w *WAL) Append(ctx context.Context, rec Record) (uint64, error) {
	if w.opts.readOnly {
		return 0, ErrReadOnly
	}
	if err := checkContext(ctx); err != nil {
		return 0, err
	}
	if err := w.validateUserRecord(rec, false); err != nil {
		return 0, err
	}
	req := w.acquireRequest(kindData)
	defer w.releaseRequest(req)
	req.one[0] = rec
	req.recs = req.one[:1]
	// An uncontended Append commits directly on the caller goroutine. The queue
	// wake-up and result channel cost more than the append itself when no other
	// writer is active; under concurrency TryLock fails and the request joins the
	// group commit normally, so batching and fsync sharing are unchanged. |
	// 无竞争的 Append 在调用方协程直接提交：没有其它写者时，队列唤醒与结果通道
	// 比追加本身更贵；并发时 TryLock 失败，请求照常进入组提交，合批与 fsync 共享不变。
	w.ensureWorkers()
	var res appendResult
	if w.commitMu.TryLock() {
		if w.isClosed() {
			w.commitMu.Unlock()
			return 0, ErrClosed
		}
		if err := w.poisonedErr(); err != nil {
			w.commitMu.Unlock()
			return 0, err
		}
		req.direct = true
		w.commitBatch([]*appendRequest{req})
		w.commitMu.Unlock()
		res = req.directRes
	} else {
		if err := w.admit(ctx, req, false); err != nil {
			return 0, err
		}
		res = <-req.done
	}
	if res.err != nil {
		return 0, res.err
	}
	if w.indexer != nil {
		ts := rec.Timestamp
		if len(res.timestamps) > 0 {
			ts = res.timestamps[0]
		}
		w.runIndexer(RecordMeta{LSN: res.lsn, Timestamp: ts, Flags: rec.Flags, KeyLen: len(rec.Key), DataLen: len(rec.Data)}, rec.Key, rec.Data)
	}
	return res.lsn, nil
}

// AppendDirect writes one record without the shared append queue and returns its
// LSN. It is intended for an integration that already has a single writer and
// serializes every WAL mutation; callers must not invoke it concurrently with
// Append, AppendBatch, Sync, Rotate, Truncate, SetActiveKey, or Close. It returns
// after the record is durable for the configured sync policy. | AppendDirect 绕过
// 共享追加队列写入一条记录并返回 LSN。它面向已保证单写者、并自行串行化全部 WAL
// 变更的集成；调用方不得与 Append、AppendBatch、Sync、Rotate、Truncate、
// SetActiveKey 或 Close 并发调用。记录达到配置的持久级别后返回。
func (w *WAL) AppendDirect(ctx context.Context, rec Record) (uint64, error) {
	if w.opts.readOnly {
		return 0, ErrReadOnly
	}
	if err := w.validateUserRecord(rec, false); err != nil {
		return 0, err
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}
	w.ensureWorkers()
	req := w.acquireRequest(kindData)
	defer w.releaseRequest(req)
	req.one[0] = rec
	req.recs = req.one[:1]
	req.direct = true
	req.directRes = appendResult{}
	w.commitMu.Lock()
	if w.isClosed() {
		w.commitMu.Unlock()
		return 0, ErrClosed
	}
	if err := w.poisonedErr(); err != nil {
		w.commitMu.Unlock()
		return 0, err
	}
	w.commitBatch([]*appendRequest{req})
	w.commitMu.Unlock()
	res := req.directRes
	if res.err != nil {
		return 0, res.err
	}
	if w.indexer != nil {
		ts := rec.Timestamp
		if len(res.timestamps) > 0 {
			ts = res.timestamps[0]
		}
		w.runIndexer(RecordMeta{LSN: res.lsn, Timestamp: ts, Flags: rec.Flags, KeyLen: len(rec.Key), DataLen: len(rec.Data)}, rec.Key, rec.Data)
	}
	return res.lsn, nil
}

// AppendBatch writes a batch atomically and returns its last LSN. | AppendBatch
// 原子写入一批记录并返回最后一条 LSN。
func (w *WAL) AppendBatch(ctx context.Context, recs []Record) (uint64, error) {
	if w.opts.readOnly {
		return 0, ErrReadOnly
	}
	if err := checkContext(ctx); err != nil {
		return 0, err
	}
	if len(recs) == 0 {
		// An empty batch still observes the WAL lifecycle; returning success on a
		// closed or poisoned WAL would hide a terminal state. | 空批次仍须反映 WAL
		// 生命周期；在已关闭或 poisoned 的 WAL 上返回成功会掩盖终态。
		if w.isClosed() {
			return 0, ErrClosed
		}
		if err := w.poisonedErr(); err != nil {
			return 0, err
		}
		return w.LastLSN(), nil
	}
	if len(recs) > w.opts.appendBatchMaxRecords {
		return 0, errs.Detail(ErrTooLarge, "AppendBatch has %[1]d records, limit %[2]d | AppendBatch 记录数 %[1]d 超过上限 %[2]d",
			len(recs), w.opts.appendBatchMaxRecords)
	}
	var batchBytes int64
	for _, rec := range recs {
		if err := w.validateUserRecord(rec, false); err != nil {
			return 0, err
		}
		batchBytes += int64(len(rec.Key)) + int64(len(rec.Data))
		if batchBytes > w.opts.appendBatchMaxBytes {
			return 0, errs.Detail(ErrTooLarge, "AppendBatch payload exceeds %[1]d bytes | AppendBatch 负载超过 %[1]d 字节",
				w.opts.appendBatchMaxBytes)
		}
	}
	// The caller's slice is borrowed only for the duration of this call; the
	// writer encodes it before the result is delivered. | 仅在本次调用期间借用调用方
	// 的切片；写入协程在结果投递前完成编码。
	req := w.acquireRequest(kindData)
	defer w.releaseRequest(req)
	req.recs = recs
	if err := w.admit(ctx, req, false); err != nil {
		return 0, err
	}
	res := <-req.done
	if res.err != nil {
		return 0, res.err
	}
	if w.indexer != nil {
		for i, rec := range recs {
			lsn := res.firstLSN + uint64(i)
			ts := rec.Timestamp
			if i < len(res.timestamps) {
				ts = res.timestamps[i]
			}
			w.runIndexer(RecordMeta{LSN: lsn, Timestamp: ts, Flags: rec.Flags, KeyLen: len(rec.Key), DataLen: len(rec.Data)}, rec.Key, rec.Data)
		}
	}
	return res.lsn, nil
}

// AppendOnce writes one record at most once for a caller-supplied idempotency
// key. | AppendOnce 对调用方提供的幂等键最多写入一次。
func (w *WAL) AppendOnce(ctx context.Context, dedupKey []byte, rec Record) (uint64, bool, error) {
	if w.opts.readOnly {
		return 0, false, ErrReadOnly
	}
	if err := checkContext(ctx); err != nil {
		return 0, false, err
	}
	if !w.opts.idempotencyEnabled {
		return 0, false, errs.Detail(ErrInvalidOptions, "AppendOnce requires WithIdempotency | AppendOnce 需要 WithIdempotency")
	}
	if len(dedupKey) == 0 {
		return 0, false, errs.Detail(ErrInvalidOptions, "idempotency key is empty | 幂等键为空")
	}
	if err := w.validateUserRecord(rec, false); err != nil {
		return 0, false, err
	}
	req := w.acquireRequest(kindData)
	defer w.releaseRequest(req)
	if cap(req.dedupBuf) < len(dedupKey) {
		req.dedupBuf = make([]byte, len(dedupKey))
	}
	req.dedupBuf = req.dedupBuf[:len(dedupKey)]
	copy(req.dedupBuf, dedupKey)
	req.one[0] = rec
	req.recs = req.one[:1]
	req.once = true
	req.dedupKey = req.dedupBuf
	if err := w.admit(ctx, req, false); err != nil {
		return 0, false, err
	}
	res := <-req.done
	if res.err != nil {
		return res.lsn, res.duplicate, res.err
	}
	if w.indexer != nil && !res.duplicate {
		ts := rec.Timestamp
		if len(res.timestamps) > 0 {
			ts = res.timestamps[0]
		}
		w.runIndexer(RecordMeta{LSN: res.lsn, Timestamp: ts, Flags: rec.Flags, KeyLen: len(rec.Key), DataLen: len(rec.Data)}, rec.Key, rec.Data)
	}
	return res.lsn, res.duplicate, nil
}

// AppendAsync enqueues one record without waiting for the commit. The writer
// encodes it asynchronously, so Key and Data must not be modified until the
// returned future's Done channel closes (or Result returns). | AppendAsync 入队
// 一条记录而不等待提交完成；写入协程会异步编码，因此 future 的 Done 通道关闭
// （或 Result 返回）前不得修改 Key/Data。
func (w *WAL) AppendAsync(rec Record) (*AppendFuture, error) {
	if w.opts.readOnly {
		return nil, ErrReadOnly
	}
	if w.indexer != nil {
		return nil, errs.Detail(ErrUnsupported, "AppendAsync does not support Indexer | AppendAsync 不支持 Indexer")
	}
	if err := w.validateUserRecord(rec, false); err != nil {
		return nil, err
	}
	future := newAppendFuture()
	req := w.acquireRequest(kindData)
	req.one[0] = rec
	req.recs = req.one[:1]
	req.async = true
	req.future = future
	if err := w.admit(nil, req, true); err != nil {
		w.releaseRequest(req)
		return nil, err
	}
	return future, nil
}

// validateUserRecord checks caller flags and size limits. | validateUserRecord
// 校验调用方标志与大小限制。
func (w *WAL) validateUserRecord(rec Record, allowStream bool) error {
	if rec.Flags&^RecordFlagsMask != 0 {
		return errs.Detail(ErrInvalidRecord, "record flags 0x%04x exceed the mask | 记录 flags 0x%04x 超出掩码", rec.Flags, rec.Flags)
	}
	if !allowStream && rec.Flags&(FlagStreamChunk|FlagStreamEnd) != 0 {
		return errs.Detail(ErrInvalidRecord, "stream flags are reserved for AppendStream | 流标志仅供 AppendStream 使用")
	}
	keyLen, ok := addSizes(len(rec.Key), len(rec.Data))
	if !ok || keyLen > formatHardLimit {
		return errs.Detail(ErrRecordTooLarge, "record payload overflows | 记录负载溢出")
	}
	if keyLen+recordHeaderSizeEncrypted+aeadTagSize > w.opts.maxRecordBytes {
		return errs.Detail(ErrRecordTooLarge, "record needs %[1]d bytes, limit %[2]d | 记录需要 %[1]d 字节，上限 %[2]d",
			keyLen+recordHeaderSizeEncrypted+aeadTagSize, w.opts.maxRecordBytes)
	}
	return nil
}

// runIndexer invokes the user hook on the caller goroutine. A panic propagates
// to the caller; the record is already durable. | runIndexer 在调用方协程执行
// 用户钩子；panic 会向调用方传播，此时记录已持久化。
func (w *WAL) runIndexer(meta RecordMeta, key, data []byte) {
	if w.indexer != nil {
		w.indexer.Index(meta, key, data)
	}
}

// admit enqueues req under the gated admission protocol. | admit 在门控准入协议下入队 req。
func (w *WAL) admit(ctx context.Context, req *appendRequest, async bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	w.ensureWorkers()
	backoff := 50 * time.Microsecond
	for {
		w.mu.RLock()
		if w.closed {
			w.mu.RUnlock()
			return ErrClosed
		}
		if err := w.poisonedErr(); err != nil {
			w.mu.RUnlock()
			return err
		}
		select {
		case w.appendQ <- req:
			w.mu.RUnlock()
			return nil
		default:
			w.mu.RUnlock()
		}
		if async {
			return ErrQueueFull
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if backoff < 5*time.Millisecond {
			backoff *= 2
		}
	}
}

// acquireRequest returns a reset append request with its buffered result
// channel. Requests are pooled so the steady-state Append path does not
// allocate. | acquireRequest 返回已重置的追加请求及其带缓冲结果通道；请求池化
// 使稳态 Append 路径零分配。
func (w *WAL) acquireRequest(kind reqKind) *appendRequest {
	req, _ := w.reqPool.Get().(*appendRequest)
	if req == nil {
		return &appendRequest{kind: kind, done: make(chan appendResult, 1)}
	}
	done, dedupBuf, timestamps := req.done, req.dedupBuf, req.timestamps
	*req = appendRequest{kind: kind, done: done, dedupBuf: dedupBuf, timestamps: timestamps}
	return req
}

// releaseRequest drops caller references and returns req to the pool. It must
// only run after the writer has delivered the result. | releaseRequest 清除调用方
// 引用并把 req 归还请求池；必须在写入协程投递结果之后调用。
func (w *WAL) releaseRequest(req *appendRequest) {
	if req == nil || req.done == nil {
		return
	}
	req.recs = nil
	req.one[0] = Record{}
	req.txn = nil
	req.plan = nil
	req.future = nil
	req.async = false
	req.once = false
	req.allowStream = false
	req.direct = false
	req.directRes = appendResult{}
	req.dedupKey = nil
	if cap(req.dedupBuf) > 4096 {
		req.dedupBuf = nil
	}
	if cap(req.timestamps) > 4096 {
		req.timestamps = nil
	}
	w.reqPool.Put(req)
}

// control enqueues a control request and waits for the writer. | control 入队控制请求并等待写入协程。
func (w *WAL) control(ctx context.Context, kind reqKind) (appendResult, error) {
	req := w.acquireControlRequest(kind)
	if err := w.admit(ctx, req, false); err != nil {
		w.releaseControlRequest(req)
		return appendResult{}, err
	}
	res := <-req.done
	w.releaseControlRequest(req)
	if res.err == nil && kind == kindSync && !w.opts.readOnly && w.hwmReady {
		// Rotation and truncation advance TAIL through persistAnchorIfChanged;
		// an explicit Sync needs its own durable-prefix watermark. | 轮转与截断
		// 通过 persistAnchorIfChanged 推进 TAIL；显式 Sync 需要自己的持久前缀水位。
		if err := w.persistDurableHighWaterSync(); err != nil {
			w.setPoison(err)
			return res, err
		}
	}
	return res, res.err
}

// acquireControlRequest returns a pooled one-shot control request. The caller
// must release it after receiving exactly one result (or after admit fails). |
// acquireControlRequest 返回池化的一次性控制请求；调用方在收到恰好一个结果
// （或 admit 失败）后必须归还。
func (w *WAL) acquireControlRequest(kind reqKind) *appendRequest {
	v, _ := w.ctrlPool.Get().(*appendRequest)
	if v == nil {
		return &appendRequest{kind: kind, done: make(chan appendResult, 1)}
	}
	done := v.done
	*v = appendRequest{kind: kind, done: done}
	return v
}

// releaseControlRequest returns a drained control request to the pool. |
// releaseControlRequest 把已排空的控制请求归还池。
func (w *WAL) releaseControlRequest(req *appendRequest) {
	if req == nil || req.done == nil {
		return
	}
	req.keyID = 0
	req.beforeLSN = 0
	req.recs = nil
	req.txn = nil
	req.future = nil
	w.ctrlPool.Put(req)
}

// Sync flushes pending writes and returns after they are durable. | Sync 刷新待同步写入并在持久化后返回。
func (w *WAL) Sync() error {
	if w.opts.readOnly {
		return ErrReadOnly
	}
	_, err := w.control(nil, kindSync)
	return err
}

// Rotate seals the active segment and starts a new one. | Rotate 封存活动段并创建新段。
func (w *WAL) Rotate() error {
	if w.opts.readOnly {
		return ErrReadOnly
	}
	_, err := w.control(nil, kindRotate)
	return err
}

// SetActiveKey rotates to a new encryption key and persists the choice. | SetActiveKey
// 轮换到新加密密钥并持久化选择。
func (w *WAL) SetActiveKey(id uint32) error {
	if w.opts.readOnly {
		return ErrReadOnly
	}
	req := w.acquireControlRequest(kindSetActiveKey)
	req.keyID = id
	if err := w.admit(nil, req, false); err != nil {
		w.releaseControlRequest(req)
		return err
	}
	res := <-req.done
	w.releaseControlRequest(req)
	return res.err
}

// Truncate logically removes every record below beforeLSN and returns the
// number of segments retired. | Truncate 逻辑删除 beforeLSN 以下的全部记录，并返回
// 退休的分段数。
func (w *WAL) Truncate(beforeLSN uint64) (int, error) {
	if w.opts.readOnly {
		return 0, ErrReadOnly
	}
	req := w.acquireControlRequest(kindTruncate)
	req.beforeLSN = beforeLSN
	if err := w.admit(nil, req, false); err != nil {
		w.releaseControlRequest(req)
		return 0, err
	}
	res := <-req.done
	w.releaseControlRequest(req)
	return res.segments, res.err
}

// Close flushes, seals, stops workers, persists META, and releases the
// directory lock. It is idempotent. | Close 刷新、封段、停止 worker、持久化 META
// 并释放目录锁；重复调用幂等。
func (w *WAL) Close() error {
	w.closeOnce.Do(func() {
		w.closeErr = w.doClose()
	})
	return w.closeErr
}

// doClose implements the single authoritative close sequence. | doClose 实现唯一权威的关闭序列。
func (w *WAL) doClose() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	w.closedFlag.Store(true)
	close(w.closing)
	w.mu.Unlock()

	if !w.opts.readOnly {
		w.workerMu.Lock()
		started := w.workersStarted
		w.workerMu.Unlock()
		if started {
			// Stop retention first so it cannot enqueue a truncate after the writer exits. | 先停止保留 worker，避免 writer 退出后再入队截断。
			if w.retentionCancel != nil {
				close(w.retentionStop)
				w.retentionCancel()
				w.retentionWG.Wait()
			}

			closeReq := &appendRequest{kind: kindClose, done: make(chan appendResult, 1)}
			w.appendQ <- closeReq
			<-w.writerDone
			<-closeReq.done

			// finishWriter already waited for the seal queue; stopping it here
			// guarantees the worker is gone before MANIFEST/META are closed.
			// Should a seal still be queued (for example after a panic-free but
			// failed close path), stop drains it rather than dropping metadata. |
			// finishWriter 已等待封段队列；此处停止它，保证 worker 在 MANIFEST/META
			// 关闭前退出。若仍有排队封段（例如关闭路径异常但未 panic），stop 会排空
			// 而不是丢弃元数据。
			w.sealer.stop()
			w.sealWG.Wait()
			if err := w.sealer.firstError(); err != nil {
				w.setWriterErr(err)
			}

			close(w.checkpointStop)
			w.checkpointWG.Wait()

			close(w.cleanerStop)
			w.notifyCleaner()
			w.cleanerWG.Wait()

			if w.backupCancel != nil {
				w.backupCancel()
				w.backupWG.Wait()
			}
		} else if w.active != nil {
			// No worker was ever started, so no writer drained the active
			// segment. Recovery only leaves an empty segment here; seal it so
			// losing the file later is provably harmless. | 从未启动 worker 时
			// 没有 writer 排空活动段；恢复在此只会留下空段，直接封存，使之后
			// 丢失该文件可证明无害。
			if !w.opts.readOnly {
				if err := w.sealSegment(w.active, true); err != nil {
					w.setWriterErr(err)
				}
			}
			w.active.closeWriter()
			w.active = nil
		}
	}
	close(w.closedCh)

	var firstErr error
	w.writerErrMu.Lock()
	if w.writerErr != nil {
		firstErr = w.writerErr
	}
	w.writerErrMu.Unlock()
	// A poisoned WAL must not report a successful final durability barrier. |
	// 已 poison 的 WAL 不得把最终持久性屏障报告为成功。
	if firstErr == nil {
		firstErr = w.poisonedErr()
	}
	if w.poisonedErr() == nil && firstErr == nil && !w.opts.readOnly {
		if err := w.persistMetaIfChanged(); err != nil {
			firstErr = err
		}
	}
	// The recovery anchor is a redundant copy: attempt it even if the META
	// write above failed, because either copy can heal the other. | 恢复锚点是
	// 冗余副本：即使上面的 META 写入失败也尝试写入，任一副本都能修复另一份。
	if !w.opts.readOnly && w.poisonedErr() == nil && (w.stateDirty.Load() || w.anchorFile != nil) {
		if err := w.persistAnchorIfChanged(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// Close is the final durability barrier for NoSync callers; record the
	// recovered/advanced high water even when no anchor rewrite was needed. |
	// Close 是 NoSync 调用方的最终持久性屏障；即使无需重写锚点，也记录已恢复/推进的
	// 高水位。
	if !w.opts.readOnly && w.poisonedErr() == nil {
		if err := w.persistDurableHWM(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if w.manifest != nil && !w.opts.readOnly {
		// Always release the shard handle; a poisoned manifest skips compaction
		// internally but must still be closed. | 始终释放分片句柄；poisoned 的
		// MANIFEST 内部跳过压缩，但仍须关闭文件。
		if err := w.manifest.close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if w.meta != nil {
		if err := w.meta.close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if w.anchorFile != nil {
		if err := w.anchorFile.close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if w.hwm != nil {
		if err := w.hwm.close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// The metadata key is zeroed by closeEngine, after the sidecar-upgrade
	// barrier and after every read lease ends. Zeroing it here could race a
	// concurrent Query that is signing or verifying a full sidecar. |
	// 元数据密钥由 closeEngine 在侧车升级屏障之后、所有读租约结束后清零。在此清零会与
	// 正在签名或校验完整侧车的并发 Query 竞争。
	// Wait for any in-flight on-demand sidecar upgrade before releasing the
	// directory lock. | 释放目录锁前等待所有按需侧车升级结束。
	w.idxWriteMu.Lock()
	w.idxWriteMu.Unlock()
	// The directory lock outlives Close while read leases are active: a second
	// process must not be able to rotate or unlink segments under a live reader.
	// closeEngine (called here or by the last endRead) releases it exactly once. |
	// 读租约仍存活时目录锁要晚于 Close 释放：第二个进程不得在活跃读取器之下轮转或删除
	// 分段。closeEngine（此处或最后一个 endRead 调用）只释放一次。
	w.closeEngineWhenIdle()
	return firstErr
}

// closeEngineWhenIdle closes read-side resources after every lease ends. | closeEngineWhenIdle
// 在所有租约结束后关闭读侧资源。
func (w *WAL) closeEngineWhenIdle() {
	w.readMu.Lock()
	w.readClosed = true
	idle := w.readLeases == 0
	w.readMu.Unlock()
	if idle {
		w.closeEngine()
	}
}

// closeEngine closes the fd cache, index cache, and I/O engine exactly once. | closeEngine
// 只关闭一次 fd 缓存、索引缓存与 I/O 引擎。
func (w *WAL) closeEngine() {
	w.engineCloseOnce.Do(func() {
		w.fdcache.closeAll()
		w.idxcache.closeAll()
		if w.engine != nil {
			_ = w.engine.Close()
		}
		// Derived key material is no longer needed once every Reader lease ends. |
		// 所有 Reader 租约结束后不再需要派生密钥材料。
		if w.bound != nil {
			w.bound.close()
		}
		if w.metaMAC != nil {
			w.metaMAC.close()
		}
		// Release the directory lock only after the last read lease: a writer in
		// another process must not rotate or unlink segments under a live reader. |
		// 最后一个读租约结束后才释放目录锁：其它进程的写者不得在活跃读取器之下轮转或
		// 删除分段。
		if w.lock != nil {
			_ = w.lock.Close()
		}
	})
}

// beginRead takes a read lease; it fails after Close. | beginRead 获取读租约；Close 后失败。
func (w *WAL) beginRead() error {
	w.readMu.Lock()
	if w.readClosed {
		w.readMu.Unlock()
		return ErrClosed
	}
	w.readLeases++
	// Mark the read before flushing so a concurrent commit stops buffering and
	// cannot publish metadata ahead of bytes this reader still cannot see. |
	// 在刷新前标记读取，使并发提交停止缓冲，也不会把元数据发布到该读取器仍看不到
	// 的字节之前。
	w.readersActive.Add(1)
	w.readMu.Unlock()
	if err := w.flushWriteBuf(); err != nil {
		// flushWriteBufLocked discards the userspace buffer on failure, so
		// records already acknowledged under SyncInterval/SyncNever are gone;
		// continuing would append past a hole in the segment. Poison exactly
		// like every other write/sync failure site. | flushWriteBufLocked 失败时
		// 会丢弃用户态缓冲，SyncInterval/SyncNever 下已确认的记录因此丢失；继续
		// 追加会在分段中留下空洞。与其它写/同步失败路径一样 poison。
		w.setPoison(err)
		w.readersActive.Add(-1)
		w.readMu.Lock()
		w.readLeases--
		// A concurrent Close may have marked the reader closed while this lease
		// was held. Mirror endRead's idle check, otherwise the directory lock and
		// a custom IOEngine would stay open until finalization. | 并发 Close 可能在
		// 该租约持有期间标记读取关闭。这里必须与 endRead 一样检查空闲，否则目录锁与
		// 自定义 IOEngine 会一直保持到终结器运行。
		idle := w.readClosed && w.readLeases == 0
		w.readMu.Unlock()
		if idle {
			w.closeEngine()
		}
		return err
	}
	return nil
}

// endRead releases a read lease and closes the engine when idle. | endRead 释放读租约并在空闲时关闭引擎。
func (w *WAL) endRead() {
	w.readMu.Lock()
	if w.readLeases > 0 {
		w.readLeases--
		w.readersActive.Add(-1)
	}
	idle := w.readClosed && w.readLeases == 0
	w.readMu.Unlock()
	if idle {
		w.closeEngine()
	}
}

// notifyFollow broadcasts a new committed snapshot to Follow readers. | notifyFollow
// 向 Follow 读者广播新的已提交快照。
func (w *WAL) notifyFollow() {
	if w.followReaders.Load() == 0 {
		return
	}
	w.notifyMu.Lock()
	w.notifyGen++
	close(w.notifyCh)
	w.notifyCh = make(chan struct{})
	w.notifyMu.Unlock()
}

// followChannel returns the current generation channel and generation. | followChannel
// 返回当前代际通道与代际号。
func (w *WAL) followChannel() (uint64, chan struct{}) {
	w.notifyMu.Lock()
	defer w.notifyMu.Unlock()
	return w.notifyGen, w.notifyCh
}

// notifyCleaner wakes cleaner waiters. | notifyCleaner 唤醒 cleaner 等待者。
func (w *WAL) notifyCleaner() {
	w.cleanerMu.Lock()
	w.cleanerGen++
	close(w.cleanerCh)
	w.cleanerCh = make(chan struct{})
	w.cleanerMu.Unlock()
}

// cleanerChannel returns the current cleaner generation channel. | cleanerChannel
// 返回当前 cleaner 代际通道。
func (w *WAL) cleanerChannel() (uint64, chan struct{}) {
	w.cleanerMu.Lock()
	defer w.cleanerMu.Unlock()
	return w.cleanerGen, w.cleanerCh
}

// backupPendingCount returns the number of unfinished backup items. | backupPendingCount
// 返回未完成备份条目数。
func (w *WAL) backupPendingCount() uint64 {
	w.backupMu.Lock()
	defer w.backupMu.Unlock()
	return uint64(w.backupPendingLocked())
}

// notifyBackup wakes backup waiters. | notifyBackup 唤醒备份等待者。
func (w *WAL) notifyBackup() {
	w.backupMu.Lock()
	w.backupGen++
	close(w.backupCh)
	w.backupCh = make(chan struct{})
	w.backupMu.Unlock()
}

// backupChannel returns the current backup generation channel. | backupChannel
// 返回当前备份代际通道。
func (w *WAL) backupChannel() (uint64, chan struct{}) {
	w.backupMu.Lock()
	defer w.backupMu.Unlock()
	return w.backupGen, w.backupCh
}

// reportAsync invokes ErrorHandler without letting its panic reach a worker. | reportAsync
// 调用 ErrorHandler，并防止其 panic 影响 worker。
func (w *WAL) reportAsync(err error) {
	if w.handler == nil || err == nil {
		return
	}
	func() {
		defer func() { _ = recover() }()
		w.handler(err)
	}()
}

// ensureWorkers starts the worker set on first use. It must not start after
// Close has set the closed flag. | ensureWorkers 在首次使用时启动 worker 集合；
// Close 置位后不得再启动。
func (w *WAL) ensureWorkers() {
	if w.workersReady.Load() {
		return
	}
	w.workerMu.Lock()
	defer w.workerMu.Unlock()
	if w.workersStarted || w.closedFlag.Load() {
		return
	}
	w.startWorkersLocked()
}

// startWorkers starts the workers eagerly (used for backup reconciliation). |
// startWorkers 立即启动 worker（用于备份对账）。
func (w *WAL) startWorkers() {
	w.workerMu.Lock()
	defer w.workerMu.Unlock()
	if w.workersStarted || w.closedFlag.Load() {
		return
	}
	w.startWorkersLocked()
}

// startWorkersLocked launches writer, checkpoint, cleaner, backup, and
// retention. The caller holds workerMu. | startWorkersLocked 启动 writer、
// checkpoint、cleaner、backup 与 retention；调用方持有 workerMu。
func (w *WAL) startWorkersLocked() {
	w.workersStarted = true
	w.workersReady.Store(true)
	w.sealWG.Add(1)
	w.sealer.start(w)
	w.checkpointWG.Add(1)
	go w.checkpointLoop()
	w.cleanerWG.Add(1)
	go w.cleanerLoop()
	if w.opts.backup != nil {
		w.backupTarget = w.opts.backup.Target()
		if v, ok := w.opts.backup.(BackupVerifier); ok {
			w.backupVerify = v
		}
		w.backupCtx, w.backupCancel = context.WithCancel(context.Background())
		for i := 0; i < w.opts.backupWorkers; i++ {
			w.backupWG.Add(1)
			go w.backupLoop()
		}
		w.startBackupReconciliation()
	}
	if w.opts.retentionEnabled {
		w.retentionCtx, w.retentionCancel = context.WithCancel(context.Background())
		w.retentionWG.Add(1)
		go w.retentionLoop()
	}
	go w.writerLoop()
}

// segmentForLSNLocked returns the first live segment whose lastLSN is at or
// above lsn. The caller holds w.mu.RLock. Segment ranges are monotonically
// ordered, so this is a binary search instead of a full scan. | segmentForLSNLocked
// 返回 lastLSN 不低于 lsn 的第一个存活分段。调用方持有 w.mu.RLock；分段 LSN
// 区间单调有序，因此使用二分而不是全表扫描。
func (w *WAL) segmentForLSNLocked(lsn uint64) *segment {
	idx := sort.Search(len(w.segments), func(i int) bool {
		s := w.segments[i]
		s.metaMu.RLock()
		last := s.lastLSN
		s.metaMu.RUnlock()
		return last >= lsn
	})
	if idx == len(w.segments) {
		return nil
	}
	return w.segments[idx]
}

// runtimeOS returns the runtime OS name. | runtimeOS 返回运行时 OS 名称。
func runtimeOS() string { return runtime.GOOS }
