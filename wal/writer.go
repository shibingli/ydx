package wal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/shibingli/ydx/errs"
)

// reqKind identifies a writer request. | reqKind 标识写入协程请求类型。
type reqKind uint8

const (
	kindData reqKind = iota
	kindTxnCommit
	kindSync
	kindBarrier
	kindRotate
	kindSetActiveKey
	kindTruncate
	kindBackupSnapshot
	kindClose
)

// appendRequest is one unit of work for the single writer. | appendRequest 是单写协程的一个工作单元。
type appendRequest struct {
	txn    *Tx
	future *AppendFuture
	done   chan appendResult

	// Writer-local planning state. | 写入协程本地规划状态。
	plan       *reqPlan
	recs       []Record
	timestamps []int64
	dedupKey   []byte
	dedupBuf   []byte
	one        [1]Record
	// direct reports that AppendDirect calls commitBatch on the caller goroutine
	// and reads directRes, avoiding both the queue and a result allocation. |
	// direct 表示 AppendDirect 在调用方协程调用 commitBatch 并读取 directRes，
	// 同时避免队列与结果分配。
	directRes appendResult
	beforeLSN uint64

	keyID  uint32
	direct bool

	kind        reqKind
	once        bool
	allowStream bool
	async       bool
	internal    bool
}

// reqPlan carries one request's batch outcome. | reqPlan 保存单个请求在批次中的结果。
type reqPlan struct {
	err             error
	req             *appendRequest
	immediate       *appendResult
	txnInfo         TxnInfo
	winner          int
	txnSeq          uint64
	writeFirst      uint64
	writeLast       uint64
	keyDigest       [32]byte
	contentDigest   [32]byte
	pendingDup      bool
	pendingConflict bool
	txnAccepted     bool
	onceWinner      bool
	timestamps      []int64
}

// writerLoop is the single writer goroutine. | writerLoop 是单写协程。
func (w *WAL) writerLoop() {
	defer close(w.writerDone)
	var ageTicker *time.Ticker
	var ageC <-chan time.Time
	if w.opts.segmentMaxAge > 0 {
		d := w.opts.segmentMaxAge / 4
		if d > time.Second {
			d = time.Second
		}
		if d <= 0 {
			d = time.Millisecond
		}
		ageTicker = time.NewTicker(d)
		ageC = ageTicker.C
		defer ageTicker.Stop()
	}
	var syncTicker *time.Ticker
	var syncC <-chan time.Time
	if w.opts.syncPolicy.Mode == SyncModeInterval {
		syncTicker = time.NewTicker(w.opts.syncPolicy.Interval)
		syncC = syncTicker.C
		defer syncTicker.Stop()
	}
	var pending *appendRequest
	for {
		var req *appendRequest
		if pending != nil {
			req = pending
			pending = nil
		} else {
			select {
			case <-ageC:
				w.commitMu.Lock()
				err := w.maybeRotateAge()
				w.commitMu.Unlock()
				if err != nil {
					w.setPoison(err)
				}
				continue
			case <-syncC:
				w.commitMu.Lock()
				err := w.flushPendingSync()
				w.commitMu.Unlock()
				if err != nil {
					w.setPoison(err)
				}
				continue
			case r := <-w.appendQ:
				req = r
			}
		}
		switch req.kind {
		case kindClose:
			w.commitMu.Lock()
			w.finishWriter()
			w.commitMu.Unlock()
			req.done <- appendResult{}
			return
		case kindData, kindTxnCommit:
			batch, deferred := w.drainBatch(req)
			w.commitMu.Lock()
			w.commitBatch(batch)
			w.commitMu.Unlock()
			pending = deferred
		default:
			w.commitMu.Lock()
			w.handleControl(req)
			w.commitMu.Unlock()
		}
	}
}

// drainBatch collects a group-commit batch and returns the first deferred
// control or over-limit data request. | drainBatch 收集组提交批次，并返回第一个被
// 延后的控制请求或超限数据请求。
func (w *WAL) drainBatch(first *appendRequest) ([]*appendRequest, *appendRequest) {
	if cap(w.batchBuf) == 0 {
		w.batchBuf = make([]*appendRequest, 0, 8)
	}
	batch := w.batchBuf[:0]
	// Clear the backing array so the pool does not pin previous requests. | 清空
	// 底层数组，避免复用区钉住上一批请求。
	full := batch[:cap(batch)]
	for i := range full {
		full[i] = nil
	}
	batch = append(batch, first)
	defer func() { w.batchBuf = batch }()
	records := requestRecordCount(first)
	bytes := requestByteCount(first)
	for len(batch) < w.opts.maxBatchRecords && records < w.opts.maxBatchRecords && bytes < w.opts.maxBatchBytes {
		select {
		case r := <-w.appendQ:
			if r.kind != kindData && r.kind != kindTxnCommit {
				return batch, r
			}
			n := requestRecordCount(r)
			b := requestByteCount(r)
			if records+n > w.opts.maxBatchRecords || bytes+b > w.opts.maxBatchBytes {
				return batch, r
			}
			batch = append(batch, r)
			records += n
			bytes += b
		default:
			return batch, nil
		}
	}
	return batch, nil
}

// requestRecordCount returns the record count used by batch limits. | requestRecordCount
// 返回用于批限制的记录数。
func requestRecordCount(req *appendRequest) int {
	if req.kind == kindTxnCommit && req.txn != nil {
		return len(req.txn.records)
	}
	return len(req.recs)
}

// requestByteCount returns the payload bytes used by batch limits. | requestByteCount
// 返回用于批限制的负载字节数。
func requestByteCount(req *appendRequest) int {
	if req.kind == kindTxnCommit && req.txn != nil {
		return int(req.txn.bytes)
	}
	total := 0
	for _, rec := range req.recs {
		total += len(rec.Key) + len(rec.Data) + recordHeaderSizeEncrypted
	}
	return total
}

// handleControl executes one control request. | handleControl 执行一个控制请求。
func (w *WAL) handleControl(req *appendRequest) {
	res := appendResult{}
	if err := w.poisonedErr(); err != nil && req.kind != kindClose {
		res.err = err
		req.done <- res
		return
	}
	switch req.kind {
	case kindSync:
		res.err = w.flushPendingSync()
		if res.err == nil {
			res.err = w.waitForSeals()
		}
	case kindBarrier:
		// Ordering only, but backup capture also needs every seal finished so it
		// cannot miss a segment that is still in the sealer. |
		// 仅用于排序，但备份捕获还需要全部封段完成，避免遗漏仍在 sealer 中的分段。
		res.err = w.waitForSeals()
	case kindRotate:
		res.err = w.rotate()
		if res.err == nil {
			res.err = w.waitForSeals()
		}
	case kindSetActiveKey:
		res.err = w.setActiveKey(req.keyID)
	case kindTruncate:
		res.segments, res.err = w.truncate(req.beforeLSN)
	case kindBackupSnapshot:
		// A backup set must describe bytes that are already in the file. Any
		// segment still in the sealer has no sealed summary yet, so the capture
		// waits for the queue before taking its snapshot. |
		// 备份集必须描述已写入文件的字节。仍在 sealer 中的分段尚无封段摘要，因此捕获在
		// 取快照前等待队列排空。
		if err := w.waitForSeals(); err != nil {
			res.err = err
			break
		}
		if err := w.flushWriteBuf(); err != nil {
			res.err = err
			break
		}
		res.backupSet = w.captureBackupSet()
	default:
		res.err = errs.Detail(ErrInvalidOptions, "unknown writer request %[1]d | 未知写入请求 %[1]d", req.kind)
	}
	if res.err != nil && !benignControlError(res.err) {
		w.setPoison(res.err)
	}
	req.done <- res
}

// benignControlError reports caller-input control errors that must not poison
// the WAL. A bad SetActiveKey ID is not a storage failure and previous state is
// unchanged. | benignControlError 返回不应 poison WAL 的调用方输入错误；错误的
// SetActiveKey ID 不是存储故障，原状态未被改变。
func benignControlError(err error) bool {
	return errors.Is(err, ErrInvalidKey) || errors.Is(err, ErrKeyNotFound) ||
		errors.Is(err, ErrCipherMismatch) || errors.Is(err, ErrInvalidOptions)
}

// waitForSeals blocks until every background seal job completed and returns
// its first error. It is the single barrier used by the writer-side control
// paths; the worker itself never takes commitMu, so waiting here cannot
// deadlock. | waitForSeals 阻塞到全部后台封段任务完成并返回首个错误。它是写入侧
// 控制路径使用的唯一屏障；worker 从不获取 commitMu，因此在此等待不会死锁。
func (w *WAL) waitForSeals() error {
	if w.sealer == nil {
		return nil
	}
	return w.sealer.wait()
}

// finishWriter seals the final segment without writing META. | finishWriter 封存最终分段但不写 META。
func (w *WAL) finishWriter() {
	if w.poisonedErr() != nil {
		// Records acknowledged before the poison may still live in the
		// userspace write buffer. A normal Close must synchronize every
		// acknowledged record, so make one best-effort flush before the final
		// sync; a second failure cannot make the already-poisoned state worse.
		// META and sidecars stay untouched, matching the poisoned-close rule. |
		// poison 之前确认的记录可能仍在用户态写缓冲中。正常 Close 必须同步所有
		// 已确认记录，因此最终同步前做一次尽力刷新；再次失败不会使已 poison 的
		// 状态更糟。META 与侧车仍不写入，符合 poisoned Close 规则。
		if err := w.flushWriteBuf(); err != nil {
			w.setWriterErr(err)
		}
		if w.active != nil {
			// A failed rotation can leave the active segment with its writer
			// already closed; syncing a nil handle reports EBADF/EINVAL and would
			// mask the real poison error. | 轮转失败可能让活动段的写句柄已关闭；
			// 同步 nil 句柄会返回 EBADF/EINVAL 并掩盖真正的 poison 错误。
			if w.active.f != nil {
				if err := w.engine.Sync(w.active.f); err != nil {
					w.setWriterErr(err)
				}
			}
			w.active.closeWriter()
			w.active = nil
		}
		return
	}
	flushErr := w.flushPendingSync()
	if flushErr != nil {
		w.setPoison(flushErr)
		w.setWriterErr(flushErr)
	}
	// Close is a durability barrier for every in-flight seal as well: a sealed
	// sidecar or MANIFEST record must be written before the directory lock is
	// released. A sealer failure arrives through the same poison/writer-error
	// path as a synchronous seal failure. |
	// Close 也是全部在途封段的持久屏障：封段侧车或 MANIFEST 记录必须在释放目录锁前
	// 写完。sealer 故障与同步封段故障走同一 poison/写入错误路径。
	sealErr := w.waitForSeals()
	if sealErr != nil {
		w.setPoison(sealErr)
		w.setWriterErr(sealErr)
	}
	if w.active != nil {
		// Never write a sidecar/MANIFEST claim for a segment whose final sync
		// failed: recovery would trust a size-matched sealed segment without
		// re-scanning it. An empty active segment is sealed too: a durable
		// sealed record with lastLSN=base-1 is positive proof that losing the
		// file loses no records. | 最终同步失败的段绝不能写入侧车/MANIFEST 声明：
		// 恢复会信任大小匹配的已封段而不再扫描。空活动段同样封存：lastLSN=base-1
		// 的封段记录是“丢失该文件不丢记录”的正面证据。
		if flushErr == nil && sealErr == nil {
			if err := w.sealSegment(w.active, true); err != nil {
				w.setPoison(err)
				w.setWriterErr(err)
			} else if w.active.size > int64(segmentHeaderSize) {
				w.enqueueBackup(w.active)
			}
		}
		w.active.closeWriter()
		w.active = nil
	}
}

// setWriterErr records the first close-time writer error. | setWriterErr 记录首个关闭期写入错误。
func (w *WAL) setWriterErr(err error) {
	if err == nil {
		return
	}
	w.writerErrMu.Lock()
	if w.writerErr == nil {
		w.writerErr = err
	}
	w.writerErrMu.Unlock()
}

// flushPendingSync synchronizes pending writes and advances the checkpoint
// watermark. | flushPendingSync 同步待写入并推进检查点水位。
func (w *WAL) flushPendingSync() error {
	// Sealed segments skipped by SyncOnRotate=false are still acknowledged
	// records. Sync/Close must flush them before reporting durability. | 关闭轮转
	// 同步时跳过的封段仍包含已确认记录；Sync/Close 必须先刷新它们。
	if err := w.syncUnsyncedSealed(); err != nil {
		return err
	}
	if w.active == nil {
		return nil
	}
	// Buffered appends are not on disk yet; write them before syncing or
	// publishing any durable watermark. | 缓冲的追加尚未落盘；在同步或发布任何
	// 持久水位前先写出它们。
	if err := w.flushWriteBuf(); err != nil {
		return err
	}
	if !w.pendingSync {
		return nil
	}
	if w.active.f == nil {
		// The segment was already sealed by a failed rotation; there is no live
		// handle left to sync. Reporting EBADF/EINVAL here would hide the failure
		// that actually poisoned the WAL. | 分段已被失败的轮转封存，没有可同步的
		// 活句柄；此处报告 EBADF/EINVAL 会掩盖真正 poison WAL 的错误。
		return nil
	}
	if err := w.engine.Sync(w.active.f); err != nil {
		w.counters.syncErrors.Add(1)
		return wrapStorage("sync data", err)
	}
	w.pendingSync = false
	w.counters.syncs.Add(1)
	w.markSynced()
	return nil
}

// syncUnsyncedSealed flushes sealed segments that rotation deliberately left
// unsynced. Successfully flushed paths are dropped; failures stay queued so a
// later Sync/Close can retry. A missing file is treated as retired. |
// syncUnsyncedSealed 刷新轮转时有意未同步的已封段。成功的路径被移除，失败的保留以便
// 后续 Sync/Close 重试；文件不存在视为已退休。
func (w *WAL) syncUnsyncedSealed() error {
	if len(w.unsyncedSealed) == 0 {
		return nil
	}
	pending := w.unsyncedSealed[:0]
	var firstErr error
	for _, path := range w.unsyncedSealed {
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			pending = append(pending, path)
			if firstErr == nil {
				firstErr = wrapStorage("reopen sealed segment for sync", err)
			}
			continue
		}
		err = w.engine.Sync(f)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			pending = append(pending, path)
			if firstErr == nil {
				firstErr = wrapStorage("sync sealed segment", err)
			}
		}
	}
	for i := len(pending); i < len(w.unsyncedSealed); i++ {
		w.unsyncedSealed[i] = ""
	}
	w.unsyncedSealed = pending
	return firstErr
}

// markSynced records the new synced prefix and schedules a checkpoint. | markSynced
// 记录新的已同步前缀并调度检查点。
func (w *WAL) markSynced() {
	if w.active == nil {
		return
	}
	w.active.metaMu.RLock()
	w.syncedSize = w.active.size
	w.syncedLSN = w.active.lastLSN
	w.syncedRecordCount = w.active.recordCount
	w.syncedCRC = w.active.crc
	w.active.metaMu.RUnlock()
	w.syncedCommitSeq = w.commitSeq
	w.maybeCheckpoint()
}

// maybeCheckpoint submits the latest checkpoint snapshot without blocking. | maybeCheckpoint
// 非阻塞投递最新检查点快照。
func (w *WAL) maybeCheckpoint() {
	if w.active == nil || w.syncedSize <= int64(segmentHeaderSize) {
		return
	}
	if w.syncedSize-w.checkpointBytes < w.opts.checkpointBytes {
		return
	}
	w.checkpointBytes = w.syncedSize
	job := w.buildCheckpointJob(w.active)
	if job == nil {
		return
	}
	w.checkpointMu.Lock()
	w.checkpointPending = job
	w.checkpointMu.Unlock()
	select {
	case w.checkpointNotify <- struct{}{}:
	default:
	}
}

// buildCheckpointJob captures the synced-prefix watermark only. The sparse and
// dense-offset snapshot is taken on the checkpoint goroutine so the writer never
// copies an index map on its hot path; the Key index is never copied. |
// buildCheckpointJob 只捕获已同步前缀水位；稀疏与稠密偏移快照由检查点协程完成，
// 写入热路径不再复制索引映射；Key 索引永不复制。
func (w *WAL) buildCheckpointJob(seg *segment) *checkpointJob {
	seg.metaMu.RLock()
	defer seg.metaMu.RUnlock()
	return &checkpointJob{
		seg:          seg,
		segmentBytes: w.syncedSize,
		lastLSN:      w.syncedLSN,
		recordCount:  w.syncedRecordCount,
		segmentCRC:   w.syncedCRC,
		commitSeq:    w.syncedCommitSeq,
		minTime:      seg.minTime,
		maxTime:      seg.maxTime,
		walID:        seg.walID,
	}
}

// maybeRotateAge rotates an old active segment. | maybeRotateAge 轮转超龄活动段。
func (w *WAL) maybeRotateAge() error {
	if w.opts.segmentMaxAge <= 0 || w.active == nil || w.active.size <= int64(segmentHeaderSize) {
		return nil
	}
	if time.Since(time.Unix(0, w.active.createdNano)) < w.opts.segmentMaxAge {
		return nil
	}
	return w.rotate()
}

// rotate performs the full rotation sequence. The sync order is chosen so that
// one directory sync covers the new segment entry and the sealed sidecar rename,
// one MANIFEST batch commits both the sealed and created records, and one META
// write records the new head. Fully synchronized rotations therefore pay one
// META write; NoSync rotations add a pre-seal META/anchor copy so a crash inside
// the rotation window cannot lose the LSN/commitSeq high-water already returned
// to callers. The META write precedes the sealed MANIFEST record: recovery can
// then never observe a durable kind=1 seal whose replacement sequence was not
// persisted.
//
// Background sealing: when the sealer has capacity, the writer performs only the
// mandatory synchronous part here — flush, sync policy, segment state, new
// segment creation, directory sync, META, and the created record — and hands the
// full sidecar, attestation, and sealed MANIFEST record to the sealer. The job
// is enqueued after META is durable, preserving the META-before-sealed order. A
// crash in the extended window leaves the old segment with durable bytes and no
// sealed metadata; recovery rescans it. When the queue is full, or background
// sealing is disabled, the old segment is sealed inline exactly as before. |
// rotate 执行完整轮转序列。同步顺序使一次目录同步覆盖新段目录项与封段侧车 rename，
// 一次 MANIFEST 批量提交同时写入封段与 created 记录，并由一次 META 写入记录新头部。
// 完全同步的轮转因此只付一次 META 写；NoSync 轮转额外在封段前写 META/锚点，使轮转
// 窗口内的崩溃不会丢失已返回调用方的 LSN/commitSeq 高水位。META 写入先于封段
// MANIFEST 记录：恢复因此绝不会看到“封段 kind=1 已持久、但其替代序号未持久”的状态。
//
// 后台封段：sealer 有容量时，写入方只完成此处的强制同步部分——刷新、同步策略、分段
// 状态、创建新段、目录同步、META 与 created 记录——并把完整侧车、认证与封段
// MANIFEST 记录交给 sealer。任务在 META 持久后入队，保持 META 先于封段记录。延长
// 窗口内崩溃会留下拥有持久字节但没有封段元数据的旧段，恢复会重扫它。队列已满或关闭
// 后台封段时，旧段按原样同步封存。
func (w *WAL) rotate() error {
	if err := w.poisonedErr(); err != nil {
		return err
	}
	old := w.active
	if old == nil || old.size <= int64(segmentHeaderSize) {
		return nil
	}
	// The sealed segment must contain every byte its metadata will advertise. |
	// 封存分段必须包含其元数据所声明的全部字节。
	if err := w.flushWriteBuf(); err != nil {
		return err
	}
	if w.nextSeq == math.MaxUint64 {
		return errs.Detail(ErrTooLarge, "WAL segment sequence space is exhausted | WAL 分段序号空间已耗尽")
	}
	// A NoSync caller may explicitly trade durability for throughput; in that
	// mode flushing the whole sealed segment at every rotation would dominate
	// large-record benchmarks and tests. Even then a later Sync/Close must cover
	// the sealed file, so remember it until the next flush. | NoSync 调用方可显式
	// 以持久性换吞吐；此时每次轮转刷新整个封段会主导大记录基准与测试的成本。即便如此，
	// 之后的 Sync/Close 仍须覆盖该封段文件，因此记录到下一次刷新。
	unsyncedSealed := false
	if w.opts.syncOnRotate {
		if err := w.flushPendingSync(); err != nil {
			return err
		}
	} else {
		unsyncedSealed = w.pendingSync
	}
	synced := w.opts.syncOnRotate || !w.pendingSync
	// A NoSync rotation leaves acknowledged bytes unsynced. Persist the anchor
	// and META high-water before any sealing I/O: a crash later in the rotation
	// window must not lose the only surviving copy of the LSN/commitSeq values
	// already returned to callers. The anchor names the old head; recovery
	// repairs nextSeq from the directory/MANIFEST. Fully synchronized rotations
	// skip this write because scanning their durable records reconstructs every
	// value. | NoSync 轮转留下未同步的已确认字节。在任何封段 I/O 前持久化锚点与
	// META 高水位：轮转窗口内的崩溃绝不能丢失已返回调用方的 LSN/commitSeq 唯一副本。
	// 锚点指向旧头部，恢复会从目录/MANIFEST 修复 nextSeq。完全同步的轮转跳过该写入，
	// 因为扫描其持久记录即可重建全部数值。
	anchorPersistedEarly := false
	if unsyncedSealed {
		if err := w.persistAnchorIfChanged(); err != nil {
			return err
		}
		anchorPersistedEarly = true
		if err := w.meta.write(w.metaSnapshot()); err != nil {
			return err
		}
	}
	// Decide the seal route before touching the segment state. The route never
	// weakens durability: a NoSync rotation still hands the job over with
	// synced=false, which forbids .att and keeps the segment on unsyncedSealed
	// for a later Sync/Close. |
	// 在改变分段状态前决定封段路线。路线绝不削弱持久性：NoSync 轮转仍以 synced=false
	// 入队，该标志禁止写 .att，并让分段留在 unsyncedSealed 中等待之后的 Sync/Close。
	background := w.sealer != nil && w.sealer.hasCapacity(old.size)
	var sealedRec manifestRecord
	if !background {
		// Steps 1-2: attest and seal the old segment and write its full sidecar. A
		// durably sealed segment publishes .att before its sidecar and MANIFEST
		// record; the sidecar write skips its own fsync because the directory sync
		// below covers the rename, and a lost or torn sidecar is rebuilt from the
		// synced segment. The attestation itself is fsynced so an attested
		// directory never sees a sealed segment without its proof. |
		// 第 1-2 步：认证并封存旧分段、写完整侧车。已持久封印的分段在侧车与 MANIFEST
		// 记录之前发布 .att；侧车写入不做自身 fsync，因为下方目录同步覆盖 rename，丢失
		// 或撕裂的侧车会从已同步分段重建。认证本身会 fsync，使已认证目录绝不会看到缺少
		// 证明的封段。
		rec, sealed, err := w.sealSegmentRecord(old, synced, false)
		if err != nil {
			return err
		}
		if !sealed {
			return nil
		}
		sealedRec = rec
	} else {
		// The background route only transitions the segment now; finishing it is
		// the sealer's job. Closing the writer here guarantees no further bytes
		// can land after the summary the job will advertise. |
		// 后台路线在此只切换分段状态；完成封段由 sealer 负责。此处关闭写句柄，
		// 保证任务公布的摘要之后不会再有字节写入。
		sealed, err := w.beginSeal(old, synced)
		if err != nil {
			return err
		}
		if !sealed {
			return nil
		}
		old.closeWriter()
	}
	if unsyncedSealed {
		w.unsyncedSealed = append(w.unsyncedSealed, old.path)
	}
	// Step 3: create the new segment. Its header is synced here; the directory
	// entry is covered by the single directory sync below. | 第 3 步：创建新分段。
	// 段头在此同步；目录项由下方唯一一次目录同步覆盖。
	seq := w.nextSeq
	base := w.nextLSN
	seg, err := createSegmentFileWithoutDirSync(w.dir, seq, base, w.walID, w.opts.fileMode, w.preallocateBytes())
	if err != nil {
		return err
	}
	w.nextSeq = seq + 1
	// Step 4: one directory sync makes the new segment entry and the sealed
	// sidecar rename durable before any metadata names them. | 第 4 步：一次目录
	// 同步让新段目录项与封段侧车 rename 在任何元数据引用它们前持久化。
	if err := syncDir(w.dir); err != nil {
		seg.closeWriter()
		return err
	}
	createdRec := manifestRecord{
		kind: manifestKindCreated, seq: seq, baseLSN: base, lastLSN: base - 1,
		segmentBytes: uint64(segmentHeaderSize), walID: w.walID, createdNano: seg.createdNano,
	}
	// Step 5: the META write records commitSeq/nextLSN and the advanced nextSeq.
	// It holds commitMu, so no commit can move commitSeq between the sealed
	// sidecar and this write. For fully synchronized rotations this is the only
	// META write; NoSync rotations already persisted the high-water before
	// sealing and write again here only to advance nextSeq. Recovery may also
	// derive the head from the created MANIFEST record and META.nextSeq-1, but
	// this record makes the active sequence explicit and preserves ghost
	// detection when the MANIFEST is later lost. |
	// 第 5 步：META 写入记录 commitSeq/nextLSN 与已推进的 nextSeq。它持有 commitMu，
	// 封段侧车与本次写入之间不可能有提交推进 commitSeq。完全同步的轮转只有这一次
	// META 写；NoSync 轮转已在封段前持久化高水位，这里再写一次只为推进 nextSeq。
	// 恢复也可从 MANIFEST created 记录与 META.nextSeq-1 推导头部，但本记录使活动序号
	// 显式可见，并在 MANIFEST 之后丢失时保留幽灵段检测。
	if err := w.meta.write(w.metaSnapshot()); err != nil {
		seg.closeWriter()
		return err
	}
	// Step 6: the MANIFEST records. A crash between the two shards leaves the
	// earlier shard synced first; a crash after META but before this batch is
	// recovered by probing META.nextSeq-1. Inline sealing still commits the
	// sealed and created records in one batch; background sealing appends the
	// created record now and the sealed record from the sealer, always after the
	// META write above. |
	// 第 6 步：MANIFEST 记录。两个分片之间崩溃时前一个分片已先同步；META 之后、
	// 本批次之前崩溃可由探测 META.nextSeq-1 恢复。同步封段仍在同一批次提交封段与
	// created 记录；后台封段现在追加 created 记录，封段记录由 sealer 在上述 META
	// 写入之后追加。
	if w.manifest.enabled {
		var batch []manifestRecord
		if background {
			batch = []manifestRecord{createdRec}
		} else {
			batch = []manifestRecord{sealedRec, createdRec}
		}
		if err := w.manifest.appendBatch(batch); err != nil {
			seg.closeWriter()
			return err
		}
	}
	if background {
		job := &sealJob{seg: old, synced: synced, bytes: old.size}
		if !w.sealer.enqueue(job) {
			// The sealer failed between the capacity check and the hand-off.
			// Finish inline after META so no sealed metadata is dropped. The
			// segment stays sealing until its record is durable, so a concurrent
			// query cannot upgrade the sidecar behind a stale MANIFEST entry. |
			// sealer 在容量检查与交接之间失败。在 META 之后同步完成，避免丢弃封段元数据。
			// 分段在记录持久前保持 sealing，避免并发查询在陈旧 MANIFEST 条目背后升级侧车。
			rec, sealed, err := w.finishSeal(old, synced, true, true)
			if err != nil {
				seg.closeWriter()
				return err
			}
			if sealed {
				if w.manifest.enabled {
					if err := w.manifest.append(rec); err != nil {
						seg.closeWriter()
						return err
					}
				}
				w.publishSealed(old)
				w.enqueueBackup(old)
			}
		}
	}
	// Step 7: mirror the high-water state into the independent recovery anchor
	// before the new segment can accept records. NoSync rotations already did so
	// before sealing; durable rotations amortize the write because every sealed
	// byte is on stable storage and recovery can rebuild the head from it. |
	// 第 7 步：在新段接受记录前把高水位镜像到独立恢复锚点。NoSync 轮转已在封段前
	// 完成；已持久化轮转摊销该写入，因为全部封段字节都在稳定存储上，恢复可据此重建
	// 头部。
	if !anchorPersistedEarly && w.rotationAnchorDue() {
		if err := w.persistAnchorIfChanged(); err != nil {
			seg.closeWriter()
			return err
		}
	}
	// Step 8: publish the new active segment. | 第 8 步：发布新的活动段。
	w.mu.Lock()
	w.active = seg
	w.segments = append(w.segments, seg)
	w.segBySeq[seg.seq] = seg
	w.mu.Unlock()
	w.dedup.clear()
	w.syncedSize = int64(segmentHeaderSize)
	w.syncedLSN = seg.baseLSN - 1
	w.syncedRecordCount = 0
	w.syncedCRC = 0
	w.syncedCommitSeq = w.commitSeq
	w.checkpointBytes = 0
	w.pendingSync = false
	if !background {
		w.enqueueBackup(old)
	}
	w.notifyFollow()
	w.triggerRetention()
	return nil
}

// anchorRotateInterval amortizes recovery-anchor writes across fully synced
// rotations. | anchorRotateInterval 在完全同步的轮转之间摊销恢复锚点写入。
const anchorRotateInterval = 8

// rotationAnchorDue reports whether a fully synchronized rotation should persist
// the recovery anchor. Such rotations amortize the write every
// anchorRotateInterval-th rotation; a stale anchor's head is repaired from
// durable segment, sidecar and MANIFEST evidence on recovery, so it remains
// usable redundancy. Rotations that leave acknowledged bytes unsynced persist
// the anchor before sealing instead of using this gate. | rotationAnchorDue 返回
// 完全同步的轮转是否应持久化恢复锚点。这类轮转每 anchorRotateInterval 次写入一次；
// 陈旧锚点的头部会在恢复时从持久分段、侧车与 MANIFEST 证据修复，因此仍是可用冗余。
// 留下未同步已确认字节的轮转会在封段前写入锚点，不使用该门槛。
func (w *WAL) rotationAnchorDue() bool {
	if w.anchor == nil || w.anchorFile == nil {
		return true
	}
	return w.nextSeq%anchorRotateInterval == 0
}

// preallocateBytes returns the optional fallocate size. The option is applied
// independently of the Linux fast-path mode, is capped so a large segment
// threshold cannot reserve an unbounded extent, and is a no-op on platforms
// whose preallocateFile returns nil. The custom fast-path flag remains
// supported for callers that already use it. |
// preallocateBytes 返回可选的 fallocate 大小。该选项独立于 Linux 快路径模式生效，
// 并设有上限，避免大分段阈值预留无界空间；在 preallocateFile 为空实现的平台上无操作。
// 既有的自定义快路径标志继续受支持。
func (w *WAL) preallocateBytes() int64 {
	if !w.opts.preallocate && !(w.opts.fastPath.Mode == FastPathCustom && w.opts.fastPath.Preallocate) {
		return 0
	}
	size := w.opts.segmentMaxBytes
	if size > defaultPreallocateBytes {
		size = defaultPreallocateBytes
	}
	return size
}

// sealSegment writes the full sidecar and the sealed MANIFEST record. synced
// reports that the segment's bytes were actually synchronized before this
// metadata is written; it is persisted so NoSync recovery can trust the seal.
// The sidecar is made durable here because Close has no later directory sync. |
// sealSegment 写入完整侧车与封段 MANIFEST 记录。synced 表示写元数据前分段字节
// 确实已同步；该证据会持久化，使 NoSync 恢复可以信任封段。Close 之后没有目录同步，
// 因此这里让侧车自身持久化。
func (w *WAL) sealSegment(seg *segment, synced bool) error {
	rec, sealed, err := w.sealSegmentRecord(seg, synced, true)
	if err != nil || !sealed {
		return err
	}
	if w.manifest.enabled {
		return w.manifest.append(rec)
	}
	return nil
}

// beginSeal transitions an active segment to sealing and records whether its
// bytes were synchronized. It runs on the writer (or close) path and performs no
// I/O, so the background sealer can do the expensive part later. |
// beginSeal 把活动段转为 sealing 并记录其字节是否已同步。它在写入（或关闭）路径
// 运行且不做 I/O，使后台 sealer 稍后承担昂贵部分。
func (w *WAL) beginSeal(seg *segment, synced bool) (bool, error) {
	if seg == nil {
		return false, nil
	}
	seg.checkpointMu.Lock()
	if seg.currentState() != segmentActive {
		seg.checkpointMu.Unlock()
		return false, nil
	}
	seg.setState(segmentSealing)
	seg.checkpointMu.Unlock()
	seg.metaMu.Lock()
	seg.syncedSeal = synced
	seg.metaMu.Unlock()
	return true, nil
}

// sealSegmentRecord transitions an active segment to sealed, writes its full
// sidecar, and returns the kind=1 MANIFEST record for the caller to append.
// durableIndex selects whether the sidecar write synchronizes the file and
// directory. Rotation passes false because its trailing directory sync covers
// the rename and a missing sidecar is rebuilt from the segment; the record must
// not be made durable before META records the replacement sequence, which is why
// rotation appends it afterwards in the same batch as the created record. The
// background sealer calls finishSeal directly with durableIndex=true because no
// later directory sync covers it. |
// sealSegmentRecord 把活动段转为封段、写完整侧车，并返回供调用方追加的 kind=1
// MANIFEST 记录。durableIndex 选择侧车写入是否同步文件与目录。轮转传 false，因为
// 其末尾目录同步覆盖 rename，且缺失侧车可从分段重建；该记录不得在 META 记录替代
// 序号之前持久化，因此轮转随后把它与 created 记录放在同一批次追加。后台 sealer 直接
// 调用 finishSeal 并传 durableIndex=true，因为之后没有目录同步覆盖它。
func (w *WAL) sealSegmentRecord(seg *segment, synced, durableIndex bool) (manifestRecord, bool, error) {
	sealed, err := w.beginSeal(seg, synced)
	if err != nil || !sealed {
		return manifestRecord{}, false, err
	}
	return w.finishSeal(seg, synced, durableIndex, false)
}

// finishSeal performs the expensive half of a seal: it encodes the full sidecar,
// publishes the attestation for a synchronized seal, writes the sidecar, and
// records the sealed MANIFEST entry. deferSealed keeps the segment in
// segmentSealing instead of publishing segmentSealed; the background sealer uses
// it so a query cannot upgrade the sidecar after this record was built but
// before the record is durable, which would leave the MANIFEST advertising a
// stale idxCRC. The deferred caller must call publishSealed. |
// finishSeal 执行封段中昂贵的一半：编码完整侧车、为已同步封印发布认证、写侧车，并
// 生成封段 MANIFEST 条目。deferSealed 让分段保持 segmentSealing 而不发布
// segmentSealed；后台 sealer 使用它，避免查询在本记录构建之后、记录持久之前升级侧车，
// 否则 MANIFEST 会公布陈旧的 idxCRC。延后的调用方必须调用 publishSealed。
func (w *WAL) finishSeal(seg *segment, synced, durableIndex, deferSealed bool) (manifestRecord, bool, error) {
	if seg == nil {
		return manifestRecord{}, false, nil
	}
	if seg.currentState() != segmentSealing {
		return manifestRecord{}, false, nil
	}
	data, idxCRC, err := w.buildFullSidecar(seg)
	if err != nil {
		return manifestRecord{}, false, err
	}
	// A seal that claims its bytes were synchronized publishes .att before the
	// sidecar and the MANIFEST record. A crash between the data fsync and the
	// .att write therefore leaves a segment without any sealed metadata, which
	// recovery treats as an unsealed tail and rescans; the reverse order would
	// leave a sealed sidecar without its attestation and fail a legitimate
	// attested directory closed. The attestation is fsynced even during
	// rotation for the same reason. | 声明字节已同步的封印在侧车与 MANIFEST 记录
	// 之前发布 .att。数据 fsync 与 .att 写入之间崩溃只会留下没有封段元数据的分段，
	// 恢复按未封印尾部重扫；相反顺序会留下无认证的封段侧车，让合法的已认证目录失败
	// 关闭。同样出于这个原因，即使轮转也会 fsync 认证。
	if synced {
		if err := w.writeSegmentAttestation(seg, true); err != nil {
			return manifestRecord{}, false, err
		}
	}
	if durableIndex {
		err = writeFileAtomic(seg.idxPath, data, w.opts.fileMode)
	} else {
		err = writeFileAtomicNoSync(seg.idxPath, data, w.opts.fileMode)
	}
	if err != nil {
		return manifestRecord{}, false, err
	}
	seg.metaMu.Lock()
	seg.idxCRC = idxCRC
	seg.missSidecar = false
	seg.metaMu.Unlock()
	lastLSN, recordCount, size, minTime, maxTime, crc, _, commitSeq := seg.summarySnapshot()
	var flags byte
	if synced {
		flags = manifestFlagDataSynced
	}
	rec := manifestRecord{
		kind: manifestKindSegment, flags: flags, seq: seg.seq, baseLSN: seg.baseLSN,
		lastLSN: lastLSN, segmentBytes: uint64(size), recordCount: recordCount,
		minTime: minTime, maxTime: maxTime, segmentCRC: crc, idxCRC: idxCRC,
		walID: w.walID, createdNano: seg.createdNano, commitSeq: commitSeq,
	}
	if !deferSealed {
		w.publishSealed(seg)
	}
	return rec, true, nil
}

// publishSealed marks a segment sealed and releases the writer-built index. It
// must run only after every durable sealed record for the segment was built. |
// publishSealed 把分段标记为已封并释放写入方构建的索引。它只能在该分段全部持久封段
// 记录构建完成后运行。
func (w *WAL) publishSealed(seg *segment) {
	if seg == nil {
		return
	}
	seg.setState(segmentSealed)
	seg.closeWriter()
	// The sealed .idx now owns the full index. Drop the writer-built maps and
	// dense offset table so they do not accumulate for the lifetime of every
	// sealed segment; later readers reload through the byte-budgeted index cache.
	// | 封段 .idx 已持有完整索引。丢弃写入方构建的映射与稠密偏移表，避免它们随每个
	// 封段驻留整个进程生命周期；后续读者通过按字节预算的索引缓存重新加载。
	seg.metaMu.Lock()
	seg.sparse = nil
	seg.sparseLoaded = false
	seg.sparseComplete = false
	seg.offsets = nil
	seg.denseLoaded = false
	seg.keyIndex = nil
	seg.keyIndexLoaded = false
	seg.keyIndexComplete = false
	seg.keyIndexOverflow = false
	seg.indexGen++
	seg.metaMu.Unlock()
	if w.opts.backup == nil {
		w.maybeFadvise(seg)
	}
}

// maybeFadvise drops a sealed segment's clean page cache when explicitly
// enabled in FastPathCustom. | maybeFadvise 在 FastPathCustom 显式启用时回收
// 封段的干净页缓存。
func (w *WAL) maybeFadvise(seg *segment) {
	if seg == nil || w.opts.fastPath.Mode != FastPathCustom || !w.opts.fastPath.FadviseDontNeed {
		return
	}
	f, err := openMetadataRead(seg.path)
	if err != nil {
		return
	}
	_ = fadviseDontNeed(f)
	_ = f.Close()
}

// buildFullSidecar encodes a complete .idx. | buildFullSidecar 编码完整 .idx。
func (w *WAL) buildFullSidecar(seg *segment) ([]byte, uint32, error) {
	seg.metaMu.RLock()
	s := &sidecar{
		seq:          seg.seq,
		baseLSN:      seg.baseLSN,
		lastLSN:      seg.lastLSN,
		recordCount:  seg.recordCount,
		segmentBytes: uint64(seg.size),
		minTime:      seg.minTime,
		maxTime:      seg.maxTime,
		segmentCRC:   seg.crc,
		dedupRefs:    seg.dedupRefs,
		compressed:   seg.compressed,
		walID:        seg.walID,
		commitSeq:    seg.commitSeq,
		hasKeyIndex:  w.opts.keyIndex && seg.keyIndexComplete && !seg.keyIndexOverflow,
		dataSynced:   seg.syncedSeal,
	}
	if seg.sparseComplete {
		s.sparse = seg.sparse
	}
	// A complete dense offset table (one entry per user record) lets later key
	// hits use one positional read; the active segment maintains it directly. |
	// 完整的稠密偏移表（每条用户记录一项）让之后的 Key 命中只需一次位置读；活动段
	// 直接维护该表。
	if len(seg.offsets) == int(seg.recordCount) && seg.recordCount <= maxDenseRecords {
		s.offsets = seg.offsets
	}
	if s.hasKeyIndex && seg.keyIndex != nil {
		// The segment is already immutable (sealing). Encode directly from its
		// index while holding the read lock instead of deep-copying every key and
		// LSN slice; the old copy path allocated ~18 MiB and 133k objects for a
		// 30 MiB/100k-key segment and stalled rotation for ~190 ms. |
		// 分段已不可变（sealing）。持读锁直接从其索引编码，而不是深拷贝每个键与
		// LSN 切片；旧复制路径对 30 MiB/10 万键分段分配约 18 MiB 与 13.3 万个对象，
		// 让轮转停顿约 190 ms。
		s.keyIndex = seg.keyIndex
	}
	var data []byte
	var err error
	if w.metaMAC != nil && w.metaMAC.enabled {
		data, err = encodeSidecarMAC(s, w.metaMAC, w.metaMAC.attestationKeyID(w.activeKeyID))
	} else {
		data = encodeSidecar(s)
	}
	seg.metaMu.RUnlock()
	if err != nil {
		return nil, 0, err
	}
	return data, checksum(data), nil
}

// setActiveKey rotates and persists a new active key. | setActiveKey 轮换并持久化新的活动密钥。
func (w *WAL) setActiveKey(id uint32) error {
	if !w.encrypted {
		return errs.Detail(ErrCipherMismatch, "cannot rotate keys on a plaintext WAL | 明文 WAL 不能轮换密钥")
	}
	if id == 0 {
		return errs.Detail(ErrInvalidKey, "key ID 0 is reserved | 密钥 ID 0 为保留值")
	}
	if w.bound == nil {
		return ErrKeyNotFound
	}
	key, err := w.bound.key(id)
	if err != nil {
		return err
	}
	// Drain seals queued under the current key before resigning anything, and
	// drain the rotation below before changing activeKeyID: a seal job reads the
	// active key when it encodes its sidecar and attestation, so it must finish
	// under the key it was created with. |
	// 在重签任何内容前排空当前密钥下的封段，并在改变 activeKeyID 前排空下方的轮转：
	// 封段任务在编码侧车与认证时读取活动密钥，因此必须以其创建时的密钥完成。
	if err := w.waitForSeals(); err != nil {
		return err
	}
	if id != w.activeKeyID {
		if w.active != nil && w.active.size > int64(segmentHeaderSize) {
			if err := w.rotate(); err != nil {
				return err
			}
			if err := w.waitForSeals(); err != nil {
				return err
			}
		}
		w.activeKeyID = id
		w.activeKCV = key.kcv
	}
	// Rewrite both META slots, both anchor slots, and both TAIL slots with the
	// active key. Rotating only the alternating slot leaves the other slot
	// signed by the old key, so opening with just the new key would fail. Calling
	// SetActiveKey with the current ID deliberately performs the same rewrite,
	// which is the supported way to retire a key after opening with both old and
	// new keys. | 用活动密钥重写两个 META 槽、两个锚点槽与两个 TAIL 槽。仅轮换交替槽
	// 会让另一个槽仍由旧密钥签名，导致只用新密钥打开失败。以当前 ID 调用
	// SetActiveKey 会故意执行同样的重写，这是在同时加载新旧密钥打开后退役旧密钥的
	// 受支持方式。
	w.meta.forceRewrite = true
	if err := w.persistMetaIfChanged(); err != nil {
		w.setPoison(err)
		return err
	}
	if w.anchorFile != nil {
		if err := w.anchorFile.rewrite(w.anchorSnapshot()); err != nil {
			w.setPoison(err)
			return err
		}
	}
	// Re-sign the MANIFEST tag stream under the new active key before the old
	// key can be retired. | 在旧密钥退役前，用新活动密钥重签 MANIFEST 标签流。
	if err := w.manifest.resignMAC(w.metaMAC, w.activeKeyID); err != nil {
		w.setPoison(err)
		return err
	}
	// Sidecars are authenticated with a key derived from the active encryption
	// key. Leaving them under the previous key would make it impossible to open
	// the directory after retiring that key: recovery can only trust a verified
	// sidecar, and a rejected one forces a rescan that needs the old data key. |
	// 侧车由活动加密密钥派生的元数据密钥认证。把它们留在旧密钥下会使退役旧密钥后无法
	// 打开目录：恢复只能信任已校验侧车，侧车被拒会强制重扫，而重扫需要旧数据密钥。
	if err := w.resignSidecars(); err != nil {
		w.setPoison(err)
		return err
	}
	// Segment attestations are signed by the active metadata key as well; a
	// retired key must not be the only key that can verify a sealed segment. |
	// 分段认证同样由活动元数据密钥签名；退役密钥不得成为校验封段的唯一密钥。
	if err := w.resignSegmentAttestations(); err != nil {
		w.setPoison(err)
		return err
	}
	if w.hwmEnabled && w.hwm != nil {
		first := w.firstLSNAtomic.Load()
		if first == 0 {
			first = w.firstLSN
		}
		st := hwmState{firstLSN: first, nextLSN: w.nextLSN, commitSeq: w.commitSeq, walID: w.walID}
		if st.nextLSN < st.firstLSN {
			st.nextLSN = st.firstLSN
		}
		w.hwmMu.Lock()
		err := w.hwm.rewrite(st, w.activeKeyID)
		w.hwmMu.Unlock()
		if err != nil {
			w.setPoison(err)
			return err
		}
	}
	return nil
}

// resignSidecars rewrites every authenticated sidecar under the current active
// key. Rotation is rare and sidecars are small compared with their segments, so
// the operation reads and rewrites each .idx atomically; a crash leaves either
// the old or the new tag, both verifiable while the old key remains in the ring.
// | resignSidecars 用当前活动密钥重写全部已认证侧车。轮换很少见，且侧车相对分段
// 很小，因此逐文件原子读写；崩溃后留下旧或新标签，只要旧密钥仍在环中即可校验。
func (w *WAL) resignSidecars() error {
	if w.metaMAC == nil || !w.metaMAC.enabled || w.metaMAC.explicit != nil {
		// Explicit metadata keys do not rotate with the encryption ring. |
		// 显式元数据密钥不随加密密钥环轮换。
		return nil
	}
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "read directory for sidecar rotation | 读取目录以轮换侧车失败")
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), indexSuffix); !ok {
			continue
		}
		path := filepath.Join(w.dir, e.Name())
		data, err := readFileLimited(path, maxSidecarBytes)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if len(data) < int(sidecarHeaderSize)+sidecarTrailer+sidecarMACSize ||
			string(data[:8]) != sidecarMagic ||
			binary.LittleEndian.Uint16(data[8:10]) != FormatVersion ||
			binary.LittleEndian.Uint16(data[10:12])&sidecarFlagMAC == 0 {
			// Unauthenticated or foreign sidecars are not part of this rotation;
			// Open rejects them by policy rather than silently re-signing. |
			// 未认证或外来的侧车不属于本次轮换；Open 按策略拒绝，而不是静默重签。
			continue
		}
		body := data[:len(data)-sidecarMACSize]
		if !w.metaMAC.verify(metadataMACDomainSidecar, body, data[len(data)-sidecarMACSize:]) {
			// Never bless bytes that no configured key authenticates: an attacker
			// could plant a CRC-valid forged sidecar and have rotation sign it. |
			// 绝不为没有任何已配置密钥能认证的字节签名：否则攻击者可放入 CRC 合法
			// 的伪造侧车，让轮换为其背书。
			continue
		}
		tag, err := w.metaMAC.sign(metadataMACDomainSidecar, body, w.activeKeyID)
		if err != nil {
			return err
		}
		if len(tag) < sidecarMACSize {
			continue
		}
		if bytes.Equal(data[len(data)-sidecarMACSize:], tag[:sidecarMACSize]) {
			continue
		}
		next := make([]byte, len(body)+sidecarMACSize)
		copy(next, body)
		copy(next[len(body):], tag[:sidecarMACSize])
		if err := writeFileAtomic(path, next, w.opts.fileMode); err != nil {
			return errs.WrapDetail(err, ErrStorage, "rewrite sidecar %s | 重写侧车 %s 失败", e.Name(), e.Name())
		}
	}
	return nil
}

// truncate implements the logical truncation sequence. | truncate 实现逻辑截断序列。
func (w *WAL) truncate(beforeLSN uint64) (int, error) {
	effective := beforeLSN
	if effective > w.nextLSN {
		effective = w.nextLSN
	}
	if effective <= w.firstLSN {
		return 0, nil
	}
	if err := w.poisonedErr(); err != nil {
		return 0, err
	}
	// A segment whose seal is still in flight is not yet a retire candidate: its
	// summary and MANIFEST record do not exist, and retiring it from a partial
	// summary could unlink a segment that still holds live records. Waiting here
	// also covers the retention path, which scans only sealed segments. |
	// 封段仍在途的分段还不是退休候选：它的摘要与 MANIFEST 记录尚不存在，按部分摘要
	// 退休可能删除仍含存活记录的分段。此处等待也覆盖只扫描已封段的保留路径。
	if err := w.waitForSeals(); err != nil {
		return 0, err
	}
	// META below persists the in-memory nextLSN high-water. Under SyncInterval
	// or SyncNever the acknowledged records may still be unsynced; sync them
	// first so a power loss cannot leave META ahead of the recovered segment
	// and make the next Open return ErrCorrupt. | 下面写入 META 的 nextLSN 高水位
	// 来自内存；SyncInterval/SyncNever 下已确认记录可能尚未落盘，必须先同步，
	// 否则掉电后 META 会超前于恢复结果，导致下次 Open 返回 ErrCorrupt。
	if err := w.flushPendingSync(); err != nil {
		return 0, err
	}
	if w.manifest.enabled {
		if err := w.manifest.append(manifestRecord{
			kind: manifestKindTruncate, baseLSN: effective, commitSeq: w.commitSeq, walID: w.walID,
		}); err != nil {
			return 0, err
		}
	}
	st := w.metaSnapshot()
	st.firstLSN = effective
	if err := w.meta.write(st); err != nil {
		return 0, err
	}
	w.mu.Lock()
	w.firstLSN = effective
	w.firstLSNAtomic.Store(effective)
	candidates := make([]*segment, 0, len(w.segments))
	for _, seg := range w.segments {
		if seg == w.active {
			continue
		}
		seg.metaMu.RLock()
		last := seg.lastLSN
		seg.metaMu.RUnlock()
		if last < effective && seg.currentState() == segmentSealed {
			candidates = append(candidates, seg)
		}
	}
	w.mu.Unlock()
	// Persist the truncation watermark in the independent anchor before any
	// segment becomes unreachable, so losing META and MANIFEST cannot resurrect
	// a partially deleted prefix. | 在任一分段变为不可读前，把截断水位写入独立
	// 锚点，使 META 与 MANIFEST 同时丢失也不会复活部分删除的前缀。
	w.gaps.pruneBefore(effective)
	if err := w.persistAnchorIfChanged(); err != nil {
		return 0, err
	}
	count := 0
	for _, seg := range candidates {
		if w.manifest.enabled {
			if err := w.manifest.append(manifestRecord{kind: manifestKindRetire, seq: seg.seq, walID: w.walID}); err != nil {
				return count, err
			}
		}
		w.retireSegment(seg)
		count++
	}
	return count, nil
}

// retireSegment removes a sealed segment from the live set and queues it for
// deletion. | retireSegment 从活动集合移除封段并交给 cleaner 删除。
func (w *WAL) retireSegment(seg *segment) {
	w.mu.Lock()
	if seg.retired {
		w.mu.Unlock()
		return
	}
	seg.retired = true
	for i, s := range w.segments {
		if s == seg {
			w.segments = append(w.segments[:i], w.segments[i+1:]...)
			break
		}
	}
	delete(w.segBySeq, seg.seq)
	w.mu.Unlock()
	// Stop a queued backup before it uploads a segment that is being retired;
	// the cleaner calls this again after the unlink, which is harmless. |
	// 阻止排队中的备份上传正在退休的分段；cleaner 在 unlink 后会再次调用，重复
	// 调用无副作用。
	w.markBackupDeleted(seg.seq)
	w.cleanerMu.Lock()
	w.cleanerQ = append(w.cleanerQ, seg)
	w.cleanerMu.Unlock()
	w.notifyCleaner()
}

// triggerRetention requests an automatic-retention pass. | triggerRetention 请求一次自动保留检查。
func (w *WAL) triggerRetention() {
	if !w.opts.retentionEnabled {
		return
	}
	select {
	case w.retentionTrigger <- struct{}{}:
	default:
	}
}

// ensureActive creates the first active segment when needed. | ensureActive 在需要时创建首个活动段。
func (w *WAL) ensureActive() error {
	if w.active != nil {
		return nil
	}
	seq := w.nextSeq
	if seq == 0 || seq == math.MaxUint64 {
		return errs.Detail(ErrTooLarge, "WAL segment sequence space is exhausted | WAL 分段序号空间已耗尽")
	}
	base := w.nextLSN
	seg, err := createSegmentFile(w.dir, seq, base, w.walID, w.opts.fileMode, w.preallocateBytes())
	if err != nil {
		return err
	}
	w.nextSeq = seq + 1
	if w.manifest.enabled {
		if err := w.manifest.append(manifestRecord{
			kind: manifestKindCreated, seq: seq, baseLSN: base, lastLSN: base - 1,
			segmentBytes: uint64(segmentHeaderSize), walID: w.walID, createdNano: seg.createdNano,
		}); err != nil {
			seg.closeWriter()
			return err
		}
	}
	if err := w.meta.write(w.metaSnapshot()); err != nil {
		seg.closeWriter()
		return err
	}
	if err := w.persistAnchorIfChanged(); err != nil {
		seg.closeWriter()
		return err
	}
	w.mu.Lock()
	w.active = seg
	w.segments = append(w.segments, seg)
	w.segBySeq[seg.seq] = seg
	w.mu.Unlock()
	w.syncedSize = int64(segmentHeaderSize)
	w.syncedLSN = seg.baseLSN - 1
	w.syncedRecordCount = 0
	w.syncedCRC = 0
	w.syncedCommitSeq = w.commitSeq
	w.checkpointBytes = 0
	w.pendingSync = false
	w.dedup.clear()
	return nil
}

// fileForSegment returns the writer-side file for the active segment. | fileForSegment
// 返回活动段的写侧文件。
func (w *WAL) fileForSegment(seg *segment) *os.File {
	return seg.f
}
