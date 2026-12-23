package wal

import (
	"errors"
	"math"
	"time"

	"github.com/shibingli/ydx/errs"
)

// preparedArenaKeep is the largest writer arena retained between batches, in
// records. Larger batches release their arena instead of pinning the peak. |
// preparedArenaKeep 是批次之间保留写入复用区的最大记录数；更大的批次直接丢弃
// 复用区，避免长期占用峰值内存。
const preparedArenaKeep = 8192

// Pooled batch slices are retained only up to these sizes. A single huge batch
// must not make every later batch clear a peak-sized backing array; beyond the
// limit the slice is dropped so the GC can reclaim it. Within the limit only the
// used range is cleared, because the unused tail was already cleared when it was
// last used. | 复用批次切片只保留到这些上限。单次超大批次不得让后续每批都清零一块
// 峰值大小的底层数组；超过上限直接丢弃，由 GC 回收。未超限时只清零已用区间，因为
// 未用尾部在上次使用时已经清零。
const (
	planArenaKeep = 4096
	itemBufKeep   = 1 << 14
	partBufKeep   = 1 << 16
)

// takePrepared returns one zeroed record slot from the writer arena. | takePrepared
// 从写入复用区取一个清零的记录槽位。
func takePrepared(arena []preparedRecord, slot *int) *preparedRecord {
	p := &arena[*slot]
	*slot = *slot + 1
	*p = preparedRecord{}
	return p
}

// releasePrepared clears user-data references from the arena so it does not
// pin caller buffers between batches. | releasePrepared 清空复用区中的用户数据
// 引用，避免它在批次之间钉住调用方缓冲。
func releasePrepared(arena []preparedRecord) {
	for i := range arena {
		arena[i].key = nil
		arena[i].data = nil
		arena[i].payload = nil
		arena[i].parts = [3][]byte{}
	}
}

// preparedRecord is one encoded record waiting for the batch write. | preparedRecord
// 是一条等待批写入的已编码记录。
type preparedRecord struct {
	parts     [3][]byte
	payload   []byte
	key       []byte
	data      []byte
	headerLen int
	nparts    int
	size      int
	offset    int64
	lsn       uint64
	txnID     uint64
	timestamp int64
	refOffset uint64
	// segmentCRC is this record's contribution to the segment checksum, and
	// crcReady reports that appendPreparedCRC can combine it without rescanning
	// the record bytes. | segmentCRC 是记录对分段校验的贡献；crcReady 表示
	// appendPreparedCRC 可直接合并，无需重新扫描记录字节。
	segmentCRC    uint32
	flags         uint16
	header        [recordHeaderSizeEncrypted]byte
	digest        [32]byte
	inlinePayload [markerPayloadSize]byte
	nonce         [nonceSize]byte
	hasDigest     bool
	crcReady      bool
	ordinary      bool
	isRef         bool
	codec         byte
	compressed    bool
}

// commitBatch validates, plans, writes, and completes one group-commit batch. | commitBatch
// 校验、规划、写入并完成一个组提交批次。
func (w *WAL) commitBatch(reqs []*appendRequest) {
	if len(reqs) == 0 {
		return
	}
	if err := w.poisonedErr(); err != nil {
		w.completeAll(reqs, appendResult{err: err})
		return
	}
	now := commitClock().UnixNano()
	if cap(w.planArena) < len(reqs) {
		w.planArena = make([]reqPlan, len(reqs))
	}
	planValues := w.planArena[:len(reqs)]
	if cap(w.planPtrs) < len(reqs) {
		w.planPtrs = make([]*reqPlan, len(reqs))
	}
	plans := w.planPtrs[:len(reqs)]
	for i := range reqs {
		planValues[i] = reqPlan{req: reqs[i], winner: -1}
		plans[i] = &planValues[i]
		reqs[i].plan = plans[i]
	}
	defer func() {
		// Clear only what this batch used; the retained tail was cleared when it
		// was last used, and over-limit buffers are dropped instead of being
		// wiped on every later batch. | 只清零本批使用的部分；保留的尾部在上次
		// 使用时已清零，超限缓冲直接丢弃，而不是让后续每批都清零。
		clear(plans)
		w.planPtrs = plans[:0]
		if cap(plans) > planArenaKeep {
			w.planPtrs = nil
		}
		clear(planValues)
		w.planArena = planValues[:0]
		if cap(planValues) > planArenaKeep {
			w.planArena = nil
		}
	}()
	// Validate every record before allocating an LSN. A malformed request fails
	// alone; unrelated requests in the same group-commit batch must still
	// commit. | 在分配 LSN 前校验全部记录；非法请求只失败自己，同一组提交批次
	// 中的其它请求仍须提交。
	for _, plan := range plans {
		if err := w.validateRequest(plan.req); err != nil {
			plan.err = err
		}
	}
	// Classify AppendOnce before timestamp validation; idempotency outcomes do not
	// depend on record timestamps. | 在时间戳校验前完成 AppendOnce 幂等分类；
	// 幂等结果不依赖记录时间戳。
	var pendingOnce map[[32]byte]int
	for i, plan := range plans {
		if plan.err != nil {
			continue
		}
		req := plan.req
		if req.kind != kindData || !req.once {
			continue
		}
		if len(req.recs) != 1 || w.idem == nil {
			plan.err = errs.Detail(ErrInvalidOptions, "AppendOnce requires one record and an idempotency window | AppendOnce 需要一条记录与幂等窗口")
			continue
		}
		rec := req.recs[0]
		keyDigest := digestKeyData(w.hashAlg, req.dedupKey, nil)
		contentDigest := digestRecordContent(w.hashAlg, rec.Key, rec.Data)
		plan.keyDigest = keyDigest
		plan.contentDigest = contentDigest
		w.idem.dropIfBefore(keyDigest, w.firstLSN)
		if e, dup, conflict := w.idem.lookup(keyDigest, contentDigest, time.Unix(0, now)); e != nil {
			if dup {
				w.counters.idemHits.Add(1)
				plan.immediate = &appendResult{lsn: e.lsn, duplicate: true}
			} else if conflict {
				w.counters.idemConflicts.Add(1)
				plan.immediate = &appendResult{lsn: e.lsn, err: ErrIdempotencyConflict}
			}
			continue
		}
		if winner, ok := pendingOnce[keyDigest]; ok {
			if plans[winner].contentDigest == contentDigest {
				plan.pendingDup = true
				plan.winner = winner
			} else {
				plan.pendingConflict = true
				plan.winner = winner
			}
			continue
		}
		if pendingOnce == nil {
			pendingOnce = make(map[[32]byte]int)
		}
		pendingOnce[keyDigest] = i
		plan.onceWinner = true
	}
	// Validate and normalize timestamps in a pre-pass BEFORE transaction OCC
	// classification. A timestamp-rejected transaction must never stage write
	// keys or consume a commit sequence, otherwise same-batch peers observe a
	// commit that will not happen and future snapshots inherit a phantom write. |
	// 在事务 OCC 分类前先校验/归一化时间戳。被时间戳拒绝的事务绝不能登记写键或
	// 消耗提交序号，否则同批次其它事务会看到不会发生的提交，后续快照也会继承幽灵写入。
	lastTS := w.lastTimestamp
	for _, plan := range plans {
		if plan.err != nil || plan.immediate != nil || plan.pendingDup || plan.pendingConflict {
			continue
		}
		req := plan.req
		reqTS := lastTS
		if req.kind == kindTxnCommit && req.txn != nil {
			if len(req.txn.timestamps) != len(req.txn.records) {
				req.txn.timestamps = make([]int64, len(req.txn.records))
			}
			for i := range req.txn.records {
				ts := req.txn.records[i].rec.Timestamp
				if ts == 0 {
					ts = now
					if w.opts.monotonicTimestamps && ts < reqTS {
						ts = reqTS
					}
				}
				if w.opts.monotonicTimestamps && ts < reqTS {
					plan.err = errs.Detail(ErrInvalidRecord, "timestamp moved backwards | 时间戳倒退")
					break
				}
				if ts > reqTS {
					reqTS = ts
				}
				req.txn.timestamps[i] = ts
			}
		} else {
			if cap(req.timestamps) < len(req.recs) {
				req.timestamps = make([]int64, len(req.recs))
			} else {
				req.timestamps = req.timestamps[:len(req.recs)]
			}
			plan.timestamps = req.timestamps
			for i := range req.recs {
				ts := req.recs[i].Timestamp
				if ts == 0 {
					ts = now
					if w.opts.monotonicTimestamps && ts < reqTS {
						ts = reqTS
					}
				}
				if w.opts.monotonicTimestamps && ts < reqTS {
					plan.err = errs.Detail(ErrInvalidRecord, "timestamp moved backwards | 时间戳倒退")
					break
				}
				if ts > reqTS {
					reqTS = ts
				}
				req.timestamps[i] = ts
			}
		}
		if plan.err == nil {
			lastTS = reqTS
		}
	}
	// Classify transaction OCC after timestamps are validated. | 时间戳校验后再
	// 分类事务 OCC。
	nextCommit := w.commitSeq
	// Allocate the staged table only when the batch actually uses Serializable;
	// ordinary Append/AppendBatch batches must not allocate. | 仅当批次实际使用
	// Serializable 时才分配暂存表；普通批次不得分配。
	var staged map[[32]byte]uint64
	for _, plan := range plans {
		if plan.err != nil {
			continue
		}
		req := plan.req
		if req.kind != kindTxnCommit {
			continue
		}
		tx := req.txn
		if tx == nil {
			plan.err = ErrTxnClosed
			continue
		}
		if tx.isolation == IsolationSerializable {
			if tx.snapshot.CommitSeq < w.occ.minSeq {
				plan.err = ErrTxnTooOld
				w.counters.txnConflicts.Add(1)
				continue
			}
			conflict := false
			for _, k := range tx.readKeys {
				if w.occ.version(k) > tx.snapshot.CommitSeq || staged[k] > tx.snapshot.CommitSeq {
					conflict = true
					break
				}
			}
			if !conflict {
				for _, k := range tx.writeKeys {
					if w.occ.version(k) > tx.snapshot.CommitSeq || staged[k] > tx.snapshot.CommitSeq {
						conflict = true
						break
					}
				}
			}
			if conflict {
				plan.err = ErrTxnConflict
				w.counters.txnConflicts.Add(1)
				continue
			}
		}
		nextCommit++
		plan.txnSeq = nextCommit
		plan.txnAccepted = true
		if tx.isolation == IsolationSerializable {
			if staged == nil {
				staged = make(map[[32]byte]uint64)
			}
			for _, k := range tx.writeKeys {
				staged[k] = nextCommit
			}
		}
	}
	// Decide whether any request will write after timestamp validation. | 在时间戳
	// 校验后判断是否存在实际写入。
	hasWrites := false
	totalRecords := 0
	totalControls := 1 // commit marker | 提交标记
	for _, plan := range plans {
		if plan.err != nil || plan.immediate != nil || plan.pendingDup || plan.pendingConflict {
			continue
		}
		switch plan.req.kind {
		case kindTxnCommit:
			hasWrites = true
			totalRecords += len(plan.req.txn.records)
			totalControls++
		default:
			if len(plan.req.recs) > 0 {
				hasWrites = true
				totalRecords += len(plan.req.recs)
			}
		}
	}
	if !hasWrites {
		w.completePlans(plans, nil)
		return
	}
	if err := w.ensureActive(); err != nil {
		w.setPoison(err)
		w.completeAll(reqs, appendResult{err: err})
		return
	}
	active := w.active
	off := active.size
	baseOff := active.size
	baseCRC := active.crc
	crc := baseCRC
	nextLSN := w.nextLSN
	if totalRecords > 0 && uint64(totalRecords) > math.MaxUint64-nextLSN {
		// Leave MaxUint64 itself unused so nextLSN can never wrap to zero. |
		// 保留 MaxUint64 不使用，确保 nextLSN 永远不会回绕为零。
		err := errs.Detail(ErrTooLarge, "WAL LSN space is exhausted | WAL LSN 空间已耗尽")
		w.completeAll(reqs, appendResult{err: err})
		return
	}
	// Plan the batch-wide encoding resources before allocating record slots. |
	// 在分配记录槽位前规划整批编码资源。
	writeCtx, err := w.newBatchWriteCtx(plans, totalRecords, totalControls)
	if err != nil {
		w.setPoison(err)
		w.completeAll(reqs, appendResult{err: err})
		return
	}
	defer writeCtx.release(w.encrypted)
	// Precompute the batch's compression and dedup digests on a bounded worker
	// set. Nothing here allocates an LSN or touches caller-visible state, so a
	// codec failure is only remembered for the record that produced it. |
	// 在有界 worker 集上预计算批次的压缩与去重摘要。此阶段不分配 LSN、不改调用方
	// 可见状态，因此 codec 失败只记在产生它的记录上。
	w.prepareParallelEncode(writeCtx, active, plans)
	if cap(w.preparedArena) < totalRecords+totalControls {
		w.preparedArena = make([]preparedRecord, totalRecords+totalControls)
	}
	arena := w.preparedArena[:totalRecords+totalControls]
	slot := 0
	defer func() {
		// Release caller slices even when the arena itself is too large to keep;
		// otherwise the pooled item buffers can pin an otherwise dropped arena. |
		// 即使 arena 因过大而不保留，也必须释放调用方切片；否则池化条目缓冲会间接
		// 钉住已丢弃的 arena。
		releasePrepared(arena)
		if cap(arena) > preparedArenaKeep {
			w.preparedArena = nil
		}
	}()
	totalItems := totalRecords + totalControls
	if cap(w.itemBuf) < totalItems {
		w.itemBuf = make([]*preparedRecord, 0, totalItems)
	}
	items := w.itemBuf[:0]
	if cap(w.userItemBuf) < totalRecords {
		w.userItemBuf = make([]*preparedRecord, 0, totalRecords)
	}
	userItems := w.userItemBuf[:0]
	userCount := uint64(0)
	lastUserLSN := active.lastLSN
	var minTime, maxTime int64
	haveTime := false
	// Size one reusable txn-control buffer for the whole batch; encoding copies
	// the write-key digests immediately, so the payload can live in a per-WAL
	// buffer without pinning user slices. | 为整批事务控制负载准备一块复用缓冲；
	// 编码会立即复制写键摘要，因此负载可以驻留在按 WAL 复用的缓冲中，无需钉住
	// 调用方切片。
	ctrlNeed := 0
	for _, plan := range plans {
		if plan.err != nil || plan.immediate != nil || plan.pendingDup || plan.pendingConflict {
			continue
		}
		if plan.req.kind == kindTxnCommit && plan.req.txn != nil {
			ctrlNeed += txnControlBaseSize + len(w.txnWriteKeys(plan.req.txn))*txnKeyDigestSize
		}
	}
	if cap(w.txnCtrlBuf) < ctrlNeed {
		w.txnCtrlBuf = make([]byte, ctrlNeed)
	}
	ctrlBuf := w.txnCtrlBuf[:0]
plansLoop:
	for pi, plan := range plans {
		if plan.err != nil || plan.immediate != nil || plan.pendingDup || plan.pendingConflict {
			continue
		}
		req := plan.req
		// Snapshot the batch state so a pre-write codec failure can fail only
		// this request while the surviving batch keeps contiguous LSNs. |
		// 记录批次状态，使写入前的 codec 失败只让本请求失败，存活批次保持 LSN 连续。
		offBefore, crcBefore, nextLSNBefore, slotBefore := off, crc, nextLSN, slot
		itemsBefore, userBefore := len(items), len(userItems)
		userCountBefore, lastUserBefore := userCount, lastUserLSN
		minTimeBefore, maxTimeBefore, haveTimeBefore := minTime, maxTime, haveTime
		stagedBefore := writeCtx.stagedLen()
		tasksBefore := len(writeCtx.par.tasks)
		stagedTasksBefore := len(writeCtx.par.stagedTasks)
		parBase := writeCtx.parBase(pi)
		isolate := func(err error) bool {
			if !errors.Is(err, ErrCodecFailure) && !errors.Is(err, errBatchArenaExhausted) {
				return false
			}
			off, crc, nextLSN, slot = offBefore, crcBefore, nextLSNBefore, slotBefore
			writeCtx.truncateStaged(stagedBefore)
			if writeCtx.parSeal {
				writeCtx.par.tasks = writeCtx.par.tasks[:tasksBefore]
				writeCtx.par.stagedTasks = writeCtx.par.stagedTasks[:stagedTasksBefore]
			}
			for i := itemsBefore; i < len(items); i++ {
				items[i] = nil
			}
			items = items[:itemsBefore]
			for i := userBefore; i < len(userItems); i++ {
				userItems[i] = nil
			}
			userItems = userItems[:userBefore]
			userCount, lastUserLSN = userCountBefore, lastUserBefore
			minTime, maxTime, haveTime = minTimeBefore, maxTimeBefore, haveTimeBefore
			plan.err = err
			plan.writeFirst, plan.writeLast = 0, 0
			plan.txnAccepted = false
			if req.kind == kindTxnCommit && req.txn != nil {
				req.txn.lsns = nil
				for _, k := range req.txn.writeKeys {
					if staged[k] == plan.txnSeq {
						delete(staged, k)
					}
				}
			}
			return true
		}
		switch req.kind {
		case kindData:
			for i := range req.recs {
				lsn := nextLSN
				nextLSN++
				rec := req.recs[i]
				if i < len(plan.timestamps) {
					rec.Timestamp = plan.timestamps[i]
				}
				if parBase >= 0 {
					writeCtx.parIdx = parBase + int32(i)
				}
				p, err := w.prepareUserRecord(takePrepared(arena, &slot), active, off, rec, lsn, 0, writeCtx)
				if err != nil {
					if isolate(err) {
						continue plansLoop
					}
					w.setPoison(err)
					w.completeAll(reqs, appendResult{err: err})
					return
				}
				items = append(items, p)
				userItems = append(userItems, p)
				off += int64(p.size)
				if !writeCtx.staged && !writeCtx.parSeal {
					crc = appendPreparedCRC(crc, p)
				}
				if plan.writeFirst == 0 {
					plan.writeFirst = lsn
				}
				plan.writeLast = lsn
				userCount++
				lastUserLSN = lsn
				if !haveTime || p.timestamp < minTime {
					minTime = p.timestamp
				}
				if !haveTime || p.timestamp > maxTime {
					maxTime = p.timestamp
				}
				haveTime = true
			}
		case kindTxnCommit:
			tx := req.txn
			if cap(tx.lsns) < len(tx.records) {
				tx.lsns = make([]uint64, 0, len(tx.records))
			} else {
				tx.lsns = tx.lsns[:0]
			}
			for i := range tx.records {
				lsn := nextLSN
				nextLSN++
				rec := tx.records[i].rec
				rec.Timestamp = tx.timestamps[i]
				if parBase >= 0 {
					writeCtx.parIdx = parBase + int32(i)
				}
				p, err := w.prepareUserRecord(takePrepared(arena, &slot), active, off, rec, lsn, plan.txnSeq, writeCtx)
				if err != nil {
					if isolate(err) {
						continue plansLoop
					}
					w.setPoison(err)
					w.completeAll(reqs, appendResult{err: err})
					return
				}
				items = append(items, p)
				userItems = append(userItems, p)
				off += int64(p.size)
				if !writeCtx.staged && !writeCtx.parSeal {
					crc = appendPreparedCRC(crc, p)
				}
				if plan.writeFirst == 0 {
					plan.writeFirst = lsn
				}
				plan.writeLast = lsn
				tx.lsns = append(tx.lsns, lsn)
				userCount++
				lastUserLSN = lsn
				if !haveTime || p.timestamp < minTime {
					minTime = p.timestamp
				}
				if !haveTime || p.timestamp > maxTime {
					maxTime = p.timestamp
				}
				haveTime = true
			}
			keys := w.txnWriteKeys(tx)
			need := txnControlBaseSize + len(keys)*txnKeyDigestSize
			start := len(ctrlBuf)
			ctrlBuf = ctrlBuf[:start+need]
			ctrlPayload := ctrlBuf[start : start+need]
			encodeTxnControlPayloadInto(ctrlPayload, txnControl{
				kind: txnKindCommit, hashAlg: byte(w.hashAlg), commitSeq: plan.txnSeq,
				firstLSN: plan.writeFirst, lastLSN: plan.writeLast,
				recordCount: uint64(len(tx.records)), bytes: uint64(tx.payloadBytes),
				writeKeys: keys,
			})
			p, err := w.prepareControlRecord(takePrepared(arena, &slot), active, off, 0, plan.txnSeq, 0, codecTxnControl, 0, 0, ctrlPayload, now, writeCtx)
			if err != nil {
				w.setPoison(err)
				w.completeAll(reqs, appendResult{err: err})
				return
			}
			items = append(items, p)
			off += int64(p.size)
			if !writeCtx.staged && !writeCtx.parSeal {
				crc = appendPreparedCRC(crc, p)
			}
			plan.txnInfo = TxnInfo{
				TxnID: plan.txnSeq, CommitSeq: plan.txnSeq,
				FirstLSN: plan.writeFirst, LastLSN: plan.writeLast,
				Records: uint64(len(tx.records)), Bytes: uint64(tx.payloadBytes),
				Streams:           txnStreamsFinal(tx, tx.lsns),
				CommittedUnixNano: now,
			}
		}
	}
	// An idempotent duplicate follows its winner; if the winner failed before
	// writing, the duplicate must fail with the same error instead of reporting
	// a bogus LSN. | 幂等重复请求跟随其胜者；胜者在写入前失败时，重复请求必须
	// 以同一错误失败，而不是返回伪造的 LSN。
	for _, plan := range plans {
		if !plan.pendingDup && !plan.pendingConflict {
			continue
		}
		if plan.winner >= 0 && plan.winner < len(plans) && plans[plan.winner].err != nil {
			plan.err = plans[plan.winner].err
			plan.pendingDup, plan.pendingConflict = false, false
		}
	}
	if len(items) == 0 {
		// Every write failed before any byte was written; no marker is needed. |
		// 所有写入都在落字节前失败；无需写提交标记。
		w.completePlans(plans, nil)
		return
	}
	if writeCtx.parSeal {
		// Offsets and headers are final; finish every deferred AEAD seal and the
		// CRC that covers the ciphertext before the marker binds the segment
		// checksum. Combining afterwards restores record order. | 偏移与头部已
		// 确定；在标记绑定分段校验前完成全部推迟的 AEAD 封装与覆盖密文的 CRC。
		// 随后按记录顺序合并，恢复原有顺序语义。
		if writeCtx.staged {
			w.sealStagedTasks(writeCtx, active)
		} else {
			w.sealParallelTasks(writeCtx, active)
			for _, p := range items {
				crc = appendPreparedCRC(crc, p)
			}
		}
		writeCtx.parSeal = false
	}
	// Append the batch commit marker. The payload lives in the prepared-record
	// arena so the steady-state path does not allocate a heap buffer. | 追加批
	// 提交标记；负载放在已准备记录复用区中，稳态路径不分配堆缓冲。
	markerOffset := off
	marker := takePrepared(arena, &slot)
	stagedBeforeMarker := writeCtx.stagedLen()
	if writeCtx.staged {
		// One checksum covers every staged byte before the marker; the marker
		// then extends that checksum with its own bytes. | 一次校验覆盖标记前的
		// 全部暂存字节；随后用标记自身字节扩展该校验。
		crc = appendCRC(crc, writeCtx.stagedBytes())
	}
	encodeCommitMarkerPayloadInto(marker.inlinePayload[:], uint64(markerOffset), lastUserLSN, active.recordCount+userCount, crc)
	marker, err = w.prepareControlRecord(marker, active, markerOffset, 0, 0, recordFlagCommitMark, codecNone, 0, 0, marker.inlinePayload[:], now, writeCtx)
	if err != nil {
		w.setPoison(err)
		w.completeAll(reqs, appendResult{err: err})
		return
	}
	items = append(items, marker)
	off += int64(marker.size)
	if writeCtx.staged {
		crc = appendCRC(crc, writeCtx.stagedBytes()[stagedBeforeMarker:])
	} else {
		crc = appendPreparedCRC(crc, marker)
	}

	var parts [][]byte
	if writeCtx.staged {
		// A staged batch is already one contiguous byte stream, so it reaches
		// the engine as a single part regardless of record count. | 暂存批次本
		// 就是一段连续字节流，因此无论记录数多少都以单个分片交给引擎。
		if cap(w.partBuf) < 1 {
			w.partBuf = make([][]byte, 0, 1)
		}
		parts = append(w.partBuf[:0], writeCtx.stagedBytes())
	} else {
		nparts := 0
		for _, p := range items {
			nparts += p.nparts
		}
		if cap(w.partBuf) < nparts {
			w.partBuf = make([][]byte, 0, nparts)
		}
		parts = w.partBuf[:0]
		for _, p := range items {
			for i := 0; i < p.nparts; i++ {
				parts = append(parts, p.parts[i])
			}
		}
	}
	defer func() {
		// Clear the used ranges only. Retained buffers keep a nil tail because it
		// was cleared when last used; peak-sized buffers are dropped instead of
		// being wiped on every subsequent batch. | 只清零已用区间。保留缓冲的尾部在
		// 上次使用时已清零；峰值大小的缓冲直接丢弃，而不是让后续每批都清零。
		clear(parts)
		clear(items)
		clear(userItems)
		w.partBuf = parts[:0]
		if cap(parts) > partBufKeep {
			w.partBuf = nil
		}
		w.itemBuf = items[:0]
		if cap(items) > itemBufKeep {
			w.itemBuf = nil
		}
		w.userItemBuf = userItems[:0]
		if cap(userItems) > itemBufKeep {
			w.userItemBuf = nil
		}
	}()
	syncNow := w.opts.syncPolicy.Mode == SyncModeAlways
	if err := w.writeParts(active.f, parts, baseOff, int(off-baseOff), syncNow); err != nil {
		w.setPoison(err)
		w.completeAll(reqs, appendResult{err: err})
		return
	}
	if syncNow {
		w.counters.syncs.Add(1)
		w.pendingSync = false
	} else {
		w.pendingSync = true
	}
	// Publish state only after a successful write. | 仅在写入成功后发布状态。
	w.nextLSN = nextLSN
	w.stateDirty.Store(true)
	if nextCommit > w.commitSeq {
		w.commitSeq = nextCommit
	}
	// Advance the monotonic timestamp floor only with records that were actually
	// written. Requests rejected by OCC or codec isolation must not raise it. |
	// 只用实际写入记录推进单调时间戳水位；被 OCC 或 codec 隔离拒绝的请求不得推高它。
	if haveTime && maxTime > w.lastTimestamp {
		w.lastTimestamp = maxTime
	}
	wasEmpty := active.recordCount == 0
	active.metaMu.Lock()
	for _, p := range userItems {
		active.addSparseLocked(p.lsn, p.offset, p.timestamp, w.opts.indexIntervalBytes, defaultIndexRecordsPerEntry)
		if w.opts.keyIndex {
			overflow := false
			active.addKeyLocked(p.key, p.lsn, w.opts.keyIndexMaxEntries, w.opts.keyIndexMaxKeyBytes, &overflow)
			if overflow {
				w.keyIndexOverflow = true
				w.counters.keyIndexOver.Add(1)
			}
		}
		if w.opts.dedupEnabled && p.ordinary && p.hasDigest {
			w.dedup.add(p.digest, uint64(p.offset), uint32(len(p.key)), uint32(len(p.data)))
		}
		if p.isRef {
			active.dedupRefs++
		}
		if p.compressed {
			active.compressed++
		}
		if len(active.offsets) < maxDenseRecords {
			active.offsets = append(active.offsets, uint64(p.offset))
		}
	}
	active.size = off
	active.lastLSN = lastUserLSN
	active.recordCount += userCount
	active.crc = crc
	active.commitSeq = w.commitSeq
	if haveTime {
		if wasEmpty || minTime < active.minTime {
			active.minTime = minTime
		}
		if wasEmpty || maxTime > active.maxTime {
			active.maxTime = maxTime
		}
	}
	active.metaMu.Unlock()
	for _, plan := range plans {
		if !plan.onceWinner || plan.err != nil {
			continue
		}
		w.idem.put(plan.keyDigest, plan.contentDigest, plan.writeLast, time.Unix(0, now))
	}
	for _, plan := range plans {
		// A transaction only reaches OCC after timestamps and classification
		// succeeded, and only if it was not isolated out during preparation. |
		// 事务只有在时间戳与分类均成功、且准备阶段未被隔离时才能进入 OCC。
		if plan.req.kind != kindTxnCommit || plan.err != nil || !plan.txnAccepted ||
			plan.req.txn == nil || plan.req.txn.isolation != IsolationSerializable {
			continue
		}
		w.occ.apply(plan.txnSeq, plan.req.txn.writeKeys)
	}
	var recCount, byteCount, refCount, savedCount, compCount, compIn, compOut uint64
	for _, p := range userItems {
		recCount++
		byteCount += uint64(len(p.key) + len(p.data))
		if p.isRef {
			refCount++
			if len(p.data) > dedupRefBlockSize {
				savedCount += uint64(len(p.data) - dedupRefBlockSize)
			}
		}
		if p.compressed {
			compCount++
			compIn += uint64(len(p.key) + len(p.data))
			compOut += uint64(plainPayloadLen(recordHeader{size: uint32(p.size), headerLen: p.headerLen, cipher: p.header[recOffCipher]}))
		}
	}
	// Accumulate per batch and publish once; four atomic RMWs per record are
	// measurable on the single writer goroutine at multi-million records/s. |
	// 按批累加后一次发布；在数百万记录/秒时，每条记录四次原子 RMW 在单写协程上
	// 可测量到明显开销。
	if recCount > 0 {
		w.counters.records.Add(recCount)
	}
	if byteCount > 0 {
		w.counters.bytes.Add(byteCount)
	}
	if refCount > 0 {
		w.counters.dedupRefs.Add(refCount)
	}
	if savedCount > 0 {
		w.counters.dedupSaved.Add(savedCount)
	}
	if compCount > 0 {
		w.counters.compressed.Add(compCount)
		w.counters.compressedIn.Add(compIn)
		w.counters.compressedOut.Add(compOut)
	}
	w.counters.groupBatches.Add(1)
	w.counters.groupRecords.Add(uint64(len(userItems)))
	w.publishSnapshot(w.commitSeq, lastUserLSN)
	if syncNow {
		w.markSynced()
	}
	w.completePlans(plans, nil)
	w.notifyFollow()
	if active.size >= w.opts.segmentMaxBytes || (w.opts.segmentMaxRecords > 0 && active.recordCount >= w.opts.segmentMaxRecords) {
		if err := w.rotate(); err != nil {
			w.setPoison(err)
		}
	}
}

// validateRequest validates all records in one request. | validateRequest 校验单个请求中的全部记录。
func (w *WAL) validateRequest(req *appendRequest) error {
	switch req.kind {
	case kindData:
		for _, rec := range req.recs {
			if err := w.validateUserRecord(rec, req.allowStream); err != nil {
				return err
			}
		}
	case kindTxnCommit:
		if req.txn == nil {
			return ErrTxnClosed
		}
		for i := range req.txn.records {
			if err := w.validateUserRecord(req.txn.records[i].rec, req.txn.records[i].allowStream); err != nil {
				return err
			}
		}
	default:
		return errs.Detail(ErrInvalidOptions, "unexpected writer data request | 非预期的写入数据请求")
	}
	return nil
}

// txnWriteKeys returns the persisted write-key digests. The slice is borrowed
// for the duration of control-payload encoding; the encoder copies each digest
// immediately. | txnWriteKeys 返回持久化的写键摘要。切片仅在控制负载编码期间
// 借用；编码器会立即复制每个摘要。
func (w *WAL) txnWriteKeys(tx *Tx) [][txnKeyDigestSize]byte {
	if !w.serializableDurable || tx.isolation != IsolationSerializable {
		return nil
	}
	return tx.writeKeys
}

// appendPreparedCRC updates the segment CRC with one prepared record. | appendPreparedCRC
// 用一条已准备记录更新段 CRC。
func appendPreparedCRC(crc uint32, p *preparedRecord) uint32 {
	if p.crcReady {
		return crc32Combine(crc, p.segmentCRC, int64(p.size))
	}
	for i := 0; i < p.nparts; i++ {
		crc = appendCRC(crc, p.parts[i])
	}
	return crc
}

// headerSize returns the encoded record size. | headerSize 返回编码记录大小。
func (p *preparedRecord) headerSize() uint32 {
	return uint32(p.headerLen) + uint32(len(p.payload))
}

// binaryPutHeader writes the fixed header fields. | binaryPutHeader 写入定长头字段。
func binaryPutHeader(dst []byte, size uint32, lsn uint64, timestamp int64, txnID uint64, keyLen, dataLen uint32, flags uint16, cipher, codec byte, keyID uint32) {
	encodeRecordHeader(dst, size, lsn, timestamp, txnID, keyLen, dataLen, flags, cipher, codec, keyID)
}

// fillRecordCRCPartsDirect computes the record CRC with one scan and leaves the
// segment contribution to appendPreparedCRC. | fillRecordCRCPartsDirect 一次扫描
// 计算记录 CRC，把分段贡献留给 appendPreparedCRC。
func fillRecordCRCPartsDirect(header, payload []byte) {
	crc := checksum(header[recOffSize:])
	crc = appendCRC(crc, payload)
	binaryPutU32(header[recOffCRC:], crc)
}

// fillRecordCRCParts3Direct computes the record CRC over header[4:], key and
// data with one scan. | fillRecordCRCParts3Direct 一次扫描计算 header[4:]、key
// 与 data 的记录 CRC。
func fillRecordCRCParts3Direct(header, key, data []byte) {
	crc := checksum(header[recOffSize:])
	crc = appendCRC(crc, key)
	crc = appendCRC(crc, data)
	binaryPutU32(header[recOffCRC:], crc)
}

// binaryPutU32 writes a little-endian uint32. | binaryPutU32 写入小端 uint32。
func binaryPutU32(dst []byte, v uint32) {
	dst[0] = byte(v)
	dst[1] = byte(v >> 8)
	dst[2] = byte(v >> 16)
	dst[3] = byte(v >> 24)
}

// completePlans completes every request with its planned result. | completePlans
// 用规划结果完成每个请求。
func (w *WAL) completePlans(plans []*reqPlan, override *appendResult) {
	for _, plan := range plans {
		var res appendResult
		switch {
		case override != nil:
			res = *override
		case plan.err != nil:
			res.err = plan.err
		case plan.immediate != nil:
			res = *plan.immediate
		case plan.pendingDup:
			res.lsn = plans[plan.winner].writeLast
			res.duplicate = true
		case plan.pendingConflict:
			res.lsn = plans[plan.winner].writeLast
			res.err = ErrIdempotencyConflict
		case plan.req.kind == kindTxnCommit:
			res.lsn = plan.writeLast
			res.firstLSN = plan.writeFirst
			res.lastLSN = plan.writeLast
			res.txnInfo = plan.txnInfo
			res.timestamps = plan.req.txn.timestamps
		default:
			res.lsn = plan.writeLast
			res.firstLSN = plan.writeFirst
			res.lastLSN = plan.writeLast
			if w.indexer != nil {
				res.timestamps = make([]int64, len(plan.req.recs))
				for i := range plan.req.recs {
					if i < len(plan.timestamps) {
						res.timestamps[i] = plan.timestamps[i]
					} else {
						res.timestamps[i] = plan.req.recs[i].Timestamp
					}
				}
			}
		}
		w.completeOne(plan.req, res)
	}
}

// completeAll fails every request with one error. | completeAll 用一个错误完成全部请求。
func (w *WAL) completeAll(reqs []*appendRequest, res appendResult) {
	for _, req := range reqs {
		w.completeOne(req, res)
	}
}

// complete delivers one result exactly once. | complete 只投递一次结果。
func (req *appendRequest) complete(res appendResult) {
	if req.direct {
		req.directRes = res
		return
	}
	if req.async && req.future != nil {
		req.future.complete(res)
		return
	}
	if req.done != nil {
		req.done <- res
	}
}

// completeOne delivers one result in the WAL context. Asynchronous requests are
// pooled, so the writer returns them after the future is completed. |
// completeOne 在 WAL 上下文投递一个结果。异步请求来自池，写入方在 future 完成
// 后归还。
func (w *WAL) completeOne(req *appendRequest, res appendResult) {
	// Decide ownership before delivering the result: a synchronous caller may
	// recycle req immediately after receiving it. | 在投递结果前确定归属：同步
	// 调用方可能在收到结果后立即复用 req。
	pooled := req.async && req.future != nil
	req.complete(res)
	if pooled {
		w.releaseRequest(req)
	}
}
