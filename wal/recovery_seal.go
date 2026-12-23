package wal

import (
	"context"
	"math"
	"os"

	"github.com/shibingli/ydx/errs"
)

// acceptedSealedGhost reports whether seg is a live sealed summary whose file
// was deliberately accepted as lost by a lossy open, so auxiliary scans (key
// discovery, serializable evidence) skip it instead of failing recovery. |
// acceptedSealedGhost 返回 seg 是否为有损打开已接受丢失的存活封段摘要，使辅助
// 扫描（密钥发现、可串行化证据）跳过它而不是让恢复失败。
func (w *WAL) acceptedSealedGhost(seg *segment) bool {
	if seg == nil || !w.opts.allowLSNGaps {
		return false
	}
	seg.metaMu.RLock()
	base, last := seg.baseLSN, seg.lastLSN
	seg.metaMu.RUnlock()
	if last < base {
		return false
	}
	return w.gaps.covers(base, last)
}

// reconcileSealedSegments validates durable sealed evidence at Open. It stats
// every live sealed segment, turns ghost holes into accepted gap evidence (or an
// error), rescans sealed bytes that were never proven durable, and repairs a
// file whose size disagrees with its summary. It returns true when a sealed LSN
// range was accepted as lost, which lets recovery keep the durable nextLSN
// instead of rejecting metadata that is legitimately ahead of the surviving
// records. | reconcileSealedSegments 在 Open 时校验持久封段证据：逐段 stat 存活
// 封段，把幽灵空洞转为已接受缺口证据（或错误），重扫从未证明持久化的封段字节，
// 并修复大小与摘要不一致的文件。返回 true 表示接受了丢失的封段 LSN 区间，恢复
// 因此可以保留持久 nextLSN，而不是拒绝合法超前于存活记录的元数据。
func (w *WAL) reconcileSealedSegments(segs map[uint64]*segment, retired *retiredSet, state *metaState, walID [16]byte, manifestRecovered *bool) (bool, error) {
	seqs := sortedSeqs(segs)
	accepted := false
	for _, seq := range seqs {
		seg := segs[seq]
		if retired.has(seq) || seg.missing || seg.currentState() != segmentSealed {
			continue
		}
		info, err := os.Stat(seg.path)
		if err != nil {
			if !os.IsNotExist(err) {
				return accepted, errs.WrapDetail(err, ErrStorage, "stat sealed segment %d | 检查封段 %d 失败", seq, seq)
			}
			seg.metaMu.RLock()
			base, last, recordCount := seg.baseLSN, seg.lastLSN, seg.recordCount
			seg.metaMu.RUnlock()
			w.counters.missingSegments.Add(1)
			if sealedEmptyEvidence(seg) {
				// A sealed record with lastLSN=base-1 proves the lost file held no
				// records. Adopt the absence and keep the next LSN. The event is
				// still reported so a missing file is never silently ignored. |
				// lastLSN=base-1 的封段记录证明丢失文件不含记录；接受缺失并保留
				// nextLSN。事件仍会上报，缺失文件绝不会被静默忽略。
				w.queueRecoveryReport(errs.Detail(ErrMissingSegment,
					"empty sealed segment %[1]d is missing; adopted (no records lost) | 空封段 %[1]d 缺失，已接受（未丢记录）", seq))
				state.nextLSN = maxU64(state.nextLSN, seg.baseLSN)
				delete(segs, seq)
				continue
			}
			if last < base {
				// Sealed metadata without a lastLSN cannot bound the lost range. |
				// 封段元数据缺少 lastLSN，无法界定丢失区间。
				w.queueRecoveryReport(errs.Detail(ErrMissingSegment,
					"sealed segment %[1]d is missing and its summary has no lastLSN | 封段 %[1]d 缺失且摘要没有 lastLSN", seq))
				return accepted, errs.Detail(ErrMissingSegment, "sealed segment %[1]d is missing and its summary has no lastLSN | 封段 %[1]d 缺失且摘要没有 lastLSN", seq)
			}
			// Report the exact hole under both the strict and the lossy path. |
			// 严格与有损路径都会报告精确空洞。
			w.queueRecoveryReport(errs.Detail(ErrMissingSegment,
				"sealed segment %[1]d is missing (LSN [%[2]d,%[3]d], %[4]d records) | 封段 %[1]d 缺失（LSN [%[2]d,%[3]d]，%[4]d 条记录）",
				seq, base, last, recordCount))
			end := last
			if nextBase, ok := nextLiveBase(segs, retired, seq); ok && nextBase > end+1 {
				end = nextBase - 1
			}
			// Ghost detection must fail loudly by default; only an explicit
			// WithAllowLSNGaps open turns it into accepted gap evidence. The
			// summary stays live so Read/Scan keep returning ErrMissingSegment
			// instead of silently omitting the range. | 幽灵检测默认必须显式失败；
			// 只有显式 WithAllowLSNGaps 才转为已接受缺口证据。摘要保留在存活集合中，
			// 使 Read/Scan 继续返回 ErrMissingSegment，而不是静默跳过该区间。
			if !w.acceptSealedGap(state, base, end) {
				return accepted, errs.Detail(ErrMissingSegment, "sealed segment %[1]d is missing (LSN [%[2]d,%[3]d]) | 封段 %[1]d 缺失（LSN [%[2]d,%[3]d]）", seq, base, last)
			}
			if end+1 > state.nextLSN {
				state.nextLSN = end + 1
			}
			if _, ok := nextLiveBase(segs, retired, seq); !ok && state.nextLSN > last+1 {
				// Durable metadata proves more tail LSNs than this ghost summary
				// describes; record that tail as an accepted gap too. | 持久元数据
				// 证明的尾部 LSN 多于该幽灵摘要，需把该尾部也记录为已接受缺口。
				_ = w.acceptSealedGap(state, last+1, state.nextLSN-1)
			}
			accepted = true
			continue
		}
		if w.opts.maxSegmentReadBytes > 0 && info.Size() > w.opts.maxSegmentReadBytes {
			return accepted, errs.Detail(ErrTooLarge,
				"sealed segment %[1]d is %[2]d bytes, read limit %[3]d | 封段 %[1]d 为 %[2]d 字节，读取上限 %[3]d",
				seq, info.Size(), w.opts.maxSegmentReadBytes)
		}
		// A sealed segment is rescanned unless durable metadata proves its bytes
		// were synchronized at seal. Matching the file size is not proof: a WAL
		// created with NoSync can be reopened by an opener whose default is
		// sync-on-rotate, and trusting the opener's option would silently accept
		// bytes that never reached stable storage. | 除非持久元数据证明封段字节在
		// 封印时已同步，否则必须重扫。文件大小一致不是证据：以 NoSync 创建的 WAL
		// 可能被默认轮转同步的打开方重开，信任打开方选项会静默接受从未到达稳定存储
		// 的字节。
		seg.metaMu.RLock()
		synced := seg.syncedSeal
		seg.metaMu.RUnlock()
		if info.Size() == seg.size && synced {
			continue
		}
		// Strictness follows the opener's durability expectation: a NoSync
		// deployment keeps accepting lost tails, while the default sync-on-rotate
		// configuration refuses to silently drop sealed bytes. Commit-marker
		// corroboration uses the synced marker even under NoSync. | 严格性取决于
		// 打开方的持久性预期：NoSync 部署仍接受尾丢失，默认轮转同步配置则拒绝
		// 静默丢弃封段字节。提交标记佐证在 NoSync 下仍使用已同步标记。
		strictLoss := w.opts.syncOnRotate
		confirmedEvidence := synced
		protected, err := w.rescanSealedSegment(seg, info.Size(), state, strictLoss, confirmedEvidence, walID, manifestRecovered)
		if err != nil {
			return accepted, err
		}
		if protected {
			// A lossy open of bytes that durable metadata proved existed keeps
			// the high-water so LSNs are never reused; the accepted gap carries
			// the evidence instead. | 对持久元数据证明存在的字节执行有损打开时
			// 保留高水位，绝不重用 LSN；已接受缺口携带证据。
			accepted = true
		}
	}
	return accepted, nil
}

// nextLiveBase returns the base LSN of the next non-retired sequence after seq.
// | nextLiveBase 返回 seq 之后下一个非退休序号的 baseLSN。
func nextLiveBase(segs map[uint64]*segment, retired *retiredSet, seq uint64) (uint64, bool) {
	var best uint64
	found := false
	for other, seg := range segs {
		if other <= seq || retired.has(other) || seg.missing {
			continue
		}
		if !found || other < best {
			best = other
			found = true
		}
	}
	if !found {
		return 0, false
	}
	return segmentBaseLSN(segs[best]), true
}

// acceptSealedGap records a lost sealed LSN interval as recovery evidence. It
// follows the same policy as continuity gap acceptance: automatic repair (the
// default) or an explicitly allowed lossy open. | acceptSealedGap 把丢失的封段
// LSN 区间记录为恢复证据，策略与连续性缺口一致：自动修复（默认）或显式允许的
// 有损打开。
func (w *WAL) acceptSealedGap(state *metaState, start, end uint64) bool {
	if start == 0 || end < start {
		return true
	}
	if w.gaps.covers(start, end) {
		return true
	}
	// Automatic metadata repair alone must not silently accept a sealed-data
	// hole: the caller has to opt into lossy recovery explicitly. | 仅靠自动元数据
	// 修复不得静默接受封段数据空洞：调用方必须显式选择有损恢复。
	if !w.opts.allowLSNGaps {
		return false
	}
	if !w.opts.autoRepair && end < state.gapFloor {
		// Explicit lossy recovery without auto repair keeps the B7 rule: a new
		// lower-address gap is never accepted. | 未开启自动修复的显式有损
		// 恢复仍保留 B7：绝不接受新出现的低地址缺口。
		return false
	}
	w.gaps.add(start, end)
	if end > state.gapFloor {
		state.gapFloor = end
	}
	w.counters.recMissingLSNs.Add(end - start + 1)
	w.queueRecoveryReport(errs.Detail(ErrMissingSegment,
		"accepted lost sealed LSN range [%[1]d,%[2]d] | 已接受丢失的封段 LSN 区间 [%[1]d,%[2]d]", start, end))
	return true
}

// rescanSealedSegment validates a sealed segment from its header, truncates an
// unconfirmed tail when allowed, and rewrites durable seal metadata that
// includes the synced-at-seal marker after the data is synchronized. |
// rescanSealedSegment 从段头校验封段，在允许时截断未确认尾部，并在数据同步后重写
// 含“封印已同步”标记的持久封段元数据。
func (w *WAL) rescanSealedSegment(seg *segment, fileSize int64, state *metaState, strictLoss, confirmedEvidence bool, walID [16]byte, manifestRecovered *bool) (bool, error) {
	if w.opts.maxSegmentReadBytes > 0 && fileSize > w.opts.maxSegmentReadBytes {
		return false, errs.Detail(ErrTooLarge,
			"sealed segment %[1]d is %[2]d bytes, read limit %[3]d | 封段 %[1]d 为 %[2]d 字节，读取上限 %[3]d",
			seg.seq, fileSize, w.opts.maxSegmentReadBytes)
	}
	flags := os.O_RDWR
	if w.opts.readOnly {
		flags = os.O_RDONLY
	}
	f, err := os.OpenFile(seg.path, flags, w.opts.fileMode)
	if err != nil {
		if os.IsNotExist(err) {
			return false, errs.Detail(ErrMissingSegment, "sealed segment %[1]d is missing | 封段 %[1]d 缺失", seg.seq)
		}
		return false, errs.WrapDetail(err, ErrStorage, "open sealed segment %d | 打开封段 %d 失败", seg.seq, seg.seq)
	}
	defer f.Close()
	if fileSize < int64(segmentHeaderSize) {
		// A manifest/sidecar-known segment that lost even its header is damage,
		// not a creation crash: the durable metadata proves it once existed. |
		// MANIFEST/侧车已知的分段连段头都丢失属于损坏，而不是创建期崩溃：持久
		// 元数据证明它曾存在。
		return false, errs.Detail(ErrCorrupt, "sealed segment %[1]d has an incomplete header | 封段 %[1]d 的段头不完整", seg.seq)
	}
	if err := validateSegmentIdentity(seg, f); err != nil {
		return false, err
	}
	seg.metaMu.RLock()
	base, oldLast, oldSize := seg.baseLSN, seg.lastLSN, seg.size
	seg.metaMu.RUnlock()
	var confirmedLast uint64
	var confirmedEnd int64
	// Only a persisted synced seal means every marker within the durable seal
	// size is acknowledged; a self-consistent marker after damage is then
	// confirmed corruption. Segments without that evidence keep truncating
	// unconfirmed tails, even when the opener default would sync on rotation. |
	// 只有持久化的已同步封印才意味着封印大小内的每个标记都已确认；损坏后的自洽标记
	// 因此属于已确认损坏。没有该证据的分段仍截断未确认尾部，即使打开方默认在轮转时
	// 同步。
	if confirmedEvidence {
		confirmedLast = math.MaxUint64
		confirmedEnd = oldSize
		if confirmedEnd > fileSize {
			confirmedEnd = fileSize
		}
	}
	out, err := w.scanSegment(context.Background(), seg, f, int64(segmentHeaderSize), fileSize,
		scanBase{lastLSN: base - 1, atHeader: true, confirmedLast: confirmedLast, confirmedEnd: confirmedEnd}, true)
	if err != nil {
		return false, err
	}
	lost := out.lastLSN < oldLast
	if lost && strictLoss {
		if !w.opts.allowLSNGaps || (!w.opts.autoRepair && oldLast < state.gapFloor) {
			// Fail before mutating a synced segment; the file is intact and the
			// operator may still recover the missing bytes. | 在修改已同步分段前
			// 失败；文件仍然完好，运维仍可能找回缺失字节。
			return false, errs.Detail(ErrMissingSegment,
				"sealed segment %[1]d lost records [%[2]d,%[3]d] and lossy recovery is disabled | 封段 %[1]d 丢失记录 [%[2]d,%[3]d] 且未允许有损恢复",
				seg.seq, out.lastLSN+1, oldLast)
		}
	}
	w.applyScan(seg, out, false)
	seg.setState(segmentSealed)
	if lost {
		if strictLoss {
			if !w.acceptSealedGap(state, out.lastLSN+1, oldLast) {
				return false, errs.Detail(ErrMissingSegment, "sealed segment %[1]d lost records [%[2]d,%[3]d] | 封段 %[1]d 丢失记录 [%[2]d,%[3]d]",
					seg.seq, out.lastLSN+1, oldLast)
			}
		} else {
			// NoSync tail loss is the documented tradeoff; record the exact range
			// so continuity accepts it. | NoSync 尾丢失是文档化的取舍；记录精确
			// 区间，使连续性校验接受它。
			w.gaps.add(out.lastLSN+1, oldLast)
			if oldLast > state.gapFloor {
				state.gapFloor = oldLast
			}
			w.counters.recMissingLSNs.Add(oldLast - out.lastLSN)
			w.queueRecoveryReport(errs.Detail(ErrMissingSegment,
				"accepted unsynced sealed tail [%[1]d,%[2]d] | 已接受未同步封段尾部 [%[1]d,%[2]d]", out.lastLSN+1, oldLast))
		}
	}
	if out.size != oldSize || out.truncated {
		w.manifestNeedsRewrite.Store(true)
		if !w.opts.readOnly {
			_ = removeIfExists(seg.idxPath)
			_ = syncDir(w.dir)
			if out.truncateTo < fileSize {
				if err := f.Truncate(out.truncateTo); err != nil {
					return false, wrapStorage("truncate sealed segment", err)
				}
				if err := f.Sync(); err != nil {
					return false, wrapStorage("sync truncated sealed segment", err)
				}
			}
		}
		if oldSize > out.truncateTo {
			w.counters.recTruncated.Add(oldSize - out.truncateTo)
		}
	}
	protected := lost && strictLoss
	if w.opts.readOnly {
		return protected, nil
	}
	// Only after the file is synchronized may the durable seal claim that its
	// bytes were synced at seal. | 只有文件同步后才能让持久封段声明“封印时已同步”。
	if err := w.engine.Sync(f); err != nil {
		return protected, wrapStorage("sync sealed segment", err)
	}
	seg.metaMu.Lock()
	seg.syncedSeal = true
	seg.missSidecar = false
	seg.metaMu.Unlock()
	// The data is durable now; publish its attestation before any metadata may
	// rely on this seal. | 数据现已持久；在任何元数据依赖该封印前发布其认证。
	if err := w.writeSegmentAttestation(seg, true); err != nil {
		return protected, err
	}
	data, idxCRC, buildErr := w.buildFullSidecar(seg)
	if buildErr != nil {
		return protected, buildErr
	}
	if err := writeFileAtomic(seg.idxPath, data, w.opts.fileMode); err != nil {
		return protected, err
	}
	seg.metaMu.Lock()
	seg.idxCRC = idxCRC
	seg.metaMu.Unlock()
	if w.manifest.enabled {
		lastLSN, recordCount, size, minTime, maxTime, crc, _, commitSeq := seg.summarySnapshot()
		if err := w.manifest.append(manifestRecord{
			kind: manifestKindSegment, flags: manifestFlagDataSynced, seq: seg.seq, baseLSN: seg.baseLSN,
			lastLSN: lastLSN, segmentBytes: uint64(size), recordCount: recordCount,
			minTime: minTime, maxTime: maxTime, segmentCRC: crc, idxCRC: idxCRC,
			walID: walID, createdNano: seg.createdNano, commitSeq: commitSeq,
		}); err != nil {
			return protected, err
		}
	}
	if manifestRecovered != nil {
		*manifestRecovered = true
	}
	// The sidecar now owns the index; drop the Open-time scan maps so they do
	// not accumulate for every repaired segment. | 侧车已持有索引；丢弃 Open 扫描
	// 产生的映射，避免每个被修复分段都长期占用内存。
	seg.metaMu.Lock()
	seg.sparse = nil
	seg.sparseLoaded = false
	seg.sparseComplete = false
	seg.offsets = nil
	seg.denseLoaded = false
	seg.keyIndex = nil
	seg.keyIndexLoaded = false
	seg.keyIndexComplete = false
	seg.indexGen++
	seg.metaMu.Unlock()
	return protected, nil
}
