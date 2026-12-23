package wal

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"sort"
	"unsafe"

	"github.com/shibingli/ydx/errs"
)

// Read returns a cloned record. | Read 返回一条记录的克隆。
func (w *WAL) Read(lsn uint64) (Record, error) {
	if w.isClosed() {
		return Record{}, ErrClosed
	}
	first := w.FirstLSN()
	if lsn < first || lsn > w.LastLSN() {
		return Record{}, errs.Detail(ErrNotFound, "LSN %[1]d is outside [FirstLSN,LastLSN] | LSN %[1]d 超出 [FirstLSN,LastLSN]", lsn)
	}
	w.mu.RLock()
	seg := w.segmentForLSNLocked(lsn)
	if seg == nil {
		w.mu.RUnlock()
		return Record{}, ErrNotFound
	}
	seg.retain()
	w.mu.RUnlock()
	defer seg.release(w)
	if err := w.beginRead(); err != nil {
		return Record{}, err
	}
	defer w.endRead()
	fd, err := w.fdcache.acquire(seg.seq)
	if err != nil {
		// The segment may have been retired and deleted by a concurrent
		// Truncate/retention pass after it was pinned. Its records are now
		// below FirstLSN, so the correct answer is ErrNotFound, not a storage
		// error. | 分段可能在固定之后被并发 Truncate/保留策略退休并删除；其记录
		// 已低于 FirstLSN，应返回 ErrNotFound 而不是存储错误。
		if lsn < w.FirstLSN() {
			return Record{}, ErrNotFound
		}
		return Record{}, err
	}
	defer fd.release()
	f := fd.f
	if err := validateSegmentIdentity(seg, f); err != nil {
		return Record{}, err
	}
	poolBuf := w.getReadBuf()
	defer w.putReadBuf(poolBuf)
	scratch := w.getReadScratch()
	defer w.putReadScratch(scratch)
	header := w.getReadHeader()
	defer w.putReadHeader(header)
	rec, _, _, err := w.readRecordView(seg, f, lsn, poolBuf, scratch, header)
	if err != nil {
		return Record{}, err
	}
	return rec.Clone(), nil
}

// readRecordView decodes one record without cloning. The returned Record
// aliases buf/scratch and is valid until the next decode. | readRecordView
// 解码一条记录但不克隆；返回的 Record 指向 buf/scratch，在下一次解码前有效。
func (w *WAL) readRecordView(seg *segment, f *os.File, lsn uint64, buf, scratch []byte, header *[recordHeaderSizeEncrypted]byte) (Record, []byte, []byte, error) {
	off := w.startOffset(context.Background(), seg, lsn)
	seg.metaMu.RLock()
	end := seg.size
	seg.metaMu.RUnlock()
	window := w.randomReadWindow(seg)
	for off < end {
		hdr, payload, next, nscratch, err := w.decodeRecordWindow(seg, f, off, buf, scratch, header, window)
		if err != nil {
			return Record{}, buf, scratch, err
		}
		buf, scratch = next, nscratch
		off += int64(hdr.size)
		if hdr.flags&recordFlagCommitMark != 0 || hdr.codec == codecTxnControl {
			continue
		}
		if hdr.lsn < lsn {
			continue
		}
		if hdr.lsn > lsn {
			return Record{}, buf, scratch, ErrNotFound
		}
		rec, nscratch, err := w.resolveRecordView(seg, f, off, hdr, payload, scratch, header)
		scratch = nscratch
		if err != nil {
			return Record{}, buf, scratch, err
		}
		return rec, buf, scratch, nil
	}
	return Record{}, buf, scratch, ErrNotFound
}

// randomReadWindow picks a positional-read window from the segment's average
// record size. A fixed 4 KiB window over-reads small records and wastes a full
// page per random read; sizing down to 512 B–2 KiB cuts cache and copy work
// while larger records keep the 4 KiB window. | randomReadWindow 按分段的平均记录
// 大小选择位置读窗口。固定 4 KiB 窗口对短记录会多读并浪费一整页；缩小到
// 512 B–2 KiB 可减少缓存与拷贝，长记录仍保留 4 KiB 窗口。
func (w *WAL) randomReadWindow(seg *segment) int {
	seg.metaMu.RLock()
	size, count := seg.size, seg.recordCount
	seg.metaMu.RUnlock()
	if count <= 0 || size <= int64(segmentHeaderSize) {
		return 512
	}
	avg := (size - int64(segmentHeaderSize)) / int64(count)
	switch {
	case avg <= 256:
		return 512
	case avg <= 1024:
		return 1024
	case avg <= 2048:
		return 2048
	default:
		return 4096
	}
}

// getReadBuf returns a pooled random-read buffer. | getReadBuf 返回池化的随机读缓冲。
func (w *WAL) getReadBuf() []byte {
	if v := w.readBufPool.Get(); v != nil {
		// A *byte keeps the block alive without boxing a slice header. | *byte
		// 即可保活内存块，且无需装箱切片头。
		return unsafe.Slice(v.(*byte), defaultReaderBuffer)[:0]
	}
	return make([]byte, 0, defaultReaderBuffer)
}

// putReadBuf returns an exact-capacity buffer to the pool. | putReadBuf 把容量精确匹配的缓冲归还池。
func (w *WAL) putReadBuf(buf []byte) {
	if cap(buf) == defaultReaderBuffer {
		w.readBufPool.Put(unsafe.SliceData(buf))
	}
}

// getReadHeader returns a pooled record-header scratch block. Random reads pass
// the header to non-inlined decoders, so keeping it in a per-WAL pool avoids
// one heap allocation per read. | getReadHeader 返回池化的记录头暂存块；随机读
// 会把头传给未内联的解码器，按 WAL 池化可避免每次读取一次堆分配。
func (w *WAL) getReadHeader() *[recordHeaderSizeEncrypted]byte {
	if v := w.readHeaderPool.Get(); v != nil {
		return v.(*[recordHeaderSizeEncrypted]byte)
	}
	return new([recordHeaderSizeEncrypted]byte)
}

// putReadHeader returns a header scratch block to the pool. | putReadHeader 把
// 记录头暂存块归还池。
func (w *WAL) putReadHeader(h *[recordHeaderSizeEncrypted]byte) {
	if h != nil {
		w.readHeaderPool.Put(h)
	}
}

// getReadScratch returns a pooled dedup scratch buffer. | getReadScratch 返回池化的去重暂存缓冲。
func (w *WAL) getReadScratch() []byte {
	if v := w.readScratchPool.Get(); v != nil {
		return unsafe.Slice(v.(*byte), defaultReaderBuffer)[:0]
	}
	return make([]byte, 0, defaultReaderBuffer)
}

// putReadScratch returns an exact-capacity scratch buffer to the pool. | putReadScratch
// 把容量精确匹配的暂存缓冲归还池。
func (w *WAL) putReadScratch(buf []byte) {
	if cap(buf) == defaultReaderBuffer {
		w.readScratchPool.Put(unsafe.SliceData(buf))
	}
}

// ReadInto reads a record into dst, placing Key then Data. It avoids the
// per-call clone performed by Read and returns a record whose Key/Data alias
// dst. | ReadInto 把记录读入 dst，依次放置 Key 与 Data；它避免 Read 的逐次
// 克隆，返回记录的 Key/Data 指向 dst。
func (w *WAL) ReadInto(lsn uint64, dst []byte) (Record, []byte, error) {
	if w.isClosed() {
		return Record{}, nil, ErrClosed
	}
	first := w.FirstLSN()
	if lsn < first || lsn > w.LastLSN() {
		return Record{}, nil, errs.Detail(ErrNotFound, "LSN %[1]d is outside [FirstLSN,LastLSN] | LSN %[1]d 超出 [FirstLSN,LastLSN]", lsn)
	}
	w.mu.RLock()
	seg := w.segmentForLSNLocked(lsn)
	if seg == nil {
		w.mu.RUnlock()
		return Record{}, nil, ErrNotFound
	}
	seg.retain()
	w.mu.RUnlock()
	defer seg.release(w)
	if err := w.beginRead(); err != nil {
		return Record{}, nil, err
	}
	defer w.endRead()
	fd, err := w.fdcache.acquire(seg.seq)
	if err != nil {
		if lsn < w.FirstLSN() {
			return Record{}, nil, ErrNotFound
		}
		return Record{}, nil, err
	}
	defer fd.release()
	if err := validateSegmentIdentity(seg, fd.f); err != nil {
		return Record{}, nil, err
	}
	buf := w.getReadBuf()
	defer w.putReadBuf(buf)
	scratch := w.getReadScratch()
	defer w.putReadScratch(scratch)
	header := w.getReadHeader()
	defer w.putReadHeader(header)
	rec, _, _, err := w.readRecordView(seg, fd.f, lsn, buf, scratch, header)
	if err != nil {
		return Record{}, nil, err
	}
	need := len(rec.Key) + len(rec.Data)
	if len(dst) < need {
		return Record{}, nil, errs.Detail(ErrTooShort, "destination has %[1]d bytes, need %[2]d | 目标缓冲 %[1]d 字节，需要 %[2]d", len(dst), need)
	}
	n := copy(dst, rec.Key)
	copy(dst[n:], rec.Data)
	out := Record{LSN: rec.LSN, Timestamp: rec.Timestamp, TxnID: rec.TxnID, Flags: rec.Flags}
	out.Key = dst[:n]
	out.Data = dst[n:need]
	return out, dst[:need], nil
}

// Scan calls fn for every record in [from,to]. Zero from means FirstLSN and
// zero to means the current committed LastLSN. The Record passed to fn aliases
// a reusable read buffer and is valid only during the callback; call
// Record.Clone before retaining it. | Scan 对 [from,to] 内每条记录调用 fn；
// from 为 0 表示 FirstLSN，to 为 0 表示当前已提交 LastLSN。传给 fn 的 Record
// 指向复用读取缓冲，仅在回调期间有效；需要保留请先调用 Record.Clone。
func (w *WAL) Scan(ctx context.Context, from, to uint64, fn func(Record) error) error {
	if w.isClosed() {
		return ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	snap := w.Snapshot()
	if from == 0 {
		from = w.FirstLSN()
	}
	if to == 0 {
		to = snap.LastLSN
	}
	// To above the call-time committed high-water is clamped, not followed. |
	// 超过调用时已提交高水位的 To 会被截断，而不是继续跟随。
	if to > snap.LastLSN {
		to = snap.LastLSN
	}
	if from > to {
		return nil
	}
	r, err := w.newRangeReader(from, Snapshot{CommitSeq: snap.CommitSeq, LastLSN: to})
	if err != nil {
		return err
	}
	defer r.Close()
	for {
		rec, err := r.NextContext(ctx)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if fn != nil {
			if err := fn(rec); err != nil {
				return err
			}
		}
	}
}

// Query filters records by LSN, time, Key, and Data substring. The Record
// passed to fn aliases a reusable read buffer and is valid only during the
// callback; call Record.Clone before retaining it. | Query 按 LSN、时间、Key 与
// Data 子串过滤记录。传给 fn 的 Record 指向复用读取缓冲，仅在回调期间有效；
// 需要保留请先调用 Record.Clone。
func (w *WAL) Query(ctx context.Context, q Query, fn func(Record) error) (int, error) {
	if w.isClosed() {
		return 0, ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if q.Limit < 0 {
		return 0, errs.Detail(ErrInvalidOptions, "Query.Limit must not be negative | Query.Limit 不得为负数")
	}
	snap := w.Snapshot()
	from := q.From
	if from == 0 {
		from = w.FirstLSN()
	}
	to := q.To
	if to == 0 {
		to = snap.LastLSN
	}
	// To above the call-time committed high-water is clamped, not followed. |
	// 超过调用时已提交高水位的 To 会被截断，而不是继续跟随。
	if to > snap.LastLSN {
		to = snap.LastLSN
	}
	// Truncate/retention removes records below FirstLSN. Apply the same floor to
	// every query shape, including the exact-Key index path, so deleted records
	// cannot be returned through a narrower entry point. | Truncate/保留策略会删除
	// FirstLSN 以下的记录。所有查询形态（包括精确 Key 索引路径）都必须应用同一
	// 下限，已删除记录不能从更窄的入口返回。
	if first := w.FirstLSN(); from < first {
		from = first
	}
	if from > to || (!q.Since.IsZero() && !q.Until.IsZero() && q.Since.After(q.Until)) {
		return 0, nil
	}
	// Exact Key lookups use the in-memory Key index when every relevant
	// segment has a complete, non-overflowed index. Otherwise fall back to the
	// linear scan below. | 精确 Key 查询在所有相关分段都有完整且未溢出的索引时
	// 使用内存 Key 索引；否则回退到下面的线性扫描。
	if q.Key != nil && q.Contains == nil && q.Since.IsZero() && q.Until.IsZero() {
		if count, ok, err := w.queryKeyIndex(ctx, q, from, to, fn); ok || err != nil {
			return count, err
		}
	}
	r, err := w.newRangeReader(from, Snapshot{CommitSeq: snap.CommitSeq, LastLSN: to})
	if err != nil {
		return 0, err
	}
	defer r.Close()
	var since, until int64
	if !q.Since.IsZero() {
		since = q.Since.UnixNano()
	}
	if !q.Until.IsZero() {
		until = q.Until.UnixNano()
	}
	count := 0
	for {
		rec, err := r.NextContext(ctx)
		if err == io.EOF {
			return count, nil
		}
		if err != nil {
			return count, err
		}
		if !q.Since.IsZero() && rec.Timestamp < since {
			continue
		}
		if !q.Until.IsZero() && rec.Timestamp > until {
			continue
		}
		if q.Key != nil && !bytes.Equal(rec.Key, q.Key) {
			continue
		}
		if q.Contains != nil && !bytes.Contains(rec.Data, q.Contains) {
			continue
		}
		count++
		if fn != nil {
			if err := fn(rec); err != nil {
				return count, err
			}
		}
		if q.Limit > 0 && count >= q.Limit {
			return count, nil
		}
	}
}

// queryKeyIndex runs an exact-Key Query from per-segment Key indexes. Segments
// whose index is missing or incomplete are scanned individually and then
// upgraded in place, so one legacy segment never forces a full-WAL scan. |
// queryKeyIndex 使用每段 Key 索引执行精确 Key 查询。索引缺失/不完整的段只做
// 单段扫描并就地升级，因此一个旧段不会再触发全 WAL 线性扫描。
func (w *WAL) queryKeyIndex(ctx context.Context, q Query, from, to uint64, fn func(Record) error) (int, bool, error) {
	if !w.opts.keyIndex {
		return 0, false, nil
	}
	// Hold a read lease so Close cannot release the index/fd caches while an
	// on-demand sidecar load or index rebuild is in flight. | 持有读租约，防止
	// Close 在按需侧车加载或索引重建期间释放索引/文件描述符缓存。
	if err := w.beginRead(); err != nil {
		return 0, false, err
	}
	defer w.endRead()
	w.mu.RLock()
	first := sort.Search(len(w.segments), func(i int) bool {
		s := w.segments[i]
		s.metaMu.RLock()
		last := s.lastLSN
		s.metaMu.RUnlock()
		return last >= from
	})
	segs := make([]*segment, 0, len(w.segments)-first)
	for i := first; i < len(w.segments); i++ {
		seg := w.segments[i]
		seg.metaMu.RLock()
		base := seg.baseLSN
		seg.metaMu.RUnlock()
		if base > to {
			break
		}
		seg.retain()
		segs = append(segs, seg)
	}
	w.mu.RUnlock()
	defer func() {
		for _, seg := range segs {
			seg.release(w)
		}
	}()
	key := string(q.Key)
	count := 0
	for _, seg := range segs {
		if q.Limit > 0 && count >= q.Limit {
			break
		}
		if err := ctx.Err(); err != nil {
			return count, true, err
		}
		seg.metaMu.RLock()
		complete := seg.keyIndexComplete && !seg.keyIndexOverflow &&
			(seg.keyIndex != nil || seg.recordCount == 0)
		seg.metaMu.RUnlock()
		release := func() {}
		// resume is the first LSN not yet processed. An index eviction between
		// bounded windows must resume here, never from from, or already-delivered
		// hits would be handed to fn twice. | resume 是尚未处理的首个 LSN。窗口
		// 之间索引被淘汰时必须从这里继续，而不是从 from 重新开始，否则已投递的
		// 命中会再次交给 fn。
		resume := from
		sealed := seg.currentState() == segmentSealed
		if sealed {
			// Prefer a complete on-disk sidecar; only scan when it is missing,
			// stale, or was written by an old format. | 优先加载完整侧车；只有
			// 侧车缺失、陈旧或旧格式时才扫描。
			if !complete {
				w.ensureSparse(ctx, seg)
				seg.metaMu.RLock()
				complete = seg.keyIndexLoaded && seg.keyIndexComplete && !seg.keyIndexOverflow && seg.keyIndex != nil
				seg.metaMu.RUnlock()
			}
			if complete {
				n, next, ok, err := w.readIndexedKey(ctx, seg, key, q.Key, resume, to, q.Limit-count, fn)
				count += n
				resume = next
				if err != nil {
					return count, true, err
				}
				if ok {
					continue
				}
				// The bounded index cache evicted the index between windows; fall
				// through to a rebuild or a direct scan instead of silently
				// returning no rows or duplicating rows. | 有界索引缓存在窗口之间
				// 淘汰了索引；改为重建或直接扫描，而不是静默返回空结果或重复行。
				complete = false
			}
			if !complete {
				var err error
				complete, release, err = w.ensureKeyIndex(ctx, seg)
				if err != nil {
					release()
					// The segment may have been retired between retain and the
					// on-disk index rebuild. Skip it only when its whole range
					// is already below FirstLSN. | 分段可能在固定与重建索引之间被
					// 退休；仅当其整个区间都低于 FirstLSN 时跳过。
					if errors.Is(err, ErrMissingSegment) && w.segmentBelowFirstLSN(seg) {
						continue
					}
					return count, true, err
				}
				if complete {
					n, next, ok, err := w.readIndexedKey(ctx, seg, key, q.Key, resume, to, q.Limit-count, fn)
					count += n
					resume = next
					release()
					if err != nil {
						return count, true, err
					}
					if ok {
						continue
					}
					// The rebuilt index became incomplete while reading. Scan the
					// remaining range here: falling through would release the same
					// index lease a second time and could clear another query's
					// cached index. | 重建后的索引在读取期间变得不完整。在此扫描剩余
					// 区间；若继续下落会第二次释放同一索引租约，可能清空其它查询的缓存
					// 索引。
					n, err = w.scanSegmentForKey(ctx, seg, q.Key, resume, to, q.Limit-count, fn)
					count += n
					if err != nil {
						return count, true, err
					}
					continue
				}
			}
		} else if complete {
			// The active segment keeps its Key index in memory as records are
			// committed, so use it directly. Scanning a large active segment on
			// every query is orders of magnitude slower than a few positional
			// reads. | 活动段的 Key 索引随记录提交保存在内存中，可直接使用。
			// 每次查询都扫描大活动段比少量位置读慢几个数量级。
			n, next, ok, err := w.readIndexedKey(ctx, seg, key, q.Key, resume, to, q.Limit-count, fn)
			count += n
			resume = next
			if err != nil {
				return count, true, err
			}
			if ok {
				continue
			}
		}
		release()
		n, err := w.scanSegmentForKey(ctx, seg, q.Key, resume, to, q.Limit-count, fn)
		count += n
		if err != nil {
			return count, true, err
		}
	}
	return count, true, nil
}

// keyHitWindow bounds one indexed-window copy. A query never copies an entire
// Key LSN list at once. | keyHitWindow 限制单次索引窗口复制大小；查询永远不会
// 一次性复制整个 Key LSN 列表。
const keyHitWindow = 4096

// keyHit is one indexed key occurrence and its exact record offset when the
// dense offset table is available. | keyHit 是一次 Key 命中；稠密偏移表可用时
// 同时携带精确记录偏移。
type keyHit struct {
	lsn    uint64
	offset int64
}

// keyHitsWindow copies at most keyHitWindow hits at or after from. It returns
// ok=false when the index is no longer complete and loaded. | keyHitsWindow 复制
// from 起至多 keyHitWindow 个命中；索引不再完整加载时返回 ok=false。
func (w *WAL) keyHitsWindow(seg *segment, key string, from, to uint64, buf []keyHit) ([]keyHit, bool) {
	seg.metaMu.RLock()
	defer seg.metaMu.RUnlock()
	if !seg.keyIndexComplete || seg.keyIndexOverflow {
		return nil, false
	}
	if seg.keyIndex == nil {
		// A complete index over zero records is legitimately empty; a missing
		// index over live records means it was evicted or never loaded. |
		// 零记录上的完整索引本就应该为空；仍有记录却没有索引说明它被淘汰或尚未加载。
		if seg.recordCount == 0 {
			return nil, true
		}
		return nil, false
	}
	lsns := seg.keyIndex[key]
	lo := sort.Search(len(lsns), func(i int) bool { return lsns[i] >= from })
	hi := sort.Search(len(lsns), func(i int) bool { return lsns[i] > to })
	if lo >= hi {
		return nil, true
	}
	end := lo + keyHitWindow
	if end > hi {
		end = hi
	}
	// Reuse the caller's window buffer. A key with many hits used to allocate a
	// fresh 4096-entry slice for every window. | 复用调用方的窗口缓冲。命中很多的
	// Key 此前每处理一个窗口就分配一次 4096 项切片。
	want := end - lo
	if cap(buf) < want {
		buf = make([]keyHit, want)
	} else {
		buf = buf[:want]
	}
	hits := buf
	base := seg.baseLSN
	// Any installed offset table can serve hits up to its length. The active
	// segment keeps a complete table but never sets denseLoaded, and a checkpoint
	// may install only a prefix; the per-hit bounds check below handles both. |
	// 任何已安装的偏移表都能服务其长度以内的命中。活动段持有完整表但从不设置
	// denseLoaded，检查点也可能只安装前缀；下面的逐命中边界检查同时覆盖两种情况。
	dense := len(seg.offsets) > 0
	for i, lsn := range lsns[lo:end] {
		hits[i].lsn = lsn
		hits[i].offset = -1
		if dense {
			if idx := lsn - base; idx < uint64(len(seg.offsets)) {
				hits[i].offset = int64(seg.offsets[idx])
			}
		}
	}
	return hits, true
}

// readIndexedKey reads the indexed hits for one key using one fd/buffer setup.
// Each hit uses its exact dense offset when available, turning the common case
// into a single positional read; otherwise it falls back to the sparse seek. It
// returns the first LSN not yet processed so a caller that must rebuild after an
// index eviction can resume without re-delivering records. |
// readIndexedKey 使用一次 fd/缓冲设置读取一个 Key 的索引命中。命中在稠密偏移可用
// 时直接按精确偏移读取（通常只需一次位置读），否则回退到稀疏定位。它返回尚未处理
// 的首个 LSN，使索引被淘汰后必须重建的调用方可以续读而不重复投递记录。
func (w *WAL) readIndexedKey(ctx context.Context, seg *segment, keyStr string, key []byte, from, to uint64, limit int, fn func(Record) error) (count int, resume uint64, ok bool, err error) {
	// The only caller (queryKeyIndex) already holds a read lease, so this path
	// must not take a second one: the nested lease cost two mutex operations and
	// a write-buffer flush check per query. | 唯一调用方 queryKeyIndex 已持有读
	// 租约，此处不得再取一次：嵌套租约会让每次查询多两次互斥操作与一次写缓冲
	// 刷新检查。
	if first := w.FirstLSN(); from < first {
		from = first
	}
	fd, err := w.fdcache.acquire(seg.seq)
	if err != nil {
		return 0, from, false, err
	}
	defer fd.release()
	if err := validateSegmentIdentity(seg, fd.f); err != nil {
		return 0, from, false, err
	}
	buf := w.getReadBuf()
	defer w.putReadBuf(buf)
	scratch := w.getReadScratch()
	defer w.putReadScratch(scratch)
	header := w.getReadHeader()
	defer w.putReadHeader(header)
	count = 0
	cursor := from
	// Most keys have a handful of hits. A 4096-entry window buffer allocated up
	// front (64 KiB) forced a large stack frame and zeroing work on every query;
	// start on the stack and let keyHitsWindow allocate only when a key really
	// has more than a few hits. | 多数 Key 只有少量命中；预先分配 4096 项窗口
	// （64 KiB）会让每次查询都承担大栈帧与清零成本；改为小栈数组，只有命中确实
	// 超过几项时 keyHitsWindow 才分配。
	var hitScratch [8]keyHit
	hitsBuf := hitScratch[:0]
	window := w.randomReadWindow(seg)
	for {
		if err := ctx.Err(); err != nil {
			return count, cursor, true, err
		}
		// A concurrent Truncate may advance FirstLSN past the snapshot floor.
		// Never hand back a record the WAL has already retired. | 并发 Truncate
		// 可能把 FirstLSN 推过快照下限；绝不能返回已退休的记录。
		if first := w.FirstLSN(); cursor < first {
			cursor = first
		}
		hits, ok := w.keyHitsWindow(seg, keyStr, cursor, to, hitsBuf)
		if !ok {
			return count, cursor, false, nil
		}
		if len(hits) == 0 {
			return count, cursor, true, nil
		}
		for _, hit := range hits {
			if err := ctx.Err(); err != nil {
				return count, hit.lsn, true, err
			}
			rec, nbuf, nscratch, err := w.readKeyHit(seg, fd.f, hit, window, buf, scratch, header)
			buf, scratch = nbuf, nscratch
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					// The index named an LSN the file does not hold at that offset.
					// Fall back to the sparse seek once; if that also misses, the
					// index and file disagree and the error is real. | 索引命中的
					// 偏移处没有对应 LSN；回退一次稀疏定位；仍然缺失说明索引与
					// 文件不一致，错误是真实的。
					rec, nbuf, nscratch, err = w.readRecordView(seg, fd.f, hit.lsn, buf, scratch, header)
					buf, scratch = nbuf, nscratch
				}
				if err != nil {
					return count, hit.lsn, true, err
				}
			}
			if !bytes.Equal(rec.Key, key) {
				continue
			}
			count++
			if fn != nil {
				if err := fn(rec); err != nil {
					return count, hit.lsn + 1, true, err
				}
			}
			if limit > 0 && count >= limit {
				return count, hit.lsn + 1, true, nil
			}
		}
		cursor = hits[len(hits)-1].lsn + 1
	}
}

// readKeyHit reads one indexed hit at its exact offset when known. The caller
// supplies the segment's positional-read window so a multi-hit query does not
// recompute it (and take the segment lock) per hit. | readKeyHit 在已知精确偏移时
// 读取一次索引命中。调用方传入分段的位置读窗口，使多命中查询不会为每次命中重复
// 计算（并获取分段锁）。
func (w *WAL) readKeyHit(seg *segment, f *os.File, hit keyHit, window int, buf, scratch []byte, header *[recordHeaderSizeEncrypted]byte) (Record, []byte, []byte, error) {
	if hit.offset < int64(segmentHeaderSize) {
		return w.readRecordView(seg, f, hit.lsn, buf, scratch, header)
	}
	hdr, payload, nbuf, nscratch, err := w.decodeRecordWindow(seg, f, hit.offset, buf, scratch, header, window)
	if err != nil {
		return Record{}, nbuf, nscratch, err
	}
	if hdr.flags&recordFlagCommitMark != 0 || hdr.codec == codecTxnControl || hdr.lsn != hit.lsn {
		return Record{}, nbuf, nscratch, ErrNotFound
	}
	rec, nscratch, err := w.resolveRecordView(seg, f, hit.offset+int64(hdr.size), hdr, payload, nscratch, header)
	if err != nil {
		return Record{}, nbuf, nscratch, err
	}
	return rec, nbuf, nscratch, nil
}

// newRangeReader opens a pinned Reader for a previously computed range. When a
// concurrent Truncate advances FirstLSN past the range start, it restarts at
// the new FirstLSN instead of failing the whole query with ErrNotFound. |
// newRangeReader 为先前计算的范围打开固定 Reader；并发 Truncate 把 FirstLSN
// 推过范围起点时，从新的 FirstLSN 重试，而不是让整个查询以 ErrNotFound 失败。
func (w *WAL) newRangeReader(from uint64, bound Snapshot) (*Reader, error) {
	for {
		r, err := w.NewReader(From(from), SnapshotOf(bound), pinRange())
		if err == nil || !errors.Is(err, ErrNotFound) {
			return r, err
		}
		first := w.FirstLSN()
		if from >= first {
			return nil, err
		}
		from = first
	}
}

// segmentBelowFirstLSN reports whether every record in seg has been truncated
// away. Such a segment may have been deleted concurrently by the cleaner. |
// segmentBelowFirstLSN 判断分段内所有记录是否都已被截断；该分段可能已被 cleaner
// 并发删除。
func (w *WAL) segmentBelowFirstLSN(seg *segment) bool {
	seg.metaMu.RLock()
	last := seg.lastLSN
	seg.metaMu.RUnlock()
	return last < w.FirstLSN()
}

// scanSegmentForKey scans one segment for an exact key. It is used for active
// segments with an overflowed index and for legacy sealed segments whose index
// cannot be rebuilt completely. | scanSegmentForKey 扫描单个分段查找精确 Key；
// 用于索引溢出的活动段以及无法完整重建索引的旧封段。
func (w *WAL) scanSegmentForKey(ctx context.Context, seg *segment, key []byte, from, to uint64, limit int, fn func(Record) error) (int, error) {
	seg.metaMu.RLock()
	base, last := seg.baseLSN, seg.lastLSN
	seg.metaMu.RUnlock()
	if last < from || base > to {
		return 0, nil
	}
	start := base
	if from > start {
		start = from
	}
	end := last
	if to < end {
		end = to
	}
	if start > end {
		return 0, nil
	}
	w.counters.keyIndexScans.Add(1)
	r, err := w.newRangeReader(start, Snapshot{LastLSN: end})
	if err != nil {
		return 0, err
	}
	defer r.Close()
	count := 0
	for {
		rec, err := r.NextContext(ctx)
		if err == io.EOF {
			return count, nil
		}
		if err != nil {
			return count, err
		}
		if rec.LSN > end {
			return count, nil
		}
		if !bytes.Equal(rec.Key, key) {
			continue
		}
		count++
		if fn != nil {
			if err := fn(rec); err != nil {
				return count, err
			}
		}
		if limit > 0 && count >= limit {
			return count, nil
		}
	}
}

// ensureKeyIndex rebuilds a sealed segment's sparse and Key indexes when they
// are missing or were written by an older sidecar format. It upgrades the
// sidecar on disk, installs the rebuilt index in memory, registers it with the
// bounded index cache, and returns a lease that must be released after the
// caller finishes using the installed index. | ensureKeyIndex 在稀疏/Key 索引
// 缺失或来自旧侧车格式时重建封段索引；同时升级磁盘侧车、把重建结果装入内存并
// 登记到有界索引缓存，返回的租约须在调用方用完装入的索引后释放。
func (w *WAL) ensureKeyIndex(ctx context.Context, seg *segment) (bool, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	seg.metaMu.RLock()
	complete := seg.keyIndexLoaded && seg.keyIndexComplete && !seg.keyIndexOverflow &&
		(seg.keyIndex != nil || seg.recordCount == 0)
	overflow := seg.keyIndexOverflow && seg.keyIndexLoaded
	size := seg.size
	seg.metaMu.RUnlock()
	if complete {
		return true, func() {}, nil
	}
	if overflow {
		// A segment that overflowed its key budget is deterministic: rebuilding
		// cannot produce a complete index. Treat overflow as terminal and let the
		// caller scan this segment instead of rewriting the sidecar on each query. |
		// 超出 Key 预算的分段是确定性的：重建不可能得到完整索引。把溢出视为终态，
		// 让调用方扫描该分段，而不是每次查询都重写侧车。
		return false, func() {}, nil
	}
	if size <= int64(segmentHeaderSize) {
		seg.metaMu.Lock()
		seg.sparse, seg.sparseLoaded, seg.sparseComplete = nil, true, true
		seg.keyIndex, seg.keyIndexLoaded, seg.keyIndexComplete, seg.keyIndexOverflow = nil, true, true, false
		seg.offsets, seg.denseLoaded = nil, true
		seg.missSidecar = false
		seg.indexGen++
		seg.metaMu.Unlock()
		return true, func() {}, nil
	}
	seg.indexMu.Lock()
	defer seg.indexMu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, func() {}, err
	}
	seg.metaMu.RLock()
	complete = seg.keyIndexLoaded && seg.keyIndexComplete && !seg.keyIndexOverflow &&
		(seg.keyIndex != nil || seg.recordCount == 0)
	overflow = seg.keyIndexOverflow && seg.keyIndexLoaded
	size = seg.size
	seg.metaMu.RUnlock()
	if complete {
		return true, func() {}, nil
	}
	if overflow {
		return false, func() {}, nil
	}
	f, err := openMetadataRead(seg.path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, func() {}, errs.Detail(ErrMissingSegment, "segment %[1]d is missing | 分段 %[1]d 缺失", seg.seq)
		}
		return false, func() {}, wrapStorage("open segment for index rebuild", err)
	}
	defer f.Close()
	if err := validateSegmentIdentity(seg, f); err != nil {
		return false, func() {}, err
	}
	info, err := f.Stat()
	if err != nil {
		return false, func() {}, wrapStorage("stat segment for index rebuild", err)
	}
	if info.Size() < size || (!w.opts.readOnly && info.Size() != size) {
		return false, func() {}, errs.Detail(ErrCorrupt, "segment %[1]d size %[2]d does not match summary %[3]d | 分段 %[1]d 大小 %[2]d 与摘要 %[3]d 不一致",
			seg.seq, info.Size(), size)
	}
	out, err := w.scanSegment(ctx, seg, f, int64(segmentHeaderSize), size,
		scanBase{lastLSN: seg.baseLSN - 1, atHeader: true, confirmedLast: segmentConfirmedLast(seg), confirmedEnd: size}, false)
	if err != nil {
		return false, func() {}, err
	}
	seg.metaMu.RLock()
	wantLast, wantCount, wantSize := seg.lastLSN, seg.recordCount, seg.size
	seg.metaMu.RUnlock()
	if out.lastLSN != wantLast || out.recordCount != wantCount || out.size != wantSize {
		return false, func() {}, errs.Detail(ErrCorrupt, "segment %[1]d index rebuild disagrees with its summary | 分段 %[1]d 索引重建结果与摘要不一致", seg.seq)
	}
	// The whole segment was acknowledged, so a valid marker inside it is
	// confirmed evidence. | 整个分段均已确认，因此其中的有效标记属于已确认证据。
	seg.metaMu.Lock()
	seg.indexGen++
	gen := seg.indexGen
	seg.sparse = out.sparse
	seg.sparseLoaded = true
	seg.sparseComplete = out.sparseComplete
	seg.keyIndex = out.keyIndex
	seg.keyIndexLoaded = true
	seg.keyIndexComplete = out.keyIndexComplete
	seg.keyIndexOverflow = out.keyIndexOverflow
	if out.offsetsComplete && len(out.offsets) == int(out.recordCount) {
		seg.offsets = out.offsets
		seg.denseLoaded = true
	}
	seg.missSidecar = false
	seg.metaMu.Unlock()
	// Drop a stale LRU entry; the generation check prevents it from clearing
	// the index installed above. | 丢弃陈旧 LRU 条目；代次校验会阻止它清除
	// 上面装入的新索引。
	w.idxcache.evict(seg.seq)
	// Register the rebuilt index with the LRU so the configured byte budget can
	// eventually evict it; the lease keeps it valid until the caller is done. |
	// 把重建索引登记进 LRU，使配置的字节预算最终可以淘汰它；租约保证调用方
	// 用完前索引仍然有效。
	var idxOffsets []uint64
	if out.offsetsComplete && len(out.offsets) == int(out.recordCount) {
		idxOffsets = out.offsets
	}
	release := w.idxcache.adopt(&indexEntry{
		sparse: out.sparse, keyIndex: out.keyIndex, offsets: idxOffsets,
		hasKeyIndex: out.keyIndex != nil, keyIndexComplete: out.keyIndexComplete,
	}, seg, gen)
	w.counters.keyIndexRebuild.Add(1)
	if !w.opts.readOnly {
		// A canceled query must not start a sidecar fsync; the in-memory index is
		// already installed and the next query can persist it. | 已取消的查询不得
		// 启动侧车 fsync；内存索引已装好，下次查询可再持久化。
		if err := ctx.Err(); err != nil {
			return out.keyIndexComplete && !out.keyIndexOverflow, release, err
		}
		// Serialize with Close: after Close's barrier below, closedFlag is set
		// and no sidecar write may race the next process that takes the
		// directory lock. | 与 Close 串行：Close 经过屏障后 closedFlag 已置位，
		// 侧车写入不会与下一个取得目录锁的进程竞争。
		w.idxWriteMu.Lock()
		if !w.closedFlag.Load() {
			data, idxCRC, buildErr := w.buildFullSidecar(seg)
			if buildErr == nil {
				if v, verr := sidecarVersionAt(seg.idxPath); verr == nil && v > FormatVersion {
					// Leave a newer sidecar untouched; the in-memory index is
					// already installed and a future build owns that file. |
					// 保留更新版本的侧车；内存索引已装好，该文件归未来版本所有。
				} else if err := writeFileAtomic(seg.idxPath, data, w.opts.fileMode); err == nil {
					seg.metaMu.Lock()
					seg.idxCRC = idxCRC
					seg.missSidecar = false
					synced := seg.syncedSeal
					seg.metaMu.Unlock()
					// The MANIFEST still advertises the previous sidecar checksum.
					// Appending the rebuilt checksum keeps a later restart and every
					// backup verification from comparing new bytes with old metadata. |
					// MANIFEST 仍公布旧侧车校验和。追加重建后的校验和，避免后续重启与
					// 备份校验用新字节对照旧元数据。
					if w.manifest.enabled {
						lastLSN, recordCount, size, minTime, maxTime, crc, _, commitSeq := seg.summarySnapshot()
						var flags byte
						if synced {
							flags = manifestFlagDataSynced
						}
						if err := w.manifest.append(manifestRecord{
							kind: manifestKindCheckpoint, flags: flags, seq: seg.seq, baseLSN: seg.baseLSN,
							lastLSN: lastLSN, segmentBytes: uint64(size), recordCount: recordCount,
							minTime: minTime, maxTime: maxTime, segmentCRC: crc, idxCRC: idxCRC,
							walID: w.walID, createdNano: seg.createdNano, commitSeq: commitSeq,
						}); err != nil {
							w.idxWriteMu.Unlock()
							w.setPoison(err)
							return false, release, err
						}
					}
					// A previous backup copied the old sidecar. Its marker is no longer
					// valid for these bytes, so force a fresh upload. | 之前的备份复制了
					// 旧侧车，其标记对这些字节已不再有效，因此强制重新上传。
					_ = removeIfExists(seg.bakPath)
					_ = syncDir(w.dir)
				}
			}
		}
		w.idxWriteMu.Unlock()
	}
	return out.keyIndexComplete && !out.keyIndexOverflow, release, nil
}

// segmentConfirmedLast returns the exclusive durable high-water of a segment
// that has already been acknowledged in full. | segmentConfirmedLast 返回已完整
// 确认分段的排他持久高水位。
func segmentConfirmedLast(seg *segment) uint64 {
	seg.metaMu.RLock()
	last := seg.lastLSN
	seg.metaMu.RUnlock()
	if last == ^uint64(0) {
		return last
	}
	return last + 1
}

// Verify validates every record, commit marker, and transaction control record
// in the current committed prefix. | Verify 校验当前已提交前缀中的每条记录、提交
// 标记与事务控制记录。
func (w *WAL) Verify(ctx context.Context) error {
	if w.isClosed() {
		return ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// Verify reads segment sizes and record bytes, so it needs the same read
	// lease as every other read entry: the lease flushes any userspace write
	// buffer before sizes are observed and prevents Close from zeroing the key
	// ring while decoding is in flight. | Verify 与其它读入口一样需要读租约：
	// 租约在观察分段大小前刷新用户态写缓冲，并防止 Close 在解码期间清零密钥环。
	if err := w.beginRead(); err != nil {
		return err
	}
	defer w.endRead()
	snap := w.Snapshot()
	if snap.LastLSN < w.FirstLSN() {
		return nil
	}
	w.mu.RLock()
	pinned := make([]*segment, 0, len(w.segments))
	for _, seg := range w.segments {
		seg.metaMu.RLock()
		last := seg.lastLSN
		seg.metaMu.RUnlock()
		if last < w.firstLSN {
			continue
		}
		seg.retain()
		pinned = append(pinned, seg)
	}
	w.mu.RUnlock()
	defer func() {
		for _, seg := range pinned {
			seg.release(w)
		}
	}()
	for _, seg := range pinned {
		seg.metaMu.RLock()
		base := seg.baseLSN
		size := seg.size
		wantLast := seg.lastLSN
		wantCount := seg.recordCount
		wantCRC := seg.crc
		seg.metaMu.RUnlock()
		if size <= int64(segmentHeaderSize) {
			continue
		}
		f, err := openMetadataRead(seg.path)
		if err != nil {
			if os.IsNotExist(err) {
				return errs.Detail(ErrMissingSegment, "segment %[1]d is missing | 分段 %[1]d 缺失", seg.seq)
			}
			return wrapStorage("open for verify", err)
		}
		if err := validateSegmentIdentity(seg, f); err != nil {
			_ = f.Close()
			return err
		}
		out, err := w.scanSegment(ctx, seg, f, int64(segmentHeaderSize), size,
			scanBase{lastLSN: base - 1, atHeader: true, confirmedLast: wantLast + 1, confirmedEnd: size}, false)
		_ = f.Close()
		if err != nil {
			return err
		}
		if out.truncated {
			return errs.Detail(ErrCorrupt, "segment %d has an unconfirmed tail | 分段 %d 存在未确认尾部", seg.seq, seg.seq)
		}
		// The summary drives LastLSN, key-index completeness, and continuity
		// checks. Verify must prove it describes the file, not just that the file
		// is internally consistent. | 摘要决定 LastLSN、Key 索引完整性与连续性
		// 校验；Verify 必须证明摘要描述的就是该文件，而不只是文件自洽。
		if out.lastLSN != wantLast || out.recordCount != wantCount || out.crc != wantCRC {
			return errs.Detail(ErrCorrupt, "segment %[1]d content disagrees with its summary | 分段 %[1]d 内容与摘要不一致", seg.seq)
		}
		if w.encrypted && out.sawPlain {
			return errs.Detail(ErrCipherMismatch, "plaintext record in encrypted WAL | 加密 WAL 中出现明文记录")
		}
		if !w.encrypted && out.sawEncrypted {
			return errs.Detail(ErrCipherMismatch, "encrypted record in plaintext WAL | 明文 WAL 中出现加密记录")
		}
	}
	// Decode every user record through the normal read path so AEAD, compression,
	// and dedup references are verified as well. | 通过正常读取路径解码每条用户
	// 记录，同时校验 AEAD、压缩与去重引用。
	r, err := w.newRangeReader(w.FirstLSN(), snap)
	if err != nil {
		return err
	}
	defer r.Close()
	for {
		if _, err := r.NextContext(ctx); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}
