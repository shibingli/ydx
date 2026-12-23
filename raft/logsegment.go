package raft

import (
	"errors"

	"github.com/shibingli/ydx/errs"
)

// Segmented in-memory log storage. The log is a sequence of immutable segments
// plus one mutable active segment at the tail. A segment stores a contiguous
// index range starting at base, so locating an entry is base arithmetic and no
// per-entry index is kept. Sealing a segment and opening a new one bounds every
// append copy and lets compaction, truncation and snapshot restore release
// whole segments instead of re-copying one flat slice. | 分段内存日志存储。日志由
// 若干不可变段与末尾一个可变活动段组成。每段保存以其 base 开始的连续索引区间，
// 定位日志项只需基点算术，无需逐条索引。封存旧段并开启新段使每次追加复制有界，
// 并让压缩、截断与快照恢复可以整段释放内存，而不是反复复制一个扁平切片。

const (
	// maxSegmentEntries bounds the entries held by one segment. A smaller segment
	// releases memory sooner after compaction and keeps append copies short; a
	// larger one amortizes segment metadata. | maxSegmentEntries 限制单段日志项
	// 数量。较小的段在压缩后更快释放内存且追加复制更短；较大的段摊薄段元数据。
	maxSegmentEntries = 4096
	// maxSegmentBytes bounds a segment's payload footprint so a run of large
	// entries does not pin one oversized segment. A single entry larger than the
	// threshold still gets its own segment. | maxSegmentBytes 限制单段负载占用，
	// 避免连续大日志项固定在超大段中。单条超过阈值的日志项仍独占一段。
	maxSegmentBytes = 4 << 20
	// logSegmentOverhead is the estimated heap cost of one segment header beyond
	// its entry array. It is charged against MaxLogBytes so a log made of many
	// tiny segments cannot hide metadata outside the budget. | logSegmentOverhead
	// 是单段除日志项数组外的估算堆开销。它计入 MaxLogBytes，使大量小段无法把
	// 元数据藏在预算之外。
	logSegmentOverhead = 64
)

// errLogBudget marks a log append rejected by the in-memory budget. It is
// wrapped with ErrBusy (retry after compaction) or ErrTooLarge (the entry can
// never fit) so callers can classify without mistaking a capacity rejection for
// a protocol or storage failure. | errLogBudget 标记被内存预算拒绝的日志追加。它
// 会与 ErrBusy（压缩后重试）或 ErrTooLarge（日志项永远放不下）一起包装，使调用方
// 能把容量拒绝与协议或存储故障区分开。
var errLogBudget = errs.New("raft: log memory budget exhausted | raft：日志内存预算耗尽")

// isLogBudgetError reports whether err is a capacity rejection rather than a
// protocol or storage failure. | isLogBudgetError 报告 err 是否属于容量拒绝而非
// 协议或存储故障。
func isLogBudgetError(err error) bool {
	return errors.Is(err, errLogBudget)
}

// newLog builds a log from a snapshot and the contiguous entries after it. The
// input slice is copied into fixed-size segments so recovery does not retain one
// large flat allocation. | newLog 用快照及其后的连续日志项构建日志。输入切片会被
// 复制进固定大小的段，使恢复过程不保留单个大扁平分配。
func newLog(snapshot *Snapshot, entries []Entry) (*raftLog, error) {
	l := &raftLog{firstIndex: 1}
	if snapshot != nil {
		if snapshot.Index >= maxSafeCounter || snapshot.Term >= maxSafeCounter {
			return nil, errs.Detail(ErrCorrupt, "snapshot index=%d term=%d exceeds bound %d",
				snapshot.Index, snapshot.Term, maxCounter)
		}
		l.snapshotIndex = snapshot.Index
		l.snapshotTerm = snapshot.Term
		l.firstIndex = snapshot.Index + 1
		l.lastIndex = snapshot.Index
	}
	if len(entries) > 0 {
		want := l.firstIndex
		prevTerm := l.snapshotTerm
		for i := range entries {
			if entries[i].Index != want {
				return nil, errs.Detail(ErrCorrupt, "log gap at index %d, want %d", entries[i].Index, want)
			}
			if entries[i].Term == 0 || entries[i].Term >= maxSafeCounter {
				return nil, errs.Detail(ErrCorrupt, "invalid term at index %d", entries[i].Index)
			}
			// Raft log terms never decrease: each leader appends entries in its
			// own term, which is at least the previous entry's term. A decreasing
			// sequence could only come from corruption or external tampering. |
			// Raft 日志任期绝不下降：每个领导者以自己的任期追加日志项，而该任期不低于
			// 前一项。任期下降只可能来自损坏或外部篡改。
			if entries[i].Term < prevTerm {
				return nil, errs.Detail(ErrCorrupt,
					"log term decreases at index %d: %d after %d", entries[i].Index, entries[i].Term, prevTerm)
			}
			prevTerm = entries[i].Term
			if entries[i].Index >= maxSafeCounter {
				return nil, errs.Detail(ErrCorrupt, "index %d exceeds bound %d", entries[i].Index, maxCounter)
			}
			want++
		}
		rest := entries
		for len(rest) > 0 {
			n := len(rest)
			if n > maxSegmentEntries {
				n = maxSegmentEntries
			}
			chunk := make([]Entry, n)
			copy(chunk, rest[:n])
			seg := &logSegment{base: chunk[0].Index, entries: chunk, bytes: entriesBytes(chunk)}
			l.segments = append(l.segments, seg)
			l.bytes += seg.bytes
			rest = rest[n:]
		}
		l.lastIndex = entries[len(entries)-1].Index
	}
	return l, nil
}

// setLimits installs the byte and entry budgets plus the compaction hook. A
// non-positive byte limit or zero entry limit disables that dimension. |
// setLimits 设置字节与条数预算以及压缩钩子。非正字节上限或零条数上限表示关闭该
// 维度。
func (l *raftLog) setLimits(maxBytes int64, maxEntries uint64, onFull func()) {
	l.mu.Lock()
	l.maxBytes = maxBytes
	l.maxEntries = maxEntries
	l.onFull = onFull
	l.mu.Unlock()
}

// notifyFull invokes the compaction hook outside the log lock. | notifyFull 在日志
// 锁之外调用压缩钩子。
func (l *raftLog) notifyFull() {
	l.mu.RLock()
	hook := l.onFull
	l.mu.RUnlock()
	if hook != nil {
		hook()
	}
}

// logSegment is one contiguous, index-addressed run of entries. bytes caches
// the sum of Entry.size for the run. | logSegment 是一段连续、按索引寻址的日志项。
// bytes 缓存该段 Entry.size 之和。
type logSegment struct {
	entries []Entry
	bytes   int64
	base    uint64
}

// end returns the first index after the segment. | end 返回该段之后的第一个索引。
func (s *logSegment) end() uint64 {
	return s.base + uint64(len(s.entries))
}

// full reports whether no more entries should be appended to the segment. |
// full 报告该段是否不应再追加日志项。
func (s *logSegment) full() bool {
	return len(s.entries) >= maxSegmentEntries || s.bytes >= maxSegmentBytes
}

// entriesBytes sums the estimated heap footprint of entries. | entriesBytes 汇总
// 日志项的估算堆占用。
func entriesBytes(entries []Entry) int64 {
	total := int64(0)
	for i := range entries {
		total += int64(entries[i].size())
	}
	return total
}

// segmentForLocked returns the segment holding index. The caller holds l.mu. |
// segmentForLocked 返回包含 index 的段。调用方必须持有 l.mu。
func (l *raftLog) segmentForLocked(index uint64) int {
	n := len(l.segments)
	if n == 0 {
		return 0
	}
	// Most lookups hit the tail (last term, replication cursor), so probe
	// backwards for small logs and binary-search only when many segments exist.
	// | 多数查询命中尾部（最后任期、复制游标），因此小日志从尾部线性探测，只有段数
	// 较多时才二分查找。
	if n <= 8 {
		for i := n - 1; i >= 0; i-- {
			seg := l.segments[i]
			if index >= seg.end() {
				// The target is in a later segment, which the backward scan has
				// already passed: there is no match. | 目标在更靠后的段，而反向扫描
				// 已越过它：没有匹配。
				return n
			}
			if index >= seg.base {
				return i
			}
		}
		return n
	}
	lo, hi := 0, n
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if l.segments[mid].end() > index {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo
}

// countLocked returns the number of retained entries. | countLocked 返回保留的日志项
// 数量。
func (l *raftLog) countLocked() uint64 {
	if l.lastIndex < l.firstIndex {
		return 0
	}
	return l.lastIndex - l.firstIndex + 1
}

// suffixStatsLocked reports the estimated bytes and entry count removed by
// truncating at index. A zero truncation point or one past the tail removes
// nothing. | suffixStatsLocked 返回在 index 处截断将释放的估算字节与日志项数量。
// 截断点为零或越过末尾时不释放任何内容。
func (l *raftLog) suffixStatsLocked(truncateAt uint64) (int64, uint64) {
	if truncateAt == 0 || truncateAt > l.lastIndex {
		return 0, 0
	}
	bytes := int64(0)
	count := uint64(0)
	for i := range l.segments {
		seg := l.segments[i]
		if seg.end() <= truncateAt {
			continue
		}
		off := 0
		if truncateAt > seg.base {
			off = int(truncateAt - seg.base)
		}
		for j := off; j < len(seg.entries); j++ {
			bytes += int64(seg.entries[j].size())
			count++
		}
	}
	return bytes, count
}

// projectedSegmentsLocked estimates how many segments remain after truncating
// at truncateAt and appending added entries. Only the last retained segment can
// absorb the first additions, so a replacement that frees a suffix does not pay
// for a whole extra segment. The caller holds l.mu. | projectedSegmentsLocked
// 估算在 truncateAt 处截断并追加 added 条日志项后剩余的段数。只有最后一个保留段能
// 吸收最初的追加，因此释放后缀的替换不会多付一整段的开销。调用方持有 l.mu。
func (l *raftLog) projectedSegmentsLocked(truncateAt uint64, added int) int {
	kept := 0
	activeEntries := 0
	if truncateAt == 0 {
		// The append-only hot path only needs the tail segment; scanning every
		// segment per AppendEntries would make the budget check O(segments). |
		// 只追加热路径只需尾段；若每次 AppendEntries 都扫描全部段，预算检查会变成
		// O(段数)。
		kept = len(l.segments)
		if kept > 0 {
			activeEntries = len(l.segments[kept-1].entries)
		}
	} else {
		for i := len(l.segments) - 1; i >= 0; i-- {
			seg := l.segments[i]
			if seg.end() <= truncateAt {
				break
			}
			kept++
			if kept == 1 {
				off := 0
				if truncateAt > seg.base {
					off = int(truncateAt - seg.base)
				}
				activeEntries = len(seg.entries) - off
			}
		}
	}
	if kept > 0 {
		room := maxSegmentEntries - activeEntries
		if room >= added {
			return kept
		}
		added -= room
	}
	return kept + (added+maxSegmentEntries-1)/maxSegmentEntries
}

// budgetLocked checks whether appending entries after truncating at truncateAt
// stays within MaxLogBytes and MaxLogEntries. It never mutates the log. The
// estimate charges Entry.size plus the projected segment headers, so a
// many-segment log is not undercounted. | budgetLocked 检查在 truncateAt 处截断后
// 追加 entries 是否仍处于 MaxLogBytes 与 MaxLogEntries 之内。它绝不修改日志。估算
// 计入 Entry.size 与预计段头，避免多段日志被低估。
func (l *raftLog) budgetLocked(truncateAt uint64, entries []Entry) error {
	if l.maxBytes <= 0 && l.maxEntries == 0 {
		return nil
	}
	freedBytes, freedCount := l.suffixStatsLocked(truncateAt)
	addedBytes := entriesBytes(entries)
	addedCount := uint64(len(entries))
	if l.maxBytes > 0 {
		// Charge header overhead for the segments that survive the mutation plus
		// the segments this append can add. Truncation may release whole segments,
		// but that credit is ignored so the estimate stays conservative. | 计入变更后
		// 幸存的段与本次追加可能新增段的头开销。截断可能释放整段，但这里忽略该抵扣，
		// 使估算保持保守。
		overhead := int64(l.projectedSegmentsLocked(truncateAt, len(entries))) * logSegmentOverhead
		projected := l.bytes - freedBytes + addedBytes + overhead
		if projected > l.maxBytes {
			if len(entries) > 0 {
				// A single entry that cannot fit an otherwise empty log can never be
				// accepted, so surface ErrTooLarge instead of a retryable ErrBusy. |
				// 单条日志项即使放入空日志也超出预算时永远无法被接受，因此返回
				// ErrTooLarge 而非可重试的 ErrBusy。
				largest := int64(0)
				for i := range entries {
					if sz := int64(entries[i].size()); sz > largest {
						largest = sz
					}
				}
				if largest+2*logSegmentOverhead > l.maxBytes {
					return errs.Wrap(errs.Detail(errLogBudget,
						"entry %d bytes exceeds MaxLogBytes %d | 日志项 %d 字节超过 MaxLogBytes %d",
						largest, l.maxBytes, largest, l.maxBytes), ErrTooLarge)
				}
			}
			return errs.Wrap(errs.Detail(errLogBudget,
				"projected %d bytes exceeds MaxLogBytes %d | 预计 %d 字节超过 MaxLogBytes %d",
				projected, l.maxBytes, projected, l.maxBytes), ErrBusy)
		}
	}
	if l.maxEntries > 0 {
		projected := l.countLocked() - freedCount + addedCount
		if projected > l.maxEntries {
			return errs.Wrap(errs.Detail(errLogBudget,
				"projected %d entries exceeds MaxLogEntries %d | 预计 %d 条日志超过 MaxLogEntries %d",
				projected, l.maxEntries, projected, l.maxEntries), ErrBusy)
		}
	}
	return nil
}

// trimCatchUpLocked drops the memory-only catch-up prefix at or below
// snapshotIndex. Compact retains those entries so slightly lagging followers can
// catch up, but they are already covered by the snapshot and may be released
// under memory pressure; replication then falls back to a snapshot transfer. It
// reports whether anything was released. The caller holds l.mu. |
// trimCatchUpLocked 丢弃 snapshotIndex 及之前仅存于内存的追赶前缀。compact 保留这些
// 日志项以便略微落后的跟随者追上，但它们已被快照覆盖，可在内存压力下释放；复制随后
// 回退为快照传输。它报告是否释放了内容。调用方持有 l.mu。
func (l *raftLog) trimCatchUpLocked() bool {
	if len(l.segments) == 0 || l.segments[0].base > l.snapshotIndex {
		return false
	}
	keepFrom := l.snapshotIndex + 1
	first := len(l.segments)
	for i, seg := range l.segments {
		if seg.end() > l.snapshotIndex {
			first = i
			break
		}
	}
	var kept []*logSegment
	if first < len(l.segments) {
		seg := l.segments[first]
		if keepFrom <= seg.base {
			kept = append(kept, l.segments[first:]...)
		} else {
			// Copy only the boundary segment's authoritative suffix. | 只复制边界段的
			// 权威后缀。
			off := int(keepFrom - seg.base)
			suffix := make([]Entry, len(seg.entries)-off)
			copy(suffix, seg.entries[off:])
			kept = append(kept, &logSegment{base: keepFrom, entries: suffix, bytes: entriesBytes(suffix)})
			kept = append(kept, l.segments[first+1:]...)
		}
	}
	for i := range l.segments {
		l.segments[i] = nil
	}
	l.segments = kept
	l.recalcBytesLocked()
	l.firstIndex = keepFrom
	if len(kept) == 0 {
		l.lastIndex = l.snapshotIndex
	} else {
		l.lastIndex = kept[len(kept)-1].end() - 1
	}
	return true
}

// budgetOrTrimLocked checks the budget, first releasing the optional catch-up
// prefix when the append does not fit. | budgetOrTrimLocked 检查预算；追加放不下时
// 先释放可选的追赶前缀。
func (l *raftLog) budgetOrTrimLocked(truncateAt uint64, entries []Entry) error {
	err := l.budgetLocked(truncateAt, entries)
	if err != nil && l.trimCatchUpLocked() {
		err = l.budgetLocked(truncateAt, entries)
	}
	return err
}

// appendSegmentsLocked appends contiguous entries into the active segment,
// opening new segments as needed. The caller holds l.mu and has already checked
// the budget. A fresh segment reserves its full entry capacity once the log
// already has a segment, which keeps steady-state batches from repeatedly
// growing and copying the segment; the first segment of a small log stays
// small. | appendSegmentsLocked 把连续日志项追加进活动段，必要时开启新段。
// 调用方持有 l.mu 且已检查预算。日志已有段后，新段会一次性预留完整条目容量，
// 避免稳态批次反复增长复制该段；小日志的第一段保持小容量。
func (l *raftLog) appendSegmentsLocked(entries []Entry) {
	i := 0
	for i < len(entries) {
		var seg *logSegment
		if n := len(l.segments); n > 0 {
			seg = l.segments[n-1]
		}
		// Rotate when the segment is full or when the next entry would push it
		// past its byte threshold; an entry larger than the threshold always
		// gets a fresh segment. | 段已满，或下一条日志项会使其超过字节阈值时轮转；
		// 超过阈值的单条日志项始终放入新段。
		if seg == nil || seg.full() ||
			(len(seg.entries) > 0 && seg.bytes+int64(entries[i].size()) > maxSegmentBytes) {
			remaining := len(entries) - i
			capacity := remaining
			if capacity > maxSegmentEntries {
				capacity = maxSegmentEntries
			}
			if capacity < maxSegmentEntries && len(l.segments) > 0 {
				capacity = maxSegmentEntries
			}
			// Do not reserve entry slots a byte-bound segment can never fill: a
			// 1 MiB entry needs only a few slots before the byte threshold rotates
			// the segment. | 不为字节上限会提前轮转的段预留永远填不满的条目槽：1 MiB
			// 日志项在字节阈值轮转前只需少量槽位。
			if byBytes := maxSegmentBytes / entries[i].size(); byBytes < capacity {
				capacity = byBytes
			}
			if capacity < 1 {
				capacity = 1
			}
			seg = &logSegment{base: entries[i].Index, entries: make([]Entry, 0, capacity)}
			l.segments = append(l.segments, seg)
		}
		count := len(entries) - i
		if room := maxSegmentEntries - len(seg.entries); count > room {
			count = room
		}
		// Bound the batch by the segment's remaining byte budget, always
		// admitting at least one entry so a large batch cannot split forever.
		// | 按段剩余字节预算限制批次，且至少放行一条，避免大批次无限拆分。
		remaining := int64(maxSegmentBytes) - seg.bytes
		acc := int64(0)
		n := 0
		for n < count {
			sz := int64(entries[i+n].size())
			if n > 0 && acc+sz > remaining {
				break
			}
			acc += sz
			n++
		}
		if n > 0 {
			count = n
		}
		seg.entries = append(seg.entries, entries[i:i+count]...)
		added := entriesBytes(entries[i : i+count])
		seg.bytes += added
		l.bytes += added
		l.lastIndex = entries[i+count-1].Index
		i += count
	}
}

// recalcBytesLocked recomputes the cached entry footprint after a structural
// change. | recalcBytesLocked 在结构变化后重新计算缓存的日志项占用。
func (l *raftLog) recalcBytesLocked() {
	total := int64(0)
	for i := range l.segments {
		total += l.segments[i].bytes
	}
	l.bytes = total
}

// dropSegmentsLocked releases every segment and its entries. | dropSegmentsLocked
// 释放全部段及其日志项。
func (l *raftLog) dropSegmentsLocked() {
	for i := range l.segments {
		l.segments[i] = nil
	}
	l.segments = nil
	l.bytes = 0
}
