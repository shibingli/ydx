package raft

import (
	"sync"

	"github.com/shibingli/ydx/errs"
)

// raftLog is the in-memory log window. Entries after the snapshot base are
// authoritative; compact may retain a bounded prefix at or below snapshotIndex
// so slightly lagging followers can catch up without a snapshot transfer. That
// prefix is memory-only and is not recovered after a restart. The window is
// stored as segments so appends never copy the whole log and compaction,
// truncation or snapshot restore can release entire segments. Reads (term,
// entry, slice) take a shared lock and are safe against the event-loop writes.
// | raftLog 是内存日志窗口。快照基点之后的日志项是权威数据；compact 可保留
// snapshotIndex 及之前有界的前缀，使略微落后的跟随者无需快照传输即可追上。该前缀仅
// 存在于内存，重启后不会恢复。窗口按段存储，追加因此不再复制整个日志，压缩、截断或
// 快照恢复可以整段释放内存。读操作（term、entry、slice）持有共享锁，可与事件循环的
// 写安全并发。
type raftLog struct {
	mu         sync.RWMutex
	segments   []*logSegment
	bytes      int64
	maxBytes   int64
	maxEntries uint64
	firstIndex uint64
	lastIndex  uint64
	// snapshotIndex/snapshotTerm are the base replicated by the latest snapshot. |
	// snapshotIndex/snapshotTerm 是最新快照复制的基点。
	snapshotIndex uint64
	snapshotTerm  uint64
	// onFull is called after a budget rejection so the event loop can request a
	// snapshot compaction. It must never block. | onFull 在预算拒绝后调用，使事件
	// 循环可以请求快照压缩。它绝不可阻塞。
	onFull func()
}

// termLocked returns the term at index. The caller holds l.mu. | termLocked 返回
// 指定索引的任期。调用方持有 l.mu。
func (l *raftLog) termLocked(index uint64) (uint64, error) {
	if index == 0 {
		return 0, nil
	}
	if index == l.snapshotIndex {
		return l.snapshotTerm, nil
	}
	if index < l.firstIndex {
		return 0, errs.Detail(ErrCompacted, "index %d first %d", index, l.firstIndex)
	}
	if index > l.lastIndex {
		return 0, errs.Detail(ErrUnavailable, "index %d last %d", index, l.lastIndex)
	}
	// The replication cursor and last-term checks overwhelmingly target the
	// tail, so the final segment is a direct hit. | 复制游标与最后任期检查绝大多数
	// 命中尾部，因此最后一个段可直接命中。
	if n := len(l.segments); n > 0 && index >= l.segments[n-1].base {
		seg := l.segments[n-1]
		return seg.entries[index-seg.base].Term, nil
	}
	seg := l.segments[l.segmentForLocked(index)]
	return seg.entries[index-seg.base].Term, nil
}

// mustTermLocked is termLocked for indices the caller already validated. |
// mustTermLocked 用于调用方已校验的索引。
func (l *raftLog) mustTermLocked(index uint64) uint64 {
	t, err := l.termLocked(index)
	if err != nil {
		return 0
	}
	return t
}

// lastTermLocked returns the term of the last entry. | lastTermLocked 返回最后一条
// 日志项的任期。
func (l *raftLog) lastTermLocked() uint64 {
	if l.lastIndex == 0 {
		return 0
	}
	if l.lastIndex == l.snapshotIndex || len(l.segments) == 0 {
		return l.snapshotTerm
	}
	seg := l.segments[len(l.segments)-1]
	return seg.entries[l.lastIndex-seg.base].Term
}

// term returns the term at index. Index 0 is term 0 by definition. | term 返回
// 指定索引的任期。按定义，索引 0 的任期为 0。
func (l *raftLog) term(index uint64) (uint64, error) {
	l.mu.RLock()
	t, err := l.termLocked(index)
	l.mu.RUnlock()
	return t, err
}

// mustTerm is term for indices the caller already validated. | mustTerm 用于调用方
// 已校验的索引。
func (l *raftLog) mustTerm(index uint64) uint64 {
	t, err := l.term(index)
	if err != nil {
		return 0
	}
	return t
}

// lastTerm returns the term of the last entry. | lastTerm 返回最后一条日志项的任期。
func (l *raftLog) lastTerm() uint64 {
	l.mu.RLock()
	t := l.lastTermLocked()
	l.mu.RUnlock()
	return t
}

// entry returns the entry at index. | entry 返回指定索引的日志项。
func (l *raftLog) entry(index uint64) (Entry, bool) {
	l.mu.RLock()
	e, ok := l.entryLocked(index)
	l.mu.RUnlock()
	return e, ok
}

// entryLocked is entry under the caller's lock. | entryLocked 是调用方持锁时的
// entry。
func (l *raftLog) entryLocked(index uint64) (Entry, bool) {
	if index < l.firstIndex || index > l.lastIndex {
		return Entry{}, false
	}
	seg := l.segments[l.segmentForLocked(index)]
	return seg.entries[index-seg.base], true
}

// slice returns entries in [lo, hi), stopping before maxBytes when set. At least
// one entry is returned when the range is non-empty and lo is available. A range
// inside one segment is returned without copying; a range spanning segments is
// copied into one contiguous slice so callers keep the []Entry contract. |
// slice 返回 [lo, hi) 内的日志项；maxBytes 非零时在超限前停止。区间非空且 lo
// 可用时至少返回一条。位于单段内的区间直接返回而无需复制；跨段区间会复制成单个
// 连续切片，保持调用方的 []Entry 契约。
func (l *raftLog) slice(lo, hi uint64, maxBytes int) ([]Entry, error) {
	l.mu.RLock()
	out, err := l.sliceLocked(lo, hi, maxBytes)
	l.mu.RUnlock()
	return out, err
}

// sliceLocked is slice under the caller's lock. | sliceLocked 是调用方持锁时的 slice。
func (l *raftLog) sliceLocked(lo, hi uint64, maxBytes int) ([]Entry, error) {
	if lo < l.firstIndex {
		return nil, errs.Detail(ErrCompacted, "lo %d first %d", lo, l.firstIndex)
	}
	if hi > l.lastIndex+1 {
		hi = l.lastIndex + 1
	}
	if lo >= hi {
		return nil, nil
	}
	if len(l.segments) == 0 {
		return nil, errs.Detail(ErrUnavailable, "lo %d last %d", lo, l.lastIndex)
	}
	// Replication and apply cursors almost always sit in the tail segment. |
	// 复制与 apply 游标几乎总位于尾段。
	startSeg := len(l.segments) - 1
	if lo < l.segments[startSeg].base {
		startSeg = l.segmentForLocked(lo)
	}
	if startSeg >= len(l.segments) {
		return nil, errs.Detail(ErrUnavailable, "lo %d last %d", lo, l.lastIndex)
	}
	end := hi
	if maxBytes > 0 {
		bytes := 0
		index := lo
		for si := startSeg; si < len(l.segments); si++ {
			seg := l.segments[si]
			off := 0
			if index > seg.base {
				off = int(index - seg.base)
			}
			for i := off; i < len(seg.entries); i++ {
				e := &seg.entries[i]
				if e.Index >= hi {
					break
				}
				sz := e.size()
				if e.Index > lo && bytes+sz > maxBytes {
					end = e.Index
					goto sized
				}
				bytes += sz
			}
			index = seg.end()
			if index >= hi {
				break
			}
		}
	sized:
	}
	first := l.segments[startSeg]
	if end <= first.end() {
		return first.entries[lo-first.base : end-first.base], nil
	}
	out := make([]Entry, 0, end-lo)
	index := lo
	for si := startSeg; si < len(l.segments) && index < end; si++ {
		seg := l.segments[si]
		off := 0
		if index > seg.base {
			off = int(index - seg.base)
		}
		stop := len(seg.entries)
		if end < seg.end() {
			stop = int(end - seg.base)
		}
		if off < stop {
			out = append(out, seg.entries[off:stop]...)
		}
		index = seg.end()
	}
	return out, nil
}

// growEntries returns a copy of s with room for n more entries. Capacity
// doubles from the current length instead of Go's 1.25x growth for large
// slices, which cuts the cumulative copied volume on the append-only hot path
// roughly in half. It remains for MemStorage; raftLog now uses segments. |
// growEntries 返回可再容纳 n 条日志项的副本。容量按当前长度翻倍，而非 Go 对大切片的
// 1.25 倍增长，使只追加热路径上的累计复制量约减半。它保留给 MemStorage 使用；
// raftLog 已改为分段存储。
func growEntries(s []Entry, n int) []Entry {
	need := len(s) + n
	capacity := 2 * len(s)
	if capacity < need {
		capacity = need
	}
	if capacity < 8 {
		capacity = 8
	}
	out := make([]Entry, len(s), capacity)
	copy(out, s)
	return out
}

// lastIndexInTerm returns the last log index carrying term, or false when the
// term is absent. | lastIndexInTerm 返回带有 term 的最后日志索引；不存在时返回 false。
func (l *raftLog) lastIndexInTerm(term uint64) (uint64, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for si := len(l.segments) - 1; si >= 0; si-- {
		seg := l.segments[si]
		for i := len(seg.entries) - 1; i >= 0; i-- {
			if seg.entries[i].Term == term {
				return seg.entries[i].Index, true
			}
			if seg.entries[i].Term < term {
				if l.snapshotIndex > 0 && l.snapshotTerm == term {
					return l.snapshotIndex, true
				}
				return 0, false
			}
		}
	}
	if l.snapshotIndex > 0 && l.snapshotTerm == term {
		return l.snapshotIndex, true
	}
	return 0, false
}

// restore replaces the log with a snapshot and releases every segment. |
// restore 用快照替换日志并释放全部段。
func (l *raftLog) restore(s *Snapshot) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropSegmentsLocked()
	l.snapshotIndex = s.Index
	l.snapshotTerm = s.Term
	l.firstIndex = s.Index + 1
	l.lastIndex = s.Index
}

// compact folds entries through index into the snapshot base. catchUp retains
// up to that many older entries in memory for follower catch-up; with zero the
// window starts strictly after the snapshot. Fully covered segments are
// released, and only the boundary segment is partially copied. | compact 将 index
// 及之前的日志项折叠进快照基点。catchUp 会在内存中保留最多该数量的更旧日志项供
// 跟随者追赶；为零时窗口严格位于快照之后。被完全覆盖的段整段释放，只有边界段会被
// 部分复制。
func (l *raftLog) compact(index, catchUp uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if index <= l.snapshotIndex {
		return nil
	}
	if index > l.lastIndex {
		return errs.Detail(ErrUnavailable, "compact %d past last %d", index, l.lastIndex)
	}
	term := l.mustTermLocked(index)
	keepFrom := index + 1
	if catchUp > 0 {
		if index > catchUp && index-catchUp > l.firstIndex {
			keepFrom = index - catchUp
		} else {
			keepFrom = l.firstIndex
		}
	}
	if keepFrom < l.firstIndex {
		keepFrom = l.firstIndex
	}
	first := len(l.segments)
	for i, seg := range l.segments {
		if seg.end() > keepFrom {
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
			// Copy only the surviving suffix of the boundary segment; earlier
			// segments are dropped whole. | 只复制边界段的幸存后缀，更早的段整段丢弃。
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
	l.snapshotIndex = index
	l.snapshotTerm = term
	l.firstIndex = keepFrom
	if len(kept) == 0 {
		l.lastIndex = index
	} else {
		l.lastIndex = kept[len(kept)-1].end() - 1
	}
	return nil
}

// upToDate reports whether a candidate with the given last log position can win
// a vote against the local log. | upToDate 报告具有给定最后日志位置的候选者能否在
// 本地日志上赢得选票。
func (l *raftLog) upToDate(lastIndex, lastTerm uint64) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	localTerm := l.lastTermLocked()
	if lastTerm != localTerm {
		return lastTerm > localTerm
	}
	return lastIndex >= l.lastIndex
}
