package raft

import (
	"github.com/shibingli/ydx/errs"
)

// appendLocked adds contiguous entries. The caller holds l.mu. | appendLocked
// 追加连续日志项。调用方持有 l.mu。
func (l *raftLog) appendLocked(entries []Entry) error {
	if err := l.validateAppendLocked(entries); err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	if err := l.budgetOrTrimLocked(0, entries); err != nil {
		return err
	}
	l.appendSegmentsLocked(entries)
	return nil
}

// appendCheckedLocked appends after the caller already validated the append and
// checked its budget, as maybeAppendCommittedLocked does. | appendCheckedLocked
// 在调用方已完成追加校验与预算检查后追加，例如 maybeAppendCommittedLocked。
func (l *raftLog) appendCheckedLocked(entries []Entry) error {
	if err := l.validateAppendLocked(entries); err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	l.appendSegmentsLocked(entries)
	return nil
}

// validateAppendLocked checks contiguity, counter bounds and term monotonicity.
// | validateAppendLocked 检查连续性、计数上限与任期单调性。
func (l *raftLog) validateAppendLocked(entries []Entry) error {
	if len(entries) == 0 {
		return nil
	}
	if entries[0].Index != l.lastIndex+1 {
		return errs.Detail(ErrUnavailable, "append at %d after %d", entries[0].Index, l.lastIndex)
	}
	if last := entries[len(entries)-1].Index; last >= maxSafeCounter {
		return errs.Detail(ErrTooLarge, "append index %d exceeds bound %d", last, maxCounter)
	}
	// A term regression makes the persisted log unrecoverable: startup rejects
	// it forever. validInbound already checks wire messages, but membership and
	// local append paths also reach this method. | 任期回退会使持久日志永远无法
	// 恢复：启动时会被永久拒绝。validInbound 已校验线消息，但成员变更与本地追加
	// 路径也会到达本方法。
	prevTerm := l.lastTermLocked()
	for i := range entries {
		if entries[i].Term < prevTerm {
			return errs.Detail(ErrCorrupt,
				"log term decreases at index %[1]d: %[2]d after %[3]d | 日志任期在索引 %[1]d 回退：%[2]d 小于 %[3]d",
				entries[i].Index, entries[i].Term, prevTerm)
		}
		prevTerm = entries[i].Term
	}
	return nil
}

// append adds contiguous entries. | append 追加连续日志项。
func (l *raftLog) append(entries []Entry) error {
	if len(entries) == 0 {
		return nil
	}
	l.mu.Lock()
	err := l.appendLocked(entries)
	l.mu.Unlock()
	if isLogBudgetError(err) {
		l.notifyFull()
	}
	return err
}

// checkAppend reports whether append would accept entries without mutating the
// log. | checkAppend 报告 append 是否会接受日志项，且不修改日志。
func (l *raftLog) checkAppend(entries []Entry) error {
	if len(entries) == 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if entries[0].Index != l.lastIndex+1 {
		return errs.Detail(ErrUnavailable, "append at %d after %d", entries[0].Index, l.lastIndex)
	}
	return l.budgetOrTrimLocked(0, entries)
}

// truncateFromLocked removes entries with index >= index. The caller holds
// l.mu. | truncateFromLocked 删除索引不小于 index 的日志项。调用方持有 l.mu。
func (l *raftLog) truncateFromLocked(index uint64) error {
	if index > l.lastIndex {
		return nil
	}
	if index <= l.snapshotIndex {
		return errs.Detail(ErrCompacted, "truncate at %d snapshot %d", index, l.snapshotIndex)
	}
	si := l.segmentForLocked(index)
	if si >= len(l.segments) {
		return errs.Detail(ErrUnavailable, "truncate at %d last %d", index, l.lastIndex)
	}
	seg := l.segments[si]
	var boundary *logSegment
	if index > seg.base {
		// Copy only the boundary segment's surviving prefix so slices already
		// handed to in-flight messages and persistence batches are never
		// overwritten by later appends. | 只复制边界段的幸存前缀，确保已交给在途消息与
		// 持久化批次的切片不会被后续追加覆盖。
		n := int(index - seg.base)
		prefix := make([]Entry, n)
		copy(prefix, seg.entries[:n])
		boundary = &logSegment{base: seg.base, entries: prefix, bytes: entriesBytes(prefix)}
	}
	for j := si; j < len(l.segments); j++ {
		l.segments[j] = nil
	}
	l.segments = l.segments[:si]
	if boundary != nil {
		l.segments = append(l.segments, boundary)
	}
	l.recalcBytesLocked()
	if len(l.segments) == 0 {
		l.lastIndex = l.snapshotIndex
	} else {
		l.lastIndex = l.segments[len(l.segments)-1].end() - 1
	}
	return nil
}

// truncateFrom removes entries with index >= index. | truncateFrom 删除索引不小于 index
// 的日志项。
func (l *raftLog) truncateFrom(index uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.truncateFromLocked(index)
}

// conflict is returned when an AppendEntries consistency check fails. | conflict
// 在 AppendEntries 一致性检查失败时返回。
type conflict struct {
	index uint64
	term  uint64
	// tooFar means the follower's log is shorter than prevIndex. | tooFar 表示
	// 跟随者日志比 prevIndex 短。
	tooFar bool
	// committed reports that adopting the request would truncate an entry at or
	// below the local commit index. No correct leader ever does this; the
	// request is a protocol violation and must not mutate the log. |
	// committed 表示采纳该请求会截断本地提交索引及之前的日志项。正确的领导者绝不
	// 会这样做；该请求属于协议违规，绝不能修改日志。
	committed bool
	// overflow reports that the request is valid but would exceed the in-memory
	// log budget. The log is left untouched and the caller rejects the request,
	// so the leader retries after local compaction. | overflow 表示请求合法但会
	// 超过内存日志预算。日志保持不变，调用方拒绝该请求，领导者会在本地压缩后重试。
	overflow bool
}

// maybeAppend performs Raft's consistency check and appends entries. It returns
// the last new index, the commit index the follower may adopt, and the index at
// which a conflicting suffix was truncated (zero when nothing was removed).
// | maybeAppend 执行 Raft 一致性检查并追加日志，返回最后的新索引、跟随者可采用的
// 提交索引，以及冲突后缀被截断的位置（未删除时为零）。
func (l *raftLog) maybeAppend(prevIndex, prevTerm, leaderCommit uint64, entries []Entry) (lastNew, commit, truncatedAt uint64, c *conflict) {
	return l.maybeAppendCommitted(prevIndex, prevTerm, leaderCommit, 0, entries)
}

// logTermCursor walks terms for an ascending run of entries. It starts at the
// segment holding the first index and only advances, so a 128-entry consistency
// check performs one segment lookup instead of one binary search per entry. |
// logTermCursor 为升序日志项区间遍历任期。它从首个索引所在段开始且只向前推进，
// 因此 128 条一致性检查只做一次段定位，而不是逐条二分查找。
type logTermCursor struct {
	log *raftLog
	seg *logSegment
	idx int
}

// newTermCursorLocked positions the cursor for the first queried index. The
// caller holds l.mu. | newTermCursorLocked 为首个查询索引定位游标。调用方持有 l.mu。
func (l *raftLog) newTermCursorLocked(firstIndex uint64) logTermCursor {
	c := logTermCursor{log: l}
	if len(l.segments) == 0 {
		return c
	}
	c.idx = l.segmentForLocked(firstIndex)
	if c.idx >= len(l.segments) {
		c.idx = len(l.segments) - 1
	}
	c.seg = l.segments[c.idx]
	return c
}

// term returns the term at index, advancing the cursor as needed. A backward
// query falls back to the general lookup. | term 返回索引处的任期，必要时推进游标。
// 向后查询回退到通用查找。
func (c *logTermCursor) term(index uint64) uint64 {
	for c.seg == nil || index >= c.seg.end() {
		c.idx++
		if c.idx >= len(c.log.segments) {
			return 0
		}
		c.seg = c.log.segments[c.idx]
	}
	if index < c.seg.base {
		return c.log.mustTermLocked(index)
	}
	return c.seg.entries[index-c.seg.base].Term
}

// maybeAppendCommitted is maybeAppend with a commit-index guard. A conflicting
// entry at or below committed is a protocol violation: no legitimate leader can
// overwrite committed history. The log is left untouched and the conflict is
// marked committed for the caller to reject. The budget is checked before any
// truncation, so a capacity rejection never leaves a partially mutated log. |
// maybeAppendCommitted 是带提交索引保护的 maybeAppend。提交索引及之前的冲突日志项
// 属于协议违规：合法领导者不能覆盖已提交历史。日志保持不变，冲突标记为 committed
// 交由调用方拒绝。预算在任何截断之前检查，因此容量拒绝绝不会留下部分修改的日志。
func (l *raftLog) maybeAppendCommitted(prevIndex, prevTerm, leaderCommit, committed uint64, entries []Entry) (lastNew, commit, truncatedAt uint64, c *conflict) {
	l.mu.Lock()
	lastNew, commit, truncatedAt, c = l.maybeAppendCommittedLocked(prevIndex, prevTerm, leaderCommit, committed, entries)
	hook := l.onFull
	l.mu.Unlock()
	if c != nil && c.overflow && hook != nil {
		hook()
	}
	return lastNew, commit, truncatedAt, c
}

// maybeAppendCommittedLocked is maybeAppendCommitted under the caller's lock. |
// maybeAppendCommittedLocked 是调用方持锁时的 maybeAppendCommitted。
func (l *raftLog) maybeAppendCommittedLocked(prevIndex, prevTerm, leaderCommit, committed uint64, entries []Entry) (lastNew, commit, truncatedAt uint64, c *conflict) {
	// prevIndex == snapshotIndex is checkable from the snapshot term, and index
	// 0 is the valid empty-log predecessor. Only a position strictly before the
	// snapshot base must be rejected. | prevIndex 等于快照索引时可用快照任期校验，
	// 索引 0 是空日志的合法前驱；只有严格早于快照基点的位置才必须拒绝。
	if prevIndex < l.snapshotIndex {
		// Point the leader at the first position checkable from the snapshot
		// term, not at a retained catch-up entry that this log still refuses to
		// match below the snapshot base. | 让领导者从可用快照任期校验的第一个
		// 位置重试，而不是指向本日志在快照基点之下仍拒绝匹配的追赶日志项。
		return 0, 0, 0, &conflict{index: l.snapshotIndex + 1, term: l.snapshotTerm}
	}
	if prevIndex > l.lastIndex {
		return 0, 0, 0, &conflict{index: l.lastIndex + 1, term: 0, tooFar: true}
	}
	if t := l.mustTermLocked(prevIndex); t != prevTerm {
		return 0, 0, 0, &conflict{index: prevIndex, term: t}
	}
	lastNew = prevIndex
	// Locate the first entry that changes the log. Entries through lastIndex
	// with a matching term are already present; the first mismatch truncates
	// the suffix, and the first entry past lastIndex is a pure append. |
	// 定位第一条会改变日志的项。不晚于 lastIndex 且任期相同的项已经存在；第一处
	// 不匹配会截断后缀，而越过 lastIndex 的第一条属于纯追加。
	mutate := -1
	truncateAt := uint64(0)
	var cursor logTermCursor
	if len(entries) > 0 {
		cursor = l.newTermCursorLocked(entries[0].Index)
	}
	for i := range entries {
		e := entries[i]
		if e.Index <= l.lastIndex {
			if cursor.term(e.Index) == e.Term {
				lastNew = e.Index
				continue
			}
			if committed != 0 && e.Index <= committed {
				return 0, 0, 0, &conflict{index: e.Index, term: l.mustTermLocked(e.Index), committed: true}
			}
			mutate = i
			truncateAt = e.Index
			break
		}
		mutate = i
		break
	}
	if mutate < 0 {
		commit = min64(leaderCommit, lastNew)
		return lastNew, commit, 0, nil
	}
	// Check the whole mutation, including the suffix it would replace, before
	// touching the log. A valid request that cannot fit is rejected as overflow
	// and the leader retries after compaction. | 在修改日志前检查整个变更，包括将被
	// 替换的后缀。合法但放不下的请求按 overflow 拒绝，领导者会在压缩后重试。
	if err := l.budgetOrTrimLocked(truncateAt, entries[mutate:]); err != nil {
		return 0, 0, 0, &conflict{index: l.lastIndex + 1, term: 0, tooFar: true, overflow: true}
	}
	if truncateAt != 0 {
		if err := l.truncateFromLocked(truncateAt); err != nil {
			return 0, 0, 0, &conflict{index: l.firstIndex, term: l.mustTermLocked(l.firstIndex)}
		}
		truncatedAt = truncateAt
	}
	// The budget was checked for exactly this suffix above, so skip the duplicate
	// pass in appendLocked. | 上面已针对该后缀检查预算，因此跳过 appendLocked 中的
	// 重复检查。
	if err := l.appendCheckedLocked(entries[mutate:]); err != nil {
		if isLogBudgetError(err) {
			return 0, 0, 0, &conflict{index: l.lastIndex + 1, term: 0, tooFar: true, overflow: true}
		}
		return 0, 0, 0, &conflict{index: entries[mutate].Index, term: entries[mutate].Term}
	}
	lastNew = entries[len(entries)-1].Index
	return lastNew, min64(leaderCommit, lastNew), truncatedAt, nil
}
