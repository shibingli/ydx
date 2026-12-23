package raft

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testLogEntries builds contiguous entries with a fixed payload size. | testLogEntries
// 构建带固定负载大小的连续日志项。
func testLogEntries(from, to uint64, term uint64, payload int) []Entry {
	entries := make([]Entry, 0, to-from+1)
	for i := from; i <= to; i++ {
		var data []byte
		if payload > 0 {
			data = make([]byte, payload)
		}
		entries = append(entries, Entry{Index: i, Term: term, Type: EntryNormal, Data: data})
	}
	return entries
}

// TestLogSegmentRotationAndBounds verifies that appends rotate into bounded
// segments, preserve index addressing and slice across segment boundaries. |
// TestLogSegmentRotationAndBounds 验证追加按上限轮转分段、保持索引寻址，并能跨段切片。
func TestLogSegmentRotationAndBounds(t *testing.T) {
	const total = 3*maxSegmentEntries + 17
	l, err := newLog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	entries := testLogEntries(1, total, 1, 8)
	for i := 0; i < len(entries); i += 500 {
		end := i + 500
		if end > len(entries) {
			end = len(entries)
		}
		if err := l.append(entries[i:end]); err != nil {
			t.Fatalf("append [%d,%d): %v", i, end, err)
		}
	}
	if got, want := len(l.segments), 4; got != want {
		t.Fatalf("segments = %d, want %d", got, want)
	}
	for i, seg := range l.segments {
		if len(seg.entries) > maxSegmentEntries {
			t.Fatalf("segment %d holds %d entries", i, len(seg.entries))
		}
		if i > 0 {
			if prev := l.segments[i-1]; prev.end() != seg.base {
				t.Fatalf("segment %d base %d after end %d", i, seg.base, prev.end())
			}
		}
	}
	if l.lastIndex != total {
		t.Fatalf("lastIndex = %d, want %d", l.lastIndex, total)
	}
	if term, err := l.term(total); err != nil || term != 1 {
		t.Fatalf("term(%d) = %d, %v", total, term, err)
	}
	if e, ok := l.entry(total); !ok || e.Index != total {
		t.Fatalf("entry(%d) = %+v, %v", total, e, ok)
	}
	lo, hi := uint64(maxSegmentEntries-5), uint64(maxSegmentEntries+6)
	got, err := l.slice(lo, hi, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != int(hi-lo) {
		t.Fatalf("slice len = %d, want %d", len(got), hi-lo)
	}
	for i := range got {
		if got[i].Index != lo+uint64(i) {
			t.Fatalf("slice[%d].Index = %d, want %d", i, got[i].Index, lo+uint64(i))
		}
	}
	// A byte budget of one entry admits just the first entry of the range. |
	// 一条日志项的字节预算只允许该区间的第一条。
	first, err := l.slice(lo, hi, got[0].size())
	if err != nil || len(first) != 1 || first[0].Index != lo {
		t.Fatalf("bounded slice = %+v, %v", first, err)
	}
}

// TestLogSegmentByteRotation verifies that large entries rotate segments by
// payload bytes before the entry-count cap. | TestLogSegmentByteRotation 验证大日志项
// 在达到条数上限前就按负载字节轮转分段。
func TestLogSegmentByteRotation(t *testing.T) {
	const total = 8
	l, err := newLog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.append(testLogEntries(1, total, 1, 1<<20)); err != nil {
		t.Fatal(err)
	}
	if len(l.segments) < 2 {
		t.Fatalf("large entries used %d segment(s)", len(l.segments))
	}
	for i, seg := range l.segments {
		if len(seg.entries) > 1 && seg.bytes > maxSegmentBytes {
			t.Fatalf("segment %d holds %d bytes over %d with %d entries",
				i, seg.bytes, maxSegmentBytes, len(seg.entries))
		}
	}
	if e, ok := l.entry(total); !ok || e.Index != total {
		t.Fatalf("last entry = %+v, %v", e, ok)
	}
	if term, err := l.term(3); err != nil || term != 1 {
		t.Fatalf("cross-segment term = %d, %v", term, err)
	}
}

// TestLogSegmentTermAcrossSegments checks term and lastIndexInTerm over many
// segments. | TestLogSegmentTermAcrossSegments 检查跨多个段的 term 与
// lastIndexInTerm。
func TestLogSegmentTermAcrossSegments(t *testing.T) {
	const total = 2 * maxSegmentEntries
	l, err := newLog(nil, testLogEntries(1, total, 1, 0))
	if err != nil {
		t.Fatal(err)
	}
	next := testLogEntries(total+1, total+100, 2, 0)
	if err := l.append(next); err != nil {
		t.Fatal(err)
	}
	if last, ok := l.lastIndexInTerm(1); !ok || last != total {
		t.Fatalf("lastIndexInTerm(1) = %d, %v, want %d", last, ok, total)
	}
	if last, ok := l.lastIndexInTerm(2); !ok || last != total+100 {
		t.Fatalf("lastIndexInTerm(2) = %d, %v, want %d", last, ok, total+100)
	}
	if _, ok := l.lastIndexInTerm(3); ok {
		t.Fatal("lastIndexInTerm(3) reported a position")
	}
	if term, err := l.term(uint64(maxSegmentEntries) + 1); err != nil || term != 1 {
		t.Fatalf("cross-segment term = %d, %v", term, err)
	}
}

// TestLogSegmentCompactReleasesSegments verifies that compaction drops whole
// covered segments and only copies the boundary segment. | TestLogSegmentCompactReleasesSegments
// 验证压缩丢弃被完全覆盖的段，仅复制边界段。
func TestLogSegmentCompactReleasesSegments(t *testing.T) {
	const total = 2 * maxSegmentEntries
	l, err := newLog(nil, testLogEntries(1, total, 1, 16))
	if err != nil {
		t.Fatal(err)
	}
	entrySize := int64(testLogEntries(1, 1, 1, 16)[0].size())
	before := len(l.segments)
	keep := uint64(total - 7)
	if err := l.compact(keep, 0); err != nil {
		t.Fatal(err)
	}
	if len(l.segments) != 1 || len(l.segments) >= before {
		t.Fatalf("segments after compact = %d, want 1 (before %d)", len(l.segments), before)
	}
	if l.snapshotIndex != keep || l.firstIndex != keep+1 || l.lastIndex != total {
		t.Fatalf("window = [%d,%d] snapshot %d, want [%d,%d] %d",
			l.firstIndex, l.lastIndex, l.snapshotIndex, keep+1, total, keep)
	}
	if want := int64(total-keep) * entrySize; l.bytes != want {
		t.Fatalf("bytes = %d, want %d", l.bytes, want)
	}
	if term, err := l.term(keep); err != nil || term != 1 {
		t.Fatalf("snapshot term = %d, %v", term, err)
	}
	if _, err := l.term(keep - 1); !errors.Is(err, ErrCompacted) {
		t.Fatalf("term below base error = %v, want ErrCompacted", err)
	}
	// Compact everything: the window is empty and the base is the last index. |
	// 压缩全部内容：窗口为空且基点等于最后索引。
	if err := l.compact(total, 0); err != nil {
		t.Fatal(err)
	}
	if len(l.segments) != 0 || l.bytes != 0 || l.lastIndex != total || l.firstIndex != total+1 {
		t.Fatalf("fully compacted log = segments %d bytes %d window [%d,%d]",
			len(l.segments), l.bytes, l.firstIndex, l.lastIndex)
	}
}

// TestLogSegmentCompactCatchUp verifies the retained catch-up prefix below the
// snapshot base. | TestLogSegmentCompactCatchUp 验证快照基点之下保留的追赶前缀。
func TestLogSegmentCompactCatchUp(t *testing.T) {
	const total = 10_000
	l, err := newLog(nil, testLogEntries(1, total, 1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.compact(9_000, 100); err != nil {
		t.Fatal(err)
	}
	if l.firstIndex != 8_900 || l.snapshotIndex != 9_000 || l.lastIndex != total {
		t.Fatalf("window [%d,%d] snapshot %d", l.firstIndex, l.lastIndex, l.snapshotIndex)
	}
	if term, err := l.term(8_950); err != nil || term != 1 {
		t.Fatalf("catch-up term = %d, %v", term, err)
	}
	if got, err := l.slice(8_999, 9_002, 0); err != nil || len(got) != 3 || got[0].Index != 8_999 {
		t.Fatalf("catch-up slice = %+v, %v", got, err)
	}
}

// TestLogSegmentTruncateBoundary verifies truncation inside and exactly at a
// segment boundary, and that slices handed out earlier are not overwritten. |
// TestLogSegmentTruncateBoundary 验证段内与恰好段边界处的截断，且此前交出的切片不会
// 被覆盖。
func TestLogSegmentTruncateBoundary(t *testing.T) {
	const total = 3 * maxSegmentEntries
	l, err := newLog(nil, testLogEntries(1, total, 1, 8))
	if err != nil {
		t.Fatal(err)
	}
	held, err := l.slice(uint64(maxSegmentEntries)+4, uint64(maxSegmentEntries)+9, 0)
	if err != nil {
		t.Fatal(err)
	}
	heldCopy := append([]Entry(nil), held...)
	cut := uint64(maxSegmentEntries + 7)
	if err := l.truncateFrom(cut); err != nil {
		t.Fatal(err)
	}
	if l.lastIndex != cut-1 {
		t.Fatalf("lastIndex = %d, want %d", l.lastIndex, cut-1)
	}
	if len(l.segments) != 2 {
		t.Fatalf("segments after truncate = %d, want 2", len(l.segments))
	}
	if _, err := l.term(cut); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("term at cut error = %v, want ErrUnavailable", err)
	}
	for i := range held {
		if held[i].Index != heldCopy[i].Index || held[i].Term != heldCopy[i].Term {
			t.Fatalf("held slice mutated at %d: %+v, want %+v", i, held[i], heldCopy[i])
		}
	}
	// Truncating exactly at a segment base drops that whole segment. | 恰好在段基点
	// 截断会整段丢弃该段。
	l2, err := newLog(nil, testLogEntries(1, total, 1, 0))
	if err != nil {
		t.Fatal(err)
	}
	boundary := uint64(maxSegmentEntries + 1)
	if err := l2.truncateFrom(boundary); err != nil {
		t.Fatal(err)
	}
	if len(l2.segments) != 1 || l2.lastIndex != maxSegmentEntries {
		t.Fatalf("boundary truncate segments=%d last=%d", len(l2.segments), l2.lastIndex)
	}
}

// TestLogSegmentRestoreReleases verifies that restore drops every segment. |
// TestLogSegmentRestoreReleases 验证 restore 丢弃全部段。
func TestLogSegmentRestoreReleases(t *testing.T) {
	l, err := newLog(nil, testLogEntries(1, 10_000, 1, 16))
	if err != nil {
		t.Fatal(err)
	}
	l.restore(&Snapshot{Index: 5_000, Term: 2})
	if len(l.segments) != 0 || l.bytes != 0 {
		t.Fatalf("segments=%d bytes=%d after restore", len(l.segments), l.bytes)
	}
	if l.firstIndex != 5_001 || l.lastIndex != 5_000 || l.snapshotIndex != 5_000 {
		t.Fatalf("window [%d,%d] snapshot %d", l.firstIndex, l.lastIndex, l.snapshotIndex)
	}
	if term, err := l.term(5_000); err != nil || term != 2 {
		t.Fatalf("snapshot term = %d, %v", term, err)
	}
	if _, err := l.term(5_001); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("term after snapshot error = %v, want ErrUnavailable", err)
	}
}

// TestLogMaxLogBytesRejectsAndSignals verifies byte-budget rejection, that the
// log is not partially mutated, and that compaction frees room. |
// TestLogMaxLogBytesRejectsAndSignals 验证字节预算拒绝、日志未被部分修改，以及压缩
// 腾出空间。
func TestLogMaxLogBytesRejectsAndSignals(t *testing.T) {
	l, err := newLog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var signals atomic.Int32
	l.setLimits(2_048, 0, func() { signals.Add(1) })
	first := testLogEntries(1, 10, 1, 64)
	if err := l.append(first); err != nil {
		t.Fatalf("first append: %v", err)
	}
	before := l.lastIndex
	err = l.append(testLogEntries(11, 20, 1, 64))
	if err == nil || !isLogBudgetError(err) {
		t.Fatalf("overflow append error = %v, want log budget", err)
	}
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("overflow append error = %v, want ErrBusy", err)
	}
	if l.lastIndex != before {
		t.Fatalf("overflow mutated lastIndex to %d, want %d", l.lastIndex, before)
	}
	if signals.Load() == 0 {
		t.Fatal("overflow did not signal compaction")
	}
	if err := l.compact(5, 0); err != nil {
		t.Fatal(err)
	}
	if err := l.append(testLogEntries(11, 15, 1, 64)); err != nil {
		t.Fatalf("append after compact: %v", err)
	}
	// A single entry larger than the whole budget can never be accepted. |
	// 单条超过整体预算的日志项永远无法被接受。
	small, err := newLog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	small.setLimits(512, 0, nil)
	err = small.append(testLogEntries(1, 1, 1, 1_000))
	if !isLogBudgetError(err) || !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized entry error = %v, want ErrTooLarge budget", err)
	}
}

// TestLogMaxLogEntries verifies the optional entry-count budget. |
// TestLogMaxLogEntries 验证可选的日志项条数预算。
func TestLogMaxLogEntries(t *testing.T) {
	l, err := newLog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var signals atomic.Int32
	l.setLimits(0, 10, func() { signals.Add(1) })
	if err := l.append(testLogEntries(1, 10, 1, 0)); err != nil {
		t.Fatal(err)
	}
	err = l.append(testLogEntries(11, 11, 1, 0))
	if !isLogBudgetError(err) || !errors.Is(err, ErrBusy) {
		t.Fatalf("entry overflow = %v, want ErrBusy", err)
	}
	if signals.Load() == 0 {
		t.Fatal("entry overflow did not signal compaction")
	}
	if err := l.compact(5, 0); err != nil {
		t.Fatal(err)
	}
	if err := l.append(testLogEntries(11, 15, 1, 0)); err != nil {
		t.Fatalf("append after compact: %v", err)
	}
}

// TestLogMaybeAppendBudgetUsesFreedSuffix verifies that a conflicting suffix
// replaced by inbound entries is credited before the budget check, and that an
// overflow leaves the log untouched. | TestLogMaybeAppendBudgetUsesFreedSuffix
// 验证入站日志项替换冲突后缀时先抵扣释放的字节，且溢出时日志保持不变。
func TestLogMaybeAppendBudgetUsesFreedSuffix(t *testing.T) {
	const total = 10
	l, err := newLog(nil, testLogEntries(1, total, 1, 64))
	if err != nil {
		t.Fatal(err)
	}
	entrySize := int64(testLogEntries(1, 1, 1, 64)[0].size())
	// One segment header plus the retained entries. | 一个段头加保留的日志项。
	l.setLimits(total*entrySize+logSegmentOverhead, 0, nil)
	before := l.lastIndex
	// Replacing 6..10 with the same count in term 2 frees as much as it adds. |
	// 用同样条数、任期 2 的日志项替换 6..10，释放与新增相等。
	replacement := testLogEntries(6, 10, 2, 64)
	lastNew, _, truncatedAt, conflict := l.maybeAppendCommitted(5, 1, total, 0, replacement)
	if conflict != nil || lastNew != total || truncatedAt != 6 {
		t.Fatalf("replacement = last %d truncated %d conflict %+v", lastNew, truncatedAt, conflict)
	}
	if term, err := l.term(6); err != nil || term != 2 {
		t.Fatalf("term(6) = %d, %v", term, err)
	}
	// A pure append that exceeds the budget is rejected as overflow without
	// truncating or appending anything. | 超出预算的纯追加按 overflow 拒绝，不截断
	// 也不追加。
	lastNew, _, _, conflict = l.maybeAppendCommitted(total, 2, total, 0, testLogEntries(total+1, total+5, 2, 64))
	if conflict == nil || !conflict.overflow || !conflict.tooFar {
		t.Fatalf("overflow conflict = %+v", conflict)
	}
	if lastNew != 0 || l.lastIndex != before {
		t.Fatalf("overflow lastNew=%d lastIndex=%d, want 0/%d", lastNew, l.lastIndex, before)
	}
}

// TestLogConcurrentReadWrite exercises the read lock against event-loop style
// appends. Run with -race. | TestLogConcurrentReadWrite 在事件循环式追加下测试读锁。
// 使用 -race 运行。
func TestLogConcurrentReadWrite(t *testing.T) {
	const initial = 1_000
	l, err := newLog(nil, testLogEntries(1, initial, 1, 8))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func(offset uint64) {
			defer wg.Done()
			for i := uint64(0); i < 5_000; i++ {
				index := offset + i%initial + 1
				if term, err := l.term(index); err != nil || term != 1 {
					t.Errorf("term(%d) = %d, %v", index, term, err)
					return
				}
				if _, err := l.slice(index, index+3, 0); err != nil {
					t.Errorf("slice(%d): %v", index, err)
					return
				}
				if _, ok := l.entry(index); !ok {
					t.Errorf("entry(%d) missing", index)
					return
				}
			}
		}(uint64(r * 100))
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			batch := testLogEntries(uint64(initial+1+i*100), uint64(initial+(i+1)*100), 1, 8)
			if err := l.append(batch); err != nil {
				t.Errorf("append: %v", err)
				break
			}
		}
	}()
	wg.Wait()
	if l.lastIndex != initial+1_000 {
		t.Fatalf("lastIndex = %d, want %d", l.lastIndex, initial+1_000)
	}
}

// TestLogSegmentedAppendFootprint compares cumulative allocation while building
// the same log with growEntries and with segments. Segmenting must not copy the
// whole log on growth, so its cumulative allocation stays far below the flat
// doubling path. | TestLogSegmentedAppendFootprint 比较用 growEntries 与分段构建同一
// 日志的累计分配。分段不会在增长时复制整个日志，因此累计分配远低于扁平翻倍路径。
func TestLogSegmentedAppendFootprint(t *testing.T) {
	const total = 200_000
	var stats runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&stats)
	flatBase := stats.TotalAlloc
	flat := make([]Entry, 0, 8)
	for i := 0; i < total; i++ {
		if cap(flat)-len(flat) < 1 {
			flat = growEntries(flat, 1)
		}
		flat = append(flat, Entry{Index: uint64(i + 1), Term: 1})
	}
	runtime.ReadMemStats(&stats)
	flatAlloc := stats.TotalAlloc - flatBase

	runtime.GC()
	runtime.ReadMemStats(&stats)
	segBase := stats.TotalAlloc
	l, err := newLog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	batch := make([]Entry, 128)
	for i := 0; i < total; i += 128 {
		n := total - i
		if n > len(batch) {
			n = len(batch)
		}
		for j := 0; j < n; j++ {
			batch[j] = Entry{Index: uint64(i + j + 1), Term: 1}
		}
		if err := l.append(batch[:n]); err != nil {
			t.Fatal(err)
		}
	}
	runtime.ReadMemStats(&stats)
	segAlloc := stats.TotalAlloc - segBase
	runtime.KeepAlive(flat)
	runtime.KeepAlive(l)
	t.Logf("flat growEntries allocation = %d bytes, segmented allocation = %d bytes", flatAlloc, segAlloc)
	if segAlloc >= flatAlloc {
		t.Fatalf("segmented allocation %d >= flat allocation %d", segAlloc, flatAlloc)
	}
	if want := int64(total) * int64(Entry{}.size()); l.bytes != want {
		t.Fatalf("segmented logical bytes = %d, want %d", l.bytes, want)
	}
	if len(l.segments) != (total+maxSegmentEntries-1)/maxSegmentEntries {
		t.Fatalf("segments = %d", len(l.segments))
	}
}

// TestConfigMaxLogBytesValidation rejects negative and absurd budgets while
// zero selects the default. | TestConfigMaxLogBytesValidation 拒绝负值与荒谬预算，
// 零值选择默认值。
func TestConfigMaxLogBytesValidation(t *testing.T) {
	base := func() Config {
		return Config{ID: 1, Storage: NewMemStorage(), FSM: noopFSM{}}
	}
	cfg := base()
	cfg.MaxLogBytes = -1
	cfg.defaults()
	if err := cfg.validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("negative MaxLogBytes error = %v, want ErrInvalidConfig", err)
	}
	cfg = base()
	cfg.MaxLogBytes = maxLogBytesLimit + 1
	cfg.defaults()
	if err := cfg.validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("oversized MaxLogBytes error = %v, want ErrInvalidConfig", err)
	}
	cfg = base()
	cfg.defaults()
	if cfg.MaxLogBytes != defaultMaxLogBytes {
		t.Fatalf("default MaxLogBytes = %d, want %d", cfg.MaxLogBytes, defaultMaxLogBytes)
	}
	if err := cfg.validate(); err != nil {
		t.Fatalf("default config validation: %v", err)
	}
}

// TestAppendNormalChunkBudgetBackpressure verifies that a batch larger than the
// remaining log budget is split, that a transient rejection surfaces as
// ErrBusy, and that an oversized proposal surfaces as ErrTooLarge without
// failing the node. | TestAppendNormalChunkBudgetBackpressure 验证大于剩余日志预算的
// 分批会被拆分，临时拒绝表现为 ErrBusy，超大提案表现为 ErrTooLarge 且不会让节点失败。
func TestAppendNormalChunkBudgetBackpressure(t *testing.T) {
	l, err := newLog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var signals atomic.Int32
	l.setLimits(1_000, 0, func() { signals.Add(1) })
	n := &Node{
		id:            1,
		state:         StateLeader,
		term:          1,
		log:           l,
		metrics:       newMetrics(),
		futures:       newFutureStore(),
		progress:      map[NodeID]*progress{},
		persistNotify: make(chan struct{}, 1),
	}
	// Each 400-byte proposal costs 448 estimated bytes; two fit in 1000, the
	// third does not. | 每条 400 字节提案估算 448 字节；1000 字节预算容纳两条，第三条
	// 放不下。
	batch := []*proposal{
		newProposal(make([]byte, 400), true),
		newProposal(make([]byte, 400), true),
		newProposal(make([]byte, 400), true),
	}
	n.appendNormalChunk(batch)
	resolved := 0
	for _, p := range batch {
		select {
		case res := <-p.future.ch:
			if res.err != nil {
				if !errors.Is(res.err, ErrBusy) && !errors.Is(res.err, ErrTooLarge) {
					t.Fatalf("proposal error = %v, want ErrBusy/ErrTooLarge", res.err)
				}
			}
			resolved++
		default:
		}
	}
	if resolved != 1 {
		t.Fatalf("resolved proposals = %d, want 1 rejected", resolved)
	}
	if signals.Load() == 0 {
		t.Fatal("budget rejection did not request compaction")
	}
	if n.Err() != nil {
		t.Fatalf("budget rejection failed the node: %v", n.Err())
	}
	// A proposal larger than the whole budget can never fit. | 超过整体预算的提案永远
	// 放不下。
	huge := newProposal(make([]byte, 2_000), true)
	n.appendNormalChunk([]*proposal{huge})
	select {
	case res := <-huge.future.ch:
		if !errors.Is(res.err, ErrTooLarge) {
			t.Fatalf("oversized proposal error = %v, want ErrTooLarge", res.err)
		}
	default:
		t.Fatal("oversized proposal future was not resolved")
	}
	if n.Err() != nil {
		t.Fatalf("oversized proposal failed the node: %v", n.Err())
	}
}

// TestLogBudgetTrimsCatchUpBeforeRejecting verifies that a byte-budget append
// first releases the optional catch-up prefix covered by the snapshot, so an
// otherwise rejected append can proceed without dropping authoritative entries.
// | TestLogBudgetTrimsCatchUpBeforeRejecting 验证字节预算追加会先释放快照已覆盖的
// 可选追赶前缀，使原本会被拒绝的追加无需丢弃权威日志项即可继续。
func TestLogBudgetTrimsCatchUpBeforeRejecting(t *testing.T) {
	l, err := newLog(nil, testLogEntries(1, 1_000, 1, 64))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.compact(500, 256); err != nil {
		t.Fatal(err)
	}
	if l.firstIndex != 244 {
		t.Fatalf("catch-up firstIndex = %d, want 244", l.firstIndex)
	}
	// Exactly room for the authoritative tail plus one entry, after releasing
	// the catch-up prefix. | 恰好容纳权威尾部再加一条日志项，前提是释放追赶前缀。
	entrySize := int64(testLogEntries(1, 1, 1, 64)[0].size())
	l.setLimits(501*entrySize+logSegmentOverhead, 0, nil)
	if err := l.append(testLogEntries(1_001, 1_001, 1, 64)); err != nil {
		t.Fatalf("append with catch-up trim: %v", err)
	}
	if l.firstIndex != 501 || l.lastIndex != 1_001 {
		t.Fatalf("window [%d,%d], want [501,1001]", l.firstIndex, l.lastIndex)
	}
	if _, err := l.term(500); err != nil {
		t.Fatalf("snapshot base term: %v", err)
	}
	if _, err := l.term(499); !errors.Is(err, ErrCompacted) {
		t.Fatalf("trimmed catch-up term error = %v, want ErrCompacted", err)
	}
	if got, err := l.slice(501, 503, 0); err != nil || len(got) != 2 || got[0].Index != 501 {
		t.Fatalf("authoritative slice = %+v, %v", got, err)
	}
}

// TestNodeMaxLogBytesCompactionRecovers verifies the end-to-end backpressure
// path: a full log makes Propose return ErrBusy, the automatic snapshot
// compacts applied entries, and the retry succeeds without failing the node. |
// TestNodeMaxLogBytesCompactionRecovers 验证端到端背压路径：日志满时 Propose 返回
// ErrBusy，自动快照压缩已应用日志项，重试成功且节点不失败。
func TestNodeMaxLogBytesCompactionRecovers(t *testing.T) {
	cfg := Config{
		ID:                     1,
		Storage:                NewMemStorage(),
		FSM:                    noopFSM{},
		MaxLogBytes:            2_000,
		MaxProposalBytes:       300,
		SnapshotEntries:        8,
		SnapshotCatchUpEntries: 0,
		TickInterval:           time.Millisecond,
		HeartbeatTicks:         1,
		ElectionTicks:          10,
	}
	n, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = n.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := n.WaitReady(ctx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}
	const proposals = 40
	data := make([]byte, 300)
	busy := 0
	for i := 0; i < proposals; i++ {
		for {
			if _, err := n.Propose(ctx, data); err == nil {
				break
			} else if !errors.Is(err, ErrBusy) {
				t.Fatalf("proposal %d: %v", i, err)
			}
			busy++
			select {
			case <-ctx.Done():
				t.Fatalf("proposal %d stalled after %d busy replies: %v", i, busy, ctx.Err())
			case <-time.After(time.Millisecond):
			}
		}
	}
	if err := n.Err(); err != nil {
		t.Fatalf("node failed after budget backpressure: %v", err)
	}
	if busy == 0 {
		t.Fatal("proposals never observed log budget backpressure")
	}
}
