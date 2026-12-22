package raft

import (
	"context"
	"errors"
	"testing"
	"time"
)

// noopApplyFSM is an allocation-free state machine for apply hot-path tests. |
// noopApplyFSM 是用于 apply 热路径测试的零分配状态机。
type noopApplyFSM struct{}

// Apply implements FSM. | Apply 实现 FSM。
func (noopApplyFSM) Apply(index, term uint64, data []byte) any { return nil }

// Snapshot implements FSM. | Snapshot 实现 FSM。
func (noopApplyFSM) Snapshot() ([]byte, error) { return nil, nil }

// Restore implements FSM. | Restore 实现 FSM。
func (noopApplyFSM) Restore(data []byte) error { return nil }

// panicApplyFSM panics on the configured index. | panicApplyFSM 在指定索引上 panic。
type panicApplyFSM struct {
	panicAt uint64
}

// Apply implements FSM. | Apply 实现 FSM。
func (f panicApplyFSM) Apply(index, term uint64, data []byte) any {
	if index == f.panicAt {
		panic("apply boom")
	}
	return index
}

// Snapshot implements FSM. | Snapshot 实现 FSM。
func (f panicApplyFSM) Snapshot() ([]byte, error) { return nil, nil }

// Restore implements FSM. | Restore 实现 FSM。
func (f panicApplyFSM) Restore(data []byte) error { return nil }

// badBatchFSM returns the wrong number of batch values. | badBatchFSM 返回错误
// 数量的批次值。
type badBatchFSM struct{}

// Apply implements FSM. | Apply 实现 FSM。
func (badBatchFSM) Apply(index, term uint64, data []byte) any { return nil }

// Snapshot implements FSM. | Snapshot 实现 FSM。
func (badBatchFSM) Snapshot() ([]byte, error) { return nil, nil }

// Restore implements FSM. | Restore 实现 FSM。
func (badBatchFSM) Restore(data []byte) error { return nil }

// ApplyBatch implements BatchFSM with an empty result. | ApplyBatch 以空结果实现
// BatchFSM。
func (badBatchFSM) ApplyBatch(entries []Entry) []any { return nil }

// newApplyNode builds an unstarted node for direct apply tests. | newApplyNode
// 构建用于直接 apply 测试的未启动节点。
func newApplyNode(t *testing.T, fsm FSM, entries []Entry) *Node {
	t.Helper()
	log, err := newLog(nil, entries)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		id:            1,
		state:         StateLeader,
		term:          2,
		fsm:           fsm,
		log:           log,
		metrics:       newMetrics(),
		futures:       newFutureStore(),
		remoteReads:   newRemoteReadStore(),
		appliedNotify: newAppliedNotifier(),
		applyQueue:    newApplyQueue(),
		conf:          newMembership([]NodeID{1}, nil, nil),
		progress:      make(map[NodeID]*progress),
		fatalCh:       make(chan error, 1),
		stopCh:        make(chan struct{}),
	}
	n.stateAtomic.Store(uint32(StateLeader))
	n.termAtomic.Store(2)
	return n
}

// TestApplyEntriesDeliversRangeFutures verifies one batched range lookup
// resolves proposal futures in index order with their FSM values, and publishes
// applied progress for the task. | TestApplyEntriesDeliversRangeFutures 验证一次
// 区间查询按索引顺序以 FSM 返回值完成提案 Future，并为该任务发布 applied 进度。
func TestApplyEntriesDeliversRangeFutures(t *testing.T) {
	entries := []Entry{
		{Index: 10, Term: 2, Type: EntryNormal, Data: []byte("a=1")},
		{Index: 11, Term: 2, Type: EntryNoop},
		{Index: 12, Term: 2, Type: EntryNormal, Data: []byte("b=2")},
	}
	n := newApplyNode(t, newKVFSM(), nil)
	first := newFuture(10, 2)
	second := newFuture(12, 2)
	n.futures.add(first)
	n.futures.add(second)
	if !n.applyEntries(entries) {
		t.Fatal("applyEntries stopped")
	}
	res, err := first.Wait(context.Background())
	if err != nil || res.Index != 10 || res.Value != "1" {
		t.Fatalf("first future = %+v, %v; want index 10 value 1", res, err)
	}
	res, err = second.Wait(context.Background())
	if err != nil || res.Index != 12 || res.Value != "2" {
		t.Fatalf("second future = %+v, %v; want index 12 value 2", res, err)
	}
	if got := n.applied.Load(); got != 12 {
		t.Fatalf("applied = %d, want 12", got)
	}
	if got := n.appliedTerm; got != 2 {
		t.Fatalf("appliedTerm = %d, want 2", got)
	}
	if n.futures.hasWaiting() {
		t.Fatal("future store still reports waiters after delivery")
	}
}

// TestApplyEntriesNoFutureAllocs verifies the waiter-count short circuit keeps
// the empty-FSM/noop path allocation free. | TestApplyEntriesNoFutureAllocs 验证
// 等待计数短路使空 FSM/noop 路径保持零分配。
func TestApplyEntriesNoFutureAllocs(t *testing.T) {
	entries := []Entry{
		{Index: 1, Term: 2, Type: EntryNoop},
		{Index: 2, Term: 2, Type: EntryNoop},
		{Index: 3, Term: 2, Type: EntryNoop},
	}
	n := newApplyNode(t, noopApplyFSM{}, nil)
	if n.futures.hasWaiting() {
		t.Fatal("unexpected waiter")
	}
	allocs := testing.AllocsPerRun(100, func() {
		if !n.applyEntries(entries) {
			t.Fatal("applyEntries stopped")
		}
	})
	if allocs != 0 {
		t.Fatalf("noop apply allocated %v objects per run, want 0", allocs)
	}
}

// TestApplyPanicFailsTakenFutures verifies a panic after futures were taken in
// one range lookup still resolves them instead of orphaning their waiters. |
// TestApplyPanicFailsTakenFutures 验证区间查询已取出 Future 后发生 panic 仍会结束
// 它们，而不是遗弃等待者。
func TestApplyPanicFailsTakenFutures(t *testing.T) {
	entries := []Entry{
		{Index: 20, Term: 2, Type: EntryNormal, Data: []byte("ok")},
		{Index: 21, Term: 2, Type: EntryNormal, Data: []byte("boom")},
	}
	n := newApplyNode(t, panicApplyFSM{panicAt: 21}, nil)
	first := newFuture(20, 2)
	second := newFuture(21, 2)
	n.futures.add(first)
	n.futures.add(second)
	if n.applyEntries(entries) {
		t.Fatal("applyEntries reported success after a panic")
	}
	res, err := first.Wait(context.Background())
	if err != nil || res.Index != 20 {
		t.Fatalf("first future = %+v, %v; want successful index 20", res, err)
	}
	if _, err := second.Wait(context.Background()); !errors.Is(err, ErrFSMPanic) {
		t.Fatalf("second future error = %v, want ErrFSMPanic", err)
	}
	select {
	case err := <-n.fatalCh:
		if !errors.Is(err, ErrFSMPanic) {
			t.Fatalf("fatal error = %v, want ErrFSMPanic", err)
		}
	case <-time.After(time.Second):
		t.Fatal("panic did not become fatal")
	}
}

// TestApplyBatchLengthMismatchFailsTakenFutures verifies a malformed BatchFSM
// result resolves futures that were already taken from the store. |
// TestApplyBatchLengthMismatchFailsTakenFutures 验证畸形的 BatchFSM 结果会结束已从
// 存储取出的 Future。
func TestApplyBatchLengthMismatchFailsTakenFutures(t *testing.T) {
	entries := []Entry{{Index: 40, Term: 2, Type: EntryNormal, Data: []byte("x")}}
	n := newApplyNode(t, badBatchFSM{}, nil)
	f := newFuture(40, 2)
	n.futures.add(f)
	if n.applyEntries(entries) {
		t.Fatal("applyEntries accepted a malformed batch result")
	}
	if _, err := f.Wait(context.Background()); !errors.Is(err, ErrFSMPanic) {
		t.Fatalf("future error = %v, want ErrFSMPanic", err)
	}
	if n.futures.hasWaiting() {
		t.Fatal("future store still reports waiters")
	}
}

// TestFutureStoreTakeRange verifies range removal keeps out-of-range waiters and
// maintains the waiter count used by the short circuit. | TestFutureStoreTakeRange
// 验证区间移除保留区间外等待者，并维护短路使用的等待计数。
func TestFutureStoreTakeRange(t *testing.T) {
	s := newFutureStore()
	outsideBefore := newFuture(5, 1)
	inside := newFuture(10, 1)
	insideSecond := newFuture(11, 1)
	outsideAfter := newFuture(20, 1)
	for _, f := range []*Future{outsideBefore, inside, insideSecond, outsideAfter} {
		s.add(f)
	}
	if got := s.waiting.Load(); got != 4 {
		t.Fatalf("waiting = %d, want 4", got)
	}
	taken := s.takeRange(10, 11, nil)
	if len(taken) != 2 {
		t.Fatalf("takeRange returned %d futures, want 2", len(taken))
	}
	if got := s.waiting.Load(); got != 2 {
		t.Fatalf("waiting after range = %d, want 2", got)
	}
	if f := s.take(5); f != outsideBefore {
		t.Fatalf("take(5) = %p, want %p", f, outsideBefore)
	}
	if f := s.take(20); f != outsideAfter {
		t.Fatalf("take(20) = %p, want %p", f, outsideAfter)
	}
	if s.hasWaiting() {
		t.Fatal("store still reports waiters")
	}
}

// TestFutureLeadershipLoss verifies queued proposal futures fail with the
// leadership-loss error and the waiter count returns to zero. |
// TestFutureLeadershipLoss 验证排队的提案 Future 以领导权丢失错误失败，且等待计数
// 归零。
func TestFutureLeadershipLoss(t *testing.T) {
	s := newFutureStore()
	first := newFuture(30, 2)
	second := newFuture(31, 2)
	s.add(first)
	s.add(second)
	if failed := s.failAll(ErrLeadershipLost); failed != 2 {
		t.Fatalf("failAll reported %d, want 2", failed)
	}
	if _, err := first.Wait(context.Background()); !errors.Is(err, ErrLeadershipLost) {
		t.Fatalf("first future error = %v, want ErrLeadershipLost", err)
	}
	if _, err := second.Wait(context.Background()); !errors.Is(err, ErrLeadershipLost) {
		t.Fatalf("second future error = %v, want ErrLeadershipLost", err)
	}
	if s.hasWaiting() {
		t.Fatal("store still reports waiters after leadership loss")
	}
}

// TestApplyPublishesPerTaskProgress verifies an apply task is capped at the
// batch bound and that each completed task publishes applied and wakes a
// WaitApplied call inside the next task. | TestApplyPublishesPerTaskProgress 验证
// apply 任务受批次上限约束，且每个完成的任务都会发布 applied，并唤醒等待下一任务的
// WaitApplied 调用。
func TestApplyPublishesPerTaskProgress(t *testing.T) {
	const total = 1300
	entries := entriesRange(1, total, 2)
	n := newApplyNode(t, noopApplyFSM{}, entries)
	n.committed = total
	n.persistedIndex = total
	n.sentApplied = 0

	n.advanceApply()
	task, ok := n.applyQueue.pop()
	if !ok {
		t.Fatal("advanceApply queued no task")
	}
	if got := len(task.entries); got != maxApplyBatchEntries {
		t.Fatalf("task entries = %d, want %d", got, maxApplyBatchEntries)
	}
	if got := n.sentApplied; got != maxApplyBatchEntries {
		t.Fatalf("sentApplied = %d, want %d", got, maxApplyBatchEntries)
	}

	waiterDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		waiterDone <- n.WaitApplied(ctx, maxApplyBatchEntries+1)
	}()
	if !n.processApplyTask(task) {
		t.Fatal("first apply task stopped")
	}
	if got := n.applied.Load(); got != maxApplyBatchEntries {
		t.Fatalf("applied after first task = %d, want %d", got, maxApplyBatchEntries)
	}
	select {
	case err := <-waiterDone:
		t.Fatalf("waiter for the next task returned early: %v", err)
	default:
	}

	n.advanceApply()
	second, ok := n.applyQueue.pop()
	if !ok {
		t.Fatal("second advanceApply queued no task")
	}
	if !n.processApplyTask(second) {
		t.Fatal("second apply task stopped")
	}
	if got := n.applied.Load(); got != 2*maxApplyBatchEntries {
		t.Fatalf("applied after second task = %d, want %d", got, 2*maxApplyBatchEntries)
	}
	select {
	case err := <-waiterDone:
		if err != nil {
			t.Fatalf("WaitApplied: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitApplied did not wake after applied advanced")
	}
}
