package raft

import (
	"context"
	"io"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/shibingli/ydx/errs"
)

// appliedNotifier wakes WaitApplied callers without polling. The waiter count
// keeps the apply hot path free of channel allocation when nobody is waiting.
// | appliedNotifier 唤醒 WaitApplied 调用方，无需轮询。等待者计数让无人等待时的
// apply 热路径不再分配通道。
type appliedNotifier struct {
	ch      chan struct{}
	mu      sync.Mutex
	waiters atomic.Int32
}

// newAppliedNotifier returns an open notifier. | newAppliedNotifier 返回打开的
// 通知器。
func newAppliedNotifier() *appliedNotifier {
	return &appliedNotifier{ch: make(chan struct{})}
}

// notify releases every current waiter. | notify 释放所有当前等待者。
func (a *appliedNotifier) notify() {
	if a.waiters.Load() == 0 {
		return
	}
	a.mu.Lock()
	if a.waiters.Load() > 0 {
		close(a.ch)
		a.ch = make(chan struct{})
	}
	a.mu.Unlock()
}

// wait blocks until ready reports true, the notifier fires, stop closes, or ctx
// expires. The readiness check runs under the same lock that notify uses, which
// closes the lost-wakeup window between observing applied and capturing the
// channel. | wait 阻塞到 ready 为真、通知触发、stop 关闭或 ctx 到期。就绪检查与
// notify 使用同一把锁，消除了“观察到 applied 后、捕获通道前”丢失唤醒的窗口。
func (a *appliedNotifier) wait(ctx context.Context, stop <-chan struct{}, ready func() bool) error {
	a.mu.Lock()
	// Register before the readiness check. A notifier that misses this waiter
	// must have observed applied before the registration, so the check below
	// sees it; registering after the check would reopen the lost-wakeup window.
	// | 先登记再检查就绪。错过该等待者的通知器必然在登记前已观察到 applied，
	// 因此下面的检查必定看到它；若在检查后才登记，就会重新打开丢失唤醒的窗口。
	a.waiters.Add(1)
	if ready() {
		a.waiters.Add(-1)
		a.mu.Unlock()
		return nil
	}
	ch := a.ch
	a.mu.Unlock()
	var err error
	select {
	case <-ch:
	case <-stop:
		err = ErrStopped
	case <-ctx.Done():
		err = ctx.Err()
	}
	a.waiters.Add(-1)
	return err
}

// maxApplyBatchEntries bounds one apply task. A smaller task publishes applied
// progress and wakes WaitApplied callers more often, while still giving
// BatchFSM a meaningful batch; a huge task would hide the whole committed
// backlog behind one publication. | maxApplyBatchEntries 限制单个 apply 任务。
// 更小的任务会更频繁地发布 applied 进度并唤醒 WaitApplied 调用方，同时仍为
// BatchFSM 提供有意义的批次；超大任务会让整个已提交积压隐藏在一次发布之后。
const maxApplyBatchEntries = 512

// applyTask is a committed batch or a snapshot restore. | applyTask 是已提交批次或
// 快照还原。
type applyTask struct {
	snapshot      *Snapshot
	snapshotReady chan struct{}
	// snapshotFile is a staged raw payload to restore from; when set, snapshot
	// holds metadata only. | snapshotFile 是待还原的暂存原始负载；非空时 snapshot
	// 只携带元数据。
	snapshotFile string
	entries      []Entry
}

// applyQueue is an unbounded handoff from the event loop to the apply worker.
// It never blocks the event loop, so heartbeats keep flowing while a slow FSM
// falls behind. | applyQueue 是事件循环到 apply 协程的无界交接。它从不阻塞事件
// 循环，因此慢 FSM 落后时心跳仍能流动。
type applyQueue struct {
	notify chan struct{}
	tasks  []applyTask
	// bytes and maxBytes bound the decoded entries retained by the handoff.
	// A slow FSM would otherwise let the event loop push every committed entry
	// into an unbounded slice; maxBytes supplies backpressure while the entries
	// remain safely in the log. | bytes 与 maxBytes 约束交接保留的已解码日志项。
	// 否则慢 FSM 会让事件循环把每个已提交项推进无界切片；maxBytes 提供背压，日志项
	// 仍安全地留在日志中。
	bytes    int64
	maxBytes int64
	mu       sync.Mutex
	closed   bool
}

// newApplyQueue returns an empty queue. A non-positive maxBytes disables the
// byte cap for memory-only tests and single-node harnesses. | newApplyQueue
// 返回空队列。maxBytes 非正时关闭字节上限，供纯内存测试与单节点 harness 使用。
func newApplyQueue(maxBytes ...int64) *applyQueue {
	q := &applyQueue{notify: make(chan struct{}, 1)}
	if len(maxBytes) > 0 {
		q.maxBytes = maxBytes[0]
	}
	return q
}

// applyTaskBytes estimates the decoded bytes retained by one task. | applyTaskBytes
// 估算一个任务保留的解码字节。
func applyTaskBytes(t applyTask) int64 {
	if t.snapshot != nil {
		return int64(len(t.snapshot.Data)) + 64
	}
	total := int64(0)
	for i := range t.entries {
		total += int64(t.entries[i].size())
	}
	return total
}

// push appends a task without blocking. It returns false when the entry budget
// is full and the caller must retry after the apply worker drains a task. One
// task is always admitted when the queue is empty so a single batch larger than
// the budget cannot deadlock progress. Snapshots are always admitted because
// they are already committed and bounded by the snapshot receive limit. |
// push 非阻塞追加任务；日志项预算已满时返回 false，调用方须在 apply 协程排空一个
// 任务后重试。队列为空时总允许一个任务，避免单批大于预算时永久无法推进。快照总是
// 允许，因为它已经提交且受快照接收上限约束。
func (q *applyQueue) push(t applyTask) bool {
	size := applyTaskBytes(t)
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return false
	}
	if t.snapshot == nil && q.maxBytes > 0 && len(q.tasks) > 0 &&
		q.bytes+size > q.maxBytes {
		q.mu.Unlock()
		return false
	}
	q.tasks = append(q.tasks, t)
	q.bytes += size
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return true
}

// pop removes the oldest task and releases its byte charge. | pop 移除最旧任务并
// 释放其字节记账。
func (q *applyQueue) pop() (applyTask, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.tasks) == 0 {
		return applyTask{}, false
	}
	t := q.tasks[0]
	q.tasks[0] = applyTask{}
	q.tasks = q.tasks[1:]
	q.bytes -= applyTaskBytes(t)
	if q.bytes < 0 {
		q.bytes = 0
	}
	if len(q.tasks) == 0 {
		q.tasks = nil
	}
	return t, true
}

// close discards pending tasks. | close 丢弃待处理任务。
func (q *applyQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.tasks = nil
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// applyLoop is the only goroutine that calls FSM.Apply, FSM.Snapshot and
// FSM.Restore. This serialization is the state machine's ordering guarantee.
// | applyLoop 是唯一调用 FSM.Apply、FSM.Snapshot 与 FSM.Restore 的协程。该串行化
// 是状态机的顺序保证。
func (n *Node) applyLoop() {
	defer n.wg.Done()
	snapshotting := false
	var pending *snapshotRequest
	for {
		select {
		case <-n.snapshotDoneCh:
			snapshotting = false
		default:
		}
		if !snapshotting && pending != nil {
			req := pending
			pending = nil
			if n.createSnapshot(req) {
				snapshotting = true
			}
		}
		if task, ok := n.applyQueue.pop(); ok {
			// Wake the event loop so a range deferred by the byte budget can be
			// handed off while this task is being applied. |
			// 唤醒事件循环，使因字节预算而推迟的区间可在本任务应用期间交接。
			select {
			case n.applyProgressCh <- struct{}{}:
			default:
			}
			if !n.processApplyTask(task) {
				return
			}
			if !snapshotting && n.shouldSnapshot() {
				snapshotting = n.createSnapshot(nil)
			}
			continue
		}
		select {
		case <-n.stopCh:
			if pending != nil {
				sendErr(pending.done, ErrStopped)
			}
			return
		case <-n.applyQueue.notify:
		case req := <-n.applySnapshotCh:
			if snapshotting {
				// An automatic capture is in flight. Remember this request and
				// start it after the completion signal; otherwise two captures
				// could race with one shared node-level snapshot state. The event
				// loop serializes manual requests, so there is at most one.
				// | 自动捕获仍在进行。记住该请求并在完成信号后启动；否则两次捕获
				// 会与共享的节点级快照状态竞争。事件循环已串行化手动请求，因此至多
				// 一个。
				if pending != nil {
					sendErr(pending.done, ErrSnapshotOutOfDate)
				}
				pending = req
				continue
			}
			if n.createSnapshot(req) {
				snapshotting = true
			}
		case <-n.snapshotDoneCh:
			snapshotting = false
			if pending != nil {
				req := pending
				pending = nil
				if n.createSnapshot(req) {
					snapshotting = true
				}
			}
		}
	}
}

// processApplyTask applies one queued task. It returns false when the worker must
// stop. | processApplyTask 应用一个排队任务；需要停止协程时返回 false。
func (n *Node) processApplyTask(task applyTask) bool {
	if task.snapshot != nil {
		if task.snapshotReady != nil {
			select {
			case <-task.snapshotReady:
			case <-n.stopCh:
				return false
			}
		}
		var err error
		if task.snapshotFile != "" {
			file, openErr := os.Open(task.snapshotFile)
			if openErr != nil {
				err = openErr
			} else {
				var payload io.Reader = file
				if size := task.snapshot.dataSize; size > 0 {
					// Bound the non-streaming fallback by the declared payload; it
					// must never grow into an unbounded read. | 用声明的负载长度约束
					// 非流式回退，绝不能变成无界读取。
					payload = io.LimitReader(file, size)
				}
				err = n.restoreFromSafe(payload)
				_ = file.Close()
			}
			_ = os.Remove(task.snapshotFile)
		} else {
			// In-memory or already-final file-backed image; the latter streams
			// through the authenticating reader without leaving plaintext on disk.
			// | 内存镜像或已定稿的文件镜像；后者经认证读取器流式还原，磁盘上不留明文。
			err = n.restoreSnapshot(task.snapshot)
		}
		if err != nil {
			n.metrics.applyErrors.Add(1)
			n.fatal(errs.Wrap(err, ErrFSMPanic))
			return false
		}
		if task.snapshot.Index > n.applied.Load() {
			n.applied.Store(task.snapshot.Index)
		}
		n.appliedTerm = task.snapshot.Term
		n.appliedNotify.notify()
		return true
	}
	if len(task.entries) == 0 {
		return true
	}
	if !n.applyEntries(task.entries) {
		return false
	}
	return true
}

// applyEntries applies a contiguous committed batch and resolves proposal
// futures. A panic in user code stops the node instead of corrupting ordering.
// | applyEntries 应用连续已提交批次并完成提案 Future。用户代码 panic 会停止节点，
// 而不是破坏顺序。
func (n *Node) applyEntries(entries []Entry) bool {
	if len(entries) == 0 {
		return true
	}
	// Take every proposal future for this contiguous range in one pass. Without
	// registered waiters the store is untouched, which removes a shard lock and
	// map lookup per entry from the follower and internal-entry path. | 一次取出
	// 该连续区间内的全部提案 Future。没有注册等待者时不触碰存储，从而从跟随者与内部
	// 日志项路径上移除逐条的锁与映射查询。
	var pending []futureEntry
	delivered := 0
	if n.futures.hasWaiting() {
		// Clear pointers retained by a previous early return before reusing the
		// scratch capacity. | 复用 scratch 容量前清空上次提前返回遗留的指针。
		clear(n.futures.scratch)
		pending = n.futures.takeRange(entries[0].Index, entries[len(entries)-1].Index, n.futures.scratch[:0])
		n.futures.scratch = pending
		if len(pending) > 1 {
			slices.SortFunc(pending, func(a, b futureEntry) int {
				switch {
				case a.index < b.index:
					return -1
				case a.index > b.index:
					return 1
				default:
					return 0
				}
			})
		}
	}
	defer func() {
		if r := recover(); r != nil {
			// Futures already removed from the store must not be orphaned when the
			// FSM panics: the fatal shutdown only resolves futures still
			// registered there. | FSM panic 时，已经从存储取出的 Future 不得被遗弃；
			// 致命停机只会结束仍注册在存储中的 Future。
			for ; delivered < len(pending); delivered++ {
				pending[delivered].future.fail(errs.Detail(ErrFSMPanic, "%v", r))
			}
			n.metrics.applyErrors.Add(1)
			n.fatal(errs.Detail(ErrFSMPanic, "%v", r))
		}
	}()
	batchFSM, ok := n.fsm.(BatchFSM)
	var normals []Entry
	var values []any
	if ok {
		allNormal := true
		for i := range entries {
			if entries[i].Type != EntryNormal {
				allNormal = false
				break
			}
		}
		if allNormal {
			// The common case is a pure command batch; pass the caller's slice
			// directly instead of allocating a copy. | 常见情况是纯命令批次；直接
			// 传递调用方切片，避免复制分配。
			normals = entries
		} else {
			normals = make([]Entry, 0, len(entries))
			for i := range entries {
				if entries[i].Type == EntryNormal {
					normals = append(normals, entries[i])
				}
			}
		}
		if len(normals) > 0 {
			values = batchFSM.ApplyBatch(normals)
			if len(values) != len(normals) {
				err := errs.Detail(ErrFSMPanic, "ApplyBatch returned %d values for %d entries",
					len(values), len(normals))
				// The batch failed before any value was delivered; taken futures are
				// no longer in the store and must be failed here. | 批次在任何值投递
				// 前失败；已取出的 Future 不在存储中，必须在这里结束。
				for ; delivered < len(pending); delivered++ {
					pending[delivered].future.fail(err)
				}
				n.metrics.applyErrors.Add(1)
				n.fatal(err)
				return false
			}
		}
	}
	valueIndex := 0
	for i := range entries {
		if i > 0 && i&1023 == 0 && n.stopped.Load() {
			// Shutdown is in progress. Do not keep Close waiting for a large
			// committed backlog; failWaiters has already resolved its futures.
			// Taken futures must be resolved here because they are no longer in
			// the store for failWaiters to find. | 正在关闭。不要让 Close 等待大量
			// 已提交积压；failWaiters 已结束其 Future。已取出的 Future 不在存储中，
			// failWaiters 找不到它们，因此必须在这里结束。
			for ; delivered < len(pending); delivered++ {
				pending[delivered].future.fail(ErrStopped)
			}
			return false
		}
		e := &entries[i]
		var value any
		if e.Type == EntryNormal {
			if ok {
				if valueIndex < len(values) {
					value = values[valueIndex]
				}
			} else {
				value = n.fsm.Apply(e.Index, e.Term, e.Data)
			}
			valueIndex++
		}
		if delivered < len(pending) && pending[delivered].index == e.Index {
			pending[delivered].future.deliver(value)
			delivered++
		}
		n.appliedTerm = e.Term
	}
	// A future outside the applied range or in an index gap would otherwise wait
	// forever; fail it instead of leaving it taken-but-undelivered. | 超出已应用
	// 区间或落在索引空洞中的 Future 会永久等待；使其失败，而不是让它处于已取出但
	// 未投递的状态。
	for ; delivered < len(pending); delivered++ {
		pending[delivered].future.fail(ErrProposalDropped)
	}
	clear(pending)
	n.futures.scratch = pending[:0]
	last := entries[len(entries)-1]
	n.applied.Store(last.Index)
	n.appliedNotify.notify()
	n.metrics.applies.Add(uint64(len(entries)))
	n.metrics.applyBatches.Add(1)
	return true
}

// restoreSafe wraps FSM.Restore with panic containment. | restoreSafe 用 panic 隔离
// 包装 FSM.Restore。
func (n *Node) restoreSafe(data []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errs.Detail(ErrFSMPanic, "restore: %v", r)
		}
	}()
	return n.fsm.Restore(data)
}

// restoreFromSafe streams a snapshot into the FSM when it implements
// StreamingRestoreFSM, otherwise it loads the bounded image and calls Restore.
// | restoreFromSafe 在 FSM 实现 StreamingRestoreFSM 时流式还原，否则加载有界镜像
// 并调用 Restore。
func (n *Node) restoreFromSafe(r io.Reader) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errs.Detail(ErrFSMPanic, "restore: %v", r)
		}
	}()
	if stream, ok := n.fsm.(StreamingRestoreFSM); ok {
		return stream.RestoreFrom(r)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	return n.fsm.Restore(data)
}

// advanceApply hands newly committed entries to the apply worker. | advanceApply
// 将新提交的日志项交给 apply 协程。
func (n *Node) advanceApply() {
	// Only apply entries that are durable locally. The leader's commit index is
	// already bounded by persistedIndex, but a follower adopts the leader's
	// commit index with an append that may still be in the persist queue; applying
	// it first would let a crash lose an entry whose effects were already visible.
	// | 只应用本地已持久化的日志项。领导者的提交索引已受 persistedIndex 约束，但
	// 跟随者会在追加仍排队持久化时采用领导者提交索引；先应用会让崩溃丢失一个副作用
	// 已经可见的日志项。
	limit := n.committed
	if limit > n.persistedIndex {
		limit = n.persistedIndex
	}
	if limit <= n.sentApplied {
		return
	}
	start := n.sentApplied + 1
	if start < n.log.firstIndex {
		start = n.log.firstIndex
	}
	if start > limit {
		n.sentApplied = limit
		return
	}
	end := limit + 1
	if end-start > maxApplyBatchEntries {
		end = start + maxApplyBatchEntries
	}
	entries, err := n.log.slice(start, end, 0)
	if err != nil {
		n.fatal(err)
		return
	}
	if len(entries) == 0 {
		n.sentApplied = limit
		return
	}
	if !n.applyQueue.push(applyTask{entries: entries}) {
		// The apply worker is behind and its byte budget is full. Leave
		// sentApplied unchanged so this range is retried after the worker frees
		// space; the committed entries stay in the log and are never dropped. |
		// apply 协程落后且字节预算已满。保持 sentApplied 不变，让该区间在工作协程
		// 释放空间后重试；已提交日志项留在日志中，绝不会被丢弃。
		return
	}
	n.sentApplied = entries[len(entries)-1].Index
}
