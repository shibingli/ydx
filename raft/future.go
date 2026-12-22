package raft

import (
	"container/heap"
	"context"
	"sync"
	"sync/atomic"
)

// Result is the outcome of a committed proposal. | Result 是已提交提案的结果。
type Result struct {
	Value any
	Index uint64
	Term  uint64
}

// futureResult is the channel payload. | futureResult 是通道载荷。
type futureResult struct {
	err    error
	result Result
}

// Future waits for a proposal to be committed and applied. The zero value is
// not usable. | Future 等待提案被提交并应用。零值不可用。
type Future struct {
	ch    chan futureResult
	index atomic.Uint64
	term  atomic.Uint64
}

// newFuture builds a one-shot future. | newFuture 构建一次性 Future。
func newFuture(index, term uint64) *Future {
	f := &Future{ch: make(chan futureResult, 1)}
	f.index.Store(index)
	f.term.Store(term)
	return f
}

// getFuture returns a reusable future for a synchronous Propose. | getFuture 为同步
// Propose 返回可复用的 Future。
func (n *Node) getFuture() *Future {
	if v := n.futurePool.Get(); v != nil {
		f := v.(*Future)
		f.index.Store(0)
		f.term.Store(0)
		return f
	}
	return newFuture(0, 0)
}

// putFuture recycles a future after its only waiter received the outcome. The
// channel is drained defensively; Propose never recycles a future after a
// context cancellation because a late delivery may still target it. | putFuture
// 在唯一等待者收到结果后回收 Future。防御性地排空通道；Propose 在上下文取消后
// 不回收，因为迟到的投递仍可能指向它。
func (n *Node) putFuture(f *Future) {
	if f == nil {
		return
	}
	select {
	case <-f.ch:
	default:
	}
	f.index.Store(0)
	f.term.Store(0)
	n.futurePool.Put(f)
}

// Index returns the log index assigned to the proposal. The value is stored
// atomically and is safe to read concurrently with the Raft event loop. It is
// zero until the proposal enters the local log (the leader may still be
// batching it) and stays zero when the proposal failed before that point; once
// Wait returns success it is the committed entry index. Reading Index before
// Wait completes therefore yields either zero or the eventual index, never a
// partially published value. | Index 返回分配给提案的日志索引。该值以原子方式存储，
// 可与 Raft 事件循环并发读取。在提案进入本地日志前（领导者可能仍在合批）为零；
// 提案在那之前失败时也保持为零；Wait 成功返回后即为已提交日志项索引。因此在 Wait
// 完成前读取 Index 只会得到零或最终索引，绝不会读到部分发布的值。
func (f *Future) Index() uint64 { return f.index.Load() }

// Term returns the term in which the proposal was appended. Like Index, it is
// stored atomically, is zero until the proposal enters the local log, and is
// final once Wait returns success. | Term 返回提案追加时的任期。与 Index 一样以
// 原子方式存储：提案进入本地日志前为零，Wait 成功返回后为最终值。
func (f *Future) Term() uint64 { return f.term.Load() }

// Wait blocks until the proposal is applied, fails, or ctx expires. A canceled
// context only stops waiting; a proposal that already entered the log keeps
// replicating and may still commit. The returned Result carries the final Index
// and Term for a successful outcome. | Wait 阻塞到提案被应用、失败或 ctx 到期。
// 上下文取消只停止等待；已经进入日志的提案会继续复制，仍可能提交。成功结果的
// Result 携带最终的 Index 与 Term。
func (f *Future) Wait(ctx context.Context) (Result, error) {
	if f == nil {
		return Result{}, ErrProposalDropped
	}
	// Pipelined clients almost always wait on a future that already completed.
	// A non-blocking receive avoids the much heavier multi-case select on that
	// path. | 流水线客户端等待的 Future 通常已经完成；非阻塞接收避免该路径上更重的
	// 多路 select。
	select {
	case r := <-f.ch:
		return r.result, r.err
	default:
	}
	// A context without cancellation (Background, TODO, or a plain deadline-free
	// context) cannot abort the wait, so a plain receive avoids selectgo on the
	// blocking path. | 不可取消的上下文（Background、TODO 或无截止时间）无法中止
	// 等待，因此阻塞路径用普通接收即可，省去 selectgo。
	if ctx.Done() == nil {
		r := <-f.ch
		return r.result, r.err
	}
	select {
	case r := <-f.ch:
		return r.result, r.err
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
}

// deliver records a successful outcome. | deliver 记录成功结果。
func (f *Future) deliver(value any) {
	select {
	case f.ch <- futureResult{result: Result{Index: f.index.Load(), Term: f.term.Load(), Value: value}}:
	default:
	}
}

// fail records a failure. | fail 记录失败。
func (f *Future) fail(err error) {
	if err == nil {
		err = ErrProposalDropped
	}
	select {
	case f.ch <- futureResult{err: err}:
	default:
	}
}

// futureEntry is one taken future paired with its log index. | futureEntry 是取出
// 的 Future 及其日志索引。
type futureEntry struct {
	future *Future
	index  uint64
}

// futureStore tracks proposals by log index. Apply runs on its own goroutine,
// so the store is the synchronization point between apply and the Raft loop.
// A min-heap of indices lets takeRange visit only futures in the applied range
// instead of scanning every shard map; deep pipelines otherwise spent most of
// apply CPU walking tens of thousands of out-of-range entries. The waiting
// counter is the apply fast-path short circuit: followers and batches without
// proposals never touch the lock. | futureStore 按日志索引跟踪提案。Apply 在独立
// 协程运行，因此该存储是 apply 与 Raft 循环之间的同步点。索引最小堆让 takeRange
// 只访问已应用区间内的 Future，而不是扫描每个分片 map；深流水线否则会把大部分
// apply CPU 花在遍历数万个区间外条目上。等待计数是 apply 快路径的短路条件：没有提案
// 的跟随者与批次从不触碰锁。
type futureStore struct {
	mu      sync.Mutex
	entries map[uint64]*Future
	pending futureIndexHeap
	waiting atomic.Int64
	// scratch is reused by the single apply goroutine when it takes a range of
	// futures, so a batch with waiters does not allocate a slice per apply task.
	// | scratch 由唯一的 apply 协程复用，用于一次取出区间 Future，使有待处理提案的
	// 批次不再为每个 apply 任务分配切片。
	scratch []futureEntry
}

// futureIndexHeap is a min-heap of log indexes. Entries removed by take() or a
// leadership change are skipped lazily when they reach the top. |
// futureIndexHeap 是日志索引的最小堆。被 take() 或领导权变化移除的条目在到达堆顶时
// 惰性跳过。
type futureIndexHeap []uint64

func (h futureIndexHeap) Len() int           { return len(h) }
func (h futureIndexHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h futureIndexHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *futureIndexHeap) Push(x any)        { *h = append(*h, x.(uint64)) }
func (h *futureIndexHeap) Pop() any {
	old := *h
	n := len(old)
	v := old[n-1]
	*h = old[:n-1]
	return v
}

// newFutureStore returns an empty store. | newFutureStore 返回空存储。
func newFutureStore() *futureStore {
	return &futureStore{entries: make(map[uint64]*Future)}
}

// compactHeapLocked rebuilds the index heap from live entries when stale
// entries outnumber them. Called with mu held. | compactHeapLocked 在陈旧条目多于
// 存活条目时从存活项重建索引堆；调用方必须持有 mu。
func (s *futureStore) compactHeapLocked() {
	if len(s.pending) <= 2*len(s.entries)+1024 {
		return
	}
	s.pending = s.pending[:0]
	for index := range s.entries {
		s.pending = append(s.pending, index)
	}
	heap.Init(&s.pending)
}

// add registers f. A later proposal at the same index supersedes and fails the
// earlier one instead of silently orphaning its waiter. | add 注册 f。同一索引的
// 后续提案会取代先前提案，并使先前的 Future 失败，而不是静默遗弃其等待者。
func (s *futureStore) add(f *Future) {
	index := f.index.Load()
	s.mu.Lock()
	if old := s.entries[index]; old != nil {
		// The replaced future is failed and removed from the count by the same
		// registration, so waiters still equal map entries. | 被取代的 Future 在同一次
		// 注册中失败并计入移除，等待计数因此始终等于映射条目数。
		old.fail(ErrProposalDropped)
	} else {
		s.waiting.Add(1)
	}
	s.entries[index] = f
	heap.Push(&s.pending, index)
	s.compactHeapLocked()
	s.mu.Unlock()
}

// hasWaiting reports whether any proposal future is registered. Apply uses it
// to skip every per-entry lookup when no caller waits, which is the common
// follower and internal-entry path. | hasWaiting 报告是否注册了提案 Future。
// apply 用它跳过无人等待时的逐条查询，这是跟随者与内部日志项的常见路径。
func (s *futureStore) hasWaiting() bool { return s.waiting.Load() > 0 }

// take removes and returns the future at index. | take 移除并返回 index 处的 Future。
func (s *futureStore) take(index uint64) *Future {
	s.mu.Lock()
	f := s.entries[index]
	if f != nil {
		delete(s.entries, index)
		s.waiting.Add(-1)
		s.compactHeapLocked()
	}
	s.mu.Unlock()
	return f
}

// takeRange removes every future whose index is in [start, end] and appends
// them to dst. Apply calls it once per batch. The min-heap makes the cost
// proportional to futures in the range rather than to every in-flight future. |
// takeRange 移除索引在 [start, end] 内的所有 Future 并追加到 dst。apply 每批次
// 调用一次。最小堆使成本与区间内的 Future 数量成正比，而不是与全部在途 Future 成
// 正比。
func (s *futureStore) takeRange(start, end uint64, dst []futureEntry) []futureEntry {
	if start > end || !s.hasWaiting() {
		return dst
	}
	s.mu.Lock()
	var deferred []uint64
	for len(s.pending) > 0 {
		top := s.pending[0]
		if top > end {
			break
		}
		heap.Pop(&s.pending)
		if top < start {
			// Keep lower indexes registered: they may belong to a future a later
			// take() still needs, and the apply range can legitimately start above
			// them. Re-push after the range pass so they do not block access to the
			// requested range. | 保留更低索引：它们可能属于之后 take() 仍需要的 Future，
			// 且已应用区间可以合法地从它们之上开始。区间遍历后重新压入，避免阻塞请求区间。
			deferred = append(deferred, top)
			continue
		}
		f := s.entries[top]
		if f == nil {
			continue
		}
		delete(s.entries, top)
		s.waiting.Add(-1)
		dst = append(dst, futureEntry{future: f, index: top})
	}
	for _, index := range deferred {
		heap.Push(&s.pending, index)
	}
	s.compactHeapLocked()
	s.mu.Unlock()
	return dst
}

// failFrom fails every future at or after index. | failFrom 使 index 及之后的每个
// Future 失败。
func (s *futureStore) failFrom(index uint64, err error) {
	s.mu.Lock()
	for idx, f := range s.entries {
		if idx >= index {
			delete(s.entries, idx)
			s.waiting.Add(-1)
			f.fail(err)
		}
	}
	s.compactHeapLocked()
	s.mu.Unlock()
}

// failAll fails every registered future and returns how many were failed, so
// callers can report an accurate futures_failed counter instead of one event
// per leadership change. | failAll 使所有已注册 Future 失败，并返回失败数量，使
// 调用方能够报告准确的 futures_failed 计数，而不是每次领导权变化记一次事件。
func (s *futureStore) failAll(err error) int {
	s.mu.Lock()
	n := len(s.entries)
	for idx, f := range s.entries {
		delete(s.entries, idx)
		f.fail(err)
	}
	s.waiting.Store(0)
	s.pending = s.pending[:0]
	s.mu.Unlock()
	return n
}
