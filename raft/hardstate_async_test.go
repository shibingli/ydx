package raft

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// recordingHSStorage is a HardStateStorage test double. It records every
// durable snapshot in call order. | recordingHSStorage 是 HardStateStorage 测试
// 替身，按调用顺序记录每次持久快照。
type recordingHSStorage struct {
	err    error
	writes []HardState
	mu     sync.Mutex
}

// Load implements Storage. | Load 实现 Storage。
func (s *recordingHSStorage) Load() (Recovery, error) { return Recovery{}, nil }

// Persist implements Storage. | Persist 实现 Storage。
func (s *recordingHSStorage) Persist(batch PersistBatch) error { return nil }

// Compact implements Storage. | Compact 实现 Storage。
func (s *recordingHSStorage) Compact(index uint64) error { return nil }

// Close implements Storage. | Close 实现 Storage。
func (s *recordingHSStorage) Close() error { return nil }

// PersistHardState implements HardStateStorage. | PersistHardState 实现
// HardStateStorage。
func (s *recordingHSStorage) PersistHardState(hs *HardState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.writes = append(s.writes, *hs)
	return nil
}

// snapshot returns a copy of the recorded writes. | snapshot 返回已记录写入的副本。
func (s *recordingHSStorage) snapshot() []HardState {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]HardState, len(s.writes))
	copy(out, s.writes)
	return out
}

// newHardStateTestNode builds an unstarted node whose dedicated hard-state
// writer can be driven directly by tests. | newHardStateTestNode 构建未启动节点，
// 其专用硬状态写协程可由测试直接驱动。
func newHardStateTestNode(t *testing.T, store Storage) *Node {
	t.Helper()
	log, err := newLog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	conf := newMembership([]NodeID{1, 2, 3}, nil, nil)
	n := &Node{
		id:              1,
		storage:         store,
		hardStateAsync:  true,
		term:            1,
		vote:            0,
		cfg:             Config{TickInterval: time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8},
		tickInterval:    time.Millisecond,
		electionTicks:   8,
		metrics:         newMetrics(),
		futures:         newFutureStore(),
		remoteReads:     newRemoteReadStore(),
		appliedNotify:   newAppliedNotifier(),
		hardStateNotify: make(chan struct{}, 1),
		hardStateAckCh:  make(chan hardStateAck, 16),
		persistNotify:   make(chan struct{}, 1),
		persistAckCh:    make(chan persistAck, 16),
		fatalCh:         make(chan error, 1),
		stopCh:          make(chan struct{}),
		log:             log,
		conf:            conf,
		confBase:        conf,
		progress:        make(map[NodeID]*progress),
		votes:           make(map[NodeID]bool),
		preVotes:        make(map[NodeID]bool),
	}
	n.termAtomic.Store(1)
	n.stateAtomic.Store(uint32(StateFollower))
	return n
}

// TestHardStateQueueCoalescesNewest verifies a stalled hard-state writer keeps
// one queued snapshot and that acknowledging the merged sequence releases every
// superseded waiter. | TestHardStateQueueCoalescesNewest 验证停滞的硬状态写协程
// 只保留一个排队快照，且合并序号的确认会放行全部被取代的等待者。
func TestHardStateQueueCoalescesNewest(t *testing.T) {
	n := newHardStateTestNode(t, &recordingHSStorage{})
	var released int
	for i := uint64(1); i <= 1000; i++ {
		seq := hardStateSeqFlag | i
		n.hardStateSeq = i
		n.deferAction(seq, func(error) { released++ })
		n.enqueueHardState(hardStateRequest{seq: seq, hs: HardState{Term: i, Commit: i}})
	}
	n.hardStateMu.Lock()
	queued := append([]hardStateRequest(nil), n.hardStateQueue...)
	n.hardStateMu.Unlock()
	if len(queued) != 1 {
		t.Fatalf("queued hard-state snapshots = %d, want 1", len(queued))
	}
	if queued[0].seq != hardStateSeqFlag|1000 || queued[0].hs.Term != 1000 || queued[0].hs.Commit != 1000 {
		t.Fatalf("queued snapshot = %+v, want newest term/commit", queued[0])
	}
	n.handleHardStateAck(hardStateAck{seq: queued[0].seq})
	if released != 1000 {
		t.Fatalf("released actions = %d, want 1000", released)
	}
	if len(n.pendingHardState) != 0 {
		t.Fatalf("pending hard-state actions = %d, want 0", len(n.pendingHardState))
	}
}

// TestHardStateWaiterCapFailsClosed verifies a wedged writer cannot grow the
// hard-state waiter queue without bound. | TestHardStateWaiterCapFailsClosed
// 验证卡住的写协程不能无界增长硬状态等待队列。
func TestHardStateWaiterCapFailsClosed(t *testing.T) {
	n := newHardStateTestNode(t, &recordingHSStorage{})
	n.pendingHardState = make([]deferredAction, maxPendingHardState)
	n.deferAction(hardStateSeqFlag|1, func(error) {})
	select {
	case err := <-n.fatalCh:
		if !errors.Is(err, ErrStorage) {
			t.Fatalf("fatal error = %v, want ErrStorage", err)
		}
	default:
		t.Fatal("hard-state waiter cap did not fail the node")
	}
}

// startHardStateWriter starts the dedicated writer for a test node. | startHardStateWriter
// 为测试节点启动专用写协程。
func startHardStateWriter(t *testing.T, n *Node) {
	t.Helper()
	n.wg.Add(1)
	go n.hardStateLoop()
	t.Cleanup(func() {
		if n.electionTimer != nil {
			n.stopElectionTimer()
		}
		close(n.stopCh)
		n.wg.Wait()
	})
}

// waitHardStateAck receives one writer acknowledgement. | waitHardStateAck 接收一次
// 写协程确认。
func waitHardStateAck(t *testing.T, n *Node) hardStateAck {
	t.Helper()
	select {
	case ack := <-n.hardStateAckCh:
		return ack
	case <-time.After(2 * time.Second):
		t.Fatal("hard-state write did not complete")
		return hardStateAck{}
	}
}

// TestHardStateWriterBarrier verifies term/vote/future actions wait for the
// dedicated write, and that the sequence is tagged away from WAL callbacks. |
// TestHardStateWriterBarrier 验证 term/vote/动作等待专用写入，且序号与 WAL 回调
// 通过标记隔离。
func TestHardStateWriterBarrier(t *testing.T) {
	store := &recordingHSStorage{}
	n := newHardStateTestNode(t, store)
	startHardStateWriter(t, n)
	n.vote = 2
	n.committed = 9

	seq := n.persistHardState()
	if !isHardStateSeq(seq) {
		t.Fatalf("persistHardState seq = %#x, want a tagged hard-state sequence", seq)
	}
	if len(n.pending) != 0 {
		t.Fatalf("hard-state seq leaked into the WAL pending list (%d entries)", len(n.pending))
	}
	ran := make(chan error, 1)
	n.deferAction(seq, func(err error) { ran <- err })
	if len(n.pendingHardState) != 1 {
		t.Fatalf("pendingHardState = %d, want 1", len(n.pendingHardState))
	}
	select {
	case err := <-ran:
		t.Fatalf("action ran before durability: %v", err)
	default:
	}

	ack := waitHardStateAck(t, n)
	n.handleHardStateAck(ack)
	select {
	case err := <-ran:
		if err != nil {
			t.Fatalf("action error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("action did not run after the hard-state acknowledgement")
	}
	writes := store.snapshot()
	// No log prefix is durable in this fixture (persistedIndex == 0), so the
	// independent file must not persist commit 9: a crash would otherwise apply
	// an uncommitted suffix. | 该夹具没有已持久化日志前缀（persistedIndex == 0），
	// 独立文件不得持久化 commit 9，否则崩溃后会应用未提交后缀。
	if len(writes) != 1 || writes[0].Term != 1 || writes[0].Vote != 2 || writes[0].Commit != 0 {
		t.Fatalf("writes = %+v, want one term 1 vote 2 commit 0 snapshot", writes)
	}
	if got := n.metrics.hardStateWrites.Load(); got != 1 {
		t.Fatalf("hardStateWrites = %d, want 1", got)
	}
}

// TestHardStateWriteFailureIsFatal verifies a failed dedicated write resolves
// gated actions with the error and stops the node. | TestHardStateWriteFailureIsFatal
// 验证专用写入失败会以该错误结束被门槛阻塞的动作并停止节点。
func TestHardStateWriteFailureIsFatal(t *testing.T) {
	store := &recordingHSStorage{err: errors.New("test disk failure")}
	n := newHardStateTestNode(t, store)
	startHardStateWriter(t, n)

	seq := n.persistHardState()
	ran := make(chan error, 1)
	n.deferAction(seq, func(err error) { ran <- err })
	ack := waitHardStateAck(t, n)
	n.handleHardStateAck(ack)

	select {
	case err := <-ran:
		if err == nil {
			t.Fatal("gated action ran successfully after a failed write")
		}
	case <-time.After(time.Second):
		t.Fatal("gated action was not failed")
	}
	if err := n.Err(); !errors.Is(err, ErrStorage) {
		t.Fatalf("node error = %v, want ErrStorage", err)
	}
	select {
	case err := <-n.fatalCh:
		if !errors.Is(err, ErrStorage) {
			t.Fatalf("fatal event = %v, want ErrStorage", err)
		}
	case <-time.After(time.Second):
		t.Fatal("failed hard-state write did not raise a fatal event")
	}
}

// TestVoteResponseWaitsForDurableHardState verifies a vote grant is not
// answered before the dedicated file has recorded it. | TestVoteResponseWaitsForDurableHardState
// 验证投票授权在专用文件记录前不会被应答。
func TestVoteResponseWaitsForDurableHardState(t *testing.T) {
	store := &recordingHSStorage{}
	n := newHardStateTestNode(t, store)
	startHardStateWriter(t, n)

	n.handleVote(&Message{Type: MsgVote, From: 2, To: 1, Term: 2})
	if len(n.outBuf) != 0 {
		t.Fatalf("vote response emitted before durability: %+v", n.outBuf)
	}
	deadline := time.After(2 * time.Second)
	for len(n.outBuf) == 0 {
		select {
		case ack := <-n.hardStateAckCh:
			n.handleHardStateAck(ack)
		case <-deadline:
			t.Fatal("vote response was never emitted")
		}
	}
	resp := n.outBuf[0]
	if resp.Type != MsgVoteResp || resp.Reject || resp.Term != 2 {
		t.Fatalf("response = %+v, want a granted term 2 vote response", resp)
	}
	writes := store.snapshot()
	if len(writes) == 0 {
		t.Fatal("vote granted without a durable hard-state write")
	}
	last := writes[len(writes)-1]
	if last.Term != 2 || last.Vote != 2 {
		t.Fatalf("last durable hard state = %+v, want term 2 vote 2", last)
	}
}

// TestLeaderWaitsForDurableSelfVote verifies quorum votes received while the
// candidate's own vote is still being written cannot make it leader early. |
// TestLeaderWaitsForDurableSelfVote 验证候选者自投票仍在写入时收到的多数选票
// 不能让它提前成为领导者。
func TestLeaderWaitsForDurableSelfVote(t *testing.T) {
	store := &recordingHSStorage{}
	n := newHardStateTestNode(t, store)
	n.term = 4
	n.termAtomic.Store(4)
	startHardStateWriter(t, n)

	n.startVote()
	if n.State() != StateCandidate || n.term != 5 {
		t.Fatalf("state=%s term=%d, want candidate term 5", n.State(), n.term)
	}
	if len(n.outBuf) == 0 {
		t.Fatal("vote requests were not sent")
	}
	n.votes[2] = true
	n.maybeBecomeLeader()
	if n.State() == StateLeader {
		t.Fatal("candidate became leader before its own vote was durable")
	}

	deadline := time.After(2 * time.Second)
	for n.State() != StateLeader {
		select {
		case ack := <-n.hardStateAckCh:
			n.handleHardStateAck(ack)
		case <-deadline:
			t.Fatalf("candidate did not become leader after durability (state=%s)", n.State())
		}
	}
	if got := n.term; got != 5 {
		t.Fatalf("leader term = %d, want 5", got)
	}
}

// TestHardStateWriterShutdownFlushesQueue verifies a clean Close persists the
// newest queued snapshot and never leaves a queued term unwritten. Snapshots
// coalesce, so the writer may persist fewer than one record per enqueue; every
// record must remain monotonic and the last must carry term five. |
// TestHardStateWriterShutdownFlushesQueue 验证干净 Close 会持久化最新排队快照，
// 且不会遗留未写入的任期。快照会合并，因此写协程可能少于每次入队一条记录；每条记录
// 必须保持单调，最后一条必须携带任期 5。
func TestHardStateWriterShutdownFlushesQueue(t *testing.T) {
	store := &recordingHSStorage{}
	n := newHardStateTestNode(t, store)
	n.wg.Add(1)
	go n.hardStateLoop()
	for term := uint64(2); term <= 5; term++ {
		n.term = term
		n.persistHardState()
	}
	close(n.stopCh)
	n.wg.Wait()
	writes := store.snapshot()
	if len(writes) == 0 {
		t.Fatal("no durable hard-state write")
	}
	if got := writes[len(writes)-1].Term; got != 5 {
		t.Fatalf("last durable term = %d, want 5", got)
	}
	for i := 1; i < len(writes); i++ {
		if writes[i].Term < writes[i-1].Term {
			t.Fatalf("durable terms moved backwards: %d after %d", writes[i].Term, writes[i-1].Term)
		}
	}
}

// fileTestCluster runs nodes on FileStorage so the dedicated async hard-state
// path is exercised end to end. | fileTestCluster 使用 FileStorage 运行节点，
// 端到端覆盖异步专用硬状态路径。
type fileTestCluster struct {
	t       *testing.T
	net     *MemNetwork
	nodes   map[NodeID]*Node
	stores  map[NodeID]*FileStorage
	fsms    map[NodeID]*kvFSM
	peers   []Peer
	cleanup bool
}

// newFileTestCluster starts a FileStorage-backed cluster. | newFileTestCluster
// 启动基于 FileStorage 的集群。
func newFileTestCluster(t *testing.T, size int) *fileTestCluster {
	t.Helper()
	peers := make([]Peer, size)
	for i := range peers {
		peers[i] = Peer{ID: NodeID(i + 1)}
	}
	c := &fileTestCluster{
		t:       t,
		net:     NewMemNetwork(),
		nodes:   make(map[NodeID]*Node),
		stores:  make(map[NodeID]*FileStorage),
		fsms:    make(map[NodeID]*kvFSM),
		peers:   peers,
		cleanup: true,
	}
	for _, p := range peers {
		store, err := NewFileStorage(FileStorageOptions{Dir: t.TempDir(), NoSync: true})
		if err != nil {
			t.Fatal(err)
		}
		transport, err := c.net.NewTransport(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		fsm := newKVFSM()
		node, err := New(Config{
			ID:              p.ID,
			Peers:           peers,
			Storage:         store,
			FSM:             fsm,
			Transport:       transport,
			TickInterval:    5 * time.Millisecond,
			HeartbeatTicks:  1,
			ElectionTicks:   8,
			MaxBatchEntries: 64,
		})
		if err != nil {
			t.Fatal(err)
		}
		c.nodes[p.ID] = node
		c.stores[p.ID] = store
		c.fsms[p.ID] = fsm
	}
	t.Cleanup(c.close)
	return c
}

// close shuts down the cluster and its network. | close 关闭集群及其网络。
func (c *fileTestCluster) close() {
	if !c.cleanup {
		return
	}
	c.cleanup = false
	for _, node := range c.nodes {
		_ = node.Close()
	}
	c.net.Close()
}

// waitLeader waits for exactly one leader. | waitLeader 等待恰好一个领导者。
func (c *fileTestCluster) waitLeader(timeout time.Duration) *Node {
	c.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var leader *Node
		count := 0
		for _, node := range c.nodes {
			if node.State() == StateLeader {
				leader = node
				count++
			}
		}
		if count == 1 {
			return leader
		}
		time.Sleep(5 * time.Millisecond)
	}
	c.t.Fatal("no single leader")
	return nil
}

// TestHardStateAsyncFileStorageElections verifies repeated real elections keep
// the dedicated file at or above every observed term, and that recovery merges
// it without regression. | TestHardStateAsyncFileStorageElections 验证反复真实
// 选举使专用文件不低于任何已观察任期，且恢复合并不会回退。
func TestHardStateAsyncFileStorageElections(t *testing.T) {
	c := newFileTestCluster(t, 3)
	leader := c.waitLeader(5 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	lastTerm := leader.Term()
	var failoverTotal time.Duration
	for round := 0; round < 3; round++ {
		var others []NodeID
		for id := range c.nodes {
			if id != leader.ID() {
				others = append(others, id)
			}
		}
		started := time.Now()
		c.net.Partition([]NodeID{leader.ID()}, others)
		var fresh *Node
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			for id, node := range c.nodes {
				// A previous round's leader may still report StateLeader until it
				// observes the new term after the heal. Accept only a leader whose
				// term actually advanced, otherwise map iteration order makes the
				// test flaky without testing the intended election. |
				// 上一轮的领导者可能在 heal 后尚未观察到新任期而继续报告 Leader。
				// 只接受任期确实前进的领导者，否则 map 遍历顺序会让测试偶发失败而
				// 没有测到目标选举。
				if id != leader.ID() && node.State() == StateLeader && node.Term() > lastTerm {
					fresh = node
					break
				}
			}
			if fresh != nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if fresh == nil {
			t.Fatal("majority did not elect a new leader")
		}
		failoverTotal += time.Since(started)
		c.net.Heal()
		if fresh.Term() <= lastTerm {
			t.Fatalf("round %d term %d did not advance past %d", round, fresh.Term(), lastTerm)
		}
		lastTerm = fresh.Term()
		if _, err := fresh.Propose(ctx, []byte("round=v")); err != nil {
			t.Fatalf("propose after election: %v", err)
		}
		leader = fresh
	}
	t.Logf("failover latency over %d rounds: avg=%s", 3, failoverTotal/3)
	terms := make(map[NodeID]uint64, len(c.nodes))
	for id, node := range c.nodes {
		terms[id] = node.Term()
	}
	c.close()
	for id, store := range c.stores {
		reopened, err := NewFileStorage(FileStorageOptions{Dir: store.dir, NoSync: true})
		if err != nil {
			t.Fatalf("reopen %d: %v", id, err)
		}
		rec, err := reopened.Load()
		if err != nil {
			_ = reopened.Close()
			t.Fatalf("load %d: %v", id, err)
		}
		if rec.HardState.Term < terms[id] {
			t.Fatalf("node %d recovered term %d below observed %d", id, rec.HardState.Term, terms[id])
		}
		if err := reopened.Close(); err != nil {
			t.Fatalf("close %d: %v", id, err)
		}
	}
}
