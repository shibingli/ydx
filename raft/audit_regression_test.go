package raft

import (
	"errors"
	"testing"
	"time"
)

// Regression tests for the 2026-12 audit: term-space exhaustion, transfer
// lease suppression, lost-ack liveness, forwarded-read rejection, oversized
// read batches and batch/proposal budget cross-validation.

// TestTermCeilingIsRejected: a single frame must not consume the term space.
func TestTermCeilingIsRejected(t *testing.T) {
	for _, term := range []uint64{maxCounter, maxCounter - 1, maxCounter - 2} {
		// maxCounter itself is the ceiling; anything at or above it (and, by the
		// jump guard, anything far beyond the current term) must be rejected at
		// ingress. | maxCounter 本身即上限；等于或超过它的值（以及远超当前任期的
		// 跳变）必须在入口拒绝。
		m := &Message{Type: MsgVote, From: 2, To: 1, Term: term, LogTerm: term, LogIndex: term - 1}
		if got := validInbound(m); got {
			t.Fatalf("validInbound accepted term %d", term)
		}
	}
	ok := &Message{Type: MsgVote, From: 2, To: 1, Term: 7, LogTerm: 7, LogIndex: 6}
	if !validInbound(ok) {
		t.Fatal("validInbound rejected an ordinary vote")
	}
}

// TestTermJumpIsDropped: the event loop drops a message whose term is far beyond
// the local term instead of adopting it. | 事件循环丢弃任期远超本地的消息，而不是
// 采纳它。
func TestTermJumpIsDropped(t *testing.T) {
	n := &Node{
		id: 1, state: StateFollower, term: 3, metrics: newMetrics(),
		conf: newMembership([]NodeID{1, 2, 3}, nil, nil),
	}
	n.termAtomic.Store(3)
	n.step(&Message{Type: MsgVote, From: 2, To: 1, Term: maxTermJump + 4,
		LogTerm: 1, LogIndex: 1})
	if n.term != 3 {
		t.Fatalf("term advanced to %d after a jump beyond maxTermJump", n.term)
	}
}

// TestTransferAbortKeepsLeaseSuppressed: once TimeoutNow was sent, an aborted
// transfer must not let a later heartbeat round publish a lease that could serve
// stale reads. | 一旦发送过 TimeoutNow，中止的转移不得让后续心跳轮次发布可能返回
// 过期读的租约。
func TestTransferAbortKeepsLeaseSuppressed(t *testing.T) {
	n := &Node{
		id:             1,
		state:          StateLeader,
		term:           5,
		committed:      10,
		termStartIndex: 1,
		electionTicks:  10,
		tickInterval:   time.Millisecond,
		metrics:        newMetrics(),
		conf:           newMembership([]NodeID{1, 2, 3}, nil, nil),
		progress: map[NodeID]*progress{
			2: newProgress(11, 8, 1<<20),
			3: newProgress(11, 8, 1<<20),
		},
	}
	n.stateAtomic.Store(uint32(StateLeader))
	n.termAtomic.Store(5)
	n.commitAtomic.Store(10)
	n.leadTransferee = 2
	n.sendTimeoutNow()
	if !n.transferLeaseBlocked {
		t.Fatal("sendTimeoutNow did not suppress the lease")
	}
	n.abortTransfer(nil)
	r := &readRound{id: 1, index: 10, startedAt: time.Now(),
		acks: map[NodeID]uint64{1: ^uint64(0)}}
	n.readRound = r
	n.confirmReadRound(r, ^uint64(0))
	if !n.leaseUntil.IsZero() {
		t.Fatalf("lease was re-published after an aborted transfer: %v", n.leaseUntil)
	}
	if _, ok := n.leaseReadFast(); ok {
		t.Fatal("lease fast path served after an aborted transfer")
	}
}

// TestLostAppendAckIsReprobed: when the last AppendEntries response is lost, the
// heartbeat response must trigger an empty append at the sent tail so the
// follower can acknowledge the suffix. | 最后一条 AppendEntries 响应丢失时，心跳
// 响应必须在已发送尾部触发空追加，使跟随者能够确认后缀。
func TestLostAppendAckIsReprobed(t *testing.T) {
	l, err := newLog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.append([]Entry{{Index: 1, Term: 1, Type: EntryNormal, Data: []byte("x")}}); err != nil {
		t.Fatal(err)
	}
	n := &Node{
		id: 1, state: StateLeader, term: 1, log: l, metrics: newMetrics(),
		maxBatchEntries: 128, maxBatchBytes: 1 << 20,
		maxInflightMsgs: 512, maxInflightBytes: 16 << 20,
		conf:     newMembership([]NodeID{1, 2}, nil, nil),
		progress: map[NodeID]*progress{2: newProgress(1, 512, 16<<20)},
	}
	n.stateAtomic.Store(uint32(StateLeader))
	n.termAtomic.Store(1)
	n.maybeSendAppend(2)
	pr := n.progress[2]
	if pr.next != 2 {
		t.Fatalf("send state next=%d, want 2", pr.next)
	}
	n.outBuf = n.outBuf[:0]
	// The append response is lost; the follower reports a tail of 1, which is
	// exactly next-1, so the old rewind heuristic never fires. |
	// 追加响应丢失；跟随者报告尾部为 1，正好等于 next-1，旧的回退启发式不会触发。
	n.handleHeartbeatResp(&Message{
		Type: MsgHeartbeatResp, From: 2, To: 1, Term: 1,
		Index: 1, LogIndex: 0, Commit: 1,
	})
	found := false
	for i := range n.outBuf {
		m := &n.outBuf[i]
		if m.Type == MsgApp && len(m.Entries) == 0 && m.LogIndex == 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("no empty append probe after a lost ack: out=%d", len(n.outBuf))
	}
}

// TestForwardedReadRejectAfterLeaderChange: a rejection must end its callers even
// when the leader changed while the reply was in flight. | 即使应答在途期间领导者
// 变化，拒绝也必须结束调用方。
func TestForwardedReadRejectAfterLeaderChange(t *testing.T) {
	n := &Node{
		id:          2,
		term:        6,
		leader:      1,
		metrics:     newMetrics(),
		remoteReads: newRemoteReadStore(),
		remoteEpoch: 0x1122334455667788,
	}
	n.termAtomic.Store(6)
	n.leaderAtomic.Store(1)
	id := n.remoteReadSeq.Add(1)
	ch := n.remoteReads.add(id)
	ctx := encodeRemoteReadContext(n.remoteEpoch, id)
	n.leader = 3
	n.leaderAtomic.Store(3)
	n.handleReadIndexBatchResp(&Message{
		Type: MsgReadIndexBatchResp, From: 1, To: 2, Term: 6,
		Reject: true, Index: 3, Context: ctx,
	})
	select {
	case r := <-ch:
		if r.err == nil {
			t.Fatalf("reject delivered as a successful index %d", r.index)
		}
	case <-time.After(time.Second):
		t.Fatal("reject from the former leader was dropped; caller stayed parked")
	}
}

// TestOversizedReadBatchIsRejected: a batch above the leader's MaxReadBatch is
// answered with a rejection so callers retry instead of timing out. | 超过领导者
// MaxReadBatch 的合批以拒绝应答，使调用方重试而不是超时。
func TestOversizedReadBatchIsRejected(t *testing.T) {
	n := &Node{
		id: 1, state: StateLeader, term: 5, committed: 10, termStartIndex: 1,
		metrics: newMetrics(),
		conf:    newMembership([]NodeID{1, 2, 3}, nil, nil),
		progress: map[NodeID]*progress{
			2: newProgress(11, 8, 1<<20),
			3: newProgress(11, 8, 1<<20),
		},
	}
	n.cfg.MaxReadBatch = 4
	n.stateAtomic.Store(uint32(StateLeader))
	n.termAtomic.Store(5)
	var reqs []forwardedRead
	for i := 0; i < 8; i++ {
		reqs = append(reqs, forwardedRead{id: uint64(i + 1)})
	}
	n.handleReadIndexBatch(&Message{
		Type: MsgReadIndexBatch, From: 2, To: 1, Term: 5,
		Context: encodeReadBatch(reqs, 1),
	})
	if len(n.outBuf) != 1 || !n.outBuf[0].Reject {
		t.Fatalf("oversized batch produced %d messages, want one rejection", len(n.outBuf))
	}
}

// TestProposalBudgetExceedsBatchIsRejected: a proposal budget that cannot fit one
// batch would let the largest proposals be sent once and dropped forever. |
// 无法放入单批的提案预算会让最大的提案被发送一次后永久丢弃。
func TestProposalBudgetExceedsBatchIsRejected(t *testing.T) {
	cfg := Config{
		ID: 1, Storage: NewMemStorage(), FSM: noopFSM{},
		MaxBatchBytes: 1 << 20, MaxProposalBytes: 1 << 20,
	}
	if err := cfg.validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("validate err = %v, want ErrInvalidConfig", err)
	}
}

type noopFSM struct{}

func (noopFSM) Apply(uint64, uint64, []byte) any { return nil }
func (noopFSM) Snapshot() ([]byte, error)        { return nil, nil }
func (noopFSM) Restore([]byte) error             { return nil }
