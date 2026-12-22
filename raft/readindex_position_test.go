package raft

import (
	"context"
	"testing"
	"time"
)

// TestStaleHeartbeatAckCannotConfirmNewerRead reproduces the read-position
// invariant: a ReadIndex call that joins an already-open round must not be
// released by an acknowledgement produced by a heartbeat sent before the call.
// Only a heartbeat carrying the read's own position can confirm it. |
// TestStaleHeartbeatAckCannotConfirmNewerRead 复现读位置不变量：加入已打开轮次的
// ReadIndex 不得被读调用之前发出的心跳所产生的 ACK 放行；只有携带该读自身位置的
// 心跳才能确认它。
func TestStaleHeartbeatAckCannotConfirmNewerRead(t *testing.T) {
	n := &Node{
		id:             1,
		state:          StateLeader,
		term:           5,
		committed:      10,
		termStartIndex: 1,
		electionTicks:  10,
		tickInterval:   time.Millisecond,
		cfg:            Config{DisableLeaseRead: true},
		conf:           newMembership([]NodeID{1, 2, 3}, nil, nil),
		progress: map[NodeID]*progress{
			2: newProgress(10, 1, 1),
			3: newProgress(10, 1, 1),
		},
		metrics: newMetrics(),
	}
	n.startReadRound()
	if len(n.outBuf) != 2 {
		t.Fatalf("round heartbeats = %d, want 2", len(n.outBuf))
	}
	staleContext := append([]byte(nil), n.outBuf[0].Context...)
	staleID, stalePos, ok := decodeRoundContext(staleContext)
	if !ok {
		t.Fatalf("bad round context %v", staleContext)
	}
	n.outBuf = n.outBuf[:0]

	done := make(chan readResult, 1)
	n.handleRead(&readRequest{done: done})
	if len(n.outBuf) != 0 {
		t.Fatalf("read emitted %d heartbeats before the loop advanced the round", len(n.outBuf))
	}
	if n.readRound == nil {
		t.Fatal("read did not join the active round")
	}
	if n.readRound.pendingPos <= stalePos {
		t.Fatalf("read position %d did not advance past stale position %d", n.readRound.pendingPos, stalePos)
	}

	// An ACK that echoes the heartbeat sent before the read must not release it. |
	// 回显读调用之前心跳的 ACK 不得放行该读。
	n.ackReadRound(2, staleContext)
	select {
	case res := <-done:
		t.Fatalf("read released by stale ACK (round %d pos %d): %+v", staleID, stalePos, res)
	default:
	}

	n.advanceReadRound()
	if len(n.outBuf) != 2 {
		t.Fatalf("advance heartbeats = %d, want 2", len(n.outBuf))
	}
	freshContext := append([]byte(nil), n.outBuf[0].Context...)
	if _, pos, ok := decodeRoundContext(freshContext); !ok || pos < n.readRound.pendingPos {
		t.Fatalf("fresh heartbeat context %v does not cover pending position %d", freshContext, n.readRound.pendingPos)
	}
	n.ackReadRound(2, freshContext)
	select {
	case res := <-done:
		if res.err != nil || res.index != 10 {
			t.Fatalf("read result = %+v, want index 10", res)
		}
	case <-time.After(time.Second):
		t.Fatal("read not released after a fresh quorum ACK")
	}
}

// TestLeaseReadFastPathUsesPublishedDeadline verifies the lock-free lease path
// serves the atomic commit index without entering the event loop and is closed
// by an active transfer or an expired deadline. |
// TestLeaseReadFastPathUsesPublishedDeadline 验证无锁租约路径不进入事件循环即返回
// 原子提交索引，并在转移激活或租约到期时关闭。
func TestLeaseReadFastPathUsesPublishedDeadline(t *testing.T) {
	n := &Node{
		id:             1,
		state:          StateLeader,
		term:           5,
		committed:      10,
		termStartIndex: 1,
		metrics:        newMetrics(),
	}
	n.stateAtomic.Store(uint32(StateLeader))
	n.commitAtomic.Store(12)
	n.leaseUntil = time.Now().Add(time.Second)
	n.publishLease()
	index, err := n.ReadIndex(context.Background())
	if err != nil || index != 12 {
		t.Fatalf("fast lease read = %d, %v; want 12", index, err)
	}
	n.transferActive.Store(true)
	if _, ok := n.leaseReadFast(); ok {
		t.Fatal("lease fast path served a read during an active transfer")
	}
	n.transferActive.Store(false)
	n.leaseUntil = time.Now().Add(-time.Millisecond)
	n.publishLease()
	if _, ok := n.leaseReadFast(); ok {
		t.Fatal("lease fast path served an expired lease")
	}
}

// TestTransferRoundDoesNotExtendLease verifies a quorum round completed while a
// leadership transfer is active cannot recreate the lease that the transfer
// start deliberately cleared, and that abort/resolve clear any stale lease. |
// TestTransferRoundDoesNotExtendLease 验证转移期间完成的法定人数轮次无法重建转移
// 开始时特意清除的租约，并验证 abort/resolve 会清除陈旧租约。
func TestTransferRoundDoesNotExtendLease(t *testing.T) {
	n := &Node{
		id:             1,
		state:          StateLeader,
		term:           5,
		committed:      10,
		termStartIndex: 1,
		electionTicks:  10,
		tickInterval:   time.Millisecond,
		leadTransferee: 2,
		metrics:        newMetrics(),
	}
	n.transferActive.Store(true)
	r := &readRound{id: 1, index: 10, startedAt: time.Now(), acks: map[NodeID]uint64{1: ^uint64(0)}}
	n.readRound = r
	n.confirmReadRound(r, ^uint64(0))
	if !n.leaseUntil.IsZero() {
		t.Fatalf("transfer round extended lease to %v", n.leaseUntil)
	}

	n.leaseUntil = time.Now().Add(time.Second)
	n.transferWaiters = append(n.transferWaiters, make(chan error, 1))
	n.abortTransfer(nil)
	if !n.leaseUntil.IsZero() {
		t.Fatalf("abortTransfer left lease at %v", n.leaseUntil)
	}

	n.leaseUntil = time.Now().Add(time.Second)
	n.resolveTransfer(nil)
	if !n.leaseUntil.IsZero() {
		t.Fatalf("resolveTransfer left lease at %v", n.leaseUntil)
	}
}
