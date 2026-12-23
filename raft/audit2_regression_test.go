package raft

import "testing"

// limitedTransport reports a frame limit without carrying messages. |
// limitedTransport 报告帧上限但不投递消息。
type limitedTransport struct {
	Transport
	limit int64
}

// FrameLimit implements the frame limiter interface. | FrameLimit 实现帧上限接口。
func (t limitedTransport) FrameLimit() int64 { return t.limit }

// TestBatchBudgetLeavesRoomForFraming ensures a MaxBatchBytes equal to the
// transport frame limit is rejected: the encoded frame adds headers, auth and
// per-entry length prefixes, so such a batch could never be sent. |
// TestBatchBudgetLeavesRoomForFraming 保证 MaxBatchBytes 等于传输帧上限会被拒绝：
// 编码帧还要加帧头、认证与逐项长度前缀，该批次永远无法发送。
func TestBatchBudgetLeavesRoomForFraming(t *testing.T) {
	_, err := New(Config{
		ID: 1, Storage: NewMemStorage(), FSM: &noopFSM{},
		Transport:     limitedTransport{limit: 1 << 20},
		MaxBatchBytes: 1 << 20, MaxProposalBytes: (1 << 20) - entryOverhead,
	})
	if err == nil {
		t.Fatal("MaxBatchBytes equal to the frame limit was accepted")
	}
}

// TestNonSnapshotMessageCannotCarrySnapshot ensures only snapshot delivery
// messages may retain a snapshot image. Otherwise a heartbeat could pin a large
// image on the control lane while paying no receive budget. |
// TestNonSnapshotMessageCannotCarrySnapshot 保证只有快照投递消息可以保留快照镜像。
// 否则心跳可在控制通道钉住大镜像却不付接收预算。
func TestNonSnapshotMessageCannotCarrySnapshot(t *testing.T) {
	img := &Snapshot{Index: 1, Term: 1, Data: make([]byte, 1<<20)}
	for _, typ := range []MessageType{MsgHeartbeat, MsgVote, MsgApp, MsgReadIndex} {
		m := &Message{Type: typ, Term: 1, From: 2, To: 1, Snapshot: img}
		if validInboundLimits(m, 1<<20, 1024, 1<<20) {
			t.Fatalf("%v carrying a snapshot was accepted", typ)
		}
	}
	ok := &Message{Type: MsgSnap, Term: 1, From: 2, To: 1, Snapshot: img}
	if !validInboundLimits(ok, 1<<20, 1024, 1<<20) {
		t.Fatal("MsgSnap carrying a snapshot was rejected")
	}
}

// TestMaybeAppendCommittedConflictIsRejected ensures an AppendEntries request
// that would overwrite an entry at or below the local commit index is rejected
// without touching the log. | TestMaybeAppendCommittedConflictIsRejected 保证
// 会覆盖本地提交索引及之前日志项的 AppendEntries 请求被拒绝，且不修改日志。
func TestMaybeAppendCommittedConflictIsRejected(t *testing.T) {
	l, err := newLog(nil, entriesRange(1, 4, 1))
	if err != nil {
		t.Fatal(err)
	}
	before := l.lastIndex
	conflicting := []Entry{{Index: 2, Term: 2}, {Index: 3, Term: 2}}
	_, _, truncated, c := l.maybeAppendCommitted(1, 1, 3, 2, conflicting)
	if c == nil || !c.committed {
		t.Fatalf("conflict = %+v, want a committed-truncation conflict", c)
	}
	if truncated != 0 || l.lastIndex != before {
		t.Fatalf("log mutated: truncated=%d last=%d want %d", truncated, l.lastIndex, before)
	}
	if term, _ := l.term(2); term != 1 {
		t.Fatalf("committed entry term = %d, want 1", term)
	}
}

// TestMaybeAppendAboveCommittedStillTruncates ensures ordinary uncommitted
// conflicts keep their normal truncate-and-append behavior. |
// TestMaybeAppendAboveCommittedStillTruncates 保证普通未提交冲突仍按截断后追加处理。
func TestMaybeAppendAboveCommittedStillTruncates(t *testing.T) {
	l, err := newLog(nil, entriesRange(1, 5, 1))
	if err != nil {
		t.Fatal(err)
	}
	conflicting := []Entry{{Index: 3, Term: 2}, {Index: 4, Term: 2}}
	last, _, truncated, c := l.maybeAppendCommitted(2, 1, 4, 2, conflicting)
	if c != nil {
		t.Fatalf("unexpected conflict: %+v", c)
	}
	if truncated != 3 || last != 4 {
		t.Fatalf("truncated=%d last=%d, want 3 and 4", truncated, last)
	}
	if term, _ := l.term(3); term != 2 {
		t.Fatalf("entry 3 term = %d, want 2", term)
	}
}

// TestMaybeAppendAtCommittedIsAllowed ensures an identical entry at the commit
// index is still accepted (it does not truncate anything). |
// TestMaybeAppendAtCommittedIsAllowed 保证提交索引处的相同日志项仍被接受（不发生
// 截断）。
func TestMaybeAppendAtCommittedIsAllowed(t *testing.T) {
	l, err := newLog(nil, entriesRange(1, 4, 1))
	if err != nil {
		t.Fatal(err)
	}
	same := []Entry{{Index: 2, Term: 1}, {Index: 3, Term: 2}}
	last, _, truncated, c := l.maybeAppendCommitted(1, 1, 3, 2, same)
	if c != nil {
		t.Fatalf("unexpected conflict: %+v", c)
	}
	// Index 2 matches; index 3 conflicts above the commit index and is replaced.
	if truncated != 3 || last != 3 {
		t.Fatalf("truncated=%d last=%d, want 3 and 3", truncated, last)
	}
}
