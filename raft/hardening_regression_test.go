package raft

import (
	"bytes"
	"errors"
	"testing"
)

// TestStaleLeaderPersistCannotAdvance verifies that a persistence callback
// from an older term or log generation cannot advance the current leader's
// durable prefix or its self match. | TestStaleLeaderPersistCannotAdvance 验证
// 旧任期或旧日志代次的持久化回调不能推进当前领导者的持久前缀或自身 match。
func TestStaleLeaderPersistCannotAdvance(t *testing.T) {
	n := &Node{
		id: 1, state: StateLeader, term: 7, logEpoch: 2, persistedIndex: 10,
		progress: map[NodeID]*progress{1: newProgress(1, 8, 1<<20)},
	}
	n.progress[1].match = 5
	n.applyLeaderPersist(5, 2, 200) // stale term | 旧任期
	if n.persistedIndex != 10 || n.progress[1].match != 5 {
		t.Fatalf("stale term advanced persisted=%d match=%d", n.persistedIndex, n.progress[1].match)
	}
	n.applyLeaderPersist(7, 1, 200) // stale log generation | 旧日志代次
	if n.persistedIndex != 10 || n.progress[1].match != 5 {
		t.Fatalf("stale epoch advanced persisted=%d match=%d", n.persistedIndex, n.progress[1].match)
	}
	n.applyLeaderPersist(7, 2, 150)
	if n.persistedIndex != 150 || n.progress[1].match != 150 {
		t.Fatalf("current term did not advance persisted=%d match=%d", n.persistedIndex, n.progress[1].match)
	}
}

// TestControlWaitersBounded verifies that concurrent Campaign and Snapshot
// callers cannot grow the event-loop waiter slices without bound. |
// TestControlWaitersBounded 验证并发的 Campaign 与 Snapshot 调用者不能无界增长
// 事件循环的等待者切片。
func TestControlWaitersBounded(t *testing.T) {
	n := &Node{id: 1, conf: newMembership([]NodeID{1}, nil, nil)}
	n.campaignWaiters = make([]chan error, maxControlWaiters)
	campaign := &campaignRequest{done: make(chan error, 1)}
	n.handleCampaignRequest(campaign)
	select {
	case err := <-campaign.done:
		if !errors.Is(err, ErrTooManyWaiters) {
			t.Fatalf("campaign err = %v, want ErrTooManyWaiters", err)
		}
	default:
		t.Fatal("campaign waiter was queued beyond the bound")
	}

	snapNode := &Node{id: 1, snapshotting: true, stopCh: make(chan struct{})}
	snapNode.snapshotWaiters = make([]chan error, maxControlWaiters)
	snapshot := &snapshotRequest{done: make(chan error, 1)}
	snapNode.handleSnapshotRequest(snapshot)
	select {
	case err := <-snapshot.done:
		if !errors.Is(err, ErrTooManyWaiters) {
			t.Fatalf("snapshot err = %v, want ErrTooManyWaiters", err)
		}
	default:
		t.Fatal("snapshot waiter was queued beyond the bound")
	}
}

// TestHardStateDurableCapsCommit verifies that independent HARDSTATE and WAL
// batches never persist a commit beyond the durable log prefix they cover. |
// TestHardStateDurableCapsCommit 验证独立 HARDSTATE 与 WAL 批次绝不持久化超出其
// 覆盖的持久日志前缀的 commit。
func TestHardStateDurableCapsCommit(t *testing.T) {
	n := newHardStateTestNode(t, &recordingHSStorage{})
	n.committed = 9
	n.persistedIndex = 5
	if hs := n.hardStateDurable(0); hs.Commit != 5 {
		t.Fatalf("independent commit = %d, want 5", hs.Commit)
	}
	if hs := n.hardStateDurable(7); hs.Commit != 7 {
		t.Fatalf("batch commit = %d, want 7 (durable prefix plus batch)", hs.Commit)
	}
	n.persistedIndex = 10
	if hs := n.hardStateDurable(0); hs.Commit != 9 {
		t.Fatalf("commit = %d, want 9 when the prefix covers it", hs.Commit)
	}
}

// TestLogAppendRejectsTermRegression verifies that a term regression cannot
// enter the in-memory log, where it would poison every later restart. |
// TestLogAppendRejectsTermRegression 验证任期回退无法进入内存日志，否则会毒化之后
// 的每次重启。
func TestLogAppendRejectsTermRegression(t *testing.T) {
	l, err := newLog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.append([]Entry{{Index: 1, Term: 5}, {Index: 2, Term: 5}}); err != nil {
		t.Fatal(err)
	}
	err = l.append([]Entry{{Index: 3, Term: 4}})
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("append term regression err = %v, want ErrCorrupt", err)
	}
	if l.lastIndex != 2 {
		t.Fatalf("lastIndex = %d, want 2 after a rejected append", l.lastIndex)
	}
}

// TestValidInboundRejectsDecreasingEntryTerms verifies the ingress check used
// for authenticated but faulty peers. | TestValidInboundRejectsDecreasingEntryTerms
// 验证针对已认证但故障对端的入口检查。
func TestValidInboundRejectsDecreasingEntryTerms(t *testing.T) {
	good := &Message{
		Type: MsgApp, Term: 5, LogIndex: 10, LogTerm: 5,
		Entries: []Entry{{Index: 11, Term: 5}, {Index: 12, Term: 5}},
	}
	if !validInbound(good) {
		t.Fatal("valid increasing terms rejected")
	}
	bad := &Message{
		Type: MsgApp, Term: 5, LogIndex: 10, LogTerm: 5,
		Entries: []Entry{{Index: 11, Term: 5}, {Index: 12, Term: 4}},
	}
	if validInbound(bad) {
		t.Fatal("decreasing entry terms accepted")
	}
}

// TestFileStorageFactoryIsolatesSharedSnapshotDir verifies that two groups
// given the same base SnapshotDir cannot read each other's images. |
// TestFileStorageFactoryIsolatesSharedSnapshotDir 验证两个组共享同一基线
// SnapshotDir 时不能读取对方的镜像。
func TestFileStorageFactoryIsolatesSharedSnapshotDir(t *testing.T) {
	base := t.TempDir()
	shared := t.TempDir()
	factory := FileStorageFactory(base, FileStorageOptions{Dir: base, SnapshotDir: shared, NoSync: true})
	storeA, err := factory(1)
	if err != nil {
		t.Fatal(err)
	}
	storeB, err := factory(2)
	if err != nil {
		t.Fatal(err)
	}
	snapA := &Snapshot{Index: 3, Term: 1, ConfState: ConfState{Voters: []NodeID{1}}, Data: []byte("GROUP-A")}
	snapB := &Snapshot{Index: 3, Term: 1, ConfState: ConfState{Voters: []NodeID{1}}, Data: []byte("GROUP-B")}
	if err := storeA.Persist(PersistBatch{HardState: &HardState{Term: 1}, Snapshot: snapA}); err != nil {
		t.Fatal(err)
	}
	if err := storeB.Persist(PersistBatch{HardState: &HardState{Term: 1}, Snapshot: snapB}); err != nil {
		t.Fatal(err)
	}
	if err := storeA.Close(); err != nil {
		t.Fatal(err)
	}
	if err := storeB.Close(); err != nil {
		t.Fatal(err)
	}
	reopenA, err := factory(1)
	if err != nil {
		t.Fatal(err)
	}
	defer reopenA.Close()
	recA, err := reopenA.Load()
	if err != nil {
		t.Fatal(err)
	}
	if recA.Snapshot == nil || !bytes.Equal(snapshotPayloadBytes(t, recA.Snapshot), []byte("GROUP-A")) {
		t.Fatalf("group 1 snapshot = %+v", recA.Snapshot)
	}
	reopenB, err := factory(2)
	if err != nil {
		t.Fatal(err)
	}
	defer reopenB.Close()
	recB, err := reopenB.Load()
	if err != nil {
		t.Fatal(err)
	}
	if recB.Snapshot == nil || !bytes.Equal(snapshotPayloadBytes(t, recB.Snapshot), []byte("GROUP-B")) {
		t.Fatalf("group 2 snapshot = %+v", recB.Snapshot)
	}
}

// TestValidInboundLimitsRejectOversizedBatch verifies the receiver's byte and
// snapshot budgets are enforced before a message is queued. |
// TestValidInboundLimitsRejectOversizedBatch 验证消息入队前执行接收方的字节与快照
// 预算。
func TestValidInboundLimitsRejectOversizedBatch(t *testing.T) {
	msg := &Message{
		Type: MsgApp, Term: 5, LogIndex: 10, LogTerm: 5,
		Entries: []Entry{{Index: 11, Term: 5, Data: make([]byte, 64)}},
	}
	if validInboundLimits(msg, 32, 1, 0) {
		t.Fatal("oversized AppendEntries accepted")
	}
	if !validInboundLimits(msg, 1<<20, 1, 0) {
		t.Fatal("batch within limits rejected")
	}
	snap := &Message{Type: MsgSnap, Term: 5, Snapshot: &Snapshot{Index: 10, Term: 5, Data: make([]byte, 64)}}
	if validInboundLimits(snap, 0, 0, 32) {
		t.Fatal("oversized snapshot accepted")
	}
}

// TestConfigMaxInboundBytesDefaultAndBound verifies the new budget has a safe
// default and an upper bound. | TestConfigMaxInboundBytesDefaultAndBound 验证新预算
// 的安全默认值与上界。
func TestConfigMaxInboundBytesDefaultAndBound(t *testing.T) {
	cfg := Config{ID: 1, Storage: NewMemStorage(), FSM: newKVFSM()}
	cfg.defaults()
	if cfg.MaxInboundBytes != 256<<20 {
		t.Fatalf("default MaxInboundBytes = %d, want 256 MiB", cfg.MaxInboundBytes)
	}
	cfg.MaxInboundBytes = (8 << 30) + 1
	if err := cfg.validate(); err == nil {
		t.Fatal("oversized MaxInboundBytes accepted")
	}
}

// TestSnapshotAutoChunkBytesUpperBound verifies the auto chunk size cannot
// exceed the wire snapshot limit. | TestSnapshotAutoChunkBytesUpperBound 验证自动
// 分块大小不能超过线格式快照上限。
func TestSnapshotAutoChunkBytesUpperBound(t *testing.T) {
	cfg := Config{ID: 1, Storage: NewMemStorage(), FSM: newKVFSM(), SnapshotAutoChunkBytes: 512 << 20}
	cfg.defaults()
	if err := cfg.validate(); err == nil {
		t.Fatal("512 MiB SnapshotAutoChunkBytes accepted")
	}
}
