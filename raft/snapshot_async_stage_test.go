package raft

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// asyncBlockingStage blocks its first write until released, so a test can prove
// the Raft event loop stays responsive while an inbound chunk is staged. |
// asyncBlockingStage 阻塞首次写入直到放行，使测试能证明入站分块暂存期间 Raft
// 事件循环仍保持响应。
type asyncBlockingStage struct {
	started chan struct{}
	release chan struct{}
	name    string
	once    sync.Once
}

func (s *asyncBlockingStage) Write(p []byte) (int, error) {
	s.once.Do(func() { close(s.started) })
	<-s.release
	return len(p), nil
}

func (s *asyncBlockingStage) Close() error { return nil }
func (s *asyncBlockingStage) Name() string { return s.name }

// asyncBlockingStager wraps MemStorage with a stager that blocks the first
// chunk. | asyncBlockingStager 在 MemStorage 上包装一个阻塞首块的暂存器。
type asyncBlockingStager struct {
	*MemStorage
	stage *asyncBlockingStage
}

func (s *asyncBlockingStager) StageSnapshot(uint64, uint64) (SnapshotStage, error) {
	return s.stage, nil
}

// TestSnapshotStageWriteDoesNotBlockEventLoop verifies chunk staging runs on the
// worker: while the stage write is blocked, a full Status must still be served
// by the event loop. | TestSnapshotStageWriteDoesNotBlockEventLoop 验证分块暂存
// 在协程中执行：暂存写阻塞期间，完整 Status 仍必须由事件循环返回。
func TestSnapshotStageWriteDoesNotBlockEventLoop(t *testing.T) {
	stage := &asyncBlockingStage{
		started: make(chan struct{}),
		release: make(chan struct{}),
		name:    filepath.Join(t.TempDir(), "stage.tmp"),
	}
	store := &asyncBlockingStager{MemStorage: NewMemStorage(), stage: stage}
	net := NewMemNetwork()
	defer net.Close()
	tr, err := net.NewTransport(1)
	if err != nil {
		t.Fatal(err)
	}
	node, err := New(Config{
		ID: 1, Peers: []Peer{{ID: 1}, {ID: 2}}, Storage: store, FSM: newKVFSM(),
		Transport: tr, TickInterval: time.Second, HeartbeatTicks: 1, ElectionTicks: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	chunk := make([]byte, 4096)
	node.Step(Message{
		Type: MsgSnapChunk, From: 2, To: 1, Term: 1, LogIndex: 0, LogTerm: 1 << 20,
		Snapshot: &Snapshot{
			Index: 10, Term: 1, ConfState: ConfState{Voters: []NodeID{1, 2}}, Data: chunk,
		},
	})
	select {
	case <-stage.started:
	case <-time.After(3 * time.Second):
		t.Fatal("staging write did not start")
	}
	start := time.Now()
	status := node.Status()
	elapsed := time.Since(start)
	if elapsed > 500*time.Millisecond {
		t.Fatalf("Status took %s while staging was blocked", elapsed)
	}
	if len(status.Voters) != 2 {
		t.Fatalf("Status fell back to the atomic mirror: voters=%v", status.Voters)
	}
	close(stage.release)
}
