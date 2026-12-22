package raft

import (
	"bytes"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestSnapshotChunkWindowBounds verifies the sender keeps a bounded window, the
// window grows only with contiguous progress, and every chunk is sent once when
// acknowledgements arrive in order. | TestSnapshotChunkWindowBounds 验证发送方维持
// 有界窗口、窗口只随连续进展增长，且确认按序到达时每个分块只发送一次。
func TestSnapshotChunkWindowBounds(t *testing.T) {
	transport := &chunkRecordingTransport{}
	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte(i)
	}
	snap := &Snapshot{Index: 5, Term: 1, Data: data}
	pr := newProgress(6, 4, 1<<20)
	n := &Node{
		id: 1, state: StateLeader, term: 1, transport: transport,
		immediateTransport: true, metrics: newMetrics(),
		progress:           map[NodeID]*progress{2: pr},
		latestSnapshot:     snap,
		snapshotChunkBytes: 64,
	}
	n.startChunkedSnapshot(2, snap, int64(len(data)))
	if len(transport.msgs) != 1 {
		t.Fatalf("initial send count = %d, want 1", len(transport.msgs))
	}
	maxInflight := 0
	for pr.snapshotOffset < pr.snapshotSize {
		msg := transport.msgs[len(transport.msgs)-1]
		w := n.snapshotChunkPlan.windows[2]
		if w == nil {
			t.Fatal("send window missing")
		}
		if len(w.inflight) > snapshotChunkWindowChunks {
			t.Fatalf("in-flight chunks = %d, want <= %d", len(w.inflight), snapshotChunkWindowChunks)
		}
		if w.bytes > snapshotChunkWindowBytes {
			t.Fatalf("in-flight bytes = %d, want <= %d", w.bytes, snapshotChunkWindowBytes)
		}
		if len(w.inflight) > maxInflight {
			maxInflight = len(w.inflight)
		}
		n.handleSnapshotChunkResp(&Message{Type: MsgSnapChunkResp, From: 2, Term: 1,
			Index: msg.LogIndex + uint64(len(msg.Snapshot.Data)), LogIndex: msg.LogIndex, Commit: 5})
		if len(transport.msgs) > len(data)/64 {
			t.Fatalf("sent %d chunks for %d chunks of payload", len(transport.msgs), len(data)/64)
		}
	}
	if maxInflight < 4 {
		t.Fatalf("window grew only to %d in-flight chunks, want >= 4", maxInflight)
	}
	if maxInflight > snapshotChunkWindowChunks {
		t.Fatalf("window exceeded bound: %d", maxInflight)
	}
}

// TestSnapshotChunkWindowOutOfOrder drives out-of-order, duplicate and missing
// acknowledgements and verifies the sender recovers without regressing. |
// TestSnapshotChunkWindowOutOfOrder 驱动乱序、重复与缺失确认，验证发送方能恢复且不回退。
func TestSnapshotChunkWindowOutOfOrder(t *testing.T) {
	transport := &chunkRecordingTransport{}
	snap := &Snapshot{Index: 5, Term: 1, Data: make([]byte, 1024)}
	pr := newProgress(6, 4, 1<<20)
	n := &Node{
		id: 1, state: StateLeader, term: 1, transport: transport,
		immediateTransport: true, metrics: newMetrics(),
		progress:           map[NodeID]*progress{2: pr},
		latestSnapshot:     snap,
		snapshotChunkBytes: 64,
	}
	n.startChunkedSnapshot(2, snap, 1024)
	// Acknowledge the first chunk and let the leader send ahead. | 确认首块，
	// 让领导者提前发送。
	n.handleSnapshotChunkResp(&Message{Type: MsgSnapChunkResp, From: 2, Term: 1,
		Index: 64, LogIndex: 0, Commit: 5})
	sent := len(transport.msgs)
	if sent < 2 {
		t.Fatalf("window did not send ahead: %d chunks", sent)
	}
	// A later chunk acknowledged while the gap is missing must shrink the window
	// and not advance the restart cursor past the gap. | 缺口存在时确认较后的分块
	// 必须缩小窗口，且不得把重启游标推过缺口。
	last := transport.msgs[sent-1]
	n.handleSnapshotChunkResp(&Message{Type: MsgSnapChunkResp, From: 2, Term: 1,
		Index: 64, LogIndex: last.LogIndex, Commit: 5})
	if pr.snapshotOffset != 64 {
		t.Fatalf("offset advanced past a gap: %d", pr.snapshotOffset)
	}
	// Filling the gap with a duplicate of an already acknowledged chunk must be
	// ignored, not regress. | 用已确认分块的重复确认填补缺口必须被忽略，不得回退。
	before := len(transport.msgs)
	n.handleSnapshotChunkResp(&Message{Type: MsgSnapChunkResp, From: 2, Term: 1,
		Index: 10, LogIndex: 0, Commit: 5})
	if len(transport.msgs) != before {
		t.Fatal("duplicate acknowledgement moved the transfer")
	}
	// The true contiguous acknowledgement resumes from the gap. | 真正的连续确认从
	// 缺口处继续。
	n.handleSnapshotChunkResp(&Message{Type: MsgSnapChunkResp, From: 2, Term: 1,
		Index: last.LogIndex + uint64(len(last.Snapshot.Data)), LogIndex: 64, Commit: 5})
	if pr.snapshotOffset < last.LogIndex+uint64(len(last.Snapshot.Data)) {
		t.Fatalf("contiguous acknowledgement did not advance: %d", pr.snapshotOffset)
	}
	// A retry after lost chunks restarts from the contiguous cursor. | 丢块后的
	// 重试从连续游标重启。
	pr.snapshotSentAt = time.Now().Add(-2 * snapshotRetryInterval)
	before = len(transport.msgs)
	n.sendSnapshot(2)
	restarted := false
	for i := before; i < len(transport.msgs); i++ {
		if transport.msgs[i].LogIndex == pr.snapshotOffset {
			restarted = true
		}
	}
	if !restarted {
		t.Fatalf("retry did not restart at offset %d: %+v", pr.snapshotOffset, transport.msgs[before:])
	}
}

// TestSnapshotChunkWindowByteLimit verifies large chunks collapse the window to
// the in-flight byte budget. | TestSnapshotChunkWindowByteLimit 验证大分块会把窗口
// 收缩到在途字节预算。
func TestSnapshotChunkWindowByteLimit(t *testing.T) {
	for _, tc := range []struct {
		limit int
		want  int
	}{
		{64, 8},
		{4 << 20, 8},
		{8 << 20, 4},
		{64 << 20, 1},
	} {
		if got := snapshotChunkWindowLimit(tc.limit); got != tc.want {
			t.Fatalf("window limit for %d = %d, want %d", tc.limit, got, tc.want)
		}
	}
}

// recordingStage is an in-memory SnapshotStage that records writes in order. |
// recordingStage 是按序记录写入的内存 SnapshotStage。
type recordingStage struct {
	mu     sync.Mutex
	buf    []byte
	name   string
	closed bool
}

func (s *recordingStage) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf = append(s.buf, p...)
	return len(p), nil
}

func (s *recordingStage) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *recordingStage) Name() string { return s.name }

func (s *recordingStage) bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.buf...)
}

// recordingStager exposes one recording stage from a MemStorage. |
// recordingStager 从 MemStorage 暴露一个记录暂存器。
type recordingStager struct {
	*MemStorage
	stage *recordingStage
}

func (s *recordingStager) StageSnapshot(uint64, uint64) (SnapshotStage, error) {
	return s.stage, nil
}

// newChunkReceiverNode builds a direct follower Node with a staging worker so
// out-of-order chunk handling can be driven without a full cluster. |
// newChunkReceiverNode 构建带暂存协程的直接跟随者节点，以便无需完整集群驱动乱序分块。
func newChunkReceiverNode(t *testing.T, storage Storage) *Node {
	t.Helper()
	n := &Node{
		id: 1, term: 1, state: StateFollower, storage: storage,
		metrics: newMetrics(), maxSnapshotReceive: 1 << 20,
		cfg:             Config{TickInterval: time.Millisecond, ElectionTicks: 10, HeartbeatTicks: 1},
		snapshotStageCh: make(chan snapshotStageRequest, 1),
		snapshotFileCh:  make(chan snapshotFileResult, 16),
		stopCh:          make(chan struct{}),
		tickInterval:    time.Millisecond,
		electionTimer:   time.NewTimer(time.Hour),
	}
	n.electionTimer.Stop()
	n.wg.Add(1)
	go n.snapshotStageLoop()
	return n
}

// stopChunkReceiverNode stops the staging worker and discards the partial image. |
// stopChunkReceiverNode 停止暂存协程并丢弃部分镜像。
func stopChunkReceiverNode(t *testing.T, n *Node) {
	t.Helper()
	n.discardIncoming(true)
	close(n.stopCh)
	n.wg.Wait()
}

// sendTestChunk feeds one snapshot chunk through the event-loop entry point. |
// sendTestChunk 通过事件循环入口投递一个快照分块。
func sendTestChunk(n *Node, offset, total uint64, data []byte) {
	n.handleSnapshotChunk(&Message{
		Type: MsgSnapChunk, From: 2, To: 1, Term: 1, LogIndex: offset, LogTerm: total,
		Snapshot: &Snapshot{
			Index: 5, Term: 1, ConfState: ConfState{Voters: []NodeID{1, 2}}, Data: data,
		},
	})
}

// TestIncomingSnapshotOutOfOrderMemory verifies an in-memory reassembly accepts
// out-of-order chunks, buffers duplicates safely and reports the contiguous
// cursor while the gap remains. | TestIncomingSnapshotOutOfOrderMemory 验证内存
// 重组接受乱序分块、安全缓存重复分块，并在缺口存在时报告连续游标。
func TestIncomingSnapshotOutOfOrderMemory(t *testing.T) {
	n := newChunkReceiverNode(t, NewMemStorage())
	defer stopChunkReceiverNode(t, n)
	payload := make([]byte, 256)
	for i := range payload {
		payload[i] = byte(i)
	}
	sendTestChunk(n, 0, 256, payload[0:64])
	sendTestChunk(n, 128, 256, payload[128:192])
	sendTestChunk(n, 64, 256, payload[64:128])
	inc := n.incomingSnapshot
	if inc == nil {
		t.Fatal("no reassembly state")
	}
	if inc.received != 192 {
		t.Fatalf("contiguous received = %d, want 192", inc.received)
	}
	if !bytes.Equal(inc.snap.Data[:192], payload[:192]) {
		t.Fatal("reassembled prefix mismatch")
	}
	// A duplicate of an already delivered range is acknowledged but changes
	// nothing. | 已投递区间的重复分块会被确认但不改变状态。
	acks := len(n.outBuf)
	sendTestChunk(n, 64, 256, payload[64:128])
	if inc.received != 192 || len(n.outBuf) != acks+1 {
		t.Fatalf("duplicate changed state: received %d acks %d", inc.received, len(n.outBuf))
	}
	if inc.pendingBytes != 0 || len(inc.pending) != 0 {
		t.Fatalf("pending leftover: %d chunks, %d bytes", len(inc.pending), inc.pendingBytes)
	}
}

// TestIncomingSnapshotOutOfOrderBounded verifies the out-of-order window is
// hard bounded and rejected chunks are retried, not allocated. |
// TestIncomingSnapshotOutOfOrderBounded 验证乱序窗口有硬上限，被拒绝的分块等待重试
// 而不是分配内存。
func TestIncomingSnapshotOutOfOrderBounded(t *testing.T) {
	n := newChunkReceiverNode(t, NewMemStorage())
	defer stopChunkReceiverNode(t, n)
	total := uint64(64 * 64)
	chunk := make([]byte, 64)
	sendTestChunk(n, 0, total, chunk)
	inc := n.incomingSnapshot
	if inc == nil || inc.received != 64 {
		t.Fatalf("initial chunk not accepted: %+v", inc)
	}
	// Leave a gap at 64 and fill the window with nine later chunks. |
	// 在 64 处留出缺口，并用后续九个分块填满窗口。
	for i := 0; i < snapshotChunkPendingChunks+1; i++ {
		sendTestChunk(n, uint64(128+i*64), total, chunk)
	}
	if inc.received != 64 {
		t.Fatalf("received advanced across a gap: %d", inc.received)
	}
	if len(inc.pending) > snapshotChunkPendingChunks {
		t.Fatalf("pending chunks = %d, want <= %d", len(inc.pending), snapshotChunkPendingChunks)
	}
	if inc.pendingBytes > snapshotChunkPendingBytes {
		t.Fatalf("pending bytes = %d, want <= %d", inc.pendingBytes, snapshotChunkPendingBytes)
	}
}

// nextStageResult waits for one staging worker result. | nextStageResult 等待一次
// 暂存协程结果。
func nextStageResult(t *testing.T, n *Node) *snapshotStageResult {
	t.Helper()
	select {
	case res := <-n.snapshotFileCh:
		if res.stage == nil {
			t.Fatal("empty stage result")
		}
		return res.stage
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for staging result")
	}
	return nil
}

// TestIncomingSnapshotOutOfOrderStage verifies out-of-order chunks reach a
// staging file strictly in offset order and are acknowledged only after the
// write completes. | TestIncomingSnapshotOutOfOrderStage 验证乱序分块严格按偏移写入
// 暂存文件，且只在写入完成后确认。
func TestIncomingSnapshotOutOfOrderStage(t *testing.T) {
	stage := &recordingStage{name: filepath.Join(t.TempDir(), "stage.tmp")}
	n := newChunkReceiverNode(t, &recordingStager{MemStorage: NewMemStorage(), stage: stage})
	defer stopChunkReceiverNode(t, n)
	payload := make([]byte, 256)
	for i := range payload {
		payload[i] = byte(i)
	}
	// The first chunk starts an asynchronous write. The later chunks arrive out
	// of order and must be buffered until the gap fills. | 首块启动异步写入；后续
	// 分块乱序到达，必须缓存到缺口补齐。
	sendTestChunk(n, 0, 256, payload[0:64])
	sendTestChunk(n, 128, 256, payload[128:192])
	sendTestChunk(n, 64, 256, payload[64:128])
	for i := 0; i < 3; i++ {
		res := nextStageResult(t, n)
		n.handleSnapshotStageCompletion(res)
	}
	if got := stage.bytes(); !bytes.Equal(got, payload[:192]) {
		t.Fatalf("stage bytes = %d, want ordered prefix of %d", len(got), 192)
	}
	inc := n.incomingSnapshot
	if inc == nil || inc.received != 192 {
		t.Fatalf("staged received = %v", inc)
	}
	if inc.writeInFlight {
		t.Fatal("write still in flight after draining results")
	}
}

// TestEncryptedSnapshotStageOutOfOrderNeverHoldsPlaintext verifies an encrypted
// stage receives out-of-order chunks in order and never exposes plaintext. |
// TestEncryptedSnapshotStageOutOfOrderNeverHoldsPlaintext 验证加密暂存按序接收乱序
// 分块，且从不暴露明文。
func TestEncryptedSnapshotStageOutOfOrderNeverHoldsPlaintext(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStorage(testStorageOptions(dir, EncryptionAES256GCM, EncryptSnapshots))
	if err != nil {
		t.Fatal(err)
	}
	n := newChunkReceiverNode(t, store)
	defer func() {
		stopChunkReceiverNode(t, n)
		_ = store.Close()
	}()
	marker := []byte("STAGE-ORDER-MARKER-0123456789")
	payload := bytes.Repeat([]byte("chunk-data-"), 128)
	payload = payload[:1024]
	copy(payload[700:], marker)
	sendTestChunk(n, 0, 1024, payload[0:256])
	sendTestChunk(n, 512, 1024, payload[512:768])
	sendTestChunk(n, 256, 1024, payload[256:512])
	for i := 0; i < 3; i++ {
		res := nextStageResult(t, n)
		n.handleSnapshotStageCompletion(res)
	}
	inc := n.incomingSnapshot
	if inc == nil || inc.received != 768 {
		t.Fatalf("encrypted stage received = %v", inc)
	}
	if raw := readTree(t, store.snapDir); bytes.Contains(raw, []byte("STAGE-ORDER-MARKER")) {
		t.Fatal("encrypted stage exposed plaintext")
	}
}

// TestIncomingSnapshotIdleExpiry verifies a stalled reassembly releases its
// host slot and a recently active one survives a concurrent timer. |
// TestIncomingSnapshotIdleExpiry 验证停滞的重组释放主机级名额，而近期有进展的重组在
// 定时器竞争下存活。
func TestIncomingSnapshotIdleExpiry(t *testing.T) {
	slots := make(chan struct{}, 1)
	slots <- struct{}{}
	n := &Node{
		id: 1, cfg: Config{snapshotSlots: slots}, tickInterval: 100 * time.Millisecond,
		metrics: newMetrics(),
	}
	stalled := &incomingSnapshot{
		from: 2, term: 1, total: 128, slot: true,
		lastProgress: time.Now().Add(-time.Hour),
		snap:         &Snapshot{Index: 5, Term: 1, ConfState: ConfState{Voters: []NodeID{1, 2}}},
	}
	n.incomingSnapshot = stalled
	n.handleSnapshotStageCompletion(&snapshotStageResult{expire: stalled})
	if n.incomingSnapshot != nil {
		t.Fatal("stalled reassembly survived its idle deadline")
	}
	if len(slots) != 0 {
		t.Fatal("idle expiry did not release the host slot")
	}
	active := &incomingSnapshot{
		from: 2, term: 1, total: 128, slot: true,
		lastProgress: time.Now(),
		snap:         &Snapshot{Index: 5, Term: 1, ConfState: ConfState{Voters: []NodeID{1, 2}}},
	}
	n.incomingSnapshot = active
	n.handleSnapshotStageCompletion(&snapshotStageResult{expire: active})
	if n.incomingSnapshot != active {
		t.Fatal("active reassembly was discarded by a stale timer")
	}
	n.discardIncomingSnapshot()
}

// TestIncomingSnapshotChunkDoesNotBlockEventLoop verifies buffering an
// out-of-order chunk returns promptly while a stage write is blocked, so
// Status and ReadIndex requests are not delayed by disk I/O. |
// TestIncomingSnapshotChunkDoesNotBlockEventLoop 验证据块写入阻塞期间缓存乱序分块会
// 立即返回，因此 Status 与 ReadIndex 请求不会被磁盘 I/O 延迟。
func TestIncomingSnapshotChunkDoesNotBlockEventLoop(t *testing.T) {
	stage := &blockingTestStage{
		started: make(chan struct{}),
		release: make(chan struct{}),
		name:    filepath.Join(t.TempDir(), "blocking.tmp"),
	}
	stager := &blockingTestStager{MemStorage: NewMemStorage(), stage: stage}
	n := newChunkReceiverNode(t, stager)
	defer func() {
		close(stage.release)
		stopChunkReceiverNode(t, n)
	}()
	sendTestChunk(n, 0, 256, make([]byte, 64))
	select {
	case <-stage.started:
	case <-time.After(3 * time.Second):
		t.Fatal("staging write did not start")
	}
	start := time.Now()
	sendTestChunk(n, 64, 256, make([]byte, 64))
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("out-of-order chunk blocked for %s", elapsed)
	}
	if n.incomingSnapshot == nil || n.incomingSnapshot.writeInFlight != true {
		t.Fatal("second chunk displaced the in-flight stage write")
	}
	if len(n.incomingSnapshot.pending) != 1 {
		t.Fatalf("buffered chunks = %d, want 1", len(n.incomingSnapshot.pending))
	}
}

// blockingTestStage blocks every write until released. | blockingTestStage 在放行
// 前阻塞每次写入。
type blockingTestStage struct {
	started chan struct{}
	release chan struct{}
	name    string
	once    sync.Once
}

func (s *blockingTestStage) Write(p []byte) (int, error) {
	s.once.Do(func() { close(s.started) })
	<-s.release
	return len(p), nil
}

func (s *blockingTestStage) Close() error { return nil }
func (s *blockingTestStage) Name() string { return s.name }

// blockingTestStager exposes a blocking stage from a MemStorage. |
// blockingTestStager 从 MemStorage 暴露一个阻塞暂存器。
type blockingTestStager struct {
	*MemStorage
	stage *blockingTestStage
}

func (s *blockingTestStager) StageSnapshot(uint64, uint64) (SnapshotStage, error) {
	return s.stage, nil
}

// TestSnapshotReassemblyTTLBounds verifies tiny and coarse tick intervals are
// clamped into a usable inactivity window. | TestSnapshotReassemblyTTLBounds
// 验证极小与粗粒度 tick 间隔都被钳制到可用的无进展窗口。
func TestSnapshotReassemblyTTLBounds(t *testing.T) {
	slow := &Node{tickInterval: 10 * time.Millisecond}
	if got := slow.snapshotReassemblyTTL(); got != 5*time.Second {
		t.Fatalf("tiny tick TTL = %s, want 5s", got)
	}
	coarse := &Node{tickInterval: time.Hour}
	if got := coarse.snapshotReassemblyTTL(); got != time.Minute {
		t.Fatalf("coarse tick TTL = %s, want 1m", got)
	}
}
