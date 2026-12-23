package raft

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shibingli/ydx/errs"
)

// snapshotChunkPrefetchNode builds a minimal leader with one lagging peer for
// the prefetch tests. | snapshotChunkPrefetchNode 为预取测试构建只含一个落后对端的
// 最小领导者。
func snapshotChunkPrefetchNode(t *testing.T, transport Transport, snap *Snapshot, limit int) *Node {
	t.Helper()
	n := &Node{
		id: 1, state: StateLeader, term: 1, transport: transport,
		immediateTransport:   true,
		metrics:              newMetrics(),
		progress:             map[NodeID]*progress{2: newProgress(1, 64, 1<<20)},
		latestSnapshot:       snap,
		snapshotChunkBytes:   limit,
		snapshotChunkReadyCh: make(chan *snapshotChunkPrefetch, 64),
		stopCh:               make(chan struct{}),
	}
	t.Cleanup(func() {
		select {
		case <-n.stopCh:
		default:
			close(n.stopCh)
		}
		n.stopAllSnapshotChunkPrefetches()
		n.wg.Wait()
	})
	return n
}

// fileBackedSnapshot writes payload into a snapshot image and returns the
// file-backed metadata. | fileBackedSnapshot 把 payload 写入快照镜像并返回文件支持
// 的元数据。
func fileBackedSnapshot(t *testing.T, payload []byte, index, term uint64, opts FileStorageOptions) *Snapshot {
	t.Helper()
	store, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	// Registered first so it runs after the node cleanup: encrypted images keep
	// using the store's cipher until the prefetch workers stop. | 最先注册以便在
	// 节点清理之后运行：加密镜像在预取协程停止前仍使用存储的密码器。
	t.Cleanup(func() { _ = store.Close() })
	snap := &Snapshot{Index: index, Term: term,
		ConfState: ConfState{Voters: []NodeID{1}}, Data: payload}
	if err := store.WriteSnapshotFile(snap); err != nil {
		t.Fatal(err)
	}
	snap.Data = nil
	return snap
}

// waitPrefetchChunk waits for one prefetch wake. | waitPrefetchChunk 等待一次预取唤醒。
func waitPrefetchChunk(t *testing.T, n *Node) *snapshotChunkPrefetch {
	t.Helper()
	select {
	case p := <-n.snapshotChunkReadyCh:
		return p
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for a prefetched chunk")
		return nil
	}
}

// TestSnapshotChunkPrefetchDepthBounds verifies the read-ahead depth follows the
// byte budget and never exceeds the chunk count cap. | TestSnapshotChunkPrefetchDepthBounds
// 验证预读深度遵循字节预算且不超过分块数量上限。
func TestSnapshotChunkPrefetchDepthBounds(t *testing.T) {
	for _, tc := range []struct {
		limit int
		want  int
	}{
		{0, 1},
		{64, 4},
		{4 << 20, 4},
		{8 << 20, 2},
		{16 << 20, 1},
		{64 << 20, 1},
	} {
		if got := snapshotChunkPrefetchDepth(tc.limit); got != tc.want {
			t.Fatalf("depth(%d) = %d, want %d", tc.limit, got, tc.want)
		}
	}
}

// TestSnapshotChunkPrefetchSendsInOrder verifies a file-backed transfer is
// prefetched and still delivered as an ordered, ack-gated chunk stream. |
// TestSnapshotChunkPrefetchSendsInOrder 验证文件支持的传输经预取后仍以有序、逐块
// 确认的分块流投递。
func TestSnapshotChunkPrefetchSendsInOrder(t *testing.T) {
	payload := make([]byte, 200)
	for i := range payload {
		payload[i] = byte('a' + i%26)
	}
	snap := fileBackedSnapshot(t, payload, 5, 1, FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	transport := &chunkRecordingTransport{}
	n := snapshotChunkPrefetchNode(t, transport, snap, 64)
	pr := n.progress[2]
	n.startChunkedSnapshot(2, snap, int64(len(payload)))

	next := 0
	last := uint64(0)
	deadline := time.Now().Add(10 * time.Second)
	for pr.snapshotOffset < pr.snapshotSize {
		if time.Now().After(deadline) {
			t.Fatalf("transfer stalled at %d/%d", pr.snapshotOffset, pr.snapshotSize)
		}
		select {
		case p := <-n.snapshotChunkReadyCh:
			n.handleSnapshotChunkReady(p)
		case <-time.After(10 * time.Millisecond):
		}
		for next < len(transport.msgs) {
			msg := transport.msgs[next]
			next++
			if msg.Type != MsgSnapChunk || msg.Snapshot == nil {
				t.Fatalf("message %d = %+v", next-1, msg)
			}
			if msg.LogIndex != last {
				t.Fatalf("chunk offset = %d, want %d", msg.LogIndex, last)
			}
			end := msg.LogIndex + uint64(len(msg.Snapshot.Data))
			if end > uint64(len(payload)) {
				t.Fatalf("chunk end %d beyond payload", end)
			}
			if !bytes.Equal(msg.Snapshot.Data, payload[msg.LogIndex:end]) {
				t.Fatalf("chunk data mismatch at %d", msg.LogIndex)
			}
			last = end
			n.handleSnapshotChunkResp(&Message{Type: MsgSnapChunkResp, From: 2, Term: 1,
				Index: end, LogIndex: msg.LogIndex, Commit: snap.Index})
		}
	}
	if next != len(payload)/64+1 {
		t.Fatalf("sent %d chunks, want %d", next, len(payload)/64+1)
	}
}

// TestSnapshotChunkPrefetchOffEventLoop gates the first read and verifies the
// event-loop entry point returns immediately without sending anything. |
// TestSnapshotChunkPrefetchOffEventLoop 阻塞首次读取并验证事件循环入口立即返回且未
// 发送任何消息。
func TestSnapshotChunkPrefetchOffEventLoop(t *testing.T) {
	payload := make([]byte, 200)
	snap := fileBackedSnapshot(t, payload, 5, 1, FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	transport := &chunkRecordingTransport{}
	n := snapshotChunkPrefetchNode(t, transport, snap, 64)
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	n.snapshotChunkLoad = func(s *Snapshot, offset uint64, size int) ([]byte, error) {
		once.Do(func() {
			close(started)
			<-release
		})
		return n.snapshotChunkData(s, offset, size)
	}
	begin := time.Now()
	n.startChunkedSnapshot(2, snap, int64(len(payload)))
	if elapsed := time.Since(begin); elapsed > time.Second {
		t.Fatalf("startChunkedSnapshot blocked for %v", elapsed)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("prefetch reader never started")
	}
	// The read is gated: the event loop has no chunk to send and must not wait
	// for it. | 读取被阻塞：事件循环没有可发送分块，也不得等待它。
	if len(transport.msgs) != 0 {
		t.Fatalf("sent %d chunks while the read was gated", len(transport.msgs))
	}
	begin = time.Now()
	n.fillSnapshotChunkWindow(2, snap, 64)
	if elapsed := time.Since(begin); elapsed > time.Second {
		t.Fatalf("refill blocked for %v on a gated read", elapsed)
	}
	close(release)
	p := waitPrefetchChunk(t, n)
	n.handleSnapshotChunkReady(p)
	if len(transport.msgs) != 1 || transport.msgs[0].LogIndex != 0 {
		t.Fatalf("outbound = %+v, want the first chunk", transport.msgs)
	}
}

// TestSnapshotChunkPrefetchMemoryBound verifies the reader stops after the
// bounded read-ahead instead of filling memory with the whole image. |
// TestSnapshotChunkPrefetchMemoryBound 验证读取协程在有界预读后停止，而不是把整份
// 镜像读入内存。
func TestSnapshotChunkPrefetchMemoryBound(t *testing.T) {
	payload := make([]byte, 400)
	snap := fileBackedSnapshot(t, payload, 5, 1, FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	transport := &chunkRecordingTransport{}
	n := snapshotChunkPrefetchNode(t, transport, snap, 64)
	var reads atomic.Int64
	n.snapshotChunkLoad = func(s *Snapshot, offset uint64, size int) ([]byte, error) {
		reads.Add(1)
		return n.snapshotChunkData(s, offset, size)
	}
	n.startChunkedSnapshot(2, snap, int64(len(payload)))
	depth := int64(snapshotChunkPrefetchDepth(64))
	deadline := time.Now().Add(5 * time.Second)
	for reads.Load() < depth && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	first := reads.Load()
	if first > depth {
		t.Fatalf("read %d chunks ahead, want <= %d", first, depth)
	}
	time.Sleep(100 * time.Millisecond)
	if got := reads.Load(); got != first {
		t.Fatalf("reader kept reading without a send: %d -> %d", first, got)
	}
	if len(transport.msgs) != 0 {
		t.Fatalf("event loop sent %d chunks without draining wakes", len(transport.msgs))
	}
}

// TestSnapshotChunkPrefetchRetryRestartsAtAckedOffset verifies a lost-chunk
// retry rewinds the reader to the contiguous acknowledged offset. |
// TestSnapshotChunkPrefetchRetryRestartsAtAckedOffset 验证丢块重试会把读取协程回退到
// 连续确认的偏移。
func TestSnapshotChunkPrefetchRetryRestartsAtAckedOffset(t *testing.T) {
	payload := make([]byte, 400)
	for i := range payload {
		payload[i] = byte(i)
	}
	snap := fileBackedSnapshot(t, payload, 5, 1, FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	transport := &chunkRecordingTransport{}
	n := snapshotChunkPrefetchNode(t, transport, snap, 64)
	pr := n.progress[2]
	n.startChunkedSnapshot(2, snap, int64(len(payload)))
	// Deliver and acknowledge exactly one chunk. | 投递并确认恰好一个分块。
	for len(transport.msgs) == 0 {
		n.handleSnapshotChunkReady(waitPrefetchChunk(t, n))
	}
	first := transport.msgs[0]
	ack := first.LogIndex + uint64(len(first.Snapshot.Data))
	n.handleSnapshotChunkResp(&Message{Type: MsgSnapChunkResp, From: 2, Term: 1,
		Index: ack, LogIndex: first.LogIndex, Commit: snap.Index})
	if pr.snapshotOffset != ack {
		t.Fatalf("offset = %d, want %d", pr.snapshotOffset, ack)
	}
	// Force the periodic retry; the reader must restart from the acknowledged
	// offset even though it has read further ahead. | 强制周期重试；即使读取协程已
	// 预读更远，也必须从已确认偏移重启。
	pr.snapshotSentAt = time.Now().Add(-2 * snapshotRetryInterval)
	before := len(transport.msgs)
	n.sendSnapshot(2)
	deadline := time.Now().Add(5 * time.Second)
	for len(transport.msgs) == before && time.Now().Before(deadline) {
		select {
		case p := <-n.snapshotChunkReadyCh:
			n.handleSnapshotChunkReady(p)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if len(transport.msgs) == before {
		t.Fatal("retry sent no chunk")
	}
	resent := transport.msgs[before]
	if resent.LogIndex != ack {
		t.Fatalf("retry offset = %d, want %d", resent.LogIndex, ack)
	}
	if !bytes.Equal(resent.Snapshot.Data, payload[ack:ack+uint64(len(resent.Snapshot.Data))]) {
		t.Fatal("retried chunk data mismatch")
	}
}

// TestSnapshotChunkPrefetchReadErrorReportedAndRetried verifies a reader error
// surfaces through progress status without sending a message, and the periodic
// retry re-arms the same reader instead of leaking a goroutine. |
// TestSnapshotChunkPrefetchReadErrorReportedAndRetried 验证读取错误经进度状态上报且
// 不发送消息，周期重试原地重新激活同一读取协程而不是泄漏协程。
func TestSnapshotChunkPrefetchReadErrorReportedAndRetried(t *testing.T) {
	payload := make([]byte, 200)
	snap := fileBackedSnapshot(t, payload, 5, 1, FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	transport := &chunkRecordingTransport{}
	n := snapshotChunkPrefetchNode(t, transport, snap, 64)
	var fail atomic.Bool
	fail.Store(true)
	n.snapshotChunkLoad = func(s *Snapshot, offset uint64, size int) ([]byte, error) {
		if fail.Load() {
			return nil, errs.Detail(ErrStorage, "injected read failure | 注入读取失败")
		}
		return n.snapshotChunkData(s, offset, size)
	}
	pr := n.progress[2]
	n.startChunkedSnapshot(2, snap, int64(len(payload)))
	n.handleSnapshotChunkReady(waitPrefetchChunk(t, n))
	if pr.snapshotErr == nil || pr.snapshotErrIndex != snap.Index {
		t.Fatalf("snapshot error = %v at %d", pr.snapshotErr, pr.snapshotErrIndex)
	}
	if len(transport.msgs) != 0 {
		t.Fatalf("failed read sent %d chunks", len(transport.msgs))
	}
	p := n.snapshotChunkPlan.prefetch[2]
	fail.Store(false)
	pr.snapshotSentAt = time.Now().Add(-2 * snapshotRetryInterval)
	n.sendSnapshot(2)
	deadline := time.Now().Add(5 * time.Second)
	for len(transport.msgs) == 0 && time.Now().Before(deadline) {
		select {
		case ready := <-n.snapshotChunkReadyCh:
			n.handleSnapshotChunkReady(ready)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if len(transport.msgs) == 0 {
		t.Fatal("retry after a read error sent no chunk")
	}
	if transport.msgs[0].LogIndex != 0 {
		t.Fatalf("retry offset = %d, want 0", transport.msgs[0].LogIndex)
	}
	if n.snapshotChunkPlan.prefetch[2] != p {
		t.Fatal("retry replaced the reader instead of re-arming it")
	}
}

// TestSnapshotChunkPrefetchDropStopsReader verifies dropping a transfer stops
// the reader and releases its buffers. | TestSnapshotChunkPrefetchDropStopsReader
// 验证丢弃传输会停止读取协程并释放其缓冲。
func TestSnapshotChunkPrefetchDropStopsReader(t *testing.T) {
	payload := make([]byte, 400)
	snap := fileBackedSnapshot(t, payload, 5, 1, FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	transport := &chunkRecordingTransport{}
	n := snapshotChunkPrefetchNode(t, transport, snap, 64)
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	n.snapshotChunkLoad = func(s *Snapshot, offset uint64, size int) ([]byte, error) {
		once.Do(func() {
			close(started)
			<-release
		})
		return n.snapshotChunkData(s, offset, size)
	}
	n.startChunkedSnapshot(2, snap, int64(len(payload)))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("prefetch reader never started")
	}
	p := n.snapshotChunkPlan.prefetch[2]
	if p == nil {
		t.Fatal("no prefetcher registered")
	}
	n.dropSnapshotChunkWindow(2)
	if n.snapshotChunkPlan.prefetch[2] != nil {
		t.Fatal("prefetcher not removed")
	}
	if n.snapshotChunkPlan.windows[2] != nil {
		t.Fatal("send window not removed")
	}
	close(release)
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not stop after the transfer was dropped")
	}
	if len(transport.msgs) != 0 {
		t.Fatalf("dropped transfer sent %d messages", len(transport.msgs))
	}
}

// TestSnapshotChunkPrefetchReapedOnTermChange verifies a term or leadership
// change retires every reader, because the progress maps that owned them are
// reset at the same time. | TestSnapshotChunkPrefetchReapedOnTermChange 验证任期或
// 领导权变化会停用所有读取协程，因为持有它们的进度映射同时被重置。
func TestSnapshotChunkPrefetchReapedOnTermChange(t *testing.T) {
	payload := make([]byte, 400)
	snap := fileBackedSnapshot(t, payload, 5, 1, FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	transport := &chunkRecordingTransport{}
	n := snapshotChunkPrefetchNode(t, transport, snap, 64)
	n.snapshotChunkPlan.roleState = n.state
	n.snapshotChunkPlan.roleTerm = n.term
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	n.snapshotChunkLoad = func(s *Snapshot, offset uint64, size int) ([]byte, error) {
		once.Do(func() {
			close(started)
			<-release
		})
		return n.snapshotChunkData(s, offset, size)
	}
	n.startChunkedSnapshot(2, snap, int64(len(payload)))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("prefetch reader never started")
	}
	if n.reapSnapshotChunkPrefetches() {
		t.Fatal("reap ran without a leadership or term change")
	}
	p := n.snapshotChunkPlan.prefetch[2]
	n.term++
	if !n.reapSnapshotChunkPrefetches() {
		t.Fatal("reap did not retire a reader after the term changed")
	}
	if n.snapshotChunkPlan.prefetch[2] != nil {
		t.Fatal("reader still registered after reap")
	}
	close(release)
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not stop after reap")
	}
}

// TestSnapshotChunkPrefetchReplacedImage verifies a newer image supersedes a
// gated reader: only the new image's chunks are delivered. |
// TestSnapshotChunkPrefetchReplacedImage 验证更新镜像取代被阻塞的读取协程：只投递新
// 镜像的分块。
func TestSnapshotChunkPrefetchReplacedImage(t *testing.T) {
	oldPayload := bytes.Repeat([]byte("O"), 200)
	newPayload := bytes.Repeat([]byte("N"), 300)
	oldSnap := fileBackedSnapshot(t, oldPayload, 5, 1, FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	newSnap := fileBackedSnapshot(t, newPayload, 6, 1, FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	transport := &chunkRecordingTransport{}
	n := snapshotChunkPrefetchNode(t, transport, oldSnap, 64)
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	n.snapshotChunkLoad = func(s *Snapshot, offset uint64, size int) ([]byte, error) {
		once.Do(func() {
			close(started)
			<-release
		})
		return n.snapshotChunkData(s, offset, size)
	}
	n.startChunkedSnapshot(2, oldSnap, int64(len(oldPayload)))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("prefetch reader never started")
	}
	oldReader := n.snapshotChunkPlan.prefetch[2]
	n.latestSnapshot = newSnap
	n.startChunkedSnapshot(2, newSnap, int64(len(newPayload)))
	close(release)
	select {
	case <-oldReader.done:
	case <-time.After(5 * time.Second):
		t.Fatal("superseded reader did not stop")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(transport.msgs) == 0 && time.Now().Before(deadline) {
		select {
		case p := <-n.snapshotChunkReadyCh:
			n.handleSnapshotChunkReady(p)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if len(transport.msgs) == 0 {
		t.Fatal("new image produced no chunk")
	}
	for _, msg := range transport.msgs {
		if msg.Snapshot == nil || msg.Snapshot.Index != newSnap.Index {
			t.Fatalf("superseded image chunk sent: %+v", msg)
		}
		if !bytes.Equal(msg.Snapshot.Data, newPayload[msg.LogIndex:msg.LogIndex+uint64(len(msg.Snapshot.Data))]) {
			t.Fatalf("new image chunk mismatch at %d", msg.LogIndex)
		}
	}
}

// TestSnapshotChunkPrefetchEncryptedImage verifies the encrypted read path (AEAD
// per chunk) also runs in the prefetch worker and delivers plaintext chunks. |
// TestSnapshotChunkPrefetchEncryptedImage 验证加密读取路径（逐块 AEAD）同样在预取
// 协程运行并投递明文分块。
func TestSnapshotChunkPrefetchEncryptedImage(t *testing.T) {
	payload := make([]byte, 300)
	for i := range payload {
		payload[i] = byte(i)
	}
	snap := fileBackedSnapshot(t, payload, 7, 2,
		testStorageOptions(t.TempDir(), EncryptionAES256GCM, EncryptSnapshots))
	if snap.crypto == nil {
		t.Fatal("snapshot is not encrypted")
	}
	transport := &chunkRecordingTransport{}
	n := snapshotChunkPrefetchNode(t, transport, snap, 64)
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	n.snapshotChunkLoad = func(s *Snapshot, offset uint64, size int) ([]byte, error) {
		// Simulate a slow AEAD: the decryption happens in this worker only. |
		// 模拟慢 AEAD：解密只在这个协程中发生。
		once.Do(func() {
			close(started)
			<-release
		})
		return n.snapshotChunkData(s, offset, size)
	}
	n.startChunkedSnapshot(2, snap, int64(len(payload)))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("encrypted prefetch reader never started")
	}
	if len(transport.msgs) != 0 {
		t.Fatal("sent a chunk before the AEAD read completed")
	}
	close(release)
	p := waitPrefetchChunk(t, n)
	n.handleSnapshotChunkReady(p)
	if len(transport.msgs) != 1 {
		t.Fatalf("outbound = %d messages, want 1", len(transport.msgs))
	}
	msg := transport.msgs[0]
	if !bytes.Equal(msg.Snapshot.Data, payload[:len(msg.Snapshot.Data)]) {
		t.Fatal("decrypted chunk mismatch")
	}
}

// TestSnapshotChunkPrefetchKeepsLeaderResponsive gates the leader's first
// snapshot read and verifies proposals, timers and status still complete: the
// read no longer runs on the Raft event loop. | TestSnapshotChunkPrefetchKeepsLeaderResponsive
// 阻塞领导者的首次快照读取，并验证提案、定时器与状态仍能完成：读取不再运行在 Raft
// 事件循环上。
func TestSnapshotChunkPrefetchKeepsLeaderResponsive(t *testing.T) {
	if testing.Short() {
		t.Skip("integration timing test")
	}
	net := NewMemNetwork()
	t.Cleanup(net.Close)
	tr1, err := net.NewTransport(1)
	if err != nil {
		t.Fatal(err)
	}
	tr2, err := net.NewTransport(2)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFileStorage(FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	leader, err := New(Config{
		ID: 1, Peers: []Peer{{ID: 1}}, Storage: store, FSM: newKVFSM(), Transport: tr1,
		TickInterval: 5 * time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		SnapshotEntries: 5, SnapshotCatchUpEntries: 1, SnapshotChunkBytes: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer leader.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := leader.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("x"), 120)
	var last Result
	for i := 0; i < 20; i++ {
		res, err := leader.Propose(ctx, append([]byte("k="), payload...))
		if err != nil {
			t.Fatalf("propose %d: %v", i, err)
		}
		last = res
	}
	waitSnapshot(t, leader, 10*time.Second)

	release := make(chan struct{})
	started := make(chan struct{})
	var releaseOnce, gateOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	// No chunked transfer exists yet, so publishing the hook cannot race an
	// active reader; the worker that later reads it is started by the event loop
	// after this test's AddLearner call. | 此时尚无分块传输，发布钩子不会与活动读取
	// 协程竞争；之后读取它的协程由事件循环在本测试 AddLearner 调用之后启动。
	leader.snapshotChunkLoad = func(s *Snapshot, offset uint64, size int) ([]byte, error) {
		gateOnce.Do(func() {
			close(started)
			<-release
		})
		return leader.snapshotChunkData(s, offset, size)
	}
	learnerFSM := newKVFSM()
	learner, err := New(Config{
		ID: 2, Join: true, Storage: NewMemStorage(), FSM: learnerFSM, Transport: tr2,
		TickInterval: 5 * time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		SnapshotChunkBytes: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer learner.Close()
	if err := leader.AddLearner(ctx, 2, ""); err != nil {
		t.Fatalf("add learner: %v", err)
	}
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("leader never started a chunked snapshot read")
	}
	// The read is gated. The event loop must still commit proposals and answer
	// status requests while it stays blocked. | 读取被阻塞期间，事件循环仍必须完成
	// 提案提交并响应状态请求。
	proposeCtx, proposeCancel := context.WithTimeout(ctx, 2*time.Second)
	if _, err := leader.Propose(proposeCtx, []byte("while-reading=1")); err != nil {
		proposeCancel()
		t.Fatalf("propose while a snapshot read was gated: %v", err)
	}
	proposeCancel()
	begin := time.Now()
	_ = leader.Status()
	if elapsed := time.Since(begin); elapsed > time.Second {
		t.Fatalf("Status blocked for %v behind a snapshot read", elapsed)
	}
	unblock()
	if err := learner.WaitApplied(ctx, last.Index); err != nil {
		t.Fatalf("learner apply: %v", err)
	}
	if got := learnerFSM.value("k"); got != string(payload) {
		t.Fatalf("learner value mismatch: %d bytes", len(got))
	}
	if got := learner.metrics.snapshotChunksIn.Load(); got == 0 {
		t.Fatal("learner received no chunked snapshot")
	}
}

// prefetchPercentile returns the p-th percentile of a duration sample. |
// prefetchPercentile 返回时长样本的第 p 百分位。
func prefetchPercentile(samples []time.Duration, p float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), samples...)
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && sorted[j] < sorted[j-1]; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	idx := int(float64(len(sorted)-1) * p)
	return sorted[idx]
}

// TestSnapshotChunkSendPrefetchThroughputReport compares the event-loop cost of
// the synchronous chunk read (the old path) with the asynchronous pipeline. It
// reports numbers instead of asserting wall-clock thresholds because CI hosts
// vary; the deterministic latency guarantee is covered by the gated-read tests.
// | TestSnapshotChunkSendPrefetchThroughputReport 对比同步分块读取（旧路径）与异步
// 流水线的事件循环开销。它只报告数值而不断言墙钟阈值，因为 CI 主机差异较大；确定性
// 的延迟保证由门控读取测试覆盖。
func TestSnapshotChunkSendPrefetchThroughputReport(t *testing.T) {
	if testing.Short() {
		t.Skip("throughput report")
	}
	const (
		chunk  = 64 << 10
		chunks = 32
	)
	// Simulate a slow disk chunk read. This host's monotonic clock has roughly
	// 0.5ms granularity, so a 2ms read is the smallest clearly resolvable unit.
	// | 模拟慢速磁盘分块读取。本机单调时钟粒度约 0.5ms，因此 2ms 读取是最小可清晰
	// 分辨的单位。
	readDelay := 2 * time.Millisecond
	payload := make([]byte, chunk*chunks)
	for i := range payload {
		payload[i] = byte(i)
	}
	snap := fileBackedSnapshot(t, payload, 5, 1, FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	transport := &chunkRecordingTransport{}
	n := snapshotChunkPrefetchNode(t, transport, snap, chunk)
	var slowReads atomic.Int64
	n.snapshotChunkLoad = func(s *Snapshot, offset uint64, size int) ([]byte, error) {
		slowReads.Add(1)
		time.Sleep(readDelay)
		return n.snapshotChunkData(s, offset, size)
	}
	// Synchronous baseline: exactly the read the event loop used to perform per
	// chunk before sending it. | 同步基线：正是旧实现中事件循环在发送每块前执行的读取。
	begin := time.Now()
	for offset := 0; offset < len(payload); offset += chunk {
		if _, err := n.readSnapshotChunk(snap, uint64(offset), chunk); err != nil {
			t.Fatal(err)
		}
	}
	syncTotal := time.Since(begin)
	if slowReads.Load() != int64(chunks) {
		t.Fatalf("sync baseline read %d chunks, want %d", slowReads.Load(), chunks)
	}
	// Asynchronous pipeline: only already-read chunks are moved on the test
	// goroutine standing in for the event loop. | 异步流水线：测试协程代替事件循环，
	// 只搬运已读取的分块。
	pr := n.progress[2]
	n.startChunkedSnapshot(2, snap, int64(len(payload)))
	var eventLoop time.Duration
	var samples []time.Duration
	next := 0
	asyncBegin := time.Now()
	deadline := time.Now().Add(30 * time.Second)
	for pr.snapshotOffset < pr.snapshotSize {
		if time.Now().After(deadline) {
			t.Fatalf("transfer stalled at %d/%d", pr.snapshotOffset, pr.snapshotSize)
		}
		before := len(transport.msgs)
		select {
		case p := <-n.snapshotChunkReadyCh:
			call := time.Now()
			n.handleSnapshotChunkReady(p)
			eventLoop += time.Since(call)
		case <-time.After(time.Millisecond):
		}
		for next < len(transport.msgs) {
			msg := transport.msgs[next]
			next++
			call := time.Now()
			n.handleSnapshotChunkResp(&Message{Type: MsgSnapChunkResp, From: 2, Term: 1,
				Index:    msg.LogIndex + uint64(len(msg.Snapshot.Data)),
				LogIndex: msg.LogIndex, Commit: snap.Index})
			elapsed := time.Since(call)
			eventLoop += elapsed
			samples = append(samples, elapsed)
		}
		if len(transport.msgs) == before && next == len(transport.msgs) {
			time.Sleep(time.Millisecond)
		}
	}
	asyncTotal := time.Since(asyncBegin)
	t.Logf("chunks=%d chunk_bytes=%d depth=%d", chunks, chunk, snapshotChunkPrefetchDepth(chunk))
	t.Logf("sync read: total=%v per_chunk=%v (old event-loop cost)",
		syncTotal, syncTotal/time.Duration(chunks))
	t.Logf("async pipeline: total=%v event_loop=%v per_chunk=%v ack_p50=%v ack_p99=%v (clock granularity ~0.5ms)",
		asyncTotal, eventLoop, eventLoop/time.Duration(chunks),
		prefetchPercentile(samples, 0.50), prefetchPercentile(samples, 0.99))
	if eventLoop >= syncTotal {
		t.Fatalf("async event-loop cost %v did not beat the synchronous read %v", eventLoop, syncTotal)
	}
}

// TestInstallSnapshotPrunesQueueAtInstall drives handleSnapshot itself and
// verifies stale append batches are gone before the snapshot marker is queued,
// so the apply barrier is not stuck behind obsolete writes. |
// TestInstallSnapshotPrunesQueueAtInstall 直接驱动 handleSnapshot，验证失效追加批次
// 在快照标记入队前已被移除，应用屏障不会卡在失效写入之后。
func TestInstallSnapshotPrunesQueueAtInstall(t *testing.T) {
	store, err := NewFileStorage(FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	log, err := newLog(nil, entriesRange(1, 10, 1))
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		id: 1, state: StateFollower, term: 3, tickInterval: time.Hour,
		cfg:     Config{HeartbeatTicks: 1, ElectionTicks: 8, TickInterval: time.Hour},
		storage: store, metrics: newMetrics(), futures: newFutureStore(),
		log: log, maxSnapshotReceive: 1 << 20,
		applyQueue: newApplyQueue(), persistNotify: make(chan struct{}, 1),
	}
	defer n.stopElectionTimer()
	n.inboundBytes.Store(30)
	n.enqueuePersist(&persistRequest{seq: 1, bytes: 10, batch: PersistBatch{
		Entries: []Entry{{Index: 1, Term: 3}, {Index: 2, Term: 3}}}})
	n.enqueuePersist(&persistRequest{seq: 2, bytes: 20, batch: PersistBatch{
		Entries: []Entry{{Index: 3, Term: 3}, {Index: 4, Term: 3}, {Index: 5, Term: 3}}}})
	snap := &Snapshot{Index: 5, Term: 3, ConfState: ConfState{Voters: []NodeID{1}},
		Data: []byte("image-payload")}
	n.handleSnapshot(&Message{Type: MsgSnap, From: 2, To: 1, Term: 3, Snapshot: snap})
	if got := n.persistDepth(); got != 1 {
		t.Fatalf("queue depth after install = %d, want only the snapshot marker", got)
	}
	// Only the snapshot marker's payload remains accounted for. | 只剩快照标记的负载
	// 仍被计入。
	if got := n.inboundBytes.Load(); got != int64(len(snap.Data)) {
		t.Fatalf("inbound bytes = %d, want the marker payload %d", got, len(snap.Data))
	}
	if n.installingSnapshotIndex != 5 {
		t.Fatalf("installing index = %d, want 5", n.installingSnapshotIndex)
	}
	if n.log.snapshotIndex != 5 {
		t.Fatalf("log base = %d, want 5", n.log.snapshotIndex)
	}
}

// TestInstallSnapshotDropsStaleAppendPersists verifies queued append batches
// covered by an installed snapshot are removed while hard-state-only and
// snapshot requests are kept, and that their deferred callbacks are still
// released by a later acknowledgement. |
// TestInstallSnapshotDropsStaleAppendPersists 验证被安装快照覆盖的排队追加批次会被
// 移除，而仅含硬状态与快照的请求保留，且其延迟回调仍由后续确认放行。
func TestInstallSnapshotDropsStaleAppendPersists(t *testing.T) {
	n := &Node{metrics: newMetrics(), persistNotify: make(chan struct{}, 1)}
	var mu sync.Mutex
	var released []uint64
	n.pending = []deferredAction{
		{seq: 1, fn: func(error) { mu.Lock(); released = append(released, 1); mu.Unlock() }},
		{seq: 2, fn: func(error) { mu.Lock(); released = append(released, 2); mu.Unlock() }},
		{seq: 3, fn: func(error) { mu.Lock(); released = append(released, 3); mu.Unlock() }},
	}
	n.inboundBytes.Store(30)
	n.enqueuePersist(&persistRequest{seq: 1, bytes: 10, batch: PersistBatch{
		Entries: []Entry{{Index: 1, Term: 1}, {Index: 2, Term: 1}}}})
	// Entries beyond the snapshot base must be kept: the log restore discards
	// them in memory, but only the snapshot marker proves the prefix. |
	// 超过快照基点的日志项必须保留：日志还原只在内存中丢弃它们，只有快照标记能证明前缀。
	n.enqueuePersist(&persistRequest{seq: 2, bytes: 20, batch: PersistBatch{
		Entries: []Entry{{Index: 3, Term: 1}, {Index: 4, Term: 1}}}})
	n.enqueuePersist(&persistRequest{seq: 3, batch: PersistBatch{HardState: &HardState{Term: 2}}})
	n.enqueuePersist(&persistRequest{seq: 4, markerOnly: true, batch: PersistBatch{
		Snapshot: &Snapshot{Index: 2, Term: 1}}})
	n.dropStaleAppendPersists(2)
	if got := n.persistDepth(); got != 3 {
		t.Fatalf("queue depth = %d, want 3 (kept later append, hard state, marker)", got)
	}
	if got := n.inboundBytes.Load(); got != 20 {
		t.Fatalf("inbound bytes = %d, want 20", got)
	}
	// The dropped request never gets its own ack; the marker's ack releases its
	// deferred action in sequence order. | 被丢弃请求没有自己的确认；标记的确认按序号
	// 放行它的延迟动作。
	n.handlePersistAck(persistAck{maxSeq: 4})
	mu.Lock()
	defer mu.Unlock()
	if len(released) != 3 || released[0] != 1 || released[1] != 2 || released[2] != 3 {
		t.Fatalf("released = %v, want [1 2 3]", released)
	}
}
