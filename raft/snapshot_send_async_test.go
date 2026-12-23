package raft

import (
	"bytes"
	"os"
	"testing"
	"time"
)

// TestWholeFileSnapshotLoadMovesOffEventLoop verifies a fitting whole MsgSnap
// does not read or hash its file on the Raft event loop; a bounded loader does
// the read and the event loop only validates and sends the result. |
// TestWholeFileSnapshotLoadMovesOffEventLoop 验证可整条发送的 MsgSnap 不在 Raft 事件
// 循环上读取或哈希文件；由有界加载协程读取，事件循环只校验并发送结果。
func TestWholeFileSnapshotLoadMovesOffEventLoop(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	payload := bytes.Repeat([]byte("async-send-"), 2048)
	snap := &Snapshot{Index: 5, Term: 2, ConfState: ConfState{Voters: []NodeID{1}},
		Data: payload}
	if err := store.WriteSnapshotFile(snap); err != nil {
		t.Fatal(err)
	}
	snap.Data = nil
	recorder := &chunkRecordingTransport{}
	n := newAsyncSnapshotNode(t, store, recorder, snap)
	n.wg.Add(1)
	go n.snapshotLoaderLoop()
	defer func() {
		close(n.stopCh)
		n.wg.Wait()
	}()
	n.sendSnapshot(2)
	if len(n.outBuf) != 0 {
		t.Fatalf("sendSnapshot sent %d messages synchronously", len(n.outBuf))
	}
	if _, ok := n.snapshotLoadPending[2]; !ok {
		t.Fatal("no pending snapshot load recorded")
	}
	result := waitSnapshotLoad(t, n.snapshotFileCh)
	if !result.load || result.err != nil {
		t.Fatalf("load result = %+v", result)
	}
	n.handleSnapshotFileResult(result)
	if len(n.outBuf) != 1 || n.outBuf[0].Type != MsgSnap {
		t.Fatalf("outbound = %+v, want one MsgSnap", n.outBuf)
	}
	if !bytes.Equal(n.outBuf[0].Snapshot.Data, payload) {
		t.Fatal("loaded snapshot payload mismatch")
	}
	if _, ok := n.snapshotLoadPending[2]; ok {
		t.Fatal("pending load not cleared")
	}
}

// TestSnapshotLoadErrorSurfacesThroughStatus verifies a whole-image read failure
// is reported in progress status instead of stalling silently. |
// TestSnapshotLoadErrorSurfacesThroughStatus 验证整镜像读取失败会出现在进度状态中，
// 而不是静默停滞。
func TestSnapshotLoadErrorSurfacesThroughStatus(t *testing.T) {
	store, err := NewFileStorage(FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	missing := &Snapshot{Index: 6, Term: 2, ConfState: ConfState{Voters: []NodeID{1}},
		file:     os.TempDir() + string(os.PathSeparator) + "raft-missing-snapshot.snap",
		dataSize: 16, dataOffset: 106}
	recorder := &chunkRecordingTransport{}
	n := newAsyncSnapshotNode(t, store, recorder, missing)
	n.wg.Add(1)
	go n.snapshotLoaderLoop()
	defer func() {
		close(n.stopCh)
		n.wg.Wait()
	}()
	n.sendSnapshot(2)
	result := waitSnapshotLoad(t, n.snapshotFileCh)
	n.handleSnapshotFileResult(result)
	pr := n.progress[2]
	if pr.snapshotErr == nil || pr.snapshotErrIndex != 6 {
		t.Fatalf("snapshot error = %v at %d", pr.snapshotErr, pr.snapshotErrIndex)
	}
	if len(n.outBuf) != 0 {
		t.Fatalf("failed load sent %d messages", len(n.outBuf))
	}
}

// TestStaleSnapshotLoadIsDiscarded verifies a load that completes after a newer
// image was installed is not sent. | TestStaleSnapshotLoadIsDiscarded 验证在更新镜像
// 安装后才完成的加载不会被发送。
func TestStaleSnapshotLoadIsDiscarded(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	oldSnap := &Snapshot{Index: 5, Term: 1, ConfState: ConfState{Voters: []NodeID{1}},
		Data: []byte("old-image")}
	if err := store.WriteSnapshotFile(oldSnap); err != nil {
		t.Fatal(err)
	}
	oldSnap.Data = nil
	newSnap := &Snapshot{Index: 6, Term: 1, ConfState: ConfState{Voters: []NodeID{1}},
		Data: []byte("new-image")}
	if err := store.WriteSnapshotFile(newSnap); err != nil {
		t.Fatal(err)
	}
	newSnap.Data = nil
	recorder := &chunkRecordingTransport{}
	n := newAsyncSnapshotNode(t, store, recorder, oldSnap)
	n.wg.Add(1)
	go n.snapshotLoaderLoop()
	defer func() {
		close(n.stopCh)
		n.wg.Wait()
	}()
	n.sendSnapshot(2)
	n.latestSnapshot = newSnap
	result := waitSnapshotLoad(t, n.snapshotFileCh)
	n.handleSnapshotFileResult(result)
	for _, msg := range n.outBuf {
		if msg.Type == MsgSnap && msg.Snapshot != nil && msg.Snapshot.Index == oldSnap.Index {
			t.Fatal("stale snapshot image was sent after a newer install")
		}
	}
	if pr := n.progress[2]; pr.state == snapshot && pr.pendingSnapshot == oldSnap.Index {
		t.Fatal("progress still targets the stale image")
	}
}

// newAsyncSnapshotNode builds a minimal leader for the snapshot loader tests. |
// newAsyncSnapshotNode 为快照加载测试构建最小领导者。
func newAsyncSnapshotNode(t *testing.T, store *FileStorage, transport Transport, snap *Snapshot) *Node {
	t.Helper()
	log, err := newLog(nil, entriesRange(1, 10, 1))
	if err != nil {
		t.Fatalf("build test log: %v", err)
	}
	n := &Node{
		id: 1, state: StateLeader, term: 3, storage: store,
		metrics: newMetrics(), latestSnapshot: snap,
		progress:            map[NodeID]*progress{2: newProgress(1, 64, 1<<20)},
		snapshotLoadCh:      make(chan snapshotLoadRequest, 4),
		snapshotFileCh:      make(chan snapshotFileResult, 4),
		snapshotLoadPending: make(map[NodeID]snapshotLoadKey),
		transport:           transport,
		immediateTransport:  true,
		stopCh:              make(chan struct{}),
		log:                 log,
		maxBatchEntries:     64,
		maxInflightMsgs:     64,
		maxInflightBytes:    1 << 20,
	}
	n.tickInterval = time.Millisecond
	return n
}

// waitSnapshotLoad waits for one asynchronous load result. | waitSnapshotLoad 等待
// 一个异步加载结果。
func waitSnapshotLoad(t *testing.T, ch <-chan snapshotFileResult) snapshotFileResult {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for snapshot load")
		return snapshotFileResult{}
	}
}
