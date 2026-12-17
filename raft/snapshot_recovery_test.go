package raft

import (
	"bytes"
	"io"
	"os"
	"sync"
	"testing"
	"time"
)

// countingRestoreFSM records which restore entry point the node uses. |
// countingRestoreFSM 记录节点使用了哪个还原入口。
type countingRestoreFSM struct {
	mu           sync.Mutex
	bytes        int64
	streamCalls  int
	restoreCalls int
}

func (f *countingRestoreFSM) Apply(uint64, uint64, []byte) any { return nil }

func (f *countingRestoreFSM) Snapshot() ([]byte, error) { return nil, nil }

func (f *countingRestoreFSM) Restore(data []byte) error {
	f.mu.Lock()
	f.restoreCalls++
	f.bytes += int64(len(data))
	f.mu.Unlock()
	return nil
}

func (f *countingRestoreFSM) RestoreFrom(r io.Reader) error {
	f.mu.Lock()
	f.streamCalls++
	f.mu.Unlock()
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			f.mu.Lock()
			f.bytes += int64(n)
			f.mu.Unlock()
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (f *countingRestoreFSM) counts() (stream, restore int, bytes int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.streamCalls, f.restoreCalls, f.bytes
}

// largeSnapshotPayload returns a deterministic multi-megabyte payload. |
// largeSnapshotPayload 返回确定性的多兆负载。
func largeSnapshotPayload(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*31 + i/7)
	}
	return data
}

// TestFileStorageRecoveryStreamsFileBackedSnapshot verifies Load returns a
// file-backed snapshot and a StreamingRestoreFSM receives it without the whole
// image being materialized by the node. | TestFileStorageRecoveryStreamsFileBackedSnapshot
// 验证 Load 返回文件支持快照，StreamingRestoreFSM 流式接收，且节点不物化整份镜像。
func TestFileStorageRecoveryStreamsFileBackedSnapshot(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		name := "plaintext"
		if encrypted {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			opts := FileStorageOptions{Dir: dir, NoSync: true}
			if encrypted {
				opts = testStorageOptions(dir, EncryptionAES256GCM, EncryptSnapshots)
			}
			store, err := NewFileStorage(opts)
			if err != nil {
				t.Fatal(err)
			}
			payload := largeSnapshotPayload(4 << 20)
			snap := &Snapshot{Index: 10, Term: 2, ConfState: ConfState{Voters: []NodeID{1}}, Data: payload}
			if err := store.Persist(PersistBatch{
				HardState: &HardState{Term: 2, Commit: 10}, Snapshot: snap,
			}); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewFileStorage(opts)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := reopened.Load()
			if err != nil {
				t.Fatal(err)
			}
			if rec.Snapshot == nil {
				t.Fatal("no recovered snapshot")
			}
			if rec.Snapshot.Data != nil {
				t.Fatalf("recovery kept %d payload bytes on the heap", len(rec.Snapshot.Data))
			}
			if rec.Snapshot.file == "" || rec.Snapshot.dataSize != int64(len(payload)) {
				t.Fatalf("recovery metadata = file %q size %d", rec.Snapshot.file, rec.Snapshot.dataSize)
			}
			fsm := &countingRestoreFSM{}
			node, err := New(Config{
				ID: 1, Peers: []Peer{{ID: 1}}, Storage: reopened, FSM: fsm,
				TickInterval: time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer node.Close()
			stream, restore, got := fsm.counts()
			if stream != 1 || restore != 0 || got != int64(len(payload)) {
				t.Fatalf("restore stream=%d restore=%d bytes=%d, want 1/0/%d",
					stream, restore, got, len(payload))
			}
			if node.Status().SnapshotIndex != 10 {
				t.Fatalf("snapshot index = %d", node.Status().SnapshotIndex)
			}
		})
	}
}

// TestFileStorageRecoveryNonStreamingFallback verifies an FSM without
// StreamingRestoreFSM still receives the complete bounded fallback image. |
// TestFileStorageRecoveryNonStreamingFallback 验证未实现 StreamingRestoreFSM 的
// 状态机仍可通过有界回退收到完整镜像。
func TestFileStorageRecoveryNonStreamingFallback(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("a=1\nb=2\nc=3\n")
	snap := &Snapshot{Index: 3, Term: 1, ConfState: ConfState{Voters: []NodeID{1}}, Data: payload}
	if err := store.Persist(PersistBatch{HardState: &HardState{Term: 1, Commit: 3}, Snapshot: snap}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	fsm := newKVFSM()
	node, err := New(Config{
		ID: 1, Peers: []Peer{{ID: 1}}, Storage: reopened, FSM: fsm,
		TickInterval: time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	if got := fsm.value("c"); got != "3" {
		t.Fatalf("restored c = %q, want 3", got)
	}
}

// TestFileStorageRecoveryRejectsTamperedPayload verifies metadata recovery still
// validates payload checksums without retaining the payload. |
// TestFileStorageRecoveryRejectsTamperedPayload 验证元数据恢复在不保留负载的情况下
// 仍校验负载校验和。
func TestFileStorageRecoveryRejectsTamperedPayload(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	snap := &Snapshot{Index: 4, Term: 2, ConfState: ConfState{Voters: []NodeID{1}},
		Data: bytes.Repeat([]byte("payload"), 1024)}
	path := store.snapshotPath(4, 2)
	if err := store.Persist(PersistBatch{HardState: &HardState{Term: 2}, Snapshot: snap}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSnapshotMetadataWith(path, nil); err == nil {
		t.Fatal("tampered payload accepted by metadata recovery")
	}
}
