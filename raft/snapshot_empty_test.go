package raft

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"
)

// TestEmptySnapshotRestart verifies an FSM snapshot with no bytes (Data nil or a
// non-nil empty slice) can be restored after a restart from both FileStorage and
// MemStorage. | TestEmptySnapshotRestart 验证无字节的 FSM 快照（Data 为 nil 或非空
// 空切片）在 FileStorage 与 MemStorage 重启后都能还原。
func TestEmptySnapshotRestart(t *testing.T) {
	t.Run("FileStorage nil data", func(t *testing.T) {
		dir := t.TempDir()
		store, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true})
		if err != nil {
			t.Fatal(err)
		}
		snap := &Snapshot{Index: 5, Term: 2, ConfState: ConfState{Voters: []NodeID{1}}}
		if err := store.Persist(PersistBatch{
			HardState: &HardState{Term: 2, Commit: 5}, Snapshot: snap,
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true})
		if err != nil {
			t.Fatal(err)
		}
		rec, err := reopened.Load()
		if err != nil {
			t.Fatal(err)
		}
		if rec.Snapshot == nil || rec.Snapshot.file == "" || rec.Snapshot.dataSize != 0 {
			t.Fatalf("recovered empty snapshot = %+v", rec.Snapshot)
		}
		fsm := newKVFSM()
		node, err := New(Config{
			ID: 1, Peers: []Peer{{ID: 1}}, Storage: reopened, FSM: fsm,
			TickInterval: time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		})
		if err != nil {
			t.Fatalf("restart with empty file-backed snapshot: %v", err)
		}
		defer node.Close()
	})
	t.Run("MemStorage nil data", func(t *testing.T) {
		store := NewMemStorage()
		snap := &Snapshot{Index: 5, Term: 2, ConfState: ConfState{Voters: []NodeID{1}}}
		if err := store.Persist(PersistBatch{
			HardState: &HardState{Term: 2, Commit: 5}, Snapshot: snap,
		}); err != nil {
			t.Fatal(err)
		}
		node, err := New(Config{
			ID: 1, Peers: []Peer{{ID: 1}}, Storage: store, FSM: newKVFSM(),
			TickInterval: time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		})
		if err != nil {
			t.Fatalf("restart with empty in-memory snapshot: %v", err)
		}
		defer node.Close()
	})
	t.Run("MemStorage non-nil empty data", func(t *testing.T) {
		store := NewMemStorage()
		snap := &Snapshot{Index: 3, Term: 1, ConfState: ConfState{Voters: []NodeID{1}},
			Data: []byte{}}
		if err := store.Persist(PersistBatch{HardState: &HardState{Term: 1}, Snapshot: snap}); err != nil {
			t.Fatal(err)
		}
		rec, err := store.Load()
		if err != nil {
			t.Fatal(err)
		}
		if rec.Snapshot == nil || rec.Snapshot.Data == nil || len(rec.Snapshot.Data) != 0 {
			t.Fatalf("clone collapsed empty Data: %+v", rec.Snapshot)
		}
		node, err := New(Config{
			ID: 1, Peers: []Peer{{ID: 1}}, Storage: store, FSM: newKVFSM(),
			TickInterval: time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		})
		if err != nil {
			t.Fatalf("restart with empty in-memory image: %v", err)
		}
		defer node.Close()
	})
}

// TestSnapshotClonePreservesEmptyData verifies clone keeps a non-nil empty image
// distinct from a metadata-only snapshot. | TestSnapshotClonePreservesEmptyData
// 验证 clone 保留非空长度为零的镜像，使其区别于仅含元数据的快照。
func TestSnapshotClonePreservesEmptyData(t *testing.T) {
	original := &Snapshot{Index: 1, Term: 1, Data: []byte{}}
	clone := original.clone()
	if clone.Data == nil || len(clone.Data) != 0 {
		t.Fatalf("clone Data = %v, want non-nil empty", clone.Data)
	}
	empty := &Snapshot{Index: 1, Term: 1}
	if got := empty.clone(); got.Data != nil {
		t.Fatalf("metadata-only clone Data = %v, want nil", got.Data)
	}
}

// TestSnapshotDataLegacyEmptyImage verifies an FSM snapshot with neither Data
// nor a file serializes as a real zero-length payload instead of an error. |
// TestSnapshotDataLegacyEmptyImage 验证既无 Data 也无文件的 FSM 快照序列化为真正的
// 零长度负载，而不是错误。
func TestSnapshotDataLegacyEmptyImage(t *testing.T) {
	node := &Node{storage: NewMemStorage()}
	data, err := node.snapshotData(&Snapshot{Index: 2, Term: 1})
	if err != nil {
		t.Fatal(err)
	}
	if data == nil || len(data) != 0 {
		t.Fatalf("empty snapshot data = %v, want non-nil empty", data)
	}
}

// TestSnapshotPayloadAccessors verifies the exported OpenPayload/Bytes contract
// for memory, plaintext file-backed and encrypted file-backed snapshots. |
// TestSnapshotPayloadAccessors 验证内存、明文文件与加密文件快照的导出
// OpenPayload/Bytes 契约。
func TestSnapshotPayloadAccessors(t *testing.T) {
	payload := bytes.Repeat([]byte("exported-payload-"), 1536)
	cases := []struct {
		name    string
		storage func(t *testing.T) (Storage, func(*Snapshot) *Snapshot, func())
	}{
		{
			name: "MemStorage",
			storage: func(t *testing.T) (Storage, func(*Snapshot) *Snapshot, func()) {
				store := NewMemStorage()
				return store, func(snap *Snapshot) *Snapshot {
					return &Snapshot{Index: snap.Index, Term: snap.Term,
						ConfState: snap.ConfState, Data: append([]byte(nil), payload...)}
				}, func() {}
			},
		},
		{
			name: "plaintext FileStorage",
			storage: func(t *testing.T) (Storage, func(*Snapshot) *Snapshot, func()) {
				dir := t.TempDir()
				store, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true})
				if err != nil {
					t.Fatal(err)
				}
				return store, func(snap *Snapshot) *Snapshot {
					return &Snapshot{Index: snap.Index, Term: snap.Term,
						ConfState: snap.ConfState, Data: append([]byte(nil), payload...)}
				}, func() { _ = store.Close() }
			},
		},
		{
			name: "encrypted FileStorage",
			storage: func(t *testing.T) (Storage, func(*Snapshot) *Snapshot, func()) {
				dir := t.TempDir()
				opts := testStorageOptions(dir, EncryptionAES256GCM, EncryptSnapshots)
				store, err := NewFileStorage(opts)
				if err != nil {
					t.Fatal(err)
				}
				return store, func(snap *Snapshot) *Snapshot {
					return &Snapshot{Index: snap.Index, Term: snap.Term,
						ConfState: snap.ConfState, Data: append([]byte(nil), payload...)}
				}, func() { _ = store.Close() }
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, makeSnap, cleanup := tc.storage(t)
			defer cleanup()
			snap := makeSnap(&Snapshot{Index: 4, Term: 2, ConfState: ConfState{Voters: []NodeID{1}}})
			if err := store.Persist(PersistBatch{
				HardState: &HardState{Term: 2}, Snapshot: snap,
			}); err != nil {
				t.Fatal(err)
			}
			var recSnap *Snapshot
			var err error
			if mem, ok := store.(*MemStorage); ok {
				rec, err := mem.Load()
				if err != nil {
					t.Fatal(err)
				}
				recSnap = rec.Snapshot
			} else {
				fs := store.(*FileStorage)
				recSnap, err = readSnapshotMetadataWith(fs.snapshotPath(4, 2), fs.cipher)
				if err != nil {
					t.Fatal(err)
				}
			}
			got, err := recSnap.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("Bytes length = %d, want %d", len(got), len(payload))
			}
			reader, err := recSnap.OpenPayload()
			if err != nil {
				t.Fatal(err)
			}
			streamed, err := io.ReadAll(reader)
			_ = reader.Close()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(streamed, payload) {
				t.Fatalf("OpenPayload length = %d, want %d", len(streamed), len(payload))
			}
		})
	}
	if _, err := (*Snapshot)(nil).OpenPayload(); err == nil {
		t.Fatal("nil snapshot OpenPayload succeeded")
	}
	if _, err := (*Snapshot)(nil).Bytes(); err == nil {
		t.Fatal("nil snapshot Bytes succeeded")
	}
	empty, err := (&Snapshot{}).Bytes()
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty snapshot Bytes = %v, %v", empty, err)
	}
}

// TestFileStorageRePersistLoadedSnapshot verifies a loaded finalized snapshot
// can be re-encoded in place and persisted into another store. |
// TestFileStorageRePersistLoadedSnapshot 验证已加载的定稿快照可就地重新编码并持久化到
// 另一个存储。
func TestFileStorageRePersistLoadedSnapshot(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		name := "plaintext"
		if encrypted {
			name = "encrypted"
		}
		t.Run(name, func(t *testing.T) {
			payload := bytes.Repeat([]byte("migrate-"), 8192)
			optsA := FileStorageOptions{Dir: t.TempDir(), NoSync: true}
			if encrypted {
				optsA = testStorageOptions(optsA.Dir, EncryptionAES256GCM, EncryptSnapshots)
			}
			source, err := NewFileStorage(optsA)
			if err != nil {
				t.Fatal(err)
			}
			original := &Snapshot{Index: 6, Term: 3, ConfState: ConfState{Voters: []NodeID{1}},
				Data: append([]byte(nil), payload...)}
			if err := source.Persist(PersistBatch{
				HardState: &HardState{Term: 3}, Snapshot: original,
			}); err != nil {
				t.Fatal(err)
			}
			// Load returns the recovery base captured before this snapshot was
			// written, so read the finalized image through the same verifying
			// metadata parser instead. | Load 返回的是写入该快照前捕获的恢复基点，
			// 因此通过与生产相同的校验元数据解析器读取定稿镜像。
			recSnap, err := readSnapshotMetadataWith(source.snapshotPath(6, 3), source.cipher)
			if err != nil {
				t.Fatal(err)
			}
			if recSnap.Data != nil {
				t.Fatal("loaded snapshot retained heap payload")
			}
			// Re-encode the finalized image back over its own canonical path. |
			// 把定稿镜像就地重新编码回自身规范路径。
			if err := source.WriteSnapshotFile(recSnap); err != nil {
				t.Fatalf("in-place re-encode: %v", err)
			}
			loaded, err := readSnapshotFileWith(source.snapshotPath(6, 3), source.cipher)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(loaded.Data, payload) {
				t.Fatal("in-place re-encoded payload mismatch")
			}
			// Persist the exported snapshot into a fresh store. | 将导出的快照持久化到
			// 新存储。
			optsB := FileStorageOptions{Dir: t.TempDir(), NoSync: true}
			if encrypted {
				optsB = testStorageOptions(optsB.Dir, EncryptionAES256GCM, EncryptSnapshots)
			}
			dest, err := NewFileStorage(optsB)
			if err != nil {
				t.Fatal(err)
			}
			if err := dest.Persist(PersistBatch{
				HardState: &HardState{Term: 3}, Snapshot: recSnap,
			}); err != nil {
				t.Fatalf("migrate finalized snapshot: %v", err)
			}
			if recSnap.file != dest.snapshotPath(6, 3) {
				t.Fatalf("re-persisted file = %q, want %q", recSnap.file, dest.snapshotPath(6, 3))
			}
			migrated, err := readSnapshotMetadataWith(dest.snapshotPath(6, 3), dest.cipher)
			if err != nil {
				t.Fatal(err)
			}
			data, err := migrated.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, payload) {
				t.Fatal("migrated payload mismatch")
			}
			if err := dest.Close(); err != nil {
				t.Fatal(err)
			}
			if err := source.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestFileStorageCloseRemovesRegisteredStagedImages verifies a sticky persist
// failure or crash-before-marker leaves no registered staged image behind after
// Close. | TestFileStorageCloseRemovesRegisteredStagedImages 验证粘性持久化失败或
// 标记前崩溃后，Close 不会留下已登记的暂存镜像。
func TestFileStorageCloseRemovesRegisteredStagedImages(t *testing.T) {
	dir := t.TempDir()
	opts := testStorageOptions(dir, EncryptionAES256GCM, EncryptSnapshots)
	store, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, index := range []uint64{7, 8} {
		stage, err := store.StageSnapshotImage(&Snapshot{
			Index: index, Term: 2, ConfState: ConfState{Voters: []NodeID{1}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stage.Write([]byte("sticky-persist-failure")); err != nil {
			t.Fatal(err)
		}
		final, err := stage.Commit()
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, final.file)
	}
	if len(store.stagedImages) != 2 {
		t.Fatalf("registered images = %d, want 2", len(store.stagedImages))
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("registered staged image survived Close: %s (%v)", path, err)
		}
	}
	if store.stagedImages != nil {
		t.Fatal("staged image registry survived Close")
	}
}

// TestFileStorageCommitAfterCloseRemovesImage verifies a stage that completes
// after Close removes its own finalized file because no marker can reference
// it. | TestFileStorageCommitAfterCloseRemovesImage 验证关闭后才完成的暂存会删除自身
// 定稿文件，因为已不可能有标记引用它。
func TestFileStorageCommitAfterCloseRemovesImage(t *testing.T) {
	dir := t.TempDir()
	opts := testStorageOptions(dir, EncryptionAES256GCM, EncryptSnapshots)
	store, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := store.StageSnapshotImage(&Snapshot{
		Index: 9, Term: 2, ConfState: ConfState{Voters: []NodeID{1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stage.Write([]byte("raced-completion")); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	_, _ = stage.Commit()
	entries, err := os.ReadDir(store.snapDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		t.Fatalf("snapshot file survived a post-Close commit: %s", entry.Name())
	}
}

// TestFileStorageCloseRacingStageCommit verifies Close racing with an encrypted
// stage completion never leaves a finalized or temporary image. |
// TestFileStorageCloseRacingStageCommit 验证 Close 与加密暂存完成竞争时不会留下定稿
// 或临时镜像。
func TestFileStorageCloseRacingStageCommit(t *testing.T) {
	for i := 0; i < 16; i++ {
		dir := t.TempDir()
		opts := testStorageOptions(dir, EncryptionAES256GCM, EncryptSnapshots)
		store, err := NewFileStorage(opts)
		if err != nil {
			t.Fatal(err)
		}
		stage, err := store.StageSnapshotImage(&Snapshot{
			Index: 3, Term: 1, ConfState: ConfState{Voters: []NodeID{1}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stage.Write([]byte("racing-completion")); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = stage.Commit()
		}()
		_ = store.Close()
		<-done
		entries, err := os.ReadDir(store.snapDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			t.Fatalf("snapshot artifact survived Close/stage race: %s", entry.Name())
		}
	}
}
