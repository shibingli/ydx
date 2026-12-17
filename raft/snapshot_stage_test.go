package raft

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// TestEncryptedSnapshotStageNeverHoldsPlaintext verifies an inbound chunked
// snapshot is sealed as chunks arrive: neither the temporary stage nor the final
// image contains plaintext, and the marker write reuses the committed image. |
// TestEncryptedSnapshotStageNeverHoldsPlaintext 验证入站分块快照在到达时即被封装：
// 临时暂存与最终镜像都不含明文，标记写入复用已提交镜像。
func TestEncryptedSnapshotStageNeverHoldsPlaintext(t *testing.T) {
	dir := t.TempDir()
	opts := testStorageOptions(dir, EncryptionAES256GCM, EncryptSnapshots)
	store, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte("STAGE-PLAINTEXT-MARKER-0123456789")
	payload := append(bytes.Repeat([]byte("chunk-data-"), 4096), marker...)
	snap := &Snapshot{Index: 8, Term: 3, ConfState: ConfState{Voters: []NodeID{1}}}
	stage, err := store.StageSnapshotImage(snap)
	if err != nil {
		t.Fatal(err)
	}
	for offset := 0; offset < len(payload); offset += 777 {
		end := offset + 777
		if end > len(payload) {
			end = len(payload)
		}
		if _, err := stage.Write(payload[offset:end]); err != nil {
			t.Fatal(err)
		}
	}
	// Before Commit the temporary image must already be ciphertext. |
	// Commit 之前的临时镜像必须已经是密文。
	if raw := readTree(t, store.snapDir); bytes.Contains(raw, marker) {
		t.Fatal("stage file contains plaintext before commit")
	}
	final, err := stage.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if final == nil || final.file == "" || final.dataSize != int64(len(payload)) {
		t.Fatalf("committed snapshot = %+v", final)
	}
	raw, err := os.ReadFile(final.file)
	if err != nil {
		t.Fatal(err)
	}
	if raw[8] != snapshotVersionEncrypted {
		t.Fatalf("final image version = %d", raw[8])
	}
	if bytes.Contains(raw, marker) {
		t.Fatal("final image contains plaintext")
	}
	if len(store.stagedImages) != 1 {
		t.Fatalf("registered staged images = %d, want 1", len(store.stagedImages))
	}
	loaded, err := readSnapshotFileWith(final.file, store.cipher)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.Data, payload) {
		t.Fatal("decrypted stage payload mismatch")
	}
	hs := HardState{Term: 3, Commit: 8}
	if err := store.Persist(PersistBatch{HardState: &hs, Snapshot: final,
		SnapshotReplacesLog: true}); err != nil {
		t.Fatal(err)
	}
	if len(store.stagedImages) != 0 {
		t.Fatal("marker write did not consume the staged image")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	rec, err := reopened.Load()
	if err != nil {
		t.Fatal(err)
	}
	if rec.Snapshot == nil || rec.Snapshot.Index != 8 || rec.Snapshot.Term != 3 {
		t.Fatalf("recovered snapshot = %+v", rec.Snapshot)
	}
	if !bytes.Equal(snapshotPayloadBytes(t, rec.Snapshot), payload) {
		t.Fatal("recovered staged payload mismatch")
	}
}

// TestEncryptedSnapshotStageAbortRemovesTemp verifies an aborted stage leaves no
// temporary or final file behind. | TestEncryptedSnapshotStageAbortRemovesTemp
// 验证中止的暂存不留下临时或最终文件。
func TestEncryptedSnapshotStageAbortRemovesTemp(t *testing.T) {
	dir := t.TempDir()
	opts := testStorageOptions(dir, EncryptionAES256GCM, EncryptSnapshots)
	store, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	stage, err := store.StageSnapshotImage(&Snapshot{
		Index: 4, Term: 2, ConfState: ConfState{Voters: []NodeID{1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stage.Write([]byte("discard-me")); err != nil {
		t.Fatal(err)
	}
	name := stage.Name()
	if name == "" {
		t.Fatal("stage has no temporary name")
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(name); !os.IsNotExist(err) {
		t.Fatalf("temporary stage survived abort: %v", err)
	}
	entries, err := os.ReadDir(store.snapDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), snapshotTempPrefix) {
			t.Fatalf("temporary file survived abort: %s", entry.Name())
		}
	}
}

// TestStaleStagedSnapshotIsRemoved verifies a committed image that loses the
// monotonic race is unregistered and deleted instead of leaking. |
// TestStaleStagedSnapshotIsRemoved 验证在单调竞争中落败的已提交镜像会被注销并删除，
// 而不是泄漏。
func TestStaleStagedSnapshotIsRemoved(t *testing.T) {
	dir := t.TempDir()
	opts := testStorageOptions(dir, EncryptionAES256GCM, EncryptSnapshots)
	store, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	newer := &Snapshot{Index: 10, Term: 2, ConfState: ConfState{Voters: []NodeID{1}}, Data: []byte("newer")}
	if err := store.Persist(PersistBatch{HardState: &HardState{Term: 2}, Snapshot: newer}); err != nil {
		t.Fatal(err)
	}
	stage, err := store.StageSnapshotImage(&Snapshot{
		Index: 8, Term: 2, ConfState: ConfState{Voters: []NodeID{1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stage.Write([]byte("stale-image")); err != nil {
		t.Fatal(err)
	}
	stale, err := stage.Commit()
	if err != nil {
		t.Fatal(err)
	}
	path := stale.file
	if err := store.Persist(PersistBatch{HardState: &HardState{Term: 2},
		Snapshot: stale, SnapshotReplacesLog: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("stale staged image survived: %v", err)
	}
	if len(store.stagedImages) != 0 {
		t.Fatalf("stale staged image registration survived: %d", len(store.stagedImages))
	}
}

// TestIncomingSnapshotUsesImageStage verifies the node selects the encrypted
// image stage for an encrypted SnapshotImageStager and falls back to the raw
// stage otherwise. | TestIncomingSnapshotUsesImageStage 验证节点为加密
// SnapshotImageStager 选择加密镜像暂存，否则回退到原始暂存。
func TestIncomingSnapshotUsesImageStage(t *testing.T) {
	dir := t.TempDir()
	opts := testStorageOptions(dir, EncryptionAES256GCM, EncryptSnapshots)
	store, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	stager, ok := any(store).(SnapshotImageStager)
	if !ok || !stager.SnapshotImagesEncrypted() {
		t.Fatal("FileStorage does not expose the encrypted image stage")
	}
	plain, err := NewFileStorage(FileStorageOptions{Dir: t.TempDir(), NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if stager, ok := any(plain).(SnapshotImageStager); ok && stager.SnapshotImagesEncrypted() {
		t.Fatal("plaintext storage reports encrypted snapshot images")
	}
}
