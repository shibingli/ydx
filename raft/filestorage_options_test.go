package raft

import (
	"errors"
	"testing"
)

// TestFileStorageMetadataMACRequiresEncryption verifies the metadata
// authentication option cannot be enabled without an encryption key ring. |
// TestFileStorageMetadataMACRequiresEncryption 验证没有加密密钥环时不能启用
// 元数据认证。
func TestFileStorageMetadataMACRequiresEncryption(t *testing.T) {
	_, err := NewFileStorage(FileStorageOptions{Dir: t.TempDir(), MetadataMAC: true})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewFileStorage err = %v, want ErrInvalidConfig", err)
	}
}

// TestFileStorageMetadataMACRequiresWALTarget verifies metadata authentication
// cannot be enabled when WAL encryption is excluded from the targets. |
// TestFileStorageMetadataMACRequiresWALTarget 验证目标未包含 WAL 加密时不能启用
// 元数据认证。
func TestFileStorageMetadataMACRequiresWALTarget(t *testing.T) {
	opts := testStorageOptions(t.TempDir(), EncryptionAES256GCM, EncryptSnapshots)
	opts.MetadataMAC = true
	if _, err := NewFileStorage(opts); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewFileStorage err = %v, want ErrInvalidConfig", err)
	}
}

// TestFileStorageDurableHighWaterAndMetadataMAC verifies both wal durability
// options are wired through FileStorage and survive a reopen. |
// TestFileStorageDurableHighWaterAndMetadataMAC 验证两个 WAL 持久性选项已通过
// FileStorage 接线，并能在重开后恢复。
func TestFileStorageDurableHighWaterAndMetadataMAC(t *testing.T) {
	dir := t.TempDir()
	opts := testStorageOptions(dir, EncryptionAES256GCM, EncryptWAL)
	opts.MetadataMAC = true
	opts.DurableHighWater = true
	store, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	hs := HardState{Term: 2, Commit: 3}
	if err := store.Persist(PersistBatch{HardState: &hs, Entries: entriesRange(1, 3, 2)}); err != nil {
		t.Fatal(err)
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
	if rec.HardState.Term != 2 || len(rec.Entries) != 3 {
		t.Fatalf("recovered hard state=%+v entries=%d", rec.HardState, len(rec.Entries))
	}
}
