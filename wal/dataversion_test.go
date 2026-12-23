package wal

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// TestManifestDataVersionMigrates verifies a manifest written with backup data
// version 1 is converted to the current version on writable Open and the state
// remains readable. | TestManifestDataVersionMigrates 验证数据版本 1 的 MANIFEST
// 在可写 Open 时转换为当前版本且状态仍可读。
func TestManifestDataVersionMigrates(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir, WithSegmentMaxBytes(240), WithCheckpointBytes(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	first := w.FirstLSN()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	shards := manifestShards(t, dir)
	for _, data := range shards {
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			rec := data[off : off+int(manifestHeaderSize)]
			binary.LittleEndian.PutUint16(rec[mfOffDataVersion:], 1)
			binary.LittleEndian.PutUint32(rec[mfOffCRC:], checksum(rec[:manifestCRCOffset]))
		}
	}
	manifestWriteOnly(t, dir, shards)

	w2, err := Open(dir, WithSegmentMaxBytes(240), WithCheckpointBytes(1<<20))
	if err != nil {
		t.Fatalf("migrating Open: %v", err)
	}
	if got := w2.Stats().BackupDataVersion; got != BackupDataVersion {
		t.Fatalf("Stats.BackupDataVersion = %d, want %d", got, BackupDataVersion)
	}
	if _, err := w2.Read(first); err != nil {
		t.Fatalf("read after data-version migration: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	for _, data := range manifestShards(t, dir) {
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			rec := data[off : off+int(manifestHeaderSize)]
			if v := binary.LittleEndian.Uint16(rec[mfOffDataVersion:]); v != BackupDataVersion {
				t.Fatalf("manifest data version after migration = %d, want %d", v, BackupDataVersion)
			}
		}
	}
}

// TestBackupSetDataVersionConvertedOnEncode verifies an explicitly old backup
// data version is converted by the writer instead of being rejected or
// relabelled without a converter. | TestBackupSetDataVersionConvertedOnEncode
// 验证写方会转换显式旧数据版本，而不是拒绝或在没有转换器时重标。
func TestBackupSetDataVersionConvertedOnEncode(t *testing.T) {
	set := backupSetCodecBaseForTest()
	set.DataVersion = 1
	data, err := EncodeBackupSet(set)
	if err != nil {
		t.Fatalf("encode v1 set: %v", err)
	}
	got, err := DecodeBackupSet(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.DataVersion != BackupDataVersion {
		t.Fatalf("encoded data version = %d, want %d", got.DataVersion, BackupDataVersion)
	}
	if v := binary.LittleEndian.Uint16(data[bsOffReserved:]); v != BackupDataVersion {
		t.Fatalf("snapshot header data version = %d, want %d", v, BackupDataVersion)
	}
}

// TestRestoreConvertsOldDataVersion verifies restoring a snapshot at data
// version 1 produces a current-version WAL. | TestRestoreConvertsOldDataVersion
// 验证恢复数据版本 1 的快照会产出当前版本的 WAL。
func TestRestoreConvertsOldDataVersion(t *testing.T) {
	ctx := context.Background()
	src, backupDir := t.TempDir(), t.TempDir()
	w, err := Open(src,
		WithSegmentMaxBytes(240),
		WithSyncPolicy(SyncNever()),
		WithBackup(DirBackup(backupDir)),
		WithBackupWorkers(1),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: make([]byte, 64)}); err != nil {
		t.Fatal(err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.BackupNow(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(backupDir, backupSnapshotName)
	snap, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint16(snap[bsOffReserved:], 1)
	resealBackupSetForTest(snap)
	if err := os.WriteFile(snapPath, snap, 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "restored")
	rw, err := RestoreBackup(ctx, backupDir, dst)
	if err != nil {
		t.Fatalf("RestoreBackup with data version 1: %v", err)
	}
	if got := rw.Stats().BackupDataVersion; got != BackupDataVersion {
		t.Fatalf("restored BackupDataVersion = %d, want %d", got, BackupDataVersion)
	}
	if _, err := rw.Read(1); err != nil {
		t.Fatalf("read restored record: %v", err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
}
