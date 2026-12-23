package wal

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// TestBackupMarkerVersionStrict verifies a .bak marker is valid only at the
// current container and data versions; older markers are stale and force a safe
// re-upload. | TestBackupMarkerVersionStrict 验证 .bak 标记只在当前容器版本与
// 当前数据版本下有效；旧标记视为过期并触发安全重传。
func TestBackupMarkerVersionStrict(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "1.bak")
	targetID := [16]byte{2}
	meta := SegmentMeta{Seq: 1, SegmentCRC: 3, WalID: [16]byte{1}}
	if err := writeBackupMarker(path, targetID, meta, 0o600, nil, 0); err != nil {
		t.Fatal(err)
	}
	if !validBackupMarker(path, targetID, meta, nil) {
		t.Fatal("current marker rejected")
	}
	patch := func(mutate func([]byte)) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		mutate(data)
		binary.LittleEndian.PutUint32(data[backupCRCOffsetMAC:], checksum(data[:backupCRCOffsetMAC]))
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	patch(func(data []byte) { binary.LittleEndian.PutUint16(data[8:], MinCompatibleFormatVersion) })
	if validBackupMarker(path, targetID, meta, nil) {
		t.Fatal("older marker version accepted")
	}
	patch(func(data []byte) {
		binary.LittleEndian.PutUint16(data[8:], FormatVersion)
		binary.LittleEndian.PutUint16(data[backupOffDataVer:], 0)
	})
	if validBackupMarker(path, targetID, meta, nil) {
		t.Fatal("older marker data version accepted")
	}
	patch(func(data []byte) { binary.LittleEndian.PutUint16(data[backupOffDataVer:], BackupDataVersion) })
	if !validBackupMarker(path, targetID, meta, nil) {
		t.Fatal("restored current marker rejected")
	}
}

// TestBackupSnapshotRejectsFutureTarget verifies a snapshot never references a
// target segment written by a future container version. |
// TestBackupSnapshotRejectsFutureTarget 验证快照绝不引用未来容器版本写入的目标分段。
func TestBackupSnapshotRejectsFutureTarget(t *testing.T) {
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
	set := backupSetForTest(t, backupDir)
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	patched := false
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), segmentSuffix); !ok {
			continue
		}
		path := filepath.Join(backupDir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint16(data[segOffVersion:], FormatVersion+1)
		binary.LittleEndian.PutUint32(data[segOffCRC:], checksum(data[:segmentCRCOffset]))
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		patched = true
		break
	}
	if !patched {
		t.Fatal("backup contains no segment")
	}
	b := DirBackup(backupDir).(*dirBackup)
	if err := b.BackupSnapshot(ctx, set); err == nil {
		t.Fatal("snapshot adopted a future-version target segment")
	}
}

// TestRestoreSkipsFutureSidecar verifies a sidecar from a future container
// version is not copied into a restored directory; the segment is re-indexed on
// demand instead of publishing an unopenable index. |
// TestRestoreSkipsFutureSidecar 验证未来容器版本的侧车不会复制进恢复目录；
// 分段按需重建索引，而不是发布无法打开的索引。
func TestRestoreSkipsFutureSidecar(t *testing.T) {
	ctx := context.Background()
	src, backupDir := t.TempDir(), t.TempDir()
	w, err := Open(src,
		WithSegmentMaxBytes(240),
		WithSyncPolicy(SyncNever()),
		WithKeyIndex(true),
		WithBackup(DirBackup(backupDir)),
		WithBackupWorkers(1),
	)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte("k"), Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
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
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	patched := false
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), indexSuffix); !ok {
			continue
		}
		path := filepath.Join(backupDir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint16(data[idxOffVersion:], FormatVersion+1)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		patched = true
	}
	if !patched {
		t.Fatal("backup contains no sidecar")
	}
	dst := filepath.Join(t.TempDir(), "restored")
	rw, err := RestoreBackup(ctx, backupDir, dst)
	if err != nil {
		t.Fatalf("RestoreBackup with future sidecar: %v", err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err = os.ReadDir(dst)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), indexSuffix); ok {
			data, err := os.ReadFile(filepath.Join(dst, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if v := binary.LittleEndian.Uint16(data[idxOffVersion:]); v > FormatVersion {
				t.Fatalf("future sidecar copied into restore: %s version %d", e.Name(), v)
			}
		}
	}
}

// TestRestoreMigratesOlderSegmentHeaders verifies restore publishes segments at
// the current format version, drops old sidecars, and keeps the payload intact.
// | TestRestoreMigratesOlderSegmentHeaders 验证恢复发布的段头为当前格式版本、
// 丢弃旧侧车并保持负载完整。
func TestRestoreMigratesOlderSegmentHeaders(t *testing.T) {
	ctx := context.Background()
	src, backupDir := t.TempDir(), t.TempDir()
	w, err := Open(src,
		WithSegmentMaxBytes(240),
		WithSyncPolicy(SyncNever()),
		WithKeyIndex(true),
		WithBackup(DirBackup(backupDir)),
		WithBackupWorkers(1),
	)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte("k"), Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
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
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	segments := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := filepath.Join(backupDir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := parseSequence(e.Name(), segmentSuffix); ok {
			binary.LittleEndian.PutUint16(data[segOffVersion:], MinCompatibleFormatVersion)
			binary.LittleEndian.PutUint32(data[segOffCRC:], checksum(data[:segmentCRCOffset]))
			segments++
		} else if _, ok := parseSequence(e.Name(), indexSuffix); ok {
			binary.LittleEndian.PutUint16(data[idxOffVersion:], MinCompatibleFormatVersion)
			body := data[:len(data)-sidecarTrailer]
			binary.LittleEndian.PutUint32(data[len(data)-sidecarTrailer:], checksum(body))
		} else {
			continue
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if segments == 0 {
		t.Fatal("backup contains no segments")
	}
	// Also publish the snapshot header at the oldest compatible container
	// version; restore must accept it and still produce a current-format WAL. |
	// 同时把快照头改为兼容窗口最旧版本；恢复必须接受并仍产出当前格式 WAL。
	snapPath := filepath.Join(backupDir, backupSnapshotName)
	snapData, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint16(snapData[bsOffVersion:], MinCompatibleFormatVersion)
	resealBackupSetForTest(snapData)
	if err := os.WriteFile(snapPath, snapData, 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "restored")
	rw, err := RestoreBackup(ctx, backupDir, dst)
	if err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
	checkArtifactVersions(t, dst)
	restored, err := os.ReadDir(dst)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range restored {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), segmentSuffix); ok {
			data, err := os.ReadFile(filepath.Join(dst, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if v := binary.LittleEndian.Uint16(data[segOffVersion:]); v != FormatVersion {
				t.Fatalf("restored segment %s version = %d, want %d", e.Name(), v, FormatVersion)
			}
			if checksum(data[:segmentCRCOffset]) != binary.LittleEndian.Uint32(data[segOffCRC:]) {
				t.Fatalf("restored segment %s header CRC mismatch", e.Name())
			}
		}
		if _, ok := parseSequence(e.Name(), indexSuffix); ok {
			data, err := os.ReadFile(filepath.Join(dst, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if v := binary.LittleEndian.Uint16(data[idxOffVersion:]); v != FormatVersion {
				t.Fatalf("restored sidecar %s version = %d, want %d", e.Name(), v, FormatVersion)
			}
		}
	}
}
