package wal

import (
	"context"
	"os"
	"testing"
)

// TestBackupAfterLazySidecarRebuild verifies a rebuilt sidecar updates the
// MANIFEST checksum and invalidates the previous backup marker. Without both,
// a later BackupNow or RestoreDir compares the new index against stale metadata
// and fails forever. | TestBackupAfterLazySidecarRebuild 验证重建侧车会更新
// MANIFEST 校验和并使旧备份标记失效。缺少任一项，后续 BackupNow 或 RestoreDir 都会
// 用新索引对照旧元数据而永久失败。
func TestBackupAfterLazySidecarRebuild(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	backupDir := t.TempDir()
	opts := []Option{
		WithBackup(DirBackup(backupDir)), WithBackupWorkers(1),
		WithKeyIndex(true), WithSegmentMaxBytes(4096),
	}
	w, err := Open(src, opts...)
	if err != nil {
		t.Fatal(err)
	}
	batch := make([]Record, 8)
	for i := range batch {
		batch[i] = Record{Key: []byte{'k', byte('0' + i)}, Data: make([]byte, 400)}
	}
	if _, err := w.AppendBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := w.FlushBackups(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen, force the sealed segment's index to be missing, and rebuild it on
	// demand exactly as a query would. | 重开，强制封段索引缺失，并像查询那样按需
	// 重建。
	w2, err := Open(src, opts...)
	if err != nil {
		t.Fatal(err)
	}
	w2.mu.RLock()
	var seg *segment
	for _, s := range w2.segments {
		if s.currentState() == segmentSealed {
			seg = s
			break
		}
	}
	w2.mu.RUnlock()
	if seg == nil {
		t.Fatal("no sealed segment")
	}
	seg.metaMu.Lock()
	seg.keyIndex = nil
	seg.keyIndexLoaded = false
	seg.keyIndexComplete = false
	seg.missSidecar = true
	seg.metaMu.Unlock()
	if err := os.Remove(seg.idxPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w2.ensureKeyIndex(ctx, seg); err != nil {
		t.Fatalf("rebuild index: %v", err)
	}
	seg.metaMu.RLock()
	idxCRC := seg.idxCRC
	seg.metaMu.RUnlock()
	data, err := os.ReadFile(seg.idxPath)
	if err != nil {
		t.Fatal(err)
	}
	if checksum(data) != idxCRC {
		t.Fatalf("sidecar checksum %x, segment tracks %x", checksum(data), idxCRC)
	}
	if _, err := os.Stat(seg.bakPath); !os.IsNotExist(err) {
		t.Fatalf("backup marker survived a sidecar rebuild: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}

	// A restart must observe the rebuilt checksum and accept a new backup. |
	// 重启必须看到重建后的校验和并接受新的备份。
	w3, err := Open(src, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if err := w3.BackupNow(ctx); err != nil {
		_ = w3.Close()
		t.Fatalf("BackupNow after rebuild: %v", err)
	}
	if err := w3.Close(); err != nil {
		t.Fatal(err)
	}
	restored := t.TempDir() + "/restored"
	if err := RestoreDir(ctx, backupDir, restored); err != nil {
		t.Fatalf("RestoreDir after rebuild: %v", err)
	}
}
