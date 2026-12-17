package wal

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
)

// TestCheckpointPrefixDamageIsCorrupt verifies that a failed tail chain after a
// trusted checkpoint prefix rescans the prefix instead of truncating at the
// checkpoint and silently deleting acknowledged tail records. |
// 验证可信检查点前缀之后的尾部链失败时会重扫前缀，而不是在检查点处截断并静默
// 删除已确认尾部记录。
func TestCheckpointPrefixDamageIsCorrupt(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithCheckpointBytes(128), WithSegmentMaxBytes(1<<30), WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("p"), 100)
	for i := 0; i < 10; i++ {
		if _, err := w.Append(ctx, Record{Data: payload}); err != nil {
			_ = w.Close()
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		_ = w.Close()
		t.Fatal(err)
	}
	size := walFileSizeForTest(t, dir)
	waitCheckpointAtEnd(t, dir, size)
	for i := 0; i < 2; i++ {
		if _, err := w.Append(ctx, Record{Data: payload}); err != nil {
			_ = w.Close()
			t.Fatal(err)
		}
	}
	copyDir := copyWALDirForTest(t, dir)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := segmentPath(copyDir, 1)
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	hdr, off := firstRecordHeader(t, f)
	var one [1]byte
	// Damage a prefix record before the checkpoint boundary. | 损坏检查点边界
	// 之前的前缀记录。
	pos := off + int64(hdr.headerLen) + 1
	if err := readAtFull(f, one[:], pos); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	one[0] ^= 0xff
	if _, err := f.WriteAt(one[:], pos); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	// Damage the first record after the checkpoint boundary so the tail chain
	// fails. | 损坏检查点边界之后的第一条记录，使尾部链失败。
	if err := readAtFull(f, one[:], size); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	one[0] ^= 0xff
	if _, err := f.WriteAt(one[:], size); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := Open(copyDir); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Open with damaged checkpoint prefix err = %v, want ErrCorrupt", err)
	}
}

// TestSerializableRebuildFailsOnUnreadableSegment verifies that the Open-time
// OCC rebuild propagates an unreadable live segment instead of silently
// dropping its persisted write-key digests. |
// 验证 Open 重建 OCC 时，不可读的存活分段会向上传播错误，而不是静默丢弃其持久
// 写键摘要。
func TestSerializableRebuildFailsOnUnreadableSegment(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithSerializableDurability(true), WithDefaultIsolation(IsolationSerializable))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := w.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.WriteKey([]byte("k")); err != nil {
		t.Fatal(err)
	}
	if err := tx.Append(ctx, Record{Key: []byte("k"), Data: []byte("v")}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	copyDir := copyWALDirForTest(t, dir)
	path := segmentPath(copyDir, 1)
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	hdr, off := firstRecordHeader(t, f)
	pos := off + int64(hdr.headerLen) + 1
	var one [1]byte
	if err := readAtFull(f, one[:], pos); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	one[0] ^= 0xff
	if _, err := f.WriteAt(one[:], pos); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := Open(copyDir); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Open with unreadable serializable evidence err = %v, want ErrCorrupt", err)
	}
}
