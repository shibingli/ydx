package wal

import (
	"context"
	"errors"
	"os"
	"testing"
)

// TestUnsyncedSealedSegmentRescanOnDefaultOpen verifies a segment sealed without
// durable evidence is rescanned even when the opener's default would sync on
// rotation. Matching file size alone must never be trusted: the bytes may have
// been written under NoSync and lost in a crash. | TestUnsyncedSealedSegmentRescanOnDefaultOpen
// 验证未获持久证据的封段即使遇到默认轮转同步的打开方也会重扫。仅文件大小一致绝不
// 可信：字节可能在 NoSync 下写入并在崩溃中丢失。
func TestUnsyncedSealedSegmentRescanOnDefaultOpen(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir, WithSyncPolicy(SyncNever()), WithSyncOnRotate(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	batch := make([]Record, 8)
	for i := range batch {
		batch[i] = Record{Key: []byte("k"), Data: []byte{byte(i), byte(i + 1), byte(i + 2)}}
	}
	if _, err := w.AppendBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("active")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// Corrupt the tail of the sealed segment without changing its size, as a
	// crash could leave stale or zeroed bytes behind after the metadata landed. |
	// 在不改变长度的前提下破坏封段尾部，模拟崩溃后元数据已落盘但字节陈旧或清零。
	path := segmentPath(dir, 1)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 24), info.Size()-24); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// A strict opener must refuse the silent loss instead of trusting the seal. |
	// 严格打开方必须拒绝静默丢失，而不是信任封印。
	if _, err := Open(dir); !errors.Is(err, ErrMissingSegment) {
		t.Fatalf("strict open err = %v, want ErrMissingSegment", err)
	}
	// An explicitly lossy opener accepts the tail and reports the gap. |
	// 显式有损打开方接受尾部丢失并报告缺口。
	lossy, err := Open(dir, WithSyncPolicy(SyncNever()), WithSyncOnRotate(false))
	if err != nil {
		t.Fatalf("lossy open: %v", err)
	}
	defer lossy.Close()
	if lossy.Stats().RecoveryMissingLSNs == 0 {
		t.Fatal("lossy reopen did not report the lost sealed tail")
	}
}
