package wal

import (
	"context"
	"fmt"
	"io"
	"testing"
)

// TestReaderAndVerifyAcrossDedupRefs guards the buffered sequential reader
// against positional dedup reads moving the shared file cursor. On Windows a
// ReadFile with an OVERLAPPED offset also advances the handle position, so a
// reader that resolves dedup targets through its buffered handle would start
// reading from the wrong offset after the first 256 KiB refill. |
// TestReaderAndVerifyAcrossDedupRefs 防护缓冲顺序读与去重位置读共享文件游标。
// Windows 上带 OVERLAPPED 偏移的 ReadFile 会推进句柄位置，若缓冲读通过同一句柄
// 解析去重目标，第一次 256 KiB 填充后就会从错误偏移读取。
func TestReaderAndVerifyAcrossDedupRefs(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir,
		WithContentDedup(DedupOptions{MinBytes: 1024}),
		WithSegmentMaxBytes(1<<30),
		WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	const records = 3000
	payload := make([]byte, 4096)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	for i := 0; i < records; i++ {
		key := []byte(fmt.Sprintf("k%04d", i))
		if _, err := w.Append(ctx, Record{Key: key, Data: payload}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Verify(ctx); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	r, err := w.NewReader()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	count := 0
	for {
		if _, err := r.Next(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("reader stopped after %d records: %v", count, err)
		}
		count++
	}
	if count != records {
		t.Fatalf("reader returned %d records, want %d", count, records)
	}
}
