package wal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestForwardRecordFormatIsNotTruncated verifies that a durable record with an
// unknown cipher or reserved codec fails Open with ErrUnsupported and leaves
// the segment bytes untouched, instead of treating it as a torn tail. |
// TestForwardRecordFormatIsNotTruncated 验证带未知 cipher 或保留 codec 的持久记录
// 会让 Open 以 ErrUnsupported 失败且不修改分段字节，而不是当作撕裂尾。
func TestForwardRecordFormatIsNotTruncated(t *testing.T) {
	cases := []struct {
		name   string
		offset int
		value  byte
	}{
		{"cipher", recOffCipher, 3},
		{"codec", recOffCodec, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			w, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Append(context.Background(), Record{Key: []byte("k"), Data: []byte("value")}); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			// Force recovery to scan the segment instead of trusting a sealed
			// sidecar/MANIFEST summary. | 强制恢复扫描分段，而不是信任已封侧车或
			// MANIFEST 摘要。
			_ = os.Remove(sidecarPath(dir, 1))
			_ = os.RemoveAll(filepath.Join(dir, manifestDirName))
			path := segmentPath(dir, 1)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			pos := int(segmentHeaderSize) + tc.offset
			if pos >= len(data) {
				t.Fatalf("segment is %d bytes, record offset %d out of range", len(data), pos)
			}
			before := append([]byte(nil), data...)
			data[pos] = tc.value
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(dir); !errors.Is(err, ErrUnsupported) {
				t.Fatalf("Open err = %v, want ErrUnsupported", err)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(after) != len(before) {
				t.Fatalf("segment size changed from %d to %d after a failed Open", len(before), len(after))
			}
			if after[pos] != tc.value {
				t.Fatalf("failed Open rewrote the forward-format byte")
			}
		})
	}
}
