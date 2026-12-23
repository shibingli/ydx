package wal

import (
	"context"
	"testing"
)

// TestQueryKeyHitsBeyondScratch verifies a key with more hits than the inline
// scratch window is still delivered completely, in both the active-segment and
// sealed-index paths. The inline window only changes allocation strategy, never
// the result. | TestQueryKeyHitsBeyondScratch 验证命中数超过内联暂存窗口的 Key
// 仍完整投递，活动段与封段索引两条路径都覆盖。内联窗口只改变分配策略，不改变结果。
func TestQueryKeyHitsBeyondScratch(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithKeyIndex(true), WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	const hits = 20
	for i := 0; i < hits; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte("dup"), Data: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(stage string) {
		t.Helper()
		seen := make(map[uint64]bool, hits)
		count, err := w.Query(ctx, Query{Key: []byte("dup")}, func(rec Record) error {
			if seen[rec.LSN] {
				t.Fatalf("%s: duplicate LSN %d delivered", stage, rec.LSN)
			}
			seen[rec.LSN] = true
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
		if count != hits || len(seen) != hits {
			t.Fatalf("%s: count=%d delivered=%d, want %d", stage, count, len(seen), hits)
		}
	}
	check("active")
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	check("sealed")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}
