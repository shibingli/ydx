package legacy

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// cancelAfterContext returns context.Canceled after a fixed number of Err
// calls. | cancelAfterContext 在固定次数的 Err 调用后返回 context.Canceled。
type cancelAfterContext struct {
	context.Context
	remaining int32
}

// Err implements context.Context. | Err 实现 context.Context。
func (c *cancelAfterContext) Err() error {
	if atomic.AddInt32(&c.remaining, -1) < 0 {
		return context.Canceled
	}
	return nil
}

// TestParseLegacyNames covers the strict name parsers. |
// TestParseLegacyNames 覆盖严格名称解析。
func TestParseLegacyNames(t *testing.T) {
	if seq, ok := parseSegmentName("00000000000000000001.wal"); !ok || seq != 1 {
		t.Fatalf("valid segment rejected: %d %v", seq, ok)
	}
	for _, name := range []string{
		"1.wal", "0000000000000000001.wal", "00000000000000000000.wal",
		"00000000000000000001.WAL", "00000000000000000001.walx",
		"00000000000000000001.wal ",
	} {
		if _, ok := parseSegmentName(name); ok {
			t.Fatalf("invalid segment %q accepted", name)
		}
	}
	if index, term, ok := parseSnapshotName("00000000000000000003-00000000000000000002.snap"); !ok ||
		index != 3 || term != 2 {
		t.Fatalf("valid snapshot rejected: %d %d %v", index, term, ok)
	}
	for _, name := range []string{
		"3-2.snap", "00000000000000000003-00000000000000000002.SNAP",
		"00000000000000000000-00000000000000000002.snap",
		"00000000000000000003_00000000000000000002.snap",
	} {
		if _, _, ok := parseSnapshotName(name); ok {
			t.Fatalf("invalid snapshot %q accepted", name)
		}
	}
}

// TestMigrateCancellationMidRun forces cancellation during appends and checks
// that staging is removed and a rerun succeeds. | TestMigrateCancellationMidRun
// 在追加期间强制取消，检查暂存被删除且重跑成功。
func TestMigrateCancellationMidRun(t *testing.T) {
	src := t.TempDir()
	var records [][]byte
	for i := uint64(1); i <= 64; i++ {
		batch := testBatch{entries: []testEntry{{index: i, term: 1, typ: 0, data: []byte("payload")}}}
		records = append(records, testRecord(batch.encode(), legacyRecordBatch))
	}
	writeSegment(t, src, 1, records...)
	dst := filepath.Join(t.TempDir(), "out")
	ctx := &cancelAfterContext{Context: context.Background(), remaining: 3}
	if _, err := Migrate(ctx, src, dst); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	assertAbsent(t, dst)
	assertNoStaging(t, dst)
	if _, err := Migrate(context.Background(), src, dst); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if got := readMigrated(t, dst); len(got) != len(records) {
		t.Fatalf("records = %d, want %d", len(got), len(records))
	}
}
