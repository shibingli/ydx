package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"testing"
)

// seedHighWaterWAL appends n single-record SyncAlways batches to a WAL opened
// with durable high water and returns its directory without closing it, so the
// active segment stays unsealed like a crashed writer. | 向启用持久高水位的 WAL
// 追加 n 个单记录 SyncAlways 批次并返回其目录，且不关闭 WAL，使活动段保持未封存，
// 模拟崩溃的写入方。
func seedHighWaterWAL(t *testing.T, n int) string {
	t.Helper()
	dir := t.TempDir()
	w, err := Open(dir, WithDurableHighWater(true))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		data := bytes.Repeat([]byte{byte('a' + i)}, 64)
		if _, err := w.Append(context.Background(), Record{Key: []byte{byte('k'), byte('0' + i)}, Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	// Leave the writer open; the test copies the directory to simulate a crash.
	t.Cleanup(func() { _ = w.Close() })
	if w.hwm == nil || !w.hwm.has {
		t.Fatal("durable high water was not created")
	}
	return dir
}

// truncateAtMarker copies src and truncates its first segment at markerIndex,
// dropping that commit marker and everything after it. | truncateAtMarker 复制
// src，并把其首个分段截断在 markerIndex 处，丢弃该提交标记及其后的全部内容。
func truncateAtMarker(t *testing.T, src string, markerIndex int) string {
	t.Helper()
	dir := copyWALDirForTest(t, src)
	f, err := os.OpenFile(segmentPath(dir, 1), os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	markers := commitMarkerOffsets(t, f)
	if markerIndex < 0 || markerIndex >= len(markers) {
		_ = f.Close()
		t.Fatalf("marker index %d out of range (%d markers)", markerIndex, len(markers))
	}
	if err := f.Truncate(markers[markerIndex]); err != nil {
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
	return dir
}

// TestDurableHighWaterRejectsTruncatedCommitBoundary verifies that truncating
// the active segment at the last or a middle commit marker without a matching
// META advance makes Open fail with ErrLSNRollback. Read-only opens must fail
// the same way. | 验证把活动段截断在最后或中间提交标记、且 META 未同步推进时，
// Open 以 ErrLSNRollback 失败；只读打开同样失败。
func TestDurableHighWaterRejectsTruncatedCommitBoundary(t *testing.T) {
	src := seedHighWaterWAL(t, 4)

	t.Run("last marker", func(t *testing.T) {
		dir := truncateAtMarker(t, src, 3)
		if _, err := Open(dir, WithDurableHighWater(true)); !errors.Is(err, ErrLSNRollback) {
			t.Fatalf("Open err = %v, want ErrLSNRollback", err)
		}
		if _, err := Open(dir, WithDurableHighWater(true), WithReadOnly(true)); !errors.Is(err, ErrLSNRollback) {
			t.Fatalf("read-only Open err = %v, want ErrLSNRollback", err)
		}
	})

	t.Run("middle marker", func(t *testing.T) {
		dir := truncateAtMarker(t, src, 1)
		if _, err := Open(dir, WithDurableHighWater(true)); !errors.Is(err, ErrLSNRollback) {
			t.Fatalf("Open err = %v, want ErrLSNRollback", err)
		}
	})
}

// TestDurableHighWaterNormalReopen covers clean close/reopen, an empty WAL,
// rotation, explicit truncation, and NoSync with an explicit Sync. | 覆盖干净
// 关闭重开、空 WAL、轮转、显式截断，以及 NoSync 下的显式 Sync。
func TestDurableHighWaterNormalReopen(t *testing.T) {
	ctx := context.Background()

	t.Run("clean close", func(t *testing.T) {
		dir := t.TempDir()
		w, err := Open(dir, WithDurableHighWater(true))
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			if _, err := w.Append(ctx, Record{Data: []byte("record")}); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(hwmPath(dir)); err != nil {
			t.Fatalf("TAIL: %v", err)
		}
		w2, err := Open(dir, WithDurableHighWater(true))
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		if w2.LastLSN() != 3 {
			t.Fatalf("LastLSN = %d, want 3", w2.LastLSN())
		}
		if err := w2.Close(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("empty WAL", func(t *testing.T) {
		dir := t.TempDir()
		w, err := Open(dir, WithDurableHighWater(true))
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		w2, err := Open(dir, WithDurableHighWater(true))
		if err != nil {
			t.Fatalf("reopen empty: %v", err)
		}
		if err := w2.Close(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("rotation", func(t *testing.T) {
		dir := t.TempDir()
		w, err := Open(dir, WithDurableHighWater(true))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Append(ctx, Record{Data: []byte("first")}); err != nil {
			t.Fatal(err)
		}
		if err := w.Rotate(); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Append(ctx, Record{Data: []byte("second")}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		w2, err := Open(dir, WithDurableHighWater(true))
		if err != nil {
			t.Fatalf("reopen after rotation: %v", err)
		}
		if w2.LastLSN() != 2 {
			t.Fatalf("LastLSN = %d, want 2", w2.LastLSN())
		}
		if err := w2.Close(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("truncate", func(t *testing.T) {
		dir := t.TempDir()
		w, err := Open(dir, WithDurableHighWater(true))
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 4; i++ {
			if _, err := w.Append(ctx, Record{Data: []byte("piece")}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := w.Truncate(3); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		w2, err := Open(dir, WithDurableHighWater(true))
		if err != nil {
			t.Fatalf("reopen after truncate: %v", err)
		}
		if got := w2.FirstLSN(); got != 3 {
			t.Fatalf("FirstLSN = %d, want 3", got)
		}
		if err := w2.Close(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("nosync explicit sync", func(t *testing.T) {
		dir := t.TempDir()
		w, err := Open(dir, WithDurableHighWater(true), WithSyncPolicy(SyncNever()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Append(ctx, Record{Data: []byte("nosync")}); err != nil {
			t.Fatal(err)
		}
		if err := w.Sync(); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		w2, err := Open(dir, WithDurableHighWater(true))
		if err != nil {
			t.Fatalf("reopen NoSync WAL: %v", err)
		}
		if err := w2.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

// TestDurableHighWaterMissingTail verifies the chosen downgrade policy: an old
// directory without TAIL still opens with a baseline, while a TAIL deleted from
// a WAL whose META recorded the feature fails closed. | 验证选定的降级策略：
// 没有 TAIL 的旧目录仍可打开并建立基线；而 META 已记录该功能的 WAL 丢失 TAIL 时
// 失败关闭。
func TestDurableHighWaterMissingTail(t *testing.T) {
	ctx := context.Background()

	t.Run("legacy directory opens and gets a baseline", func(t *testing.T) {
		dir := t.TempDir()
		w, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Append(ctx, Record{Data: []byte("legacy")}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(hwmPath(dir)); !os.IsNotExist(err) {
			t.Fatalf("legacy WAL unexpectedly has TAIL: %v", err)
		}
		w2, err := Open(dir, WithDurableHighWater(true))
		if err != nil {
			t.Fatalf("enable on legacy WAL: %v", err)
		}
		if err := w2.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(hwmPath(dir)); err != nil {
			t.Fatalf("baseline TAIL was not created: %v", err)
		}
	})

	t.Run("deleted TAIL fails closed", func(t *testing.T) {
		dir := t.TempDir()
		w, err := Open(dir, WithDurableHighWater(true))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Append(ctx, Record{Data: []byte("protected")}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(hwmPath(dir)); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir, WithDurableHighWater(true)); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("Open err = %v, want ErrCorrupt for a deleted TAIL", err)
		}
	})
}

// TestDurableHighWaterTornSlot verifies two-slot fallback and that a fully
// unreadable TAIL is ErrCorrupt. | 验证双槽回退，以及完全不可读的 TAIL 返回
// ErrCorrupt。
func TestDurableHighWaterTornSlot(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithDurableHighWater(true))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := w.Append(ctx, Record{Data: []byte("torn")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(hwmPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != hwmFileSize {
		t.Fatalf("TAIL size = %d, want %d", len(data), hwmFileSize)
	}
	gen0 := binary.LittleEndian.Uint64(data[16:])
	gen1 := binary.LittleEndian.Uint64(data[hwmSlotSize+16:])
	higher := 0
	if gen1 > gen0 {
		higher = 1
	}
	newer := append([]byte(nil), data...)
	for i := 0; i < hwmSlotSize; i++ {
		newer[higher*hwmSlotSize+i] = 0
	}
	dirTorn := copyWALDirForTest(t, dir)
	if err := os.WriteFile(hwmPath(dirTorn), newer, 0o600); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dirTorn, WithDurableHighWater(true))
	if err != nil {
		t.Fatalf("open with one torn slot: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}

	broken := append([]byte(nil), data...)
	for slot := 0; slot < 2; slot++ {
		// Keep the magic intact and damage a covered field, so both slots fail
		// CRC rather than being ignored as foreign files. | 保留 magic，破坏受 CRC
		// 覆盖的字段，使两个槽都因 CRC 失败而不是被当作外来文件忽略。
		broken[slot*hwmSlotSize+16] ^= 0xff
	}
	dirBroken := copyWALDirForTest(t, dir)
	if err := os.WriteFile(hwmPath(dirBroken), broken, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dirBroken, WithDurableHighWater(true)); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Open err = %v, want ErrCorrupt for two broken slots", err)
	}
}

// TestDurableHighWaterStickyWithoutOption verifies that a WAL whose META
// records the feature keeps enforcing it when a later Open omits the option. |
// 验证 META 记录了该功能的 WAL 在后续 Open 省略选项时仍继续强制。
func TestDurableHighWaterStickyWithoutOption(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithDurableHighWater(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("sticky")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// A later Open without the option must still read TAIL and enable updates.
	w2, err := Open(dir)
	if err != nil {
		t.Fatalf("sticky open: %v", err)
	}
	if !w2.hwmEnabled {
		t.Fatal("durable high water was not sticky")
	}
	if _, err := w2.Append(ctx, Record{Data: []byte("more")}); err != nil {
		t.Fatal(err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	w3, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen sticky: %v", err)
	}
	if err := w3.Close(); err != nil {
		t.Fatal(err)
	}
}
