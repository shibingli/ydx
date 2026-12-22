package wal

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// TestDiskFullPartialWriteMatrix injects a full device at each write and with
// several partial-prefix lengths. Every LSN acknowledged before the failure is
// fsynced under SyncAlways and must survive the torn write and reopen. |
// TestDiskFullPartialWriteMatrix 在每次写入及多种部分前缀长度上注入磁盘写满。
// SyncAlways 下失败前确认的每个 LSN 都已 fsync，必须在撕裂写与重开后仍然存在。
func TestDiskFullPartialWriteMatrix(t *testing.T) {
	ctx := context.Background()
	for failAt := 2; failAt <= 12; failAt++ {
		for _, partial := range []int{1, 64, 700} {
			engine := &faultEngine{partialBytes: partial}
			engine.failWrite.Store(int64(failAt))
			dir := t.TempDir()
			w, err := Open(dir, WithIOEngine(engine))
			if err != nil {
				t.Fatalf("failAt=%d partial=%d: open: %v", failAt, partial, err)
			}
			var acked []uint64
			for i := 0; i < 8; i++ {
				lsn, err := w.Append(ctx, Record{Data: bytes.Repeat([]byte{byte(i)}, 256)})
				if err != nil {
					if !errors.Is(err, ErrStorage) {
						t.Fatalf("failAt=%d partial=%d: append err = %v, want ErrStorage", failAt, partial, err)
					}
					break
				}
				acked = append(acked, lsn)
			}
			_ = w.Close()
			reopened, err := Open(dir)
			if err != nil {
				t.Fatalf("failAt=%d partial=%d: reopen: %v", failAt, partial, err)
			}
			if err := reopened.Verify(ctx); err != nil {
				_ = reopened.Close()
				t.Fatalf("failAt=%d partial=%d: verify: %v", failAt, partial, err)
			}
			for _, lsn := range acked {
				if _, err := reopened.Read(lsn); err != nil {
					_ = reopened.Close()
					t.Fatalf("failAt=%d partial=%d: acknowledged LSN %d lost: %v", failAt, partial, lsn, err)
				}
			}
			if err := reopened.Close(); err != nil {
				t.Fatalf("failAt=%d partial=%d: close: %v", failAt, partial, err)
			}
		}
	}
}
