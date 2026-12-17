package wal

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestOversizedMetaFallsBackToMirror verifies the documented META oversized
// fallback: an overgrown META copy is ignored and the mirror supplies state. |
// 验证文档化的 META 超长回退：超长 META 副本被忽略，由镜像提供状态。
func TestOversizedMetaFallsBackToMirror(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("meta")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, metaFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, make([]byte, metaFileSize)...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir)
	if err != nil {
		t.Fatalf("Open with oversized META copy: %v", err)
	}
	defer w2.Close()
	if _, err := w2.Read(1); err != nil {
		t.Fatalf("Read after mirror fallback: %v", err)
	}
}

// TestSidecarDenseCountMismatchRejected verifies the v2 dense section is
// validated against the record count before use. | 验证 v2 稠密段在使用前会
// 与记录数核对。
func TestSidecarDenseCountMismatchRejected(t *testing.T) {
	var id [16]byte
	id[0] = 3
	sc := &sidecar{
		seq: 1, baseLSN: 1, lastLSN: 2, recordCount: 2, segmentBytes: 200,
		walID: id, offsets: []uint64{64, 100},
	}
	data := encodeSidecar(sc)
	// Claim three records while the dense section still holds two. | 声明三条
	// 记录，而稠密段仍只有两项。
	binary.LittleEndian.PutUint64(data[idxOffRecordCount:], 3)
	binary.LittleEndian.PutUint32(data[len(data)-sidecarTrailer:], checksum(data[:len(data)-sidecarTrailer]))
	if _, err := decodeSidecar(data); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("decode mismatched dense count err = %v, want ErrCorrupt", err)
	}
}

// TestManifestUnknownVersionRejected verifies newer MANIFEST records are never
// truncated as an unconfirmed tail. | 验证更新版本的 MANIFEST 记录不会被当作
// 未确认尾部截断。
func TestManifestUnknownVersionRejected(t *testing.T) {
	var id [16]byte
	id[0] = 4
	rec := manifestRecord{kind: manifestKindSegment, seq: 1, baseLSN: 1, lastLSN: 2, segmentBytes: 200, walID: id}
	var buf [manifestHeaderSize]byte
	encodeManifestRecord(buf[:], rec)
	binary.LittleEndian.PutUint16(buf[mfOffVersion:], manifestVersion+1)
	binary.LittleEndian.PutUint32(buf[mfOffCRC:], checksum(buf[:manifestCRCOffset]))
	if _, err := decodeManifestRecord(buf[:]); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("decode newer manifest err = %v, want ErrUnsupported", err)
	}
}

// TestSyncControlRequestsArePooled checks that repeated Sync calls stay
// allocation-light after warm-up (control requests and result channels are
// pooled). The bound is deliberately lenient to avoid version-sensitive
// flakes. | 验证重复 Sync 在预热后保持低分配（控制请求与结果通道均池化）；阈值
// 刻意放宽以避免版本相关抖动。
func TestSyncControlRequestsArePooled(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Append(ctx, Record{Data: []byte("sync")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(20, func() {
		if err := w.Sync(); err != nil {
			t.Fatalf("Sync: %v", err)
		}
	})
	if allocs > 4 {
		t.Fatalf("Sync allocations per call = %.1f, want <= 4", allocs)
	}
}
