package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestFormatWindowV10 pins the unified version, compatibility window and the
// backup data version. | TestFormatWindowV10 固定统一版本、兼容窗口与备份数据版本。
func TestFormatWindowV10(t *testing.T) {
	if FormatVersion != 10 {
		t.Fatalf("FormatVersion = %d, want 10", FormatVersion)
	}
	if FormatCompatibilityWindow != 3 || MinCompatibleFormatVersion != 7 {
		t.Fatalf("window = %d, min = %d, want 3/7", FormatCompatibilityWindow, MinCompatibleFormatVersion)
	}
	if BackupDataVersion != 3 {
		t.Fatalf("BackupDataVersion = %d, want 3", BackupDataVersion)
	}
	// Segment header boundaries: v7 is inside the window, v6 and v11 are not. |
	// 段头边界：v7 在窗口内，v6 与 v11 不在。
	base := func(version uint16) []byte {
		var raw [segmentHeaderSize]byte
		encodeSegmentHeader(raw[:], segmentHeader{seq: 1, baseLSN: 1, walID: [16]byte{1}})
		binary.LittleEndian.PutUint16(raw[segOffVersion:], version)
		binary.LittleEndian.PutUint32(raw[segOffCRC:], checksum(raw[:segmentCRCOffset]))
		return raw[:]
	}
	if _, err := decodeSegmentHeader(base(7)); err != nil {
		t.Fatalf("v7 segment header rejected: %v", err)
	}
	if _, err := decodeSegmentHeader(base(6)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("v6 segment header err = %v, want ErrUnsupported", err)
	}
	if _, err := decodeSegmentHeader(base(11)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("v11 segment header err = %v, want ErrUnsupported", err)
	}
}

// TestAttestationVersionWindow verifies .att exists only from version 10 and
// that a v9 or future attestation is rejected. |
// TestAttestationVersionWindow 验证 .att 只从版本 10 存在，v9 或未来版本认证被拒绝。
func TestAttestationVersionWindow(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	derived, err := deriveMetadataKey(key)
	if err != nil {
		t.Fatal(err)
	}
	mac := &metadataMAC{explicit: derived, candidates: [][]byte{derived}, enabled: true}
	data, err := encodeSegmentAttestation(segmentAttestation{
		seq: 1, baseLSN: 1, size: uint64(segmentHeaderSize), walID: [16]byte{1},
	}, mac)
	if err != nil {
		t.Fatal(err)
	}
	if v := binary.LittleEndian.Uint16(data[attOffVersion:]); v != FormatVersion {
		t.Fatalf(".att version = %d, want %d", v, FormatVersion)
	}
	for _, version := range []uint16{9, FormatVersion + 1} {
		patched := append([]byte(nil), data...)
		binary.LittleEndian.PutUint16(patched[attOffVersion:], version)
		binary.LittleEndian.PutUint32(patched[attOffCRC:], checksum(patched[:attOffCRC]))
		if _, err := decodeSegmentAttestation(patched, mac); !errors.Is(err, ErrUnsupported) {
			t.Fatalf(".att version %d err = %v, want ErrUnsupported", version, err)
		}
	}
}

// TestWritersEmitV10AttestationAndChain verifies a live metadata-key WAL writes
// v10 segment headers, .att files and chained .mac headers. |
// TestWritersEmitV10AttestationAndChain 验证启用元数据密钥的 WAL 写出 v10 段头、
// .att 文件与链式 .mac 头部。
func TestWritersEmitV10AttestationAndChain(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	opts := []Option{WithMetadataKey(key), WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(context.Background(), Record{Data: bytes.Repeat([]byte{'g'}, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	sawAtt := false
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), segmentSuffix); ok {
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if v := binary.LittleEndian.Uint16(data[segOffVersion:]); v != FormatVersion {
				t.Fatalf("segment %s version = %d, want %d", e.Name(), v, FormatVersion)
			}
		}
		if _, ok := parseSequence(e.Name(), attestSuffix); ok {
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if v := binary.LittleEndian.Uint16(data[attOffVersion:]); v != FormatVersion {
				t.Fatalf(".att %s version = %d, want %d", e.Name(), v, FormatVersion)
			}
			if f := binary.LittleEndian.Uint16(data[attOffFlags:]); f&formatFlagUnified == 0 {
				t.Fatalf(".att %s flags 0x%04x lack the unified marker", e.Name(), f)
			}
			sawAtt = true
		}
	}
	if !sawAtt {
		t.Fatal("no .att written")
	}
	macFiles, err := os.ReadDir(filepath.Join(dir, manifestDirName))
	if err != nil {
		t.Fatal(err)
	}
	sawChain := false
	for _, e := range macFiles {
		if e.IsDir() {
			continue
		}
		if _, ok := parseManifestMACIndex(e.Name()); !ok {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, manifestDirName, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		h, err := decodeManifestMACHeader(raw[:manifestMACV10HeaderSize])
		if err != nil {
			t.Fatalf("decode %s: %v", e.Name(), err)
		}
		if h.version != FormatVersion || h.recordCount == 0 || h.walID == ([16]byte{}) {
			t.Fatalf("%s header = version %d count %d", e.Name(), h.version, h.recordCount)
		}
		sawChain = true
	}
	if !sawChain {
		t.Fatal("no chained .mac written")
	}
}

// TestBackupSnapshotCarriesSegmentHMAC verifies an authenticated BackupNow
// capture writes a non-zero v3 segment tag for every entry. |
// TestBackupSnapshotCarriesSegmentHMAC 验证已认证 BackupNow 捕获为每个条目写出
// 非零 v3 分段标签。
func TestBackupSnapshotCarriesSegmentHMAC(t *testing.T) {
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	src, backupDir := t.TempDir(), t.TempDir()
	w, err := Open(src,
		WithMetadataKey(key), WithSegmentMaxBytes(240), WithCheckpointBytes(1<<20),
		WithBackup(DirBackup(backupDir)), WithBackupWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(ctx, Record{Data: bytes.Repeat([]byte{'h'}, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.BackupNow(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(backupDir, backupSnapshotName))
	if err != nil {
		t.Fatal(err)
	}
	set, err := DecodeBackupSetWithMetadataKey(data, key)
	if err != nil {
		t.Fatal(err)
	}
	if set.DataVersion != 3 || len(set.Segments) == 0 {
		t.Fatalf("set data version %d with %d segments", set.DataVersion, len(set.Segments))
	}
	var zero [32]byte
	for _, m := range set.Segments {
		if m.SegmentHMAC == zero {
			t.Fatalf("segment %d has no HMAC", m.Seq)
		}
	}
}
