package wal

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
)

// TestManifestDualVersionRoundTrip verifies MANIFEST records carry both the
// container FormatVersion and the backup BackupDataVersion. |
// TestManifestDualVersionRoundTrip 验证 MANIFEST 记录同时携带容器 FormatVersion
// 与备份 BackupDataVersion。
func TestManifestDualVersionRoundTrip(t *testing.T) {
	var raw [manifestHeaderSize]byte
	encodeManifestRecord(raw[:], manifestRecord{
		kind: manifestKindSegment, seq: 1, baseLSN: 1, lastLSN: 1, walID: [16]byte{1},
	})
	if v := binary.LittleEndian.Uint16(raw[mfOffVersion:]); v != FormatVersion {
		t.Fatalf("manifest version = %d, want %d", v, FormatVersion)
	}
	if raw[mfOffFlags]&manifestFlagUnified == 0 {
		t.Fatalf("manifest flags 0x%02x lack the unified marker", raw[mfOffFlags])
	}
	if v := binary.LittleEndian.Uint16(raw[mfOffDataVersion:]); v != BackupDataVersion {
		t.Fatalf("manifest data version = %d, want %d", v, BackupDataVersion)
	}
	r, err := decodeManifestRecord(raw[:])
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if r.dataVersion != BackupDataVersion {
		t.Fatalf("decoded data version = %d, want %d", r.dataVersion, BackupDataVersion)
	}
}

// TestManifestVersionWindows verifies both version windows and the reserved
// field are enforced before any record is applied. |
// TestManifestVersionWindows 验证两个版本窗口与保留字段在记录被应用前即被强制。
func TestManifestVersionWindows(t *testing.T) {
	base := func() []byte {
		var raw [manifestHeaderSize]byte
		encodeManifestRecord(raw[:], manifestRecord{
			kind: manifestKindSegment, seq: 1, baseLSN: 1, lastLSN: 1, walID: [16]byte{1},
		})
		return append([]byte(nil), raw[:]...)
	}
	fixCRC := func(raw []byte) {
		binary.LittleEndian.PutUint32(raw[mfOffCRC:], checksum(raw[:manifestCRCOffset]))
	}
	decodeErr := func(mutate func([]byte)) error {
		raw := base()
		mutate(raw)
		fixCRC(raw)
		_, err := decodeManifestRecord(raw)
		return err
	}
	if err := decodeErr(func(raw []byte) {
		binary.LittleEndian.PutUint16(raw[mfOffVersion:], MinCompatibleFormatVersion)
	}); err != nil {
		t.Fatalf("oldest compatible format version rejected: %v", err)
	}
	if err := decodeErr(func(raw []byte) {
		binary.LittleEndian.PutUint16(raw[mfOffVersion:], MinCompatibleFormatVersion-1)
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("below-window format err = %v, want ErrUnsupported", err)
	}
	if err := decodeErr(func(raw []byte) {
		binary.LittleEndian.PutUint16(raw[mfOffVersion:], FormatVersion+1)
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("future format err = %v, want ErrUnsupported", err)
	}
	if err := decodeErr(func(raw []byte) {
		raw[mfOffFlags] &^= manifestFlagUnified
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("missing unified marker err = %v, want ErrUnsupported", err)
	}
	if err := decodeErr(func(raw []byte) {
		binary.LittleEndian.PutUint16(raw[mfOffDataVersion:], BackupDataVersion+1)
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("future data version err = %v, want ErrUnsupported", err)
	}
	if err := decodeErr(func(raw []byte) {
		binary.LittleEndian.PutUint16(raw[mfOffDataVersion:], MinCompatibleBackupDataVersion()-1)
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("old data version err = %v, want ErrUnsupported", err)
	}
	if err := decodeErr(func(raw []byte) {
		binary.LittleEndian.PutUint16(raw[mfOffReserved:], 1)
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("nonzero reserved field err = %v, want ErrUnsupported", err)
	}
}

// TestManifestMixedDataVersionRejected verifies a manifest view cannot mix data
// semantics versions. | TestManifestMixedDataVersionRejected 验证 MANIFEST 视图
// 不得混用数据语义版本。
func TestManifestMixedDataVersionRejected(t *testing.T) {
	d := newManifestData()
	if err := d.apply(manifestRecord{kind: manifestKindCreated, seq: 1, baseLSN: 1, lastLSN: 0,
		walID: [16]byte{1}, dataVersion: BackupDataVersion}, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	err := d.apply(manifestRecord{kind: manifestKindCreated, seq: 2, baseLSN: 2, lastLSN: 1,
		walID: [16]byte{1}, dataVersion: BackupDataVersion + 1}, t.TempDir())
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("mixed data version err = %v, want ErrCorrupt", err)
	}
}

// TestManifestMigratesCheckpointSummaries verifies a manifest whose segments
// carry checkpoint (prefix-synced) summaries migrates without losing that
// evidence or tripping the digest check. |
// TestManifestMigratesCheckpointSummaries 验证携带检查点（前缀同步）摘要的分段在
// 迁移后保留证据且不会触发摘要不一致。
func TestManifestMigratesCheckpointSummaries(t *testing.T) {
	dir := t.TempDir()
	opts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 10), WithKeyIndex(true)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if _, err := w.Append(context.Background(), Record{Key: []byte("k"), Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	shards := manifestShards(t, dir)
	kinds := map[byte]int{}
	for _, data := range shards {
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			rec := data[off : off+int(manifestHeaderSize)]
			kinds[rec[mfOffKind]]++
			binary.LittleEndian.PutUint16(rec[mfOffVersion:], MinCompatibleFormatVersion)
			binary.LittleEndian.PutUint32(rec[mfOffCRC:], checksum(rec[:manifestCRCOffset]))
		}
	}
	manifestWriteOnly(t, dir, shards)
	w2, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("migrating Open with checkpoint summaries (kinds %v): %v", kinds, err)
	}
	if _, err := w2.Read(1); err != nil {
		t.Fatalf("read after checkpoint migration: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestManifestDigestCanonicalizesRetirement verifies the migration digest treats
// multiple retire records exactly like the single floor record a rewrite
// produces, and covers idxCRC/MinTime/MaxTime. |
// TestManifestDigestCanonicalizesRetirement 验证迁移摘要把多条退休记录与重写后的
// 单条水位记录视为相同，并覆盖 idxCRC/MinTime/MaxTime。
func TestManifestDigestCanonicalizesRetirement(t *testing.T) {
	dir := t.TempDir()
	multi := newManifestData()
	for _, seq := range []uint64{3, 5, 7} {
		if err := multi.apply(manifestRecord{kind: manifestKindRetire, seq: seq,
			walID: [16]byte{1}, dataVersion: BackupDataVersion}, dir); err != nil {
			t.Fatal(err)
		}
	}
	one := newManifestData()
	if err := one.apply(manifestRecord{kind: manifestKindRetire, seq: 7,
		walID: [16]byte{1}, dataVersion: BackupDataVersion}, dir); err != nil {
		t.Fatal(err)
	}
	a, err := digestManifestData(multi)
	if err != nil {
		t.Fatal(err)
	}
	b, err := digestManifestData(one)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("multi-retire digest differs from the collapsed floor digest")
	}
	seg := manifestRecord{kind: manifestKindSegment, seq: 9, baseLSN: 1, lastLSN: 1,
		segmentBytes: 128, recordCount: 1, minTime: 10, maxTime: 20, idxCRC: 7,
		walID: [16]byte{1}, dataVersion: BackupDataVersion}
	base := newManifestData()
	if err := base.apply(seg, dir); err != nil {
		t.Fatal(err)
	}
	baseDigest, _ := digestManifestData(base)
	for _, mutate := range []func(*manifestRecord){
		func(r *manifestRecord) { r.idxCRC++ },
		func(r *manifestRecord) { r.minTime++ },
		func(r *manifestRecord) { r.maxTime++ },
	} {
		changed := seg
		mutate(&changed)
		d := newManifestData()
		if err := d.apply(changed, dir); err != nil {
			t.Fatal(err)
		}
		got, _ := digestManifestData(d)
		if got == baseDigest {
			t.Fatalf("digest ignored a changed segment field: %+v", changed)
		}
	}
}

// TestManifestMigratesOlderFormat verifies a writable Open rewrites older
// records at the current format version and preserves the recovered state; a
// read-only Open leaves the bytes untouched. |
// TestManifestMigratesOlderFormat 验证可写 Open 把旧记录重写为当前格式版本并保留
// 恢复状态；只读 Open 不修改字节。
func TestManifestMigratesOlderFormat(t *testing.T) {
	newDir := func() (string, uint64, uint64, int) {
		dir := t.TempDir()
		opts := manifestTrustOptions()
		manifestTestOpen(t, dir, opts...)
		w, err := Open(dir, opts...)
		if err != nil {
			t.Fatal(err)
		}
		first, last, segs := w.FirstLSN(), w.LastLSN(), w.Stats().Segments
		w.Close()
		return dir, first, last, segs
	}
	patchOld := func(dir string) {
		shards := manifestShards(t, dir)
		for _, data := range shards {
			for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
				rec := data[off : off+int(manifestHeaderSize)]
				binary.LittleEndian.PutUint16(rec[mfOffVersion:], MinCompatibleFormatVersion)
				// A pre-MAC v6-v8 manifest has neither record flag bit 6 nor a
				// .mac sidecar. | MAC 之前的 v6–v8 MANIFEST 既没有记录标志 bit 6，
				// 也没有 .mac 旁挂文件。
				rec[mfOffFlags] &^= manifestFlagMAC
				binary.LittleEndian.PutUint32(rec[mfOffCRC:], checksum(rec[:manifestCRCOffset]))
			}
		}
		manifestWriteOnly(t, dir, shards)
		removeManifestMACFiles(t, dir)
	}

	dir, first, last, segs := newDir()
	patchOld(dir)
	w, err := Open(dir, manifestTrustOptions()...)
	if err != nil {
		t.Fatalf("migrating Open: %v", err)
	}
	if w.FirstLSN() != first || w.LastLSN() != last || w.Stats().Segments != segs {
		t.Fatalf("state changed: first %d/%d last %d/%d segs %d/%d",
			w.FirstLSN(), first, w.LastLSN(), last, w.Stats().Segments, segs)
	}
	if _, err := w.Read(first); err != nil {
		t.Fatalf("read after migration: %v", err)
	}
	w.Close()
	for _, data := range manifestShards(t, dir) {
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			rec := data[off : off+int(manifestHeaderSize)]
			if v := binary.LittleEndian.Uint16(rec[mfOffVersion:]); v != FormatVersion {
				t.Fatalf("record version after migration = %d, want %d", v, FormatVersion)
			}
			if v := binary.LittleEndian.Uint16(rec[mfOffDataVersion:]); v != BackupDataVersion {
				t.Fatalf("record data version after migration = %d, want %d", v, BackupDataVersion)
			}
		}
	}

	dir2, _, _, _ := newDir()
	patchOld(dir2)
	opts := append(manifestTrustOptions(), WithReadOnly(true))
	rw, err := Open(dir2, opts...)
	if err != nil {
		t.Fatalf("read-only Open: %v", err)
	}
	rw.Close()
	for _, data := range manifestShards(t, dir2) {
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			rec := data[off : off+int(manifestHeaderSize)]
			if v := binary.LittleEndian.Uint16(rec[mfOffVersion:]); v != MinCompatibleFormatVersion {
				t.Fatalf("read-only Open rewrote a record to %d", v)
			}
		}
	}
}
