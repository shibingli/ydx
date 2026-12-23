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

// Helpers for the BackupDataVersion converter hardening tests. |
// BackupDataVersion 转换器加固测试的辅助函数。

// patchManifestRecordVersions rewrites the container and/or data version of
// every MANIFEST record and reseals its CRC. A nil pointer leaves that field
// untouched. | patchManifestRecordVersions 重写每条 MANIFEST 记录的容器/数据
// 版本并重算 CRC；nil 指针表示不改该字段。
func patchManifestRecordVersions(t *testing.T, dir string, formatVersion, dataVersion *uint16) {
	t.Helper()
	shards := manifestShards(t, dir)
	if len(shards) == 0 {
		t.Fatal("manifest has no shards")
	}
	for _, data := range shards {
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			rec := data[off : off+int(manifestHeaderSize)]
			if formatVersion != nil {
				binary.LittleEndian.PutUint16(rec[mfOffVersion:], *formatVersion)
			}
			if dataVersion != nil {
				binary.LittleEndian.PutUint16(rec[mfOffDataVersion:], *dataVersion)
			}
			binary.LittleEndian.PutUint32(rec[mfOffCRC:], checksum(rec[:manifestCRCOffset]))
		}
	}
	manifestWriteOnly(t, dir, shards)
}

// patchFirstManifestRecordDataVersion changes only the first record, leaving
// the rest at the writer's current version. | patchFirstManifestRecordDataVersion
// 只改第一条记录，其余保持写方当前版本。
func patchFirstManifestRecordDataVersion(t *testing.T, dir string, dataVersion uint16) {
	t.Helper()
	shards := manifestShards(t, dir)
	if len(shards) == 0 || len(shards[0]) < int(manifestHeaderSize) {
		t.Fatal("manifest has no record")
	}
	rec := shards[0][:manifestHeaderSize]
	binary.LittleEndian.PutUint16(rec[mfOffDataVersion:], dataVersion)
	binary.LittleEndian.PutUint32(rec[mfOffCRC:], checksum(rec[:manifestCRCOffset]))
	manifestWriteOnly(t, dir, shards)
}

// shardsEqual reports whether two shard snapshots are byte-identical. |
// shardsEqual 报告两份分片快照是否逐字节相同。
func shardsEqual(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// manifestDataVersionOnDisk reads every record's raw data version without
// going through the recovery converter. | manifestDataVersionOnDisk 绕过恢复
// 转换器读取每条记录的原始数据版本。
func manifestDataVersionOnDisk(t *testing.T, dir string) []uint16 {
	t.Helper()
	var out []uint16
	for _, data := range manifestShards(t, dir) {
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			out = append(out, binary.LittleEndian.Uint16(data[off+mfOffDataVersion:]))
		}
	}
	return out
}

// TestConvertManifestDataVersionBoundaries pins the converter's boundary
// behavior: identity on the current version, an identity upgrade from v1, and
// ErrUnsupported (never a panic) for zero, future and out-of-window sources. |
// TestConvertManifestDataVersionBoundaries 固定转换器边界行为：当前版本恒等，
// v1 恒等升级，零、未来与窗口外来源返回 ErrUnsupported（绝不 panic）。
func TestConvertManifestDataVersionBoundaries(t *testing.T) {
	old := newManifestData()
	old.dataVersion = 1
	old.dataVersionSet = true
	converted, err := convertManifestDataVersion(old, 1)
	if err != nil {
		t.Fatalf("convert v1: %v", err)
	}
	if converted.dataVersion != BackupDataVersion || !converted.dataVersionSet {
		t.Fatalf("converted data version = %d (set=%v), want %d (set=true)",
			converted.dataVersion, converted.dataVersionSet, BackupDataVersion)
	}
	if old.dataVersion != 1 {
		t.Fatalf("converter mutated its input: %d", old.dataVersion)
	}
	current := newManifestData()
	current.dataVersion = BackupDataVersion
	current.dataVersionSet = true
	identity, err := convertManifestDataVersion(current, BackupDataVersion)
	if err != nil {
		t.Fatalf("convert current: %v", err)
	}
	if identity.dataVersion != BackupDataVersion || !identity.dataVersionSet {
		t.Fatalf("identity conversion changed the view: %+v", identity.dataVersion)
	}
	for _, from := range []uint16{0, BackupDataVersion + 1, ^uint16(0)} {
		if _, err := convertManifestDataVersion(old, from); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("from=%d err = %v, want ErrUnsupported", from, err)
		}
	}
}

// TestConvertBackupSetDataVersionBoundaries pins the set converter's boundary
// behavior and that conversion preserves every other field. |
// TestConvertBackupSetDataVersionBoundaries 固定集合转换器边界行为，并验证转换
// 保留其它全部字段。
func TestConvertBackupSetDataVersionBoundaries(t *testing.T) {
	base := backupSetCodecBaseForTest()
	base.DataVersion = 1
	converted, err := convertBackupSetDataVersion(base, 1)
	if err != nil {
		t.Fatalf("convert v1: %v", err)
	}
	if converted.DataVersion != BackupDataVersion {
		t.Fatalf("converted data version = %d, want %d", converted.DataVersion, BackupDataVersion)
	}
	if converted.WalID != base.WalID || converted.FirstLSN != base.FirstLSN ||
		converted.LastLSN != base.LastLSN || converted.NextLSN != base.NextLSN ||
		converted.NextSeq != base.NextSeq || len(converted.Segments) != len(base.Segments) {
		t.Fatal("conversion changed set fields")
	}
	if base.DataVersion != 1 {
		t.Fatalf("converter mutated its input: %d", base.DataVersion)
	}
	current := backupSetCodecBaseForTest()
	current.DataVersion = BackupDataVersion
	if got, err := convertBackupSetDataVersion(current, BackupDataVersion); err != nil || got.DataVersion != BackupDataVersion {
		t.Fatalf("identity conversion = (%d,%v)", got.DataVersion, err)
	}
	for _, from := range []uint16{0, BackupDataVersion + 1, ^uint16(0)} {
		if _, err := convertBackupSetDataVersion(base, from); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("from=%d err = %v, want ErrUnsupported", from, err)
		}
	}
}

// TestConvertDataVersionTargetMustBeCurrent verifies a converter only promotes
// to the version this build writes; any other target is ErrUnsupported. |
// TestConvertDataVersionTargetMustBeCurrent 验证转换器只提升到本构建写出的版本；
// 其它目标一律 ErrUnsupported。
func TestConvertDataVersionTargetMustBeCurrent(t *testing.T) {
	data := newManifestData()
	data.dataVersion = 1
	data.dataVersionSet = true
	set := backupSetCodecBaseForTest()
	set.DataVersion = 1
	var targets []uint16
	if BackupDataVersion != 0 {
		targets = append(targets, 0)
	}
	targets = append(targets, 1, BackupDataVersion+1, ^uint16(0))
	for _, to := range targets {
		if _, err := convertManifestDataVersionTo(data, 1, to); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("manifest target %d err = %v, want ErrUnsupported", to, err)
		}
		if _, err := convertBackupSetDataVersionTo(set, 1, to); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("set target %d err = %v, want ErrUnsupported", to, err)
		}
	}
	if _, err := convertManifestDataVersionTo(data, 1, BackupDataVersion); err != nil {
		t.Fatalf("current target rejected: %v", err)
	}
	if _, err := convertBackupSetDataVersionTo(set, 1, BackupDataVersion); err != nil {
		t.Fatalf("current target rejected: %v", err)
	}
}

// TestBackupCaptureDataVersionEvidencePolicy pins the capture gate: a version
// at or above the evidence threshold must have a persisted MANIFEST witness, an
// identity version may be labelled without one, and a stale view never relabels
// current data. | TestBackupCaptureDataVersionEvidencePolicy 固定捕获门禁：达到
// 证据阈值的版本必须有 MANIFEST 持久见证，恒等版本可无见证标记，陈旧视图绝不
// 重标当前数据。
func TestBackupCaptureDataVersionEvidencePolicy(t *testing.T) {
	empty := &manifest{data: newManifestData()}
	if v, err := backupCaptureDataVersion(BackupDataVersion, empty); err != nil || v != BackupDataVersion {
		t.Fatalf("current version without evidence = (%d,%v), want (%d,nil)", v, err, BackupDataVersion)
	}
	if v, err := backupCaptureDataVersion(BackupDataVersion, nil); err != nil || v != BackupDataVersion {
		t.Fatalf("current version with nil manifest = (%d,%v), want (%d,nil)", v, err, BackupDataVersion)
	}
	if _, err := backupCaptureDataVersion(backupDataVersionNeedsEvidenceFrom, empty); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("evidence-gated version without evidence err = %v, want ErrUnsupported", err)
	}
	if _, err := backupCaptureDataVersion(backupDataVersionNeedsEvidenceFrom, nil); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("evidence-gated version without manifest err = %v, want ErrUnsupported", err)
	}
	stale := &manifest{data: newManifestData()}
	stale.data.dataVersion = 1
	stale.data.dataVersionSet = true
	if _, err := backupCaptureDataVersion(BackupDataVersion, stale); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("stale view err = %v, want ErrUnsupported", err)
	}
	if _, err := backupCaptureDataVersion(backupDataVersionNeedsEvidenceFrom, stale); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("gated version with old evidence err = %v, want ErrUnsupported", err)
	}
}

// TestManifestMigratesOldFormatAndDataVersionTogether verifies a MANIFEST whose
// records carry both an old container version and an old data version converts
// the data version first, then rewrites every record at both current versions,
// with the migration digest still matching the converted view. |
// TestManifestMigratesOldFormatAndDataVersionTogether 验证同时携带旧容器版本与
// 旧数据版本的 MANIFEST 先转换数据版本、再把全部记录重写为两个当前版本，且迁移
// 摘要与转换后的视图一致。
func TestManifestMigratesOldFormatAndDataVersionTogether(t *testing.T) {
	dir := t.TempDir()
	opts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	first := w.FirstLSN()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	oldFormat, oldData := uint16(MinCompatibleFormatVersion), uint16(1)
	patchManifestRecordVersions(t, dir, &oldFormat, &oldData)

	// Build the expected digest from the converted view before Open rewrites.
	pre := newManifestData()
	for _, data := range manifestShards(t, dir) {
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			r, decErr := decodeManifestRecord(data[off : off+int(manifestHeaderSize)])
			if decErr != nil {
				t.Fatalf("decode patched record: %v", decErr)
			}
			if applyErr := pre.apply(r, filepath.Dir(dir)); applyErr != nil {
				t.Fatalf("apply patched record: %v", applyErr)
			}
		}
	}
	converted, err := convertManifestDataVersion(pre, pre.dataVersion)
	if err != nil {
		t.Fatalf("convert manifest view: %v", err)
	}
	want, err := digestManifestData(converted)
	if err != nil {
		t.Fatal(err)
	}

	w2, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("migrating Open: %v", err)
	}
	if got := w2.Stats().BackupDataVersion; got != BackupDataVersion {
		t.Fatalf("Stats.BackupDataVersion = %d, want %d", got, BackupDataVersion)
	}
	if _, err := w2.Read(first); err != nil {
		t.Fatalf("read after migration: %v", err)
	}
	// The digest is compared before any new append changes the segment view. |
	// 摘要在任何新追加改变分段视图之前比对。
	got, err := readManifestDigest(filepath.Join(dir, manifestDirName), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatal("manifest migration digest does not match the converted view")
	}
	if _, err := w2.Append(context.Background(), Record{Data: []byte("after")}); err != nil {
		t.Fatal(err)
	}
	if err := w2.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	for i, v := range manifestDataVersionOnDisk(t, dir) {
		if v != BackupDataVersion {
			t.Fatalf("manifest record %d data version = %d, want %d", i, v, BackupDataVersion)
		}
	}
	for _, data := range manifestShards(t, dir) {
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			rec := data[off : off+int(manifestHeaderSize)]
			if v := binary.LittleEndian.Uint16(rec[mfOffVersion:]); v != FormatVersion {
				t.Fatalf("manifest record version = %d, want %d", v, FormatVersion)
			}
		}
	}
}

// TestReadOnlyOpenAllowsOldManifestDataVersion verifies a read-only Open serves
// an old data version without rewriting, and a later writable Open converts it. |
// TestReadOnlyOpenAllowsOldManifestDataVersion 验证只读 Open 可服务旧数据版本且
// 不重写，之后的写 Open 会完成转换。
func TestReadOnlyOpenAllowsOldManifestDataVersion(t *testing.T) {
	dir := t.TempDir()
	opts := []Option{WithSegmentMaxBytes(240)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	first := w.FirstLSN()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	oldData := uint16(1)
	patchManifestRecordVersions(t, dir, nil, &oldData)
	before := manifestShards(t, dir)

	ro, err := Open(dir, append(opts, WithReadOnly(true))...)
	if err != nil {
		t.Fatalf("read-only Open with old data version: %v", err)
	}
	if got := ro.Stats().BackupDataVersion; got != oldData {
		t.Fatalf("read-only Stats.BackupDataVersion = %d, want the on-disk %d", got, oldData)
	}
	if _, err := ro.Read(first); err != nil {
		t.Fatalf("read-only read: %v", err)
	}
	if err := ro.Close(); err != nil {
		t.Fatal(err)
	}
	if after := manifestShards(t, dir); !shardsEqual(before, after) {
		t.Fatal("read-only Open rewrote the old-data-version MANIFEST")
	}

	rw, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("writable migrating Open: %v", err)
	}
	if got := rw.Stats().BackupDataVersion; got != BackupDataVersion {
		t.Fatalf("writable Stats.BackupDataVersion = %d, want %d", got, BackupDataVersion)
	}
	if _, err := rw.Read(first); err != nil {
		t.Fatalf("read after writable migration: %v", err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
	for i, v := range manifestDataVersionOnDisk(t, dir) {
		if v != BackupDataVersion {
			t.Fatalf("record %d data version after migration = %d, want %d", i, v, BackupDataVersion)
		}
	}
}

// TestManifestMixedDataVersionsRejected verifies one MANIFEST mixing data
// versions is rejected in both read and write modes without changing the
// on-disk evidence. | TestManifestMixedDataVersionsRejected 验证混用数据版本的
// MANIFEST 在读/写两种模式下都被拒绝，且磁盘证据不被修改。
func TestManifestMixedDataVersionsRejected(t *testing.T) {
	dir := t.TempDir()
	opts := []Option{WithSegmentMaxBytes(240)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	patchFirstManifestRecordDataVersion(t, dir, 1)
	before := manifestShards(t, dir)
	if _, err := Open(dir, opts...); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("writable Open err = %v, want ErrCorrupt", err)
	}
	if after := manifestShards(t, dir); !shardsEqual(before, after) {
		t.Fatal("failed mixed-version Open changed the MANIFEST")
	}
	if _, err := Open(dir, append(opts, WithReadOnly(true))...); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("read-only Open err = %v, want ErrCorrupt", err)
	}
	if after := manifestShards(t, dir); !shardsEqual(before, after) {
		t.Fatal("failed read-only Open changed the MANIFEST")
	}
}

// TestManifestDataVersionMigrationIsIdempotent verifies repeated writable Opens
// of an already converted MANIFEST neither rewrite it again nor lose state. |
// TestManifestDataVersionMigrationIsIdempotent 验证已转换 MANIFEST 的重复写
// Open 不再重写、也不丢状态。
func TestManifestDataVersionMigrationIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	opts := []Option{WithSegmentMaxBytes(240)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	first := w.FirstLSN()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	oldData := uint16(1)
	patchManifestRecordVersions(t, dir, nil, &oldData)
	migrated, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("first migration Open: %v", err)
	}
	if err := migrated.Close(); err != nil {
		t.Fatal(err)
	}
	afterMigration := manifestShards(t, dir)
	for i := 0; i < 2; i++ {
		again, err := Open(dir, opts...)
		if err != nil {
			t.Fatalf("repeated Open %d: %v", i, err)
		}
		if got := again.Stats().BackupDataVersion; got != BackupDataVersion {
			t.Fatalf("repeated Open Stats.BackupDataVersion = %d, want %d", got, BackupDataVersion)
		}
		if _, err := again.Read(first); err != nil {
			t.Fatalf("repeated Open read: %v", err)
		}
		if err := again.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if final := manifestShards(t, dir); !shardsEqual(afterMigration, final) {
		t.Fatal("repeated Open rewrote an already migrated MANIFEST")
	}
}

// TestManifestMigrationCrashStateRebuilds verifies the state left by a crash in
// the middle of a data-version migration (old shards plus the .rebuild marker,
// a staged copy and a temp file) is rebuilt at the current data version, and a
// later Open cleans the leftovers. | TestManifestMigrationCrashStateRebuilds 验证
// 数据版本迁移中途崩溃留下的状态（旧分片加 .rebuild 标记、暂存副本与临时文件）
// 会按当前数据版本重建，之后的 Open 清理残留。
func TestManifestMigrationCrashStateRebuilds(t *testing.T) {
	dir := t.TempDir()
	opts := []Option{WithSegmentMaxBytes(240)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	first := w.FirstLSN()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	oldData := uint16(1)
	patchManifestRecordVersions(t, dir, nil, &oldData)
	manifestDir := filepath.Join(dir, manifestDirName)
	if err := writeFileAtomic(filepath.Join(manifestDir, manifestRebuild), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(manifestDir, ".migrate-crash")
	if err := os.MkdirAll(staged, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, manifestShardName(0)), []byte("staged"), 0o600); err != nil {
		t.Fatal(err)
	}
	temp := filepath.Join(manifestDir, manifestShardName(0)+tempSuffix)
	if err := os.WriteFile(temp, []byte("torn"), 0o600); err != nil {
		t.Fatal(err)
	}

	w2, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("Open after interrupted migration: %v", err)
	}
	if got := w2.Stats().BackupDataVersion; got != BackupDataVersion {
		t.Fatalf("rebuilt Stats.BackupDataVersion = %d, want %d", got, BackupDataVersion)
	}
	if _, err := w2.Read(first); err != nil {
		t.Fatalf("read after rebuild: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	for i, v := range manifestDataVersionOnDisk(t, dir) {
		if v != BackupDataVersion {
			t.Fatalf("rebuilt record %d data version = %d, want %d", i, v, BackupDataVersion)
		}
	}

	w3, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("Open after rebuild: %v", err)
	}
	if err := w3.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("staged migration directory survived: %v", err)
	}
	if _, err := os.Stat(temp); !os.IsNotExist(err) {
		t.Fatalf("temporary shard survived: %v", err)
	}
}

// TestManifestDataVersionThenFormatVersionMigration verifies converting the
// data version first does not obstruct a later container-version migration. |
// TestManifestDataVersionThenFormatVersionMigration 验证先转换数据版本不会阻碍
// 之后的容器版本迁移。
func TestManifestDataVersionThenFormatVersionMigration(t *testing.T) {
	dir := t.TempDir()
	opts := []Option{WithSegmentMaxBytes(240)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	first := w.FirstLSN()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	oldData := uint16(1)
	patchManifestRecordVersions(t, dir, nil, &oldData)
	w2, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("data-version migration: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	oldFormat := uint16(MinCompatibleFormatVersion)
	patchManifestRecordVersions(t, dir, &oldFormat, nil)
	w3, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("format-version migration after data conversion: %v", err)
	}
	if got := w3.Stats().BackupDataVersion; got != BackupDataVersion {
		t.Fatalf("Stats.BackupDataVersion = %d, want %d", got, BackupDataVersion)
	}
	if _, err := w3.Read(first); err != nil {
		t.Fatalf("read after second migration: %v", err)
	}
	if err := w3.Close(); err != nil {
		t.Fatal(err)
	}
	for _, data := range manifestShards(t, dir) {
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			rec := data[off : off+int(manifestHeaderSize)]
			if v := binary.LittleEndian.Uint16(rec[mfOffVersion:]); v != FormatVersion {
				t.Fatalf("record format version = %d, want %d", v, FormatVersion)
			}
			if v := binary.LittleEndian.Uint16(rec[mfOffDataVersion:]); v != BackupDataVersion {
				t.Fatalf("record data version = %d, want %d", v, BackupDataVersion)
			}
		}
	}
}

// TestManifestMigrationFailureLeavesShardsUntouched verifies an unsupported
// source data version (zero or future) fails Open with ErrUnsupported and does
// not modify the MANIFEST. | TestManifestMigrationFailureLeavesShardsUntouched
// 验证不支持的数据版本（零或未来）使 Open 返回 ErrUnsupported，且不修改
// MANIFEST。
func TestManifestMigrationFailureLeavesShardsUntouched(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint16
	}{
		{"zero", 0},
		{"future", BackupDataVersion + 1},
		{"exhausted", ^uint16(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			opts := []Option{WithSegmentMaxBytes(240)}
			w, err := Open(dir, opts...)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 4; i++ {
				if _, err := w.Append(context.Background(), Record{Data: make([]byte, 64)}); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Sync(); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			version := tc.version
			patchManifestRecordVersions(t, dir, nil, &version)
			before := manifestShards(t, dir)
			if _, err := Open(dir, opts...); !errors.Is(err, ErrUnsupported) {
				t.Fatalf("Open err = %v, want ErrUnsupported", err)
			}
			if after := manifestShards(t, dir); !shardsEqual(before, after) {
				t.Fatal("failed migration changed the MANIFEST")
			}
		})
	}
}

// TestEncodeBackupSetDataVersionMatrix verifies the writer treats an unset or
// explicitly old data version by converting to the current one, keeps the
// current version, and rejects future versions with ErrUnsupported. |
// TestEncodeBackupSetDataVersionMatrix 验证写方把未设置或显式旧数据版本转换为
// 当前版本、保持当前版本，并以 ErrUnsupported 拒绝未来版本。
func TestEncodeBackupSetDataVersionMatrix(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      uint16
		wantErr bool
	}{
		{"unset", 0, false},
		{"old", 1, false},
		{"current", BackupDataVersion, false},
		{"future", BackupDataVersion + 1, true},
		{"exhausted", ^uint16(0), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := backupSetCodecBaseForTest()
			set.DataVersion = tc.in
			data, err := EncodeBackupSet(set)
			if tc.wantErr {
				if !errors.Is(err, ErrUnsupported) {
					t.Fatalf("err = %v, want ErrUnsupported", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if set.DataVersion != tc.in {
				t.Fatalf("encoder mutated the caller's set: %d", set.DataVersion)
			}
			if got := binary.LittleEndian.Uint16(data[bsOffReserved:]); got != BackupDataVersion {
				t.Fatalf("header data version = %d, want %d", got, BackupDataVersion)
			}
			decoded, err := DecodeBackupSet(data)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if decoded.DataVersion != BackupDataVersion {
				t.Fatalf("decoded data version = %d, want %d", decoded.DataVersion, BackupDataVersion)
			}
			if decoded.WalID != set.WalID || decoded.FirstLSN != set.FirstLSN ||
				decoded.LastLSN != set.LastLSN || decoded.NextSeq != set.NextSeq {
				t.Fatal("conversion changed set payload")
			}
		})
	}
}

// TestDecodeBackupSetDataVersionWindow verifies decoding rejects zero and
// future data versions outside the compatibility window. |
// TestDecodeBackupSetDataVersionWindow 验证解码拒绝兼容窗口之外的零与未来数据版本。
func TestDecodeBackupSetDataVersionWindow(t *testing.T) {
	data, err := EncodeBackupSet(backupSetCodecBaseForTest())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeBackupSet(data); err != nil {
		t.Fatalf("decode current: %v", err)
	}
	for _, version := range []uint16{0, BackupDataVersion + 1, ^uint16(0)} {
		patched := append([]byte(nil), data...)
		binary.LittleEndian.PutUint16(patched[bsOffReserved:], version)
		resealBackupSetForTest(patched)
		if _, err := DecodeBackupSet(patched); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("data version %d err = %v, want ErrUnsupported", version, err)
		}
	}
}

// TestRestoreConvertsOldDataVersionWithOldFormats verifies restoring a snapshot
// that carries an old data version together with an old container version, old
// segment headers and old sidecars produces a current-version, readable WAL. |
// TestRestoreConvertsOldDataVersionWithOldFormats 验证恢复同时携带旧数据版本、
// 旧容器版本、旧段头与旧侧车的快照会产出当前版本且可读的 WAL。
func TestRestoreConvertsOldDataVersionWithOldFormats(t *testing.T) {
	ctx := context.Background()
	src, backupDir := t.TempDir(), t.TempDir()
	w, err := Open(src,
		WithSegmentMaxBytes(240),
		WithSyncPolicy(SyncNever()),
		WithKeyIndex(true),
		WithBackup(DirBackup(backupDir)),
		WithBackupWorkers(1),
	)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte("k"), Data: make([]byte, 64)}); err != nil {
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

	snapPath := filepath.Join(backupDir, backupSnapshotName)
	snap, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint16(snap[bsOffVersion:], MinCompatibleFormatVersion)
	binary.LittleEndian.PutUint16(snap[bsOffReserved:], 1)
	resealBackupSetForTest(snap)
	if err := os.WriteFile(snapPath, snap, 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	segments := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := filepath.Join(backupDir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := parseSequence(e.Name(), segmentSuffix); ok {
			binary.LittleEndian.PutUint16(data[segOffVersion:], MinCompatibleFormatVersion)
			binary.LittleEndian.PutUint32(data[segOffCRC:], checksum(data[:segmentCRCOffset]))
			segments++
		} else if _, ok := parseSequence(e.Name(), indexSuffix); ok {
			binary.LittleEndian.PutUint16(data[idxOffVersion:], MinCompatibleFormatVersion)
			body := data[:len(data)-sidecarTrailer]
			binary.LittleEndian.PutUint32(data[len(data)-sidecarTrailer:], checksum(body))
		} else {
			continue
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if segments == 0 {
		t.Fatal("backup contains no segments")
	}

	dst := filepath.Join(t.TempDir(), "restored")
	rw, err := RestoreBackup(ctx, backupDir, dst)
	if err != nil {
		t.Fatalf("RestoreBackup with old data version: %v", err)
	}
	if got := rw.Stats().BackupDataVersion; got != BackupDataVersion {
		t.Fatalf("restored BackupDataVersion = %d, want %d", got, BackupDataVersion)
	}
	for lsn := uint64(1); lsn <= 16; lsn++ {
		if _, err := rw.Read(lsn); err != nil {
			t.Fatalf("read restored LSN %d: %v", lsn, err)
		}
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
	checkArtifactVersions(t, dst)
	restored, err := os.ReadDir(dst)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range restored {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), segmentSuffix); !ok {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dst, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if v := binary.LittleEndian.Uint16(data[segOffVersion:]); v != FormatVersion {
			t.Fatalf("restored segment %s version = %d, want %d", e.Name(), v, FormatVersion)
		}
		if checksum(data[:segmentCRCOffset]) != binary.LittleEndian.Uint32(data[segOffCRC:]) {
			t.Fatalf("restored segment %s header CRC mismatch", e.Name())
		}
	}
}

// TestBackupMarkerRejectsOldDataVersion verifies .bak markers remain strict:
// only the current data version proves an upload, while old and future data
// versions force a safe re-upload. | TestBackupMarkerRejectsOldDataVersion 验证
// .bak 标记保持严格：只有当前数据版本能证明上传，旧与未来数据版本都触发安全重传。
func TestBackupMarkerRejectsOldDataVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "1.bak")
	targetID := [16]byte{2}
	meta := SegmentMeta{Seq: 1, SegmentCRC: 3, WalID: [16]byte{1}}
	if err := writeBackupMarker(path, targetID, meta, 0o600, nil, 0); err != nil {
		t.Fatal(err)
	}
	patch := func(version uint16) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint16(data[backupOffDataVer:], version)
		binary.LittleEndian.PutUint32(data[backupCRCOffsetMAC:], checksum(data[:backupCRCOffsetMAC]))
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !validBackupMarker(path, targetID, meta, nil) {
		t.Fatal("current marker rejected")
	}
	for _, version := range []uint16{1, BackupDataVersion + 1, ^uint16(0)} {
		patch(version)
		if validBackupMarker(path, targetID, meta, nil) {
			t.Fatalf("marker with data version %d accepted", version)
		}
	}
	patch(BackupDataVersion)
	if !validBackupMarker(path, targetID, meta, nil) {
		t.Fatal("restored current marker rejected")
	}
}

// TestBackupCaptureWithoutManifestLabelsCurrent verifies capture without a
// MANIFEST (disabled or missing) still labels the snapshot with the current
// data version. | TestBackupCaptureWithoutManifestLabelsCurrent 验证没有 MANIFEST
// （禁用或缺失）时捕获仍把快照标记为当前数据版本。
func TestBackupCaptureWithoutManifestLabelsCurrent(t *testing.T) {
	ctx := context.Background()
	t.Run("disabled", func(t *testing.T) {
		dir, backupDir := t.TempDir(), t.TempDir()
		w, err := Open(dir,
			WithManifest(false),
			WithSyncPolicy(SyncNever()),
			WithBackup(DirBackup(backupDir)),
			WithBackupWorkers(1),
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Append(ctx, Record{Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
		if err := w.Sync(); err != nil {
			t.Fatal(err)
		}
		if got := w.Stats().BackupDataVersion; got != BackupDataVersion {
			t.Fatalf("Stats.BackupDataVersion = %d, want %d", got, BackupDataVersion)
		}
		if err := w.BackupNow(ctx); err != nil {
			t.Fatalf("BackupNow without MANIFEST: %v", err)
		}
		if set := backupSetForTest(t, backupDir); set.DataVersion != BackupDataVersion {
			t.Fatalf("captured data version = %d, want %d", set.DataVersion, BackupDataVersion)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("missing", func(t *testing.T) {
		dir, backupDir := t.TempDir(), t.TempDir()
		opts := []Option{
			WithSyncPolicy(SyncNever()),
			WithBackup(DirBackup(backupDir)),
			WithBackupWorkers(1),
		}
		w, err := Open(dir, opts...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Append(ctx, Record{Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
		if err := w.Sync(); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(dir, manifestDirName)); err != nil {
			t.Fatal(err)
		}
		w2, err := Open(dir, opts...)
		if err != nil {
			t.Fatalf("Open without MANIFEST: %v", err)
		}
		if _, err := w2.Append(ctx, Record{Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
		if err := w2.Sync(); err != nil {
			t.Fatal(err)
		}
		if err := w2.BackupNow(ctx); err != nil {
			t.Fatalf("BackupNow with rebuilt MANIFEST: %v", err)
		}
		if set := backupSetForTest(t, backupDir); set.DataVersion != BackupDataVersion {
			t.Fatalf("captured data version = %d, want %d", set.DataVersion, BackupDataVersion)
		}
		if err := w2.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

// TestBackupCaptureRejectsNonCurrentManifestDataVersion verifies capture fails
// closed when the MANIFEST view is not at the current data version, poisoning
// the WAL and publishing no snapshot. | TestBackupCaptureRejectsNonCurrentManifestDataVersion
// 验证 MANIFEST 视图不是当前数据版本时捕获失败关闭：poison WAL 且不发布快照。
func TestBackupCaptureRejectsNonCurrentManifestDataVersion(t *testing.T) {
	ctx := context.Background()
	dir, backupDir := t.TempDir(), t.TempDir()
	w, err := Open(dir,
		WithSyncPolicy(SyncNever()),
		WithBackup(DirBackup(backupDir)),
		WithBackupWorkers(1),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	if _, err := w.Append(ctx, Record{Data: make([]byte, 64)}); err != nil {
		t.Fatal(err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	// Simulate a stale or forged MANIFEST view that still decodes inside the
	// window but was not migrated to the current data semantics. |
	// 模拟可解码但未迁移到当前数据语义的陈旧/伪造 MANIFEST 视图。
	w.manifest.summaryMu.Lock()
	w.manifest.data.dataVersion = 1
	w.manifest.data.dataVersionSet = true
	w.manifest.summaryMu.Unlock()
	res, err := w.control(ctx, kindBackupSnapshot)
	if err != nil {
		t.Fatalf("capture control err = %v, want a poisoned empty result", err)
	}
	if res.backupSet != nil {
		t.Fatal("capture returned a set labelled with a non-current data version")
	}
	if poison := w.poisonedErr(); poison == nil || !errors.Is(poison, ErrUnsupported) {
		t.Fatalf("poisoned err = %v, want ErrUnsupported", poison)
	}
	if _, err := os.Stat(filepath.Join(backupDir, backupSnapshotName)); !os.IsNotExist(err) {
		t.Fatalf("failed capture published a snapshot: %v", err)
	}
}
