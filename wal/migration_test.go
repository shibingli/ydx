package wal

import (
	"context"
	"encoding/binary"
	"errors"
	"path/filepath"
	"testing"
)

// TestMigrationReportFreshWAL verifies a directory created and opened at the
// current versions reports no migration with a stable digest and live
// watermarks. | TestMigrationReportFreshWAL 验证以当前版本创建并打开的目录报告无迁移、
// 摘要稳定且水位实时。
func TestMigrationReportFreshWAL(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	if _, err := w.Append(ctx, Record{Data: []byte("one")}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("two")}); err != nil {
		t.Fatal(err)
	}
	tx, err := w.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Append(ctx, Record{Key: []byte("k"), Data: []byte("three")}); err != nil {
		t.Fatal(err)
	}
	txn, err := tx.Commit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	last := txn.LastLSN
	report := w.MigrationReport()
	if report.FromFormatVersion != 0 || report.FromBackupDataVersion != 0 {
		t.Fatalf("fresh WAL from versions = %d/%d, want 0/0",
			report.FromFormatVersion, report.FromBackupDataVersion)
	}
	if report.ToFormatVersion != FormatVersion {
		t.Fatalf("ToFormatVersion = %d, want %d", report.ToFormatVersion, FormatVersion)
	}
	if report.ToBackupDataVersion != BackupDataVersion {
		t.Fatalf("ToBackupDataVersion = %d, want %d", report.ToBackupDataVersion, BackupDataVersion)
	}
	if report.Migrated || report.Pending {
		t.Fatalf("fresh WAL migrated=%v pending=%v, want false/false", report.Migrated, report.Pending)
	}
	if len(report.ManifestDigest) != 64 {
		t.Fatalf("digest length = %d, want 64 hex characters", len(report.ManifestDigest))
	}
	if report.LastLSN != last {
		t.Fatalf("LastLSN = %d, want %d", report.LastLSN, last)
	}
	if report.CommitSeq == 0 || report.CommitSeq != txn.CommitSeq {
		t.Fatalf("CommitSeq = %d, want %d", report.CommitSeq, txn.CommitSeq)
	}
	if report.Segments == 0 {
		t.Fatal("Segments is zero after appends")
	}
	if again := w.MigrationReport(); again != report {
		t.Fatalf("report changed without writes: %+v != %+v", again, report)
	}
}

// TestMigrationReportFormatUpgrade verifies an older META slot is recorded as
// the migration source, the writable open is marked migrated, and a later open
// reports no migration. | TestMigrationReportFormatUpgrade 验证旧 META 槽被记录为
// 迁移来源、可写打开标记为已迁移，之后的打开报告无迁移。
func TestMigrationReportFormatUpgrade(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"a", "b", "c"} {
		if _, err := w.Append(ctx, Record{Data: []byte(data)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	first, last := w.FirstLSN(), w.LastLSN()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{metaFileName, metaMirrorName} {
		patchMetaVersion(t, filepath.Join(dir, name))
	}

	w2, err := Open(dir)
	if err != nil {
		t.Fatalf("migrating Open: %v", err)
	}
	report := w2.MigrationReport()
	if report.FromFormatVersion != MinCompatibleFormatVersion {
		t.Fatalf("FromFormatVersion = %d, want %d", report.FromFormatVersion, MinCompatibleFormatVersion)
	}
	if report.ToFormatVersion != FormatVersion {
		t.Fatalf("ToFormatVersion = %d, want %d", report.ToFormatVersion, FormatVersion)
	}
	if !report.Migrated || report.Pending {
		t.Fatalf("migrated=%v pending=%v, want true/false", report.Migrated, report.Pending)
	}
	if report.FromBackupDataVersion != 0 {
		t.Fatalf("FromBackupDataVersion = %d, want 0", report.FromBackupDataVersion)
	}
	if report.FirstLSN != first || report.LastLSN != last {
		t.Fatalf("watermarks changed by migration: %d/%d, want %d/%d",
			report.FirstLSN, report.LastLSN, first, last)
	}
	if _, err := w2.Read(first); err != nil {
		t.Fatalf("read after migration: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	checkArtifactVersions(t, dir)

	w3, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	again := w3.MigrationReport()
	if again.Migrated || again.Pending || again.FromFormatVersion != 0 {
		t.Fatalf("reopened current directory reports migrated=%v pending=%v from=%d",
			again.Migrated, again.Pending, again.FromFormatVersion)
	}
	w3.Close()
}

// TestMigrationReportDataVersionUpgrade verifies a manifest carrying backup data
// version 1 reports the source and target data versions. |
// TestMigrationReportDataVersionUpgrade 验证携带备份数据版本 1 的 MANIFEST 报告源与目标
// 数据版本。
func TestMigrationReportDataVersionUpgrade(t *testing.T) {
	dir := t.TempDir()
	opts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20)}
	ctx := context.Background()
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := w.Append(ctx, Record{Data: make([]byte, 64)}); err != nil {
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
	for _, data := range shards {
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			rec := data[off : off+int(manifestHeaderSize)]
			binary.LittleEndian.PutUint16(rec[mfOffDataVersion:], 1)
			binary.LittleEndian.PutUint32(rec[mfOffCRC:], checksum(rec[:manifestCRCOffset]))
		}
	}
	manifestWriteOnly(t, dir, shards)

	w2, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("data-version migrating Open: %v", err)
	}
	report := w2.MigrationReport()
	if report.FromBackupDataVersion != 1 {
		t.Fatalf("FromBackupDataVersion = %d, want 1", report.FromBackupDataVersion)
	}
	if report.ToBackupDataVersion != BackupDataVersion {
		t.Fatalf("ToBackupDataVersion = %d, want %d", report.ToBackupDataVersion, BackupDataVersion)
	}
	if !report.Migrated || report.Pending {
		t.Fatalf("migrated=%v pending=%v, want true/false", report.Migrated, report.Pending)
	}
	if report.FromFormatVersion != 0 {
		t.Fatalf("FromFormatVersion = %d, want 0 (no container change)", report.FromFormatVersion)
	}
	if _, err := w2.Read(1); err != nil {
		t.Fatalf("read after data-version migration: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestMigrationReportReadOnlyPending verifies a read-only open of an old
// directory records the source version and stays pending instead of claiming a
// migration. | TestMigrationReportReadOnlyPending 验证只读打开旧目录会记录源版本并保持
// 待迁移状态，而不会声称已迁移。
func TestMigrationReportReadOnlyPending(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("pending")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{metaFileName, metaMirrorName} {
		patchMetaVersion(t, filepath.Join(dir, name))
	}
	rw, err := Open(dir, WithReadOnly(true))
	if err != nil {
		t.Fatalf("read-only Open: %v", err)
	}
	defer rw.Close()
	report := rw.MigrationReport()
	if report.FromFormatVersion != MinCompatibleFormatVersion {
		t.Fatalf("FromFormatVersion = %d, want %d", report.FromFormatVersion, MinCompatibleFormatVersion)
	}
	if !report.Pending || report.Migrated {
		t.Fatalf("pending=%v migrated=%v, want true/false", report.Pending, report.Migrated)
	}
}

// compareReport builds a report at the given target versions. | compareReport
// 构造指定目标版本的报告。
func compareReport(formatVersion, dataVersion uint16, migrated bool) MigrationReport {
	return MigrationReport{
		ToFormatVersion:       formatVersion,
		ToBackupDataVersion:   dataVersion,
		Migrated:              migrated,
		ManifestDigest:        "ignored-by-comparison",
		FirstLSN:              1,
		LastLSN:               2,
		CommitSeq:             3,
		Segments:              4,
		FromFormatVersion:     formatVersion,
		FromBackupDataVersion: dataVersion,
	}
}

// TestCompareMigrationReports verifies the cross-replica gate accepts version
// agreement (regardless of migrated flags) and rejects mismatches, pending or
// incomplete migrations and empty reports. | TestCompareMigrationReports 验证
// 跨副本门禁接受版本一致（与 migrated 标志无关），拒绝不一致、待迁移/未完成迁移与
// 空报告。
func TestCompareMigrationReports(t *testing.T) {
	current := compareReport(FormatVersion, BackupDataVersion, false)
	migrated := compareReport(FormatVersion, BackupDataVersion, true)
	if err := CompareMigrationReports(nil); err != nil {
		t.Fatalf("empty slice: %v", err)
	}
	if err := CompareMigrationReports([]MigrationReport{current}); err != nil {
		t.Fatalf("single report: %v", err)
	}
	if err := CompareMigrationReports([]MigrationReport{migrated, current}); err != nil {
		t.Fatalf("one fresh and one migrated replica: %v", err)
	}
	if err := CompareMigrationReports([]MigrationReport{
		current,
		compareReport(FormatVersion-1, BackupDataVersion, false),
	}); !errors.Is(err, ErrMigrationMismatch) {
		t.Fatalf("format mismatch err = %v, want ErrMigrationMismatch", err)
	}
	if err := CompareMigrationReports([]MigrationReport{
		current,
		compareReport(FormatVersion, BackupDataVersion+1, false),
	}); !errors.Is(err, ErrMigrationMismatch) {
		t.Fatalf("data mismatch err = %v, want ErrMigrationMismatch", err)
	}
	pending := current
	pending.Pending = true
	if err := CompareMigrationReports([]MigrationReport{current, pending}); !errors.Is(err, ErrMigrationMismatch) {
		t.Fatalf("pending err = %v, want ErrMigrationMismatch", err)
	}
	incomplete := current
	incomplete.FromFormatVersion = FormatVersion - 1
	incomplete.Migrated = false
	if err := CompareMigrationReports([]MigrationReport{current, incomplete}); !errors.Is(err, ErrMigrationMismatch) {
		t.Fatalf("incomplete err = %v, want ErrMigrationMismatch", err)
	}
	if err := CompareMigrationReports([]MigrationReport{current, {}}); !errors.Is(err, ErrMigrationMismatch) {
		t.Fatalf("empty report err = %v, want ErrMigrationMismatch", err)
	}
}

// TestCompareMigrationReportGroups verifies the per-group gate requires every
// replica to contain every group. | TestCompareMigrationReportGroups 验证按组门禁
// 要求每个副本包含每个组。
func TestCompareMigrationReportGroups(t *testing.T) {
	current := compareReport(FormatVersion, BackupDataVersion, false)
	one := map[uint64]MigrationReport{1: current, 2: current}
	two := map[uint64]MigrationReport{1: current, 2: current}
	if err := CompareMigrationReportGroups(one, two); err != nil {
		t.Fatalf("consistent groups: %v", err)
	}
	missing := map[uint64]MigrationReport{1: current}
	if err := CompareMigrationReportGroups(one, missing); !errors.Is(err, ErrMigrationMismatch) {
		t.Fatalf("missing group err = %v, want ErrMigrationMismatch", err)
	}
	mismatched := map[uint64]MigrationReport{1: current, 2: compareReport(FormatVersion-1, BackupDataVersion, false)}
	if err := CompareMigrationReportGroups(one, mismatched); !errors.Is(err, ErrMigrationMismatch) {
		t.Fatalf("group version mismatch err = %v, want ErrMigrationMismatch", err)
	}
}
