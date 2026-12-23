package legacy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
)

// testSnapshotBytes builds a version 1 or 2 legacy snapshot image. |
// testSnapshotBytes 构建版本 1 或 2 的旧快照镜像。
func testSnapshotBytes(version byte, index, term uint64, data []byte, useSHA, corrupt bool) []byte {
	conf := []byte{0, 0, 0, 0, 0}
	out := append([]byte(legacySnapshotMagic), version)
	var fixed [20]byte
	binary.LittleEndian.PutUint64(fixed[0:8], index)
	binary.LittleEndian.PutUint64(fixed[8:16], term)
	binary.LittleEndian.PutUint32(fixed[16:20], uint32(len(conf)))
	out = append(out, fixed[:]...)
	out = append(out, conf...)
	crc := crc32.Checksum(data, legacyCastagnoli)
	if corrupt {
		crc ^= 0xff
	}
	var tail [12]byte
	binary.LittleEndian.PutUint64(tail[0:8], uint64(len(data)))
	binary.LittleEndian.PutUint32(tail[8:12], crc)
	out = append(out, tail[:]...)
	sum := sha256.Sum256(data)
	if version == legacySnapshotVersionCRC {
		flags := byte(0)
		if useSHA {
			flags = legacySnapshotFlagSHA
		}
		out = append(out, flags)
		if useSHA {
			out = append(out, sum[:]...)
		} else {
			out = append(out, make([]byte, sha256.Size)...)
		}
	} else {
		out = append(out, sum[:]...)
	}
	return append(out, data...)
}

// writeSnapshot writes a canonical snapshot image. | writeSnapshot 写入规范快照镜像。
func writeSnapshot(t *testing.T, dir string, index, term uint64, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir snapshots: %v", err)
	}
	path := filepath.Join(dir, snapshotName(index, term))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}
	return path
}

// snapshotSource creates a WAL with a snapshot marker and one entry after it. |
// snapshotSource 创建带快照标记及其后一条日志项的 WAL。
func snapshotSource(t *testing.T, withImage bool) string {
	t.Helper()
	src := t.TempDir()
	batch := testBatch{
		hasSnapshot: true,
		snapIndex:   10,
		snapTerm:    4,
		entries:     []testEntry{{index: 11, term: 4, typ: 0, data: []byte("after")}},
	}
	writeSegment(t, src, 1, testRecord(batch.encode(), legacyRecordBatch))
	if withImage {
		writeSnapshot(t, filepath.Join(src, "snapshots"), 10, 4,
			testSnapshotBytes(legacySnapshotVersionSHA, 10, 4, []byte("state"), true, false))
	}
	return src
}

// TestInspectGoldenV0109Snapshot validates a snapshot image written by the
// actual raft/v0.1.9 writer, including its non-empty configuration state. |
// TestInspectGoldenV0109Snapshot 校验由真实 raft/v0.1.9 写入方生成的快照镜像，
// 包括非空配置状态。
func TestInspectGoldenV0109Snapshot(t *testing.T) {
	dir := filepath.Join("testdata", "legacy-v019-snapshot")
	snaps, err := collectSnapshots(context.Background(),
		sourceLayout{snapDir: dir}, options{maxSnapshotBytes: defaultMaxSnapshotBytes})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(snaps) != 1 {
		t.Fatalf("snapshots = %d", len(snaps))
	}
	if snaps[0].index != 10 || snaps[0].term != 4 || snaps[0].size != 113 {
		t.Fatalf("snapshot = %+v", snaps[0])
	}
	if snaps[0].digest != sha256.Sum256([]byte("snapshot-state")) {
		t.Fatalf("digest = %x", snaps[0].digest)
	}
}

// TestMigrateCopiesSnapshots covers validated snapshot copying. |
// TestMigrateCopiesSnapshots 覆盖已校验快照复制。
func TestMigrateCopiesSnapshots(t *testing.T) {
	src := snapshotSource(t, true)
	root := t.TempDir()
	dst := filepath.Join(root, "wal")
	snapDst := filepath.Join(root, "snapshots")
	report, err := Migrate(context.Background(), src, dst, WithSnapshotDir(snapDst))
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if len(report.Snapshots) != 1 || report.Snapshots[0].Name != snapshotName(10, 4) {
		t.Fatalf("snapshots = %+v", report.Snapshots)
	}
	want, err := os.ReadFile(filepath.Join(src, "snapshots", snapshotName(10, 4)))
	if err != nil {
		t.Fatalf("read source snapshot: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(snapDst, snapshotName(10, 4)))
	if err != nil {
		t.Fatalf("read copied snapshot: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("copied snapshot differs")
	}
	if report.Records != 1 {
		t.Fatalf("records = %d", report.Records)
	}
}

// TestMigrateSnapshotPolicyRequired rejects implicit snapshot handling. |
// TestMigrateSnapshotPolicyRequired 拒绝隐式快照处理。
func TestMigrateSnapshotPolicyRequired(t *testing.T) {
	src := snapshotSource(t, true)
	dst := filepath.Join(t.TempDir(), "out")
	_, err := Migrate(context.Background(), src, dst)
	if !errors.Is(err, ErrSnapshotHandling) {
		t.Fatalf("error = %v, want ErrSnapshotHandling", err)
	}
	assertAbsent(t, dst)
}

// TestMigrateSnapshotMarkerMissing covers a marker without its image. |
// TestMigrateSnapshotMarkerMissing 覆盖标记缺少镜像。
func TestMigrateSnapshotMarkerMissing(t *testing.T) {
	src := snapshotSource(t, false)
	root := t.TempDir()
	dst := filepath.Join(root, "wal")
	snapDst := filepath.Join(root, "snapshots")
	_, err := Migrate(context.Background(), src, dst, WithSnapshotDir(snapDst))
	if !errors.Is(err, ErrSnapshotMissing) {
		t.Fatalf("error = %v, want ErrSnapshotMissing", err)
	}
	assertAbsent(t, dst)
	assertAbsent(t, snapDst)
	if _, err := Migrate(context.Background(), src, dst,
		WithSnapshotDir(snapDst), WithAllowMissingSnapshots(true)); err != nil {
		t.Fatalf("allow missing: %v", err)
	}
}

// TestMigrateRejectsCorruptSnapshot covers checksum damage. |
// TestMigrateRejectsCorruptSnapshot 覆盖校验和损坏。
func TestMigrateRejectsCorruptSnapshot(t *testing.T) {
	src := t.TempDir()
	batch := testBatch{
		hasSnapshot: true, snapIndex: 10, snapTerm: 4,
		entries: []testEntry{{index: 11, term: 4, typ: 0, data: []byte("after")}},
	}
	writeSegment(t, src, 1, testRecord(batch.encode(), legacyRecordBatch))
	writeSnapshot(t, filepath.Join(src, "snapshots"), 10, 4,
		testSnapshotBytes(legacySnapshotVersionSHA, 10, 4, []byte("state"), true, true))
	dst := filepath.Join(t.TempDir(), "out")
	_, err := Migrate(context.Background(), src, dst,
		WithSnapshotDir(filepath.Join(t.TempDir(), "snaps")))
	if !errors.Is(err, ErrSnapshotInvalid) {
		t.Fatalf("error = %v, want ErrSnapshotInvalid", err)
	}
	assertAbsent(t, dst)
}

// TestMigrateIgnoreSnapshots covers the explicit WAL-only policy. |
// TestMigrateIgnoreSnapshots 覆盖显式仅迁移 WAL 策略。
func TestMigrateIgnoreSnapshots(t *testing.T) {
	src := snapshotSource(t, false)
	dst := filepath.Join(t.TempDir(), "out")
	report, err := Migrate(context.Background(), src, dst, WithIgnoreSnapshots(true))
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if !report.IgnoredSnapshots || len(report.Snapshots) != 0 {
		t.Fatalf("report = %+v", report)
	}
}

// TestInspectSnapshotVersions covers both readable versions and structural
// rejection. | TestInspectSnapshotVersions 覆盖两个可读版本与结构性拒绝。
func TestInspectSnapshotVersions(t *testing.T) {
	cases := []struct {
		name    string
		version byte
		useSHA  bool
		mutate  func([]byte) []byte
		want    error
	}{
		{name: "v1", version: legacySnapshotVersionSHA, useSHA: true},
		{name: "v2 crc", version: legacySnapshotVersionCRC, useSHA: false},
		{name: "v2 sha", version: legacySnapshotVersionCRC, useSHA: true},
		{name: "bad magic", version: legacySnapshotVersionSHA, useSHA: true, want: ErrSnapshotInvalid,
			mutate: func(b []byte) []byte { b[0] = 'X'; return b }},
		{name: "bad version", version: legacySnapshotVersionSHA, useSHA: true, want: ErrSnapshotInvalid,
			mutate: func(b []byte) []byte { b[8] = 9; return b }},
		{name: "unknown flags", version: legacySnapshotVersionCRC, useSHA: false, want: ErrSnapshotInvalid,
			mutate: func(b []byte) []byte { b[46] = 0x80; return b }},
		{name: "sha mismatch", version: legacySnapshotVersionSHA, useSHA: true, want: ErrSnapshotInvalid,
			mutate: func(b []byte) []byte { b[46] ^= 0xff; return b }},
		{name: "truncated", version: legacySnapshotVersionSHA, useSHA: true, want: ErrSnapshotInvalid,
			mutate: func(b []byte) []byte { return b[:20] }},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			data := testSnapshotBytes(tt.version, 3, 2, []byte("payload"), tt.useSHA, false)
			if tt.mutate != nil {
				data = tt.mutate(data)
			}
			if err := os.WriteFile(filepath.Join(dir, snapshotName(3, 2)), data, 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
			snaps, err := collectSnapshots(context.Background(),
				sourceLayout{snapDir: dir}, options{maxSnapshotBytes: defaultMaxSnapshotBytes})
			if tt.want != nil {
				if !errors.Is(err, tt.want) {
					t.Fatalf("error = %v, want %v", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			if len(snaps) != 1 || snaps[0].digest != sha256.Sum256([]byte("payload")) {
				t.Fatalf("snapshots = %+v", snaps)
			}
		})
	}
}
