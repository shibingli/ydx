package legacy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/shibingli/ydx/json"
)

// TestMigratePreservesRecordsAndHashes covers multiple segments, a segment
// sequence gap, payload hashes, report contents and source immutability. |
// TestMigratePreservesRecordsAndHashes 覆盖多分段、分段序号缺口、负载哈希、报告
// 内容与源不可变性。
func TestMigratePreservesRecordsAndHashes(t *testing.T) {
	src := t.TempDir()
	b1 := testBatch{
		hs: &legacyHardState{term: 3, vote: 2, commit: 2},
		entries: []testEntry{
			{index: 1, term: 3, typ: 0, data: []byte("alpha")},
			{index: 2, term: 3, typ: 0, data: []byte("beta")},
		},
	}
	b2 := testBatch{entries: []testEntry{
		{index: 3, term: 3, typ: 1, data: nil},
		{index: 4, term: 3, typ: 2, data: []byte("gamma")},
	}}
	writeSegment(t, src, 1, testRecord(b1.encode(), legacyRecordBatch))
	writeSegment(t, src, 5, testRecord(b2.encode(), legacyRecordBatch))
	before := fingerprint(t, src)
	dst := filepath.Join(t.TempDir(), "out")
	report, err := Migrate(context.Background(), src, dst)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if report.Records != 2 || report.Segments != 2 || report.EmptySegments != 0 {
		t.Fatalf("counts = %+v", report)
	}
	if report.FirstLSN != 1 || report.LastLSN != 2 {
		t.Fatalf("LSN range = %d..%d", report.FirstLSN, report.LastLSN)
	}
	if report.SourceSHA256 == "" || report.SourceSHA256 != report.DestinationSHA256 {
		t.Fatalf("digests = %q / %q", report.SourceSHA256, report.DestinationSHA256)
	}
	if report.TornTailBytes != 0 {
		t.Fatalf("torn tail = %d", report.TornTailBytes)
	}
	got := readMigrated(t, dst)
	want := [][]byte{b1.encode(), b2.encode()}
	if len(got) != len(want) {
		t.Fatalf("records = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("record %d differs", i)
		}
	}
	if after := fingerprint(t, src); after != before {
		t.Fatalf("source changed: %s -> %s", before, after)
	}
	data, err := os.ReadFile(filepath.Join(dst, "MIGRATION.json"))
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if decoded.Records != report.Records || decoded.SourceSHA256 != report.SourceSHA256 {
		t.Fatalf("report file = %+v", decoded)
	}
}

// TestMigrateToleratesOnlyHighestTailTear covers partial headers and payloads
// and strict rejection. | TestMigrateToleratesOnlyHighestTailTear 覆盖不完整
// 头部与负载以及严格拒绝。
func TestMigrateToleratesOnlyHighestTailTear(t *testing.T) {
	t.Run("partial header", func(t *testing.T) {
		src := t.TempDir()
		batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
		path := writeSegment(t, src, 1, testRecord(batch, legacyRecordBatch))
		appendFile(t, path, []byte{1, 2, 3})
		dst := filepath.Join(t.TempDir(), "out")
		report, err := Migrate(context.Background(), src, dst)
		if err != nil {
			t.Fatalf("migrate: %v", err)
		}
		if report.Records != 1 || report.TornTailBytes != 3 {
			t.Fatalf("report = %+v", report)
		}
	})
	t.Run("partial payload", func(t *testing.T) {
		src := t.TempDir()
		var header [8]byte
		binary.LittleEndian.PutUint32(header[0:4], 50)
		writeRawSegment(t, src, 1, append([]byte(legacyMagic), header[:]...))
		dst := filepath.Join(t.TempDir(), "out")
		report, err := Migrate(context.Background(), src, dst)
		if err != nil {
			t.Fatalf("migrate: %v", err)
		}
		if report.Records != 0 || report.TornTailBytes != 8 {
			t.Fatalf("report = %+v", report)
		}
	})
	t.Run("strict rejects", func(t *testing.T) {
		src := t.TempDir()
		batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
		path := writeSegment(t, src, 1, testRecord(batch, legacyRecordBatch))
		appendFile(t, path, []byte{1, 2, 3})
		dst := filepath.Join(t.TempDir(), "out")
		_, err := Migrate(context.Background(), src, dst, WithAllowTailTruncation(false))
		if !errors.Is(err, ErrCorrupt) {
			t.Fatalf("error = %v, want ErrCorrupt", err)
		}
		assertAbsent(t, dst)
	})
	t.Run("non-last torn", func(t *testing.T) {
		src := t.TempDir()
		batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
		path := writeSegment(t, src, 1, testRecord(batch, legacyRecordBatch))
		appendFile(t, path, []byte{1, 2, 3})
		writeSegment(t, src, 2, testRecord(batch, legacyRecordBatch))
		dst := filepath.Join(t.TempDir(), "out")
		_, err := Migrate(context.Background(), src, dst)
		if !errors.Is(err, ErrCorrupt) {
			t.Fatalf("error = %v, want ErrCorrupt", err)
		}
		assertAbsent(t, dst)
	})
}

// TestMigrateRejectsContainerDamage covers bad magic, CRC, length and type. |
// TestMigrateRejectsContainerDamage 覆盖坏魔数、CRC、长度与类型。
func TestMigrateRejectsContainerDamage(t *testing.T) {
	base := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
	record := testRecord(base, legacyRecordBatch)
	tests := []struct {
		name string
		data []byte
		want error
	}{
		{name: "bad magic", data: append([]byte("YDRWAL02"), record...), want: ErrCorrupt},
		{name: "bad crc", data: func() []byte {
			bad := append([]byte(nil), record...)
			bad[len(bad)-1] ^= 0xff
			return append([]byte(legacyMagic), bad...)
		}(), want: ErrCorrupt},
		{name: "zero length", data: func() []byte {
			var header [8]byte
			return append([]byte(legacyMagic), header[:]...)
		}(), want: ErrCorrupt},
		{name: "length over limit", data: func() []byte {
			var header [8]byte
			binary.LittleEndian.PutUint32(header[0:4], legacyMaxRecord+1)
			return append([]byte(legacyMagic), header[:]...)
		}(), want: ErrTooLarge},
		{name: "unknown type", data: append([]byte(legacyMagic), testRecord(base, 2)...), want: ErrCorrupt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := t.TempDir()
			writeRawSegment(t, src, 1, tt.data)
			dst := filepath.Join(t.TempDir(), "out")
			_, err := Migrate(context.Background(), src, dst)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
			assertAbsent(t, dst)
		})
	}
}

// TestMigrateReplayRejectsGapAndAcceptsDuplicate covers cross-batch replay
// rules. | TestMigrateReplayRejectsGapAndAcceptsDuplicate 覆盖跨批次重放规则。
func TestMigrateReplayRejectsGapAndAcceptsDuplicate(t *testing.T) {
	t.Run("gap", func(t *testing.T) {
		src := t.TempDir()
		b1 := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}
		b2 := testBatch{entries: []testEntry{{index: 3, term: 1, typ: 0, data: []byte("c")}}}
		writeSegment(t, src, 1, testRecord(b1.encode(), legacyRecordBatch),
			testRecord(b2.encode(), legacyRecordBatch))
		dst := filepath.Join(t.TempDir(), "out")
		_, err := Migrate(context.Background(), src, dst)
		if !errors.Is(err, ErrCorrupt) {
			t.Fatalf("error = %v, want ErrCorrupt", err)
		}
		assertAbsent(t, dst)
	})
	t.Run("duplicate", func(t *testing.T) {
		src := t.TempDir()
		first := testBatch{entries: []testEntry{
			{index: 1, term: 1, typ: 0, data: []byte("a")},
			{index: 2, term: 1, typ: 0, data: []byte("b")},
			{index: 3, term: 1, typ: 0, data: []byte("c")},
			{index: 4, term: 1, typ: 0, data: []byte("d")},
			{index: 5, term: 2, typ: 0, data: []byte("e")},
		}}
		dup := testBatch{entries: []testEntry{{index: 5, term: 2, typ: 0, data: []byte("e")}}}
		writeSegment(t, src, 1, testRecord(first.encode(), legacyRecordBatch))
		writeSegment(t, src, 2, testRecord(dup.encode(), legacyRecordBatch))
		dst := filepath.Join(t.TempDir(), "out")
		report, err := Migrate(context.Background(), src, dst)
		if err != nil {
			t.Fatalf("migrate: %v", err)
		}
		if report.Records != 2 || report.LastLSN != 2 {
			t.Fatalf("report = %+v", report)
		}
	})
}

// TestMigrateEmptySegmentAndSource covers an empty segment and an empty source.
// | TestMigrateEmptySegmentAndSource 覆盖空分段与空源。
func TestMigrateEmptySegmentAndSource(t *testing.T) {
	t.Run("empty segment", func(t *testing.T) {
		src := t.TempDir()
		writeSegment(t, src, 1)
		dst := filepath.Join(t.TempDir(), "out")
		report, err := Migrate(context.Background(), src, dst)
		if err != nil {
			t.Fatalf("migrate: %v", err)
		}
		if report.Records != 0 || report.EmptySegments != 1 || report.FirstLSN != 0 {
			t.Fatalf("report = %+v", report)
		}
		if got := readMigrated(t, dst); len(got) != 0 {
			t.Fatalf("records = %d", len(got))
		}
	})
	t.Run("empty source", func(t *testing.T) {
		src := t.TempDir()
		dst := filepath.Join(t.TempDir(), "out")
		_, err := Migrate(context.Background(), src, dst)
		if !errors.Is(err, ErrEmptySource) {
			t.Fatalf("error = %v, want ErrEmptySource", err)
		}
		assertAbsent(t, dst)
	})
}

// TestMigrateDestinationGuards covers existing and overlapping destinations. |
// TestMigrateDestinationGuards 覆盖已存在与重叠的目标。
func TestMigrateDestinationGuards(t *testing.T) {
	validSource := func(t *testing.T) string {
		src := t.TempDir()
		batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
		writeSegment(t, src, 1, testRecord(batch, legacyRecordBatch))
		return src
	}
	t.Run("exists", func(t *testing.T) {
		src := validSource(t)
		dst := filepath.Join(t.TempDir(), "out")
		if err := os.Mkdir(dst, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		_, err := Migrate(context.Background(), src, dst)
		if !errors.Is(err, ErrDestinationExists) {
			t.Fatalf("error = %v, want ErrDestinationExists", err)
		}
	})
	t.Run("inside source", func(t *testing.T) {
		src := validSource(t)
		dst := filepath.Join(src, "out")
		_, err := Migrate(context.Background(), src, dst)
		if !errors.Is(err, ErrDestinationOverlap) {
			t.Fatalf("error = %v, want ErrDestinationOverlap", err)
		}
		assertAbsent(t, dst)
	})
	t.Run("source inside destination", func(t *testing.T) {
		src := validSource(t)
		dst := filepath.Dir(src)
		_, err := Migrate(context.Background(), src, dst)
		if !errors.Is(err, ErrDestinationOverlap) {
			t.Fatalf("error = %v, want ErrDestinationOverlap", err)
		}
	})
}

// TestMigrateCancelAndRerun covers cancellation cleanup and a successful rerun.
// | TestMigrateCancelAndRerun 覆盖取消清理与成功重跑。
func TestMigrateCancelAndRerun(t *testing.T) {
	src := t.TempDir()
	batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
	writeSegment(t, src, 1, testRecord(batch, legacyRecordBatch))
	dst := filepath.Join(t.TempDir(), "out")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Migrate(ctx, src, dst); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	assertAbsent(t, dst)
	assertNoStaging(t, dst)
	if _, err := Migrate(context.Background(), src, dst); err != nil {
		t.Fatalf("rerun: %v", err)
	}
}

// TestMigrateFailureCleansStagingAndRerunIdempotent corrupts the source, checks
// cleanup, repairs it and reruns. | TestMigrateFailureCleansStagingAndRerunIdempotent
// 损坏源、检查清理、修复后重跑。
func TestMigrateFailureCleansStagingAndRerunIdempotent(t *testing.T) {
	src := t.TempDir()
	batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
	record := testRecord(batch, legacyRecordBatch)
	bad := append([]byte(nil), record...)
	bad[len(bad)-1] ^= 0xff
	writeSegment(t, src, 1, bad)
	dst := filepath.Join(t.TempDir(), "out")
	if _, err := Migrate(context.Background(), src, dst); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("error = %v, want ErrCorrupt", err)
	}
	assertAbsent(t, dst)
	assertNoStaging(t, dst)
	writeSegment(t, src, 1, record)
	if _, err := Migrate(context.Background(), src, dst); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if got := readMigrated(t, dst); len(got) != 1 {
		t.Fatalf("records = %d", len(got))
	}
}

// TestMigrateRerunAfterSuccessRefused verifies that a completed destination is
// never overwritten. | TestMigrateRerunAfterSuccessRefused 验证已完成的迁移目标
// 不会被覆盖。
func TestMigrateRerunAfterSuccessRefused(t *testing.T) {
	src := t.TempDir()
	batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
	writeSegment(t, src, 1, testRecord(batch, legacyRecordBatch))
	dst := filepath.Join(t.TempDir(), "out")
	if _, err := Migrate(context.Background(), src, dst); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	before := fingerprint(t, dst)
	if _, err := Migrate(context.Background(), src, dst); !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("rerun error = %v, want ErrDestinationExists", err)
	}
	if after := fingerprint(t, dst); after != before {
		t.Fatalf("destination changed on refused rerun")
	}
}

// TestMigrateReportDisabled covers WithReportFile(""). |
// TestMigrateReportDisabled 覆盖 WithReportFile("")。
func TestMigrateReportDisabled(t *testing.T) {
	src := t.TempDir()
	batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
	writeSegment(t, src, 1, testRecord(batch, legacyRecordBatch))
	dst := filepath.Join(t.TempDir(), "out")
	if _, err := Migrate(context.Background(), src, dst, WithReportFile("")); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	assertAbsent(t, filepath.Join(dst, "MIGRATION.json"))
}
