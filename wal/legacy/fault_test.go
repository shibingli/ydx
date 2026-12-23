package legacy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestMigrateRejectsInvalidOptions covers option validation. |
// TestMigrateRejectsInvalidOptions 覆盖选项校验。
func TestMigrateRejectsInvalidOptions(t *testing.T) {
	src := t.TempDir()
	batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
	writeSegment(t, src, 1, testRecord(batch, legacyRecordBatch))
	dst := filepath.Join(t.TempDir(), "out")
	tests := []struct {
		name string
		opts []Option
	}{
		{name: "zero segment limit", opts: []Option{WithMaxSegmentBytes(0)}},
		{name: "negative snapshot limit", opts: []Option{WithMaxSnapshotBytes(-1)}},
		{name: "report path", opts: []Option{WithReportFile(filepath.Join("sub", "report.json"))}},
		{name: "ignore and destination", opts: []Option{
			WithIgnoreSnapshots(true),
			WithSnapshotDir(filepath.Join(t.TempDir(), "snaps")),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Migrate(context.Background(), src, dst, tt.opts...)
			if !errors.Is(err, ErrInvalidOptions) {
				t.Fatalf("error = %v, want ErrInvalidOptions", err)
			}
			assertAbsent(t, dst)
		})
	}
}

// TestMigrateRejectsNonCanonicalAndOversizedNames covers strict names and the
// segment size bound. | TestMigrateRejectsNonCanonicalAndOversizedNames 覆盖严格
// 名称与分段大小上限。
func TestMigrateRejectsNonCanonicalAndOversizedNames(t *testing.T) {
	t.Run("non-canonical", func(t *testing.T) {
		src := t.TempDir()
		batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
		data := append([]byte(legacyMagic), testRecord(batch, legacyRecordBatch)...)
		if err := os.WriteFile(filepath.Join(src, "1.wal"), data, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		dst := filepath.Join(t.TempDir(), "out")
		_, err := Migrate(context.Background(), src, dst)
		if !errors.Is(err, ErrInvalidName) {
			t.Fatalf("error = %v, want ErrInvalidName", err)
		}
	})
	t.Run("oversized", func(t *testing.T) {
		src := t.TempDir()
		batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
		writeSegment(t, src, 1, testRecord(batch, legacyRecordBatch))
		dst := filepath.Join(t.TempDir(), "out")
		_, err := Migrate(context.Background(), src, dst, WithMaxSegmentBytes(16))
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("error = %v, want ErrTooLarge", err)
		}
	})
}

// TestMigrateRejectsSourceFileAndSymlinks covers source type and symlink guards.
// | TestMigrateRejectsSourceFileAndSymlinks 覆盖源类型与符号链接守卫。
func TestMigrateRejectsSourceFileAndSymlinks(t *testing.T) {
	t.Run("source file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		_, err := Migrate(context.Background(), path, filepath.Join(t.TempDir(), "out"))
		if !errors.Is(err, ErrInvalidSource) {
			t.Fatalf("error = %v, want ErrInvalidSource", err)
		}
	})
	t.Run("source symlink", func(t *testing.T) {
		src := t.TempDir()
		batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
		writeSegment(t, src, 1, testRecord(batch, legacyRecordBatch))
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(src, link); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		_, err := Migrate(context.Background(), link, filepath.Join(t.TempDir(), "out"))
		if !errors.Is(err, ErrUnsafeSource) {
			t.Fatalf("error = %v, want ErrUnsafeSource", err)
		}
	})
	t.Run("segment symlink", func(t *testing.T) {
		src := t.TempDir()
		batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
		path := writeSegment(t, src, 1, testRecord(batch, legacyRecordBatch))
		link := filepath.Join(src, leftPadUint(2, 20)+".wal")
		if err := os.Symlink(path, link); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		_, err := Migrate(context.Background(), src, filepath.Join(t.TempDir(), "out"))
		if !errors.Is(err, ErrUnsafeSource) {
			t.Fatalf("error = %v, want ErrUnsafeSource", err)
		}
	})
}

// TestMigrateUnreadableSource covers POSIX permission denial. |
// TestMigrateUnreadableSource 覆盖 POSIX 权限拒绝。
func TestMigrateUnreadableSource(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permissions are required")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	src := t.TempDir()
	batch := testBatch{entries: []testEntry{{index: 1, term: 1, typ: 0, data: []byte("a")}}}.encode()
	writeSegment(t, src, 1, testRecord(batch, legacyRecordBatch))
	if err := os.Chmod(src, 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	defer func() { _ = os.Chmod(src, 0o700) }()
	dst := filepath.Join(t.TempDir(), "out")
	if _, err := Migrate(context.Background(), src, dst); err == nil {
		t.Fatal("migrate succeeded on an unreadable source")
	}
	assertAbsent(t, dst)
}
