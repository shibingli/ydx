package wal

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReadDirEntriesMatchesOSReadDir verifies the allocation-light directory
// listing returns the same names, types and dot-entry filtering as os.ReadDir
// on both the Linux getdents implementation and the portable fallback. |
// TestReadDirEntriesMatchesOSReadDir 验证轻分配目录列表在 Linux getdents 实现与
// 可移植回退上都返回与 os.ReadDir 相同的名称、类型与点目录过滤结果。
func TestReadDirEntriesMatchesOSReadDir(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"META", "00000000000000000001.wal", "x.idx"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "manifest"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := readDirEntries(dir)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("listing has %d entries, os.ReadDir has %d", len(got), len(want))
	}
	seen := make(map[string]bool, len(got))
	for _, e := range got {
		seen[e.name] = e.isDir
		if e.name == "." || e.name == ".." {
			t.Fatalf("dot entry %q must be filtered", e.name)
		}
	}
	for _, e := range want {
		isDir, ok := seen[e.Name()]
		if !ok {
			t.Fatalf("entry %q missing from readDirEntries", e.Name())
		}
		if isDir != e.IsDir() {
			t.Fatalf("entry %q isDir=%v, want %v", e.Name(), isDir, e.IsDir())
		}
	}
}

// TestReadDirEntriesEmpty verifies an empty directory yields no entries and no
// error. | TestReadDirEntriesEmpty 验证空目录不产生条目且不报错。
func TestReadDirEntriesEmpty(t *testing.T) {
	got, err := readDirEntries(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("empty directory listed %d entries", len(got))
	}
}

// TestReadDirEntriesMissing verifies a missing directory reports an error that
// os.IsNotExist recognizes, matching os.ReadDir. |
// TestReadDirEntriesMissing 验证目录缺失时返回 os.IsNotExist 可识别的错误，与
// os.ReadDir 一致。
func TestReadDirEntriesMissing(t *testing.T) {
	_, err := readDirEntries(filepath.Join(t.TempDir(), "absent"))
	if !os.IsNotExist(err) {
		t.Fatalf("missing directory error = %v, want IsNotExist", err)
	}
}
