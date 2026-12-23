//go:build !linux

package wal

import "os"

// readDirEntries lists a directory using os.ReadDir. Non-Linux platforms keep
// the portable implementation; startup scanning is not dominated by directory
// entry allocations there. | readDirEntries 使用 os.ReadDir 列出目录。非 Linux
// 平台保留可移植实现；这些平台上启动扫描并不由目录项分配主导。
func readDirEntries(dir string) ([]dirItem, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]dirItem, 0, len(entries))
	for _, e := range entries {
		out = append(out, dirItem{name: e.Name(), isDir: e.IsDir()})
	}
	return out, nil
}
