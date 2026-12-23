//go:build windows

package legacy

// syncDir is best effort on Windows because directories cannot be opened with
// the standard library and directory-entry durability is not guaranteed by the
// platform API. | 在 Windows 上 syncDir 为尽力而为：标准库无法打开目录，平台 API
// 也不保证目录项持久化。
func syncDir(dir string) error {
	_ = dir
	return nil
}
