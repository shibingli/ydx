//go:build unix

package wal

import (
	"os"

	"github.com/shibingli/ydx/errs"
	"golang.org/x/sys/unix"
)

// openMetadataRead opens a metadata file without following a symlink target
// that could block (FIFO) or point outside the directory, then requires a
// regular file. O_NONBLOCK makes a FIFO open return immediately instead of
// waiting for a writer. | openMetadataRead 打开元数据文件，避免跟随可能阻塞
// （FIFO）或指向目录外的符号链接目标，并要求普通文件。O_NONBLOCK 让 FIFO 打开立即
// 返回而不是等待写端。
func openMetadataRead(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, statErr
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errs.Detail(ErrCorrupt, "%s is not a regular file | %s 不是普通文件", path, path)
	}
	return f, nil
}
