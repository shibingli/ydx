//go:build !unix

package wal

import (
	"os"

	"github.com/shibingli/ydx/errs"
)

// openMetadataRead opens a metadata file and requires a regular file. Windows
// named pipes use a distinct namespace, so a directory entry cannot be a
// blocking pipe in the same way as a Unix FIFO. | openMetadataRead 打开元数据文件
// 并要求普通文件。Windows 命名管道使用独立命名空间，目录项不会像 Unix FIFO 那样
// 成为阻塞管道。
func openMetadataRead(path string) (*os.File, error) {
	f, err := os.Open(path)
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
