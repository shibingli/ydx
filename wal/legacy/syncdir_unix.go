//go:build !windows

package legacy

import (
	"os"

	"github.com/shibingli/ydx/errs"
)

// syncDir flushes a directory entry to stable storage. | syncDir 把目录项刷新到
// 稳定存储。
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return errs.WrapDetail(err, ErrDestinationIO, "open directory %q", dir)
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return errs.WrapDetail(syncErr, ErrDestinationIO, "sync directory %q", dir)
	}
	if closeErr != nil {
		return errs.WrapDetail(closeErr, ErrDestinationIO, "close directory %q", dir)
	}
	return nil
}
