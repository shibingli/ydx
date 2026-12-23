package legacy

import (
	"os"
	"path/filepath"

	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/json"
)

// writeReportFile stores the migration report inside the staging directory. |
// writeReportFile 在暂存目录内保存迁移报告。
func writeReportFile(dir, name string, report Report) error {
	if name == "" {
		return nil
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return errs.WrapDetail(err, ErrVerify, "encode migration report")
	}
	data = append(data, '\n')
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errs.WrapDetail(err, ErrDestinationIO, "create report %q", path)
	}
	cleanup := true
	defer func() {
		_ = f.Close()
		if cleanup {
			_ = os.Remove(path)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return errs.WrapDetail(err, ErrDestinationIO, "write report %q", path)
	}
	if err := f.Sync(); err != nil {
		return errs.WrapDetail(err, ErrDestinationIO, "sync report %q", path)
	}
	if err := f.Close(); err != nil {
		return errs.WrapDetail(err, ErrDestinationIO, "close report %q", path)
	}
	cleanup = false
	return nil
}
