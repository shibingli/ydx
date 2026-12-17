//go:build windows

package raft

import (
	"errors"
	"syscall"
)

const (
	// windowsErrorAccessDenied, windowsErrorInvalidFunction and
	// windowsErrorNotSupported are the failures Windows filesystems report when a
	// directory handle cannot be flushed. | windowsErrorAccessDenied、
	// windowsErrorInvalidFunction 与 windowsErrorNotSupported 是 Windows 文件系统在
	// 无法刷新目录句柄时报告的错误。
	windowsErrorAccessDenied    = syscall.Errno(5)
	windowsErrorInvalidFunction = syscall.Errno(1)
	windowsErrorNotSupported    = syscall.Errno(50)
)

// syncDir makes directory entry changes durable on Windows. os.File cannot open
// a directory for flushing: the path must be opened with
// FILE_FLAG_BACKUP_SEMANTICS and flushed with FlushFileBuffers. NTFS requires
// write access for that flush; a read-only open or a filesystem that reports
// ERROR_ACCESS_DENIED/ERROR_INVALID_FUNCTION/ERROR_NOT_SUPPORTED is treated as
// best-effort, matching the EINVAL/ENOTSUP policy on Unix. | syncDir 在 Windows 上
// 使目录项变更持久化。os.File 无法为刷新打开目录：必须用 FILE_FLAG_BACKUP_SEMANTICS
// 打开路径并调用 FlushFileBuffers。NTFS 要求写访问才能刷新；只读打开或文件系统报告
// ERROR_ACCESS_DENIED/ERROR_INVALID_FUNCTION/ERROR_NOT_SUPPORTED 时按尽力而为处理，
// 与 Unix 的 EINVAL/ENOTSUP 策略一致。
func syncDir(path string) error {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	handle, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	readOnly := false
	if err != nil {
		// A read-only volume or a restrictive ACL may reject write access even
		// though the directory can still be opened. Fall back to a read-only
		// handle; its flush, if unsupported, is best-effort. | 只读卷或受限 ACL 可能
		// 拒绝写访问，但目录仍可打开。回退到只读句柄；若其刷新不受支持，则按尽力而为
		// 处理。
		handle, err = syscall.CreateFile(name, syscall.GENERIC_READ,
			syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
			nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return err
		}
		readOnly = true
	}
	flushErr := syscall.FlushFileBuffers(handle)
	closeErr := syscall.CloseHandle(handle)
	if errors.Is(flushErr, windowsErrorInvalidFunction) ||
		errors.Is(flushErr, windowsErrorNotSupported) ||
		(readOnly && errors.Is(flushErr, windowsErrorAccessDenied)) {
		flushErr = nil
	}
	if flushErr != nil {
		return flushErr
	}
	return closeErr
}
