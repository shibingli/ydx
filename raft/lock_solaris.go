//go:build solaris && !illumos

package raft

import (
	"os"
	"syscall"
)

// lockDirectory takes a non-blocking exclusive fcntl lock on f. Solaris does not
// provide flock(2); an fcntl write lock gives the same process-level exclusion
// and is released when the file closes. | lockDirectory 对 f 加非阻塞排他 fcntl
// 锁。Solaris 不提供 flock(2)；fcntl 写锁提供同样的进程级排他，并在关闭文件时释放。
func lockDirectory(f *os.File) error {
	lk := syscall.Flock_t{Type: syscall.F_WRLCK}
	return syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &lk)
}
