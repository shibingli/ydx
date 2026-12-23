//go:build unix

package wal

import (
	"io"
	"os"

	"github.com/shibingli/ydx/errs"
	"golang.org/x/sys/unix"
)

// readFileLimited reads a small metadata file with raw positional I/O. Opening
// an *os.File registers it with the runtime poller (an epoll_ctl that fails
// with EPERM for regular files) and allocates poll bookkeeping; metadata reads
// are on the Open path and never need the poller. The O_NOFOLLOW/O_NONBLOCK
// open and the regular-file check match openMetadataRead so a FIFO or symlink
// cannot block or redirect the read. | readFileLimited 使用原生位置读读取小型
// 元数据文件。创建 *os.File 会向运行时轮询器注册（普通文件得到 EPERM 的
// epoll_ctl）并分配轮询簿记；元数据读取位于 Open 路径且从不需要轮询器。
// O_NOFOLLOW/O_NONBLOCK 打开与普通文件检查同 openMetadataRead 一致，FIFO 或符号
// 链接无法阻塞或重定向读取。
func readFileLimited(path string, max int64) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errs.Detail(ErrCorrupt, "%s is not a regular file | %s 不是普通文件", path, path)
	}
	if st.Size > max {
		return nil, errs.Detail(ErrCorrupt, "%s is %d bytes, limit %d | %s 为 %d 字节，超过上限 %d",
			path, st.Size, max, path, st.Size, max)
	}
	data := make([]byte, st.Size)
	off := 0
	for off < len(data) {
		n, rerr := unix.Pread(fd, data[off:], int64(off))
		if rerr != nil {
			if rerr == unix.EINTR {
				continue
			}
			return nil, &os.PathError{Op: "read", Path: path, Err: rerr}
		}
		if n == 0 {
			// The file shrank after the stat; report the same short-read error
			// as io.ReadFull in the portable implementation. | 文件在 stat 之后
			// 缩短；与可移植实现的 io.ReadFull 一样报告短读。
			return nil, io.ErrUnexpectedEOF
		}
		off += n
	}
	return data, nil
}

// readSmallFileExact fills buf from offset 0 of a regular metadata file using
// raw positional I/O. Short files report io.EOF/io.ErrUnexpectedEOF exactly
// like readFullAt on an *os.File. | readSmallFileExact 使用原生位置读从普通元数据
// 文件偏移 0 填满 buf。短文件的 io.EOF/io.ErrUnexpectedEOF 语义与 *os.File 上的
// readFullAt 完全一致。
func readSmallFileExact(path string, buf []byte) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return errs.Detail(ErrCorrupt, "%s is not a regular file | %s 不是普通文件", path, path)
	}
	off := 0
	for off < len(buf) {
		n, rerr := unix.Pread(fd, buf[off:], int64(off))
		if rerr != nil {
			if rerr == unix.EINTR {
				continue
			}
			return &os.PathError{Op: "read", Path: path, Err: rerr}
		}
		if n == 0 {
			if off == 0 {
				return io.EOF
			}
			return io.ErrUnexpectedEOF
		}
		off += n
	}
	return nil
}

// readSmallFileUpTo fills up to len(buf) bytes from offset 0 of a regular
// metadata file and returns the byte count. A short file is not an error; the
// caller interprets the prefix (META slots are self-describing). |
// readSmallFileUpTo 从普通元数据文件偏移 0 读取至多 len(buf) 字节并返回字节数。
// 短文件不算错误；调用方按前缀自描述解析（META 槽自带长度信息）。
func readSmallFileUpTo(path string, buf []byte) (int, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0, errs.Detail(ErrCorrupt, "%s is not a regular file | %s 不是普通文件", path, path)
	}
	for {
		n, rerr := unix.Pread(fd, buf, 0)
		if rerr == unix.EINTR {
			continue
		}
		if rerr != nil {
			return 0, &os.PathError{Op: "read", Path: path, Err: rerr}
		}
		return n, nil
	}
}
