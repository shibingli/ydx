//go:build linux

package wal

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"unsafe"

	"github.com/shibingli/ydx/errs"
	"golang.org/x/sys/unix"
)

// readDirEntries lists a directory without the per-entry DirEntry objects,
// interface values and name strings that os.ReadDir allocates. Names are copied
// into one contiguous buffer and exposed as strings aliasing it, so a scan of an
// N-entry directory costs a handful of allocations instead of several per entry.
// This runs on every writable Open (orphan sweep, sidecar version check and
// MANIFEST shard discovery), where the extra allocations showed up as a
// measurable startup cost. The returned names stay valid as long as the slice is
// referenced. | readDirEntries 列出目录，但不像 os.ReadDir 那样为每个目录项分配
// DirEntry 对象、接口值与名称字符串。名称复制进一块连续缓冲并以指向它的字符串
// 暴露，因此 N 个目录项只产生少量分配而不是每项多次。可写 Open 每次都会运行
// （孤儿清扫、侧车版本检查与 MANIFEST 分片发现），这些额外分配是可观测的启动
// 成本。只要切片仍被引用，返回的名称就保持有效。
func readDirEntries(dir string) ([]dirItem, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	defer func() { _ = unix.Close(fd) }()
	type span struct {
		off     uint32
		n       uint16
		isDir   bool
		unknown bool
	}
	var (
		buf   [8192]byte
		names []byte
		spans []span
	)
	for {
		n, gerr := unix.Getdents(fd, buf[:])
		if gerr != nil {
			if gerr == unix.EINTR {
				continue
			}
			return nil, &os.PathError{Op: "readdirent", Path: dir, Err: gerr}
		}
		if n <= 0 {
			break
		}
		off := 0
		for off+19 <= n {
			reclen := int(binary.LittleEndian.Uint16(buf[off+16:]))
			if reclen <= 19 || off+reclen > n {
				return nil, errs.Detail(ErrCorrupt, "malformed directory entry in %s | %s 中存在损坏的目录项", dir, dir)
			}
			typ := buf[off+18]
			start, end := off+19, off+reclen
			for end > start && buf[end-1] == 0 {
				end--
			}
			if end > start {
				name := buf[start:end]
				dot := len(name) == 1 && name[0] == '.'
				dotdot := len(name) == 2 && name[0] == '.' && name[1] == '.'
				if !dot && !dotdot {
					spans = append(spans, span{
						off:     uint32(len(names)),
						n:       uint16(len(name)),
						isDir:   typ == unix.DT_DIR,
						unknown: typ == unix.DT_UNKNOWN,
					})
					names = append(names, name...)
				}
			}
			off += reclen
		}
	}
	out := make([]dirItem, len(spans))
	for i, sp := range spans {
		item := dirItem{name: unsafe.String(&names[sp.off], int(sp.n)), isDir: sp.isDir}
		if sp.unknown {
			// Filesystems without d_type need one stat per entry; ext4/xfs/NVMe
			// provide d_type and never take this branch. | 没有 d_type 的文件系统
			// 需要逐项 stat；ext4/xfs/NVMe 提供 d_type，不会走该分支。
			if info, statErr := os.Lstat(filepath.Join(dir, item.name)); statErr == nil {
				item.isDir = info.IsDir()
			}
		}
		out[i] = item
	}
	return out, nil
}
