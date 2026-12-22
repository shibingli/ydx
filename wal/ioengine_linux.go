//go:build linux

package wal

import (
	"errors"
	"io"
	"os"

	"github.com/shibingli/ydx/buffpool"
	"github.com/shibingli/ydx/errs"
	"golang.org/x/sys/unix"
)

const maxIovecs = 1024

// Staging thresholds for many-part batches. A single copy of up to 256 KiB is
// cheaper than rebuilding a large iovec array and issuing multiple pwritev
// calls; above that, the copy cost dominates and the zero-copy path wins. |
// 多分片批次的暂存阈值。合并至多 256 KiB 的复制比重建大 iovec 数组并多次
// pwritev 更便宜；超过后复制成本占主导，零拷贝路径更优。
const (
	stagingPartsMin  = 64
	stagingJoinBytes = 256 << 10
)

// pwriteAll writes p at off with a single-buffer positional write. | pwriteAll
// 使用单缓冲位置写在 off 处写出 p。
func pwriteAll(fd int, p []byte, off int64) error {
	for len(p) > 0 {
		n, err := unix.Pwrite(fd, p, off)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
		off += int64(n)
	}
	return nil
}

// initPlatform enables the Linux fast path. | initPlatform 启用 Linux 快路径。
func (e *defaultEngine) initPlatform() {
	e.dirSyncDurable = true
	enabled := e.fastPath.Mode == FastPathAuto ||
		(e.fastPath.Mode == FastPathCustom && e.fastPath.Pwritev2DSync)
	e.pwritev2.Store(enabled)
}

// WriteAt writes parts at off with pwritev2(RWF_DSYNC) or pwritev + fdatasync. | WriteAt
// 使用 pwritev2(RWF_DSYNC) 或 pwritev + fdatasync 在 off 处写入。
func (e *defaultEngine) WriteAt(f *os.File, parts [][]byte, off int64, syncData bool) error {
	if err := e.writeAt(f, parts, off, syncData); err != nil {
		return wrapStorage("pwritev", err)
	}
	return nil
}

// writeAt is the raw Linux write path. | writeAt 是 Linux 原始写入路径。
func (e *defaultEngine) writeAt(f *os.File, parts [][]byte, off int64, syncData bool) error {
	bufs := compactParts(parts)
	if len(bufs) == 0 {
		if syncData {
			return syncDataFile(f, e.macFullFsync)
		}
		return nil
	}
	fd := int(f.Fd())
	limit := e.maxIovecs
	// A batch of many small records produces one iovec per field. x/sys/unix
	// rebuilds that iovec array on every Pwritev call, so 512 keyed records cost
	// ~36 KiB of allocation per batch plus two syscalls. For batches small enough
	// that one copy is cheaper than that bookkeeping, stage the bytes and issue a
	// single pwrite (plus fdatasync when durability was requested). |
	// 多条小记录会为每个字段产生一个 iovec。x/sys/unix 每次 Pwritev 都重建该数组，
	// 512 条带 Key 记录每批约 36 KiB 分配加两次系统调用。对小到一次复制比这套记账
	// 更便宜的批次，先合并字节再一次 pwrite（要求持久化时再 fdatasync）。
	if len(bufs) >= stagingPartsMin {
		total := lenParts(bufs)
		// Stage only when parts are small on average. A batch of a few large
		// records has few iovecs but copies the whole payload, which is slower
		// than the zero-copy path. | 仅在分片平均较小时暂存。少量大记录的批次
		// iovec 很少却要复制整个负载，比零拷贝路径更慢。
		if total <= stagingJoinBytes && (len(bufs) >= 1024 || len(bufs)*256 >= total) {
			buf := buffpool.Get(total)
			buf = buf[:total]
			pos := 0
			for _, p := range bufs {
				pos += copy(buf[pos:], p)
			}
			err := pwriteAll(fd, buf, off)
			buffpool.Put(buf[:0])
			if err != nil {
				return err
			}
			if syncData {
				return syncDataFile(f, e.macFullFsync)
			}
			return nil
		}
	}
	if e.pwritev2.Load() && len(bufs) <= limit {
		n, err := pwritev2All(fd, bufs, off, syncData)
		if err == nil {
			if n == lenParts(bufs) {
				return nil
			}
			bufs = advanceParts(bufs, n)
			off += int64(n)
			if len(bufs) == 0 {
				return nil
			}
			if err := pwritevAllChunks(fd, bufs, off, limit); err != nil {
				return err
			}
			if syncData {
				return syncDataFile(f, e.macFullFsync)
			}
			return nil
		}
		if !fastPathUnsupported(err) {
			return err
		}
		e.pwritev2.Store(false)
	}
	if err := pwritevAllChunks(fd, bufs, off, limit); err != nil {
		return err
	}
	if syncData {
		return syncDataFile(f, e.macFullFsync)
	}
	return nil
}

// fastPathUnsupported reports errors that mean the pwritev2/RWF_DSYNC fast path
// is unavailable. EPERM and ENOTTY appear under seccomp, FUSE and some network
// filesystems where the portable pwritev/fsync path still works; treating them
// as storage failures would poison a WAL that could otherwise make progress. |
// fastPathUnsupported 报告表示 pwritev2/RWF_DSYNC 快路径不可用的错误。seccomp、
// FUSE 与部分网络文件系统会返回 EPERM/ENOTTY，而可移植的 pwritev/fsync 路径仍可
// 工作；把它们当作存储失败会让本可推进的 WAL 直接 poison。
func fastPathUnsupported(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOTTY)
}

// syncDataFile synchronizes file data, falling back to fsync when the
// filesystem does not implement fdatasync. | syncDataFile 同步文件数据；文件系统
// 不实现 fdatasync 时回退到 fsync。
func syncDataFile(f *os.File, fullFsync bool) error {
	err := unix.Fdatasync(int(f.Fd()))
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOTTY) {
		return f.Sync()
	}
	return err
}

// syncMetaFile synchronizes file data and metadata. | syncMetaFile 同步文件数据与元数据。
func syncMetaFile(f *os.File) error { return f.Sync() }

// preallocateFile reserves space without changing the logical size. | preallocateFile
// 预分配空间但不改变逻辑大小。
func preallocateFile(f *os.File, off, size int64) error {
	return unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, off, size)
}

// fadviseDontNeed drops clean page cache for a sealed segment. | fadviseDontNeed
// 回收封段的干净页缓存。
func fadviseDontNeed(f *os.File) error {
	return unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED)
}

// pwritev2All retries EINTR around Pwritev2. RWF_DSYNC is used only when the
// caller asked for durable data; SyncInterval/SyncNever must not force a disk
// flush on every write. | pwritev2All 在 EINTR 时重试 Pwritev2；只有调用方要求
// 持久化时才使用 RWF_DSYNC，SyncInterval/SyncNever 不得强制每次写盘。
func pwritev2All(fd int, bufs [][]byte, off int64, syncData bool) (int, error) {
	var flags int
	if syncData {
		flags = unix.RWF_DSYNC
	}
	for {
		n, err := unix.Pwritev2(fd, bufs, off, flags)
		if err == unix.EINTR {
			continue
		}
		return n, err
	}
}

// pwritevAllChunks writes bufs in groups of at most limit iovecs. |
// pwritevAllChunks 以每组最多 limit 个分片写入 bufs。
func pwritevAllChunks(fd int, bufs [][]byte, off int64, limit int) error {
	for len(bufs) > 0 {
		chunk := bufs
		if len(chunk) > limit {
			chunk = chunk[:limit]
		}
		n, err := pwritevAll(fd, chunk, off)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		off += int64(n)
		bufs = advanceParts(bufs, n)
	}
	return nil
}

// pwritevAll retries EINTR around Pwritev. | pwritevAll 在 EINTR 时重试 Pwritev。
func pwritevAll(fd int, bufs [][]byte, off int64) (int, error) {
	for {
		n, err := unix.Pwritev(fd, bufs, off)
		if err == unix.EINTR {
			continue
		}
		return n, err
	}
}

// cloneFile tries a Linux reflink clone. | cloneFile 尝试 Linux reflink 克隆。
func cloneFile(dst, src *os.File) error {
	if err := unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())); err != nil {
		return errs.Wrap(err, ErrUnsupported)
	}
	return nil
}
