package wal

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/shibingli/ydx/errs"
)

// isTempFileName reports both legacy ".tmp" names and the random
// "name.tmp-123" names produced by os.CreateTemp. Cleanup previously matched
// only the exact suffix, so every atomic-write temp file leaked after a crash. |
// isTempFileName 同时识别旧式 ".tmp" 与 os.CreateTemp 生成的 "name.tmp-123"
// 随机名。此前的清理只匹配精确后缀，导致每个原子写临时文件在崩溃后泄漏。
func isTempFileName(name string) bool {
	return strings.HasSuffix(name, tempSuffix) ||
		strings.Contains(name, tempSuffix+"-")
}

// readFileLimitedPortable reads a small metadata file after checking its size,
// so a corrupt or malicious oversized file cannot force a multi-gigabyte
// allocation before the format check. Open errors are returned unchanged for
// os.IsNotExist; an oversized file reports ErrCorrupt. Platforms with a raw
// positional-read helper use the same semantics with fewer allocations. |
// readFileLimitedPortable 先检查大小再读取小型元数据文件，损坏或恶意超大文件无法
// 在格式校验前触发数 GB 分配。打开错误原样返回以支持 os.IsNotExist；超大文件返回
// ErrCorrupt。具备原生位置读辅助的平台以相同语义、更少分配实现。
func readFileLimitedPortable(path string, max int64) ([]byte, error) {
	f, err := openMetadataRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errs.Detail(ErrCorrupt, "%s is not a regular file | %s 不是普通文件", path, path)
	}
	if info.Size() > max {
		return nil, errs.Detail(ErrCorrupt, "%s is %d bytes, limit %d | %s 为 %d 字节，超过上限 %d",
			path, info.Size(), max, path, info.Size(), max)
	}
	// Allocate the exact file length instead of letting io.ReadAll grow a buffer.
	// Metadata files are at most a few MiB and their size is already checked. |
	// 按文件精确长度分配，避免 io.ReadAll 反复扩容。元数据文件至多数 MiB，且大小已校验。
	data := make([]byte, info.Size())
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, err
	}
	return data, nil
}

// sameDirectory reports whether two paths name the same existing directory.
// It uses filesystem identity rather than string comparison so case-insensitive
// filesystems, symlinks and junctions cannot disguise one directory as two.
// A path that does not exist yet is not the same directory. |
// sameDirectory 报告两个路径是否指向同一个已存在目录。它使用文件系统身份而不是
// 字符串比较，因此大小写不敏感文件系统、符号链接与 junction 都无法把一个目录
// 伪装成两个；尚不存在的路径不算同一目录。
func sameDirectory(a, b string) (bool, error) {
	ai, err := os.Stat(a)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, errs.WrapDetail(err, ErrStorage, "stat %s | 检查 %s 失败", a, a)
	}
	bi, err := os.Stat(b)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, errs.WrapDetail(err, ErrStorage, "stat %s | 检查 %s 失败", b, b)
	}
	return os.SameFile(ai, bi), nil
}

// writeFileAtomic writes data to a temporary sibling, synchronizes it, renames
// it over path, and synchronizes the directory. | writeFileAtomic 把数据写入同目录
// 临时文件，同步后 rename 覆盖目标，再同步目录。
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	return writeFileAtomicMode(path, data, mode, true)
}

// writeFileAtomicNoSync writes data to a temporary sibling and renames it over
// path without synchronizing the file or the directory. The result is visible
// immediately and the rename is atomic, but neither the bytes nor the directory
// entry is guaranteed across a crash. Callers must only use it for rebuildable
// content: a rotation covers the rename with its trailing directory sync, and a
// missing or torn file is detected by the sidecar CRC and rebuilt from the
// segment. | writeFileAtomicNoSync 把数据写入同目录临时文件并 rename 覆盖目标，
// 但不同步文件或目录。结果立即可见且 rename 原子，但崩溃后字节与目录项都不保证
// 持久。调用方只能用于可重建内容：轮转由末尾一次目录同步覆盖 rename，缺失或撕裂
// 的文件会被侧车 CRC 发现并从分段重建。
func writeFileAtomicNoSync(path string, data []byte, mode os.FileMode) error {
	return writeFileAtomicMode(path, data, mode, false)
}

// writeFileAtomicMode implements both atomic-write variants. | writeFileAtomicMode
// 实现两种原子写变体。
func writeFileAtomicMode(path string, data []byte, mode os.FileMode, sync bool) error {
	// A random, exclusively created temporary name prevents a pre-planted
	// symlink such as META.tmp from redirecting the write outside the WAL
	// directory. O_EXCL also guarantees that an existing file is never
	// truncated, and the regular-file check rejects devices and FIFOs. |
	// 随机且独占创建的临时名阻止预置的符号链接（如 META.tmp）把写入重定向到 WAL
	// 目录之外。O_EXCL 同时保证绝不截断既有文件，regular-file 检查拒绝设备与 FIFO。
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "create temporary file for %s | 为 %s 创建临时文件失败", path, path)
	}
	tmp := f.Name()
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if info, statErr := f.Stat(); statErr != nil || !info.Mode().IsRegular() {
		if statErr == nil {
			statErr = errs.Detail(ErrStorage, "temporary path is not a regular file | 临时路径不是普通文件")
		}
		return errs.WrapDetail(statErr, ErrStorage, "stat temporary file for %s | 检查 %s 的临时文件失败", path, path)
	}
	if mode != 0 {
		if err := f.Chmod(mode); err != nil {
			return errs.WrapDetail(err, ErrStorage, "chmod temporary file for %s | 设置 %s 临时文件权限失败", path, path)
		}
	}
	if err := writeAll(f, data); err != nil {
		return errs.WrapDetail(err, ErrStorage, "write %s | 写入 %s 失败", tmp, tmp)
	}
	if sync {
		if err := f.Sync(); err != nil {
			return errs.WrapDetail(err, ErrStorage, "sync %s | 同步 %s 失败", tmp, tmp)
		}
	}
	if err := f.Close(); err != nil {
		return errs.WrapDetail(err, ErrStorage, "close %s | 关闭 %s 失败", tmp, tmp)
	}
	if err := renameAtomic(tmp, path); err != nil {
		return errs.WrapDetail(err, ErrStorage, "rename %s to %s | 把 %s 重命名为 %s 失败", tmp, path, tmp, path)
	}
	if sync {
		if err := syncDir(dir); err != nil {
			return errs.WrapDetail(err, ErrStorage, "sync directory of %s | 同步 %s 所在目录失败", path, path)
		}
	}
	ok = true
	return nil
}

// renameAtomic renames a completed temporary file over its target. On Windows a
// concurrent reader or an antivirus scanner can briefly deny the replace with
// ERROR_ACCESS_DENIED/ERROR_SHARING_VIOLATION even though the target is opened
// with delete sharing; retrying for a short bounded interval turns that
// transient denial into a normal atomic replace. Other platforms rename once. |
// renameAtomic 把已完成的临时文件 rename 到目标。Windows 上并发读取或杀毒扫描即使
// 目标以删除共享打开，也可能短暂以 ERROR_ACCESS_DENIED/ERROR_SHARING_VIOLATION
// 拒绝替换；在短而有界的窗口内重试可把瞬态拒绝变成正常的原子替换。其它平台只尝试
// 一次。
func renameAtomic(tmp, path string) error {
	err := os.Rename(tmp, path)
	if err == nil || !isTransientRenameError(err) {
		return err
	}
	for i := 0; i < 100; i++ {
		time.Sleep(2 * time.Millisecond)
		if err = os.Rename(tmp, path); err == nil {
			return nil
		}
		if !isTransientRenameError(err) {
			return err
		}
	}
	return err
}

// isTransientRenameError reports the Windows replace denials that a bounded
// retry can clear. | isTransientRenameError 报告可通过有界重试清除的 Windows
// 替换拒绝。
func isTransientRenameError(err error) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	if errors.Is(err, fs.ErrPermission) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		// ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION are not mapped to
		// fs.ErrPermission by every Go release. | 并非每个 Go 版本都会把
		// ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION 映射为 fs.ErrPermission。
		return errno == 32 || errno == 33
	}
	return false
}

// writeAll writes every byte of p, handling short writes. | writeAll 写完全部字节并处理短写。
func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

// writeFullAt writes p at off, handling short writes and EINTR-style retries at
// the caller level. | writeFullAt 在 off 处写完全部字节并处理短写。
func writeFullAt(f *os.File, p []byte, off int64) error {
	for len(p) > 0 {
		n, err := f.WriteAt(p, off)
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

// readFullAt reads exactly len(dst) bytes at off. | readFullAt 在 off 处精确读取 len(dst) 字节。
func readFullAt(f *os.File, dst []byte, off int64) error {
	for len(dst) > 0 {
		n, err := readAtOnce(f, dst, off)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
		dst = dst[n:]
		off += int64(n)
	}
	return nil
}

// fileSize returns the logical size of f. | fileSize 返回 f 的逻辑大小。
func fileSize(f *os.File) (int64, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// removeIfExists removes path, ignoring a missing file. | removeIfExists 删除 path，忽略文件不存在。
func removeIfExists(path string) error {
	err := os.Remove(path)
	if err == nil || os.IsNotExist(err) {
		return nil
	}
	return err
}

// ensureDir creates dir and any parent with mode when it does not exist. | ensureDir
// 在目录不存在时按 mode 创建 dir 及其父目录。
func ensureDir(dir string, mode os.FileMode) error {
	if err := os.MkdirAll(dir, mode); err != nil {
		return errs.WrapDetail(err, ErrStorage, "create directory %s | 创建目录 %s 失败", dir, dir)
	}
	return nil
}
