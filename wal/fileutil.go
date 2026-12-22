package wal

import (
	"io"
	"os"
	"path/filepath"

	"github.com/shibingli/ydx/errs"
)

// readFileLimited reads a small metadata file after checking its size, so a
// corrupt or malicious oversized file cannot force a multi-gigabyte allocation
// before the format check. Open errors are returned unchanged for os.IsNotExist;
// an oversized file reports ErrCorrupt. | readFileLimited 先检查大小再读取小型
// 元数据文件，损坏或恶意超大文件无法在格式校验前触发数 GB 分配。打开错误原样返回
// 以支持 os.IsNotExist；超大文件返回 ErrCorrupt。
func readFileLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > max {
		return nil, errs.Detail(ErrCorrupt, "%s is %d bytes, limit %d | %s 为 %d 字节，超过上限 %d",
			path, info.Size(), max, path, info.Size(), max)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errs.Detail(ErrCorrupt, "%s exceeds %d bytes | %s 超过 %d 字节", path, max, path, max)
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
	tmp := path + tempSuffix
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "create %s | 创建 %s 失败", tmp, tmp)
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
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
	if err := os.Rename(tmp, path); err != nil {
		return errs.WrapDetail(err, ErrStorage, "rename %s to %s | 把 %s 重命名为 %s 失败", tmp, path, tmp, path)
	}
	if sync {
		if err := syncDir(filepath.Dir(path)); err != nil {
			return errs.WrapDetail(err, ErrStorage, "sync directory of %s | 同步 %s 所在目录失败", path, path)
		}
	}
	ok = true
	return nil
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
