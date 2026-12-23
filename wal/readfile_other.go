//go:build !unix

package wal

import "io"

// readFileLimited reads a small metadata file after checking its size. |
// readFileLimited 先检查大小再读取小型元数据文件。
func readFileLimited(path string, max int64) ([]byte, error) {
	return readFileLimitedPortable(path, max)
}

// readSmallFileExact fills buf from a regular metadata file. | readSmallFileExact
// 从普通元数据文件填满 buf。
func readSmallFileExact(path string, buf []byte) error {
	f, err := openMetadataRead(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return readFullAt(f, buf, 0)
}

// readSmallFileUpTo fills up to len(buf) bytes from a regular metadata file. |
// readSmallFileUpTo 从普通元数据文件读取至多 len(buf) 字节。
func readSmallFileUpTo(path string, buf []byte) (int, error) {
	f, err := openMetadataRead(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	n, err := f.ReadAt(buf, 0)
	if err != nil && err != io.EOF {
		return n, err
	}
	return n, nil
}
