package wal

// dirItem is one directory entry produced by readDirEntries. The name aliases
// a listing-owned buffer on Linux, so callers must not retain it past the
// listing's lifetime. | dirItem 是 readDirEntries 返回的一个目录项；Linux 上
// name 指向列表自有的缓冲区，调用方不得在列表生命周期之外保留它。
type dirItem struct {
	name  string
	isDir bool
}
