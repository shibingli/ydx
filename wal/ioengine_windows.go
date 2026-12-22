//go:build windows

package wal

import (
	"io"
	"os"

	"github.com/shibingli/ydx/buffpool"
	"golang.org/x/sys/windows"
)

// stagingJoinMax is the learned largest batch merged into one Windows staging
// buffer. Above it, parts are written sequentially: avoiding a full-payload copy
// costs one or two extra WriteAt calls and wins for large records. The size
// policy sets it from observed write latency and copy bandwidth. |
// stagingJoinMax 是学习得到的、合并到单个 Windows 暂存缓冲的最大批次。超过该值时
// 按分片顺序写出：省去整条负载复制只多一两次 WriteAt，对大记录更划算。大小策略
// 根据观测到的写延迟与复制带宽设置它。

// Windows staging limits. maxStagingJoinBytes comes from the size policy; a
// larger batch with many small parts is copied through a bounded chunk buffer
// so the syscall count stays proportional to bytes instead of parts. |
// Windows 暂存上限。maxStagingJoinBytes 来自大小策略；分片很多且分片较小的更大
// 批次通过有界分块缓冲合并写出，使系统调用数随字节数而非分片数增长。
const (
	writeChunkJoinBytes = 256 << 10
	chunkJoinMinParts   = 512
	// chunkJoinMaxPartBytes and chunkJoinMaxTotalBytes cover the 4-16 MiB
	// many-small-parts range that previously fell through to one WriteFile per
	// part. At 4 MiB and 8 KiB records the old 4 KiB average limit missed by
	// 30 KiB and issued 1024 writes; the bounded chunk buffer avoids that cliff
	// while still capping the copy. | chunkJoinMaxPartBytes 与
	// chunkJoinMaxTotalBytes 覆盖此前会退化为逐分片 WriteFile 的 4–16 MiB
	// 多小分片区间。4 MiB、8 KiB 记录时旧的 4 KiB 平均上限只差 30 KiB 就失效，
	// 导致 1024 次写；有界分块缓冲消除该悬崖，同时限制复制量。
	chunkJoinMaxPartBytes  = 64 << 10
	chunkJoinMaxTotalBytes = 16 << 20
)

// initPlatform records Windows capabilities. | initPlatform 记录 Windows 能力。
func (e *defaultEngine) initPlatform() {
	e.dirSyncDurable = false
}

// WriteAt merges small batches into one positional write and synchronizes
// explicitly. Every write carries an explicit offset; the engine never uses the
// handle's file position, so a Seek failure cannot leave the writer at the wrong
// offset. | WriteAt 把小批次合并为一次位置写并显式同步。每次写入都携带显式
// 偏移；引擎从不使用句柄文件位置，因此 Seek 失败不会让写入方停在错误偏移。
func (e *defaultEngine) WriteAt(f *os.File, parts [][]byte, off int64, syncData bool) error {
	total, _ := totalParts(parts)
	if total > 0 {
		limit := e.stagingJoinMax.Load()
		join := limit > 0 && len(parts) > 1 && total <= limit
		// A batch of many small records has one part per field, so the per-part
		// WriteFile calls dominate by orders of magnitude. Join those up to the
		// ceiling even when the learned window is smaller; a handful of large
		// records (few parts) keeps the direct path to avoid a full copy. |
		// 多条小记录会为每个字段产生一个分片，逐 part 的 WriteFile 调用代价高几个
		// 数量级。这类批次即使超过学习窗口也在上限内合并；少量大记录（分片少）仍走
		// 直接路径，避免整批复制。
		if !join && len(parts) >= 64 {
			join = total <= maxStagingJoinBytes
		}
		switch {
		case join:
			buf := buffpool.Get(int(total))
			buf = buf[:total]
			pos := 0
			for _, p := range parts {
				pos += copy(buf[pos:], p)
			}
			err := writeFullAtRaw(f, buf, off)
			buffpool.Put(buf[:0])
			if err != nil {
				return wrapStorage("WriteAt", err)
			}
		case len(parts) >= chunkJoinMinParts && total <= chunkJoinMaxTotalBytes &&
			total <= int64(len(parts))*chunkJoinMaxPartBytes:
			// Too large for one staging copy, but still many small parts: stream
			// them through a bounded chunk buffer. A batch with large average
			// parts keeps the direct path to avoid copying the whole payload. |
			// 对单次暂存复制过大、但仍是大量小分片的批次：经有界分块缓冲顺序
			// 写出。平均分片较大的批次保留直接路径，避免复制整个负载。
			if err := writePartsChunkJoined(f, parts, off); err != nil {
				return wrapStorage("WriteAt", err)
			}
		default:
			if err := writePartsPositional(f, parts, off); err != nil {
				return wrapStorage("WriteAt", err)
			}
		}
	}
	if syncData {
		if err := syncDataFile(f, true); err != nil {
			return wrapStorage("FlushFileBuffers", err)
		}
	}
	return nil
}

// writePartsChunkJoined writes parts through a bounded staging buffer, flushing
// one WriteFile per chunk. Chunk boundaries may fall inside a part; the running
// explicit offset keeps every byte at its final position. | writePartsChunkJoined
// 通过有界暂存缓冲写出分片，每块一次 WriteFile。块边界可能落在分片内部；递增的
// 显式偏移保证每个字节落在最终位置。
func writePartsChunkJoined(f *os.File, parts [][]byte, off int64) error {
	buf := buffpool.Get(writeChunkJoinBytes)
	chunk := cap(buf)
	if chunk == 0 {
		chunk = writeChunkJoinBytes
		buf = make([]byte, 0, chunk)
	}
	pos := 0
	for _, p := range parts {
		for len(p) > 0 {
			if pos == chunk {
				if err := writeFullAtRaw(f, buf[:pos], off); err != nil {
					buffpool.Put(buf[:0])
					return err
				}
				off += int64(pos)
				pos = 0
			}
			n := copy(buf[pos:chunk], p)
			pos += n
			p = p[n:]
		}
	}
	if pos > 0 {
		if err := writeFullAtRaw(f, buf[:pos], off); err != nil {
			buffpool.Put(buf[:0])
			return err
		}
	}
	buffpool.Put(buf[:0])
	return nil
}

// writePartsPositional writes parts in order with explicit OVERLAPPED offsets. |
// writePartsPositional 使用显式 OVERLAPPED 偏移按顺序写出各分片。
func writePartsPositional(f *os.File, parts [][]byte, off int64) error {
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		if err := writeFullAtRaw(f, p, off); err != nil {
			return err
		}
		off += int64(len(p))
	}
	return nil
}

// writeFullAtRaw writes p at off with WriteFile and an explicit OVERLAPPED
// offset. Go's os.File.WriteAt saves and restores the file pointer with two
// extra Seek calls on blocking handles; the WAL never uses that handle's file
// pointer, so those syscalls are pure overhead on the append hot path. |
// writeFullAtRaw 用 WriteFile 与显式 OVERLAPPED 偏移写出 p。Go 的
// os.File.WriteAt 在阻塞句柄上会额外执行两次 Seek 保存/恢复文件指针；WAL 从不使用
// 该句柄的文件指针，因此这些系统调用在追加热路径上是纯开销。
func writeFullAtRaw(f *os.File, p []byte, off int64) error {
	handle := windows.Handle(f.Fd())
	for len(p) > 0 {
		var n uint32
		ol := windows.Overlapped{Offset: uint32(off), OffsetHigh: uint32(uint64(off) >> 32)}
		if err := windows.WriteFile(handle, p, &n, &ol); err != nil {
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

// syncDataFile flushes file buffers. | syncDataFile 刷新文件缓冲。
func syncDataFile(f *os.File, _ bool) error { return f.Sync() }

// syncMetaFile flushes file buffers. | syncMetaFile 刷新文件缓冲。
func syncMetaFile(f *os.File) error { return f.Sync() }

// preallocateFile is not supported on Windows. | preallocateFile 在 Windows 上不支持。
func preallocateFile(*os.File, int64, int64) error { return nil }

// fadviseDontNeed is not supported on Windows. | fadviseDontNeed 在 Windows 上不支持。
func fadviseDontNeed(*os.File) error { return nil }

// cloneFile always reports unsupported; DirBackup falls back to copy. | cloneFile
// 始终报告不支持；DirBackup 回退到复制。
func cloneFile(*os.File, *os.File) error { return ErrUnsupported }
