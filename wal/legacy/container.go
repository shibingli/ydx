package legacy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/shibingli/ydx/errs"
)

// defaultMaxSegmentBytes bounds one source segment read. A legacy segment is
// normally 64 MiB plus at most one 256 MiB record, so one GiB admits every
// writer-produced file while rejecting sparse or hostile directory entries. |
// defaultMaxSegmentBytes 限制单个源分段的读取。旧分段通常为 64 MiB 加上至多一条
// 256 MiB 记录，因此一 GiB 足以容纳写入方产生的所有文件，同时拒绝稀疏或恶意目录项。
const defaultMaxSegmentBytes = int64(1 << 30)

// sourceLayout describes the discovered legacy WAL and snapshot directories. |
// sourceLayout 描述发现到的旧 WAL 与快照目录。
type sourceLayout struct {
	root    string
	walDir  string
	snapDir string
}

// segmentFile is one canonical legacy segment. | segmentFile 是一个规范旧分段。
type segmentFile struct {
	info os.FileInfo
	path string
	seq  uint64
}

// legacyRecord is one validated record handed to the migration writer. |
// legacyRecord 是交给迁移写入方的一条已校验记录。
type legacyRecord struct {
	batchRaw []byte
	batch    legacyBatch
	seq      uint64
	offset   int64
	digest   [sha256.Size]byte
}

// scanStats summarizes one source scan. | scanStats 汇总一次源扫描。
type scanStats struct {
	hashes        [][sha256.Size]byte
	state         legacyState
	records       int
	segments      int
	emptySegments int
	recordBytes   int64
	tornTailBytes int64
}

// discoverSource locates the legacy WAL directory. src may be the WAL directory
// itself or a raft storage root containing wal/. Every path component is
// inspected without following the final symlink. | discoverSource 定位旧 WAL
// 目录。src 可以是 WAL 目录本身，也可以是包含 wal/ 的 raft 存储根；检查路径时
// 不会跟随末级符号链接。
func discoverSource(src string) (sourceLayout, error) {
	abs, err := filepath.Abs(src)
	if err != nil {
		return sourceLayout{}, errs.WrapDetail(err, ErrInvalidSource, "resolve %q", src)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return sourceLayout{}, errs.WrapDetail(err, ErrInvalidSource, "stat %q", abs)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return sourceLayout{}, errs.Detail(ErrUnsafeSource, "source %q is a symlink", abs)
	}
	if !info.IsDir() {
		return sourceLayout{}, errs.Detail(ErrInvalidSource, "source %q is not a directory", abs)
	}
	abs = resolvePath(abs)
	entries, err := os.ReadDir(abs)
	if err != nil {
		return sourceLayout{}, errs.WrapDetail(err, ErrInvalidSource, "read %q", abs)
	}
	hasWAL := false
	for _, entry := range entries {
		if hasLegacySuffix(entry.Name(), ".wal") {
			hasWAL = true
			break
		}
	}
	if hasWAL {
		layout := sourceLayout{root: abs, walDir: abs}
		if pathExists(filepath.Join(abs, "snapshots")) {
			layout.snapDir = filepath.Join(abs, "snapshots")
		} else if base := filepath.Base(abs); strings.EqualFold(base, "wal") {
			parent := filepath.Join(abs, "..", "snapshots")
			if pathExists(parent) {
				layout.snapDir = parent
			}
		}
		return layout, nil
	}
	walDir := filepath.Join(abs, "wal")
	walInfo, err := os.Lstat(walDir)
	if err != nil {
		return sourceLayout{}, errs.Detail(ErrEmptySource, "no legacy segments under %q", abs)
	}
	if walInfo.Mode()&os.ModeSymlink != 0 || !walInfo.IsDir() {
		return sourceLayout{}, errs.Detail(ErrUnsafeSource, "wal path %q is not a real directory", walDir)
	}
	layout := sourceLayout{root: abs, walDir: walDir}
	if pathExists(filepath.Join(abs, "snapshots")) {
		layout.snapDir = filepath.Join(abs, "snapshots")
	}
	return layout, nil
}

// listSegments enumerates every canonical legacy segment in ascending order. |
// listSegments 按升序枚举所有规范旧分段。
func listSegments(layout sourceLayout, maxBytes int64) ([]segmentFile, error) {
	entries, err := os.ReadDir(layout.walDir)
	if err != nil {
		return nil, errs.WrapDetail(err, ErrInvalidSource, "read %q", layout.walDir)
	}
	segs := make([]segmentFile, 0, len(entries))
	seen := make(map[uint64]string, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !hasLegacySuffix(name, ".wal") {
			continue
		}
		if !strings.HasSuffix(name, ".wal") {
			return nil, errs.Detail(ErrInvalidName, "non-canonical segment %q", name)
		}
		info, err := entry.Info()
		if err != nil {
			return nil, errs.WrapDetail(err, ErrInvalidSource, "stat segment %q", name)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errs.Detail(ErrUnsafeSource, "segment %q is not a regular file", name)
		}
		seq, ok := parseSegmentName(name)
		if !ok {
			return nil, errs.Detail(ErrInvalidName, "segment %q is not %%020d.wal", name)
		}
		if first, dup := seen[seq]; dup {
			return nil, errs.Detail(ErrInvalidName, "segments %q and %q share sequence %d", first, name, seq)
		}
		seen[seq] = name
		if info.Size() > maxBytes {
			return nil, errs.Detail(ErrTooLarge, "segment %q is %d bytes, limit %d", name, info.Size(), maxBytes)
		}
		segs = append(segs, segmentFile{seq: seq, path: filepath.Join(layout.walDir, name), info: info})
	}
	if len(segs) == 0 {
		return nil, errs.Detail(ErrEmptySource, "no %%020d.wal files under %q", layout.walDir)
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].seq < segs[j].seq })
	return segs, nil
}

// scanSegments validates every segment and calls visitor once per record. Only
// an incomplete trailing record in the highest segment may be skipped; a bad
// CRC, length or type is always corruption. | scanSegments 校验每个分段并对每条
// 记录调用 visitor。只允许跳过最高分段尾部不完整的记录；CRC、长度或类型错误一律
// 视为损坏。
func scanSegments(ctx context.Context, segs []segmentFile, opts options,
	visitor func(legacyRecord) error) (scanStats, error) {
	var stats scanStats
	stats.segments = len(segs)
	for i := range segs {
		if err := checkContext(ctx); err != nil {
			return stats, err
		}
		seg := segs[i]
		last := i == len(segs)-1
		recs, empty, torn, err := scanSegment(ctx, seg, last, opts, &stats, visitor)
		if err != nil {
			return stats, err
		}
		stats.records += recs
		stats.tornTailBytes += torn
		if empty {
			stats.emptySegments++
		}
	}
	if err := stats.state.finalCheck(); err != nil {
		return stats, err
	}
	return stats, nil
}

// scanSegment scans one segment. | scanSegment 扫描一个分段。
func scanSegment(ctx context.Context, seg segmentFile, last bool, opts options,
	stats *scanStats, visitor func(legacyRecord) error) (int, bool, int64, error) {
	f, err := openSegment(seg)
	if err != nil {
		return 0, false, 0, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	size := seg.info.Size()
	if size < int64(len(legacyMagic)) {
		if !last || !opts.allowTailTruncation {
			return 0, false, 0, errs.Detail(ErrCorrupt, "short WAL header %q (%d bytes)", seg.path, size)
		}
		return 0, false, size, nil
	}
	var magic [len(legacyMagic)]byte
	if _, err := io.ReadFull(br, magic[:]); err != nil {
		return 0, false, 0, errs.WrapDetail(err, ErrSourceChanged, "read magic %q", seg.path)
	}
	if string(magic[:]) != legacyMagic {
		return 0, false, 0, errs.Detail(ErrCorrupt, "bad WAL magic in %q", seg.path)
	}
	offset := int64(len(legacyMagic))
	records := 0
	var torn int64
	for offset < size {
		if err := checkContext(ctx); err != nil {
			return records, false, torn, err
		}
		if size-offset < 8 {
			if !last || !opts.allowTailTruncation {
				return records, false, torn, errs.Detail(ErrCorrupt,
					"short record header at %d in %q", offset, seg.path)
			}
			torn = size - offset
			break
		}
		var header [8]byte
		if _, err := io.ReadFull(br, header[:]); err != nil {
			return records, false, torn, errs.WrapDetail(err, ErrSourceChanged,
				"read record header at %d in %q", offset, seg.path)
		}
		length := binary.LittleEndian.Uint32(header[0:4])
		wantCRC := binary.LittleEndian.Uint32(header[4:8])
		if length == 0 {
			return records, false, torn, errs.Detail(ErrCorrupt,
				"zero record length at %d in %q", offset, seg.path)
		}
		if length > legacyMaxRecord {
			return records, false, torn, errs.Detail(ErrTooLarge,
				"record length %d at %d in %q", length, offset, seg.path)
		}
		if size-offset-8 < int64(length) {
			if !last || !opts.allowTailTruncation {
				return records, false, torn, errs.Detail(ErrCorrupt,
					"short record payload at %d in %q", offset, seg.path)
			}
			torn = size - offset
			break
		}
		payload := make([]byte, int(length))
		if _, err := io.ReadFull(br, payload); err != nil {
			return records, false, torn, errs.WrapDetail(err, ErrSourceChanged,
				"read record payload at %d in %q", offset, seg.path)
		}
		if crc32.Checksum(payload, legacyCastagnoli) != wantCRC {
			return records, false, torn, errs.Detail(ErrCorrupt,
				"CRC mismatch at %d in %q", offset, seg.path)
		}
		if payload[0] != legacyRecordBatch {
			return records, false, torn, errs.Detail(ErrCorrupt,
				"record type %d at %d in %q", payload[0], offset, seg.path)
		}
		raw := payload[1:]
		batch, err := decodeLegacyBatch(raw)
		if err != nil {
			return records, false, torn, errs.WrapDetail(err, ErrCorrupt,
				"batch at %d in %q", offset, seg.path)
		}
		if err := stats.state.apply(batch); err != nil {
			return records, false, torn, errs.WrapDetail(err, ErrCorrupt,
				"replay at %d in %q", offset, seg.path)
		}
		rec := legacyRecord{
			seq:      seg.seq,
			offset:   offset,
			batchRaw: raw,
			batch:    batch,
			digest:   sha256.Sum256(raw),
		}
		if err := visitor(rec); err != nil {
			return records, false, torn, err
		}
		stats.hashes = append(stats.hashes, rec.digest)
		stats.recordBytes += int64(len(raw))
		records++
		offset += 8 + int64(length)
	}
	after, err := f.Stat()
	if err != nil {
		return records, false, torn, errs.WrapDetail(err, ErrSourceChanged, "stat %q", seg.path)
	}
	if after.Size() != size {
		return records, false, torn, errs.Detail(ErrSourceChanged,
			"segment %q grew from %d to %d bytes", seg.path, size, after.Size())
	}
	return records, size == int64(len(legacyMagic)), torn, nil
}

// openSegment opens a segment without following a symlink swapped in after the
// directory listing. | openSegment 打开分段，且不会跟随目录枚举后被替换进来的
// 符号链接。
func openSegment(seg segmentFile) (*os.File, error) {
	return openRegular(seg.path, seg.info)
}

// openRegular opens path and verifies that the opened file is the same regular
// file observed by the caller. | openRegular 打开 path，并确认打开的文件与调用方
// 观察到的普通文件是同一个。
func openRegular(path string, want os.FileInfo) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errs.WrapDetail(err, ErrInvalidSource, "open %q", path)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, errs.WrapDetail(err, ErrInvalidSource, "stat %q", path)
	}
	if !info.Mode().IsRegular() || !os.SameFile(info, want) {
		_ = f.Close()
		return nil, errs.Detail(ErrUnsafeSource, "%q changed or is not a regular file", path)
	}
	return f, nil
}

// parseSegmentName parses the strict legacy %020d.wal form. |
// parseSegmentName 解析严格的旧 %020d.wal 形式。
func parseSegmentName(name string) (uint64, bool) {
	if len(name) != 24 || !strings.HasSuffix(name, ".wal") {
		return 0, false
	}
	seq, err := strconv.ParseUint(name[:20], 10, 64)
	if err != nil || seq == 0 {
		return 0, false
	}
	for i := 0; i < 20; i++ {
		if name[i] < '0' || name[i] > '9' {
			return 0, false
		}
	}
	return seq, true
}

// hasLegacySuffix reports a case-insensitive suffix match so non-canonical
// aliases are detected and rejected instead of being ignored. |
// hasLegacySuffix 做大小写不敏感的后缀匹配，使非规范别名被检测并拒绝，而不是被
// 忽略。
func hasLegacySuffix(name, suffix string) bool {
	if len(name) < len(suffix) {
		return false
	}
	return strings.EqualFold(name[len(name)-len(suffix):], suffix)
}

// pathExists reports whether path exists, without following the final symlink. |
// pathExists 报告 path 是否存在，且不跟随末级符号链接。
func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
