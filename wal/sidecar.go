package wal

import (
	"context"
	"encoding/binary"
	"os"
	"sort"

	"github.com/shibingli/ydx/errs"
)

// Sidecar (.idx) layout constants. | 侧车 (.idx) 布局常量。
const (
	sidecarMagic      = "YDXIDX01"
	sidecarVersion    = uint16(2)
	sidecarVersionV1  = uint16(1)
	sidecarHeaderSize = uint32(120)
	sidecarTrailer    = 4
	sidecarEntrySize  = 24

	sidecarFlagKeyIndex         = uint16(1 << 0)
	sidecarFlagCheckpoint       = uint16(1 << 1)
	sidecarFlagKeyIndexComplete = uint16(1 << 2)
	// sidecarFlagDenseOffsets marks a v2 sidecar that carries one offset per
	// user record, enabling exact positional key hits. |
	// sidecarFlagDenseOffsets 标记携带每条用户记录偏移的 v2 侧车，使 Key 命中可
	// 直接定位读取。
	sidecarFlagDenseOffsets = uint16(1 << 3)
	// sidecarFlagDataSynced proves the segment bytes were synchronized before the
	// sidecar was written. Sealed metadata without it is rescanned by NoSync
	// recovery instead of being trusted. | sidecarFlagDataSynced 证明侧车写入前
	// 分段字节已同步；缺少它的封段元数据在 NoSync 恢复时会被重新扫描而不是信任。
	sidecarFlagDataSynced = uint16(1 << 4)
	sidecarKnownFlags     = sidecarFlagKeyIndex | sidecarFlagCheckpoint |
		sidecarFlagKeyIndexComplete | sidecarFlagDenseOffsets | sidecarFlagDataSynced

	// maxSidecarBytes bounds sidecar heap use at load time. A legitimate sidecar
	// for the default 64 MiB segment is far smaller; oversized or hostile files
	// fall back to a bounded segment scan instead of a multi-GiB allocation. |
	// maxSidecarBytes 限制加载侧车时的堆占用。默认 64 MiB 分段的正规侧车远小于该值；
	// 过大或恶意文件会回退到有界分段扫描，而不是多 GiB 分配。
	maxSidecarBytes   = int64(256 << 20)
	maxSidecarKeyHint = 1 << 20
)

// Sidecar header offsets. | 侧车头字段偏移。
const (
	idxOffMagic        = 0
	idxOffVersion      = 8
	idxOffFlags        = 10
	idxOffHeaderSize   = 12
	idxOffSeq          = 16
	idxOffBaseLSN      = 24
	idxOffLastLSN      = 32
	idxOffRecordCount  = 40
	idxOffSegmentBytes = 48
	idxOffMinTime      = 56
	idxOffMaxTime      = 64
	idxOffSegmentCRC   = 72
	idxOffSparseCount  = 76
	idxOffKeyCount     = 80
	idxOffDedupRefs    = 88
	idxOffCompressed   = 92
	idxOffWalID        = 96
	idxOffCommitSeq    = 112
)

// sidecar is the decoded .idx file. A checkpoint sidecar (checkpoint=true)
// carries only the sparse index and dense offsets: its Key index is omitted so a
// checkpoint never copies the writer's whole map, and readers rebuild it from the
// segment when needed. | sidecar 是解码后的 .idx 文件。检查点侧车（checkpoint=true）
// 只携带稀疏索引与稠密偏移：省略 Key 索引，使检查点永不复制写入方的整个映射，读取
// 方需要时从分段重建。
type sidecar struct {
	keyIndex         map[string][]uint64
	sparse           []sparseEntry
	keyOrder         []string
	offsets          []uint64
	seq              uint64
	baseLSN          uint64
	lastLSN          uint64
	recordCount      uint64
	segmentBytes     uint64
	minTime          int64
	maxTime          int64
	commitSeq        uint64
	segmentCRC       uint32
	dedupRefs        uint32
	compressed       uint32
	walID            [16]byte
	checkpoint       bool
	hasKeyIndex      bool
	keyIndexComplete bool
	dataSynced       bool
}

// encodeSidecar encodes one .idx file. | encodeSidecar 编码一个 .idx 文件。
func encodeSidecar(s *sidecar) []byte {
	if s.hasKeyIndex {
		s.keyOrder = s.sortedKeys()
	} else {
		s.keyOrder = nil
	}
	sparseCount := len(s.sparse)
	keyCount := len(s.keyOrder)
	dense := s.offsets != nil && len(s.offsets) == int(s.recordCount) &&
		s.recordCount <= maxDenseRecords
	size := int64(sidecarHeaderSize) + int64(sparseCount)*sidecarEntrySize + sidecarTrailer
	if dense {
		size += 8 + int64(len(s.offsets))*8
	}
	recompute := func() {
		size = int64(sidecarHeaderSize) + int64(sparseCount)*sidecarEntrySize + sidecarTrailer
		if dense {
			size += 8 + int64(len(s.offsets))*8
		}
	}
	for _, k := range s.keyOrder {
		size += 8 + int64(len(k)) + int64(len(s.keyIndex[k]))*8
		if size > maxSidecarBytes {
			// A key index that cannot be loaded is worse than no key index: drop
			// it from the sidecar and let readers rebuild it within their budget. |
			// 无法加载的 Key 索引比没有更糟：从侧车移除，让读者在预算内重建。
			s.hasKeyIndex = false
			s.keyOrder = nil
			keyCount = 0
			recompute()
			break
		}
	}
	if dense && size > maxSidecarBytes {
		// Dense offsets are an optimization only; drop them instead of making the
		// whole sidecar unloadable. | 稠密偏移只是优化；丢弃它而不是让整个侧车
		// 无法加载。
		dense = false
		recompute()
	}
	buf := make([]byte, int(sidecarHeaderSize), int(size))
	copy(buf[idxOffMagic:], sidecarMagic)
	binary.LittleEndian.PutUint16(buf[idxOffVersion:], sidecarVersion)
	var flags uint16
	if s.hasKeyIndex {
		flags |= sidecarFlagKeyIndex
		// New sidecars only carry complete key indexes; the distinct flag lets
		// readers distrust old sidecars that silently dropped overflowed keys. |
		// 新侧车只携带完整 Key 索引；独立标志让读取方不信任旧侧车中因溢出被
		// 静默丢弃的键。
		flags |= sidecarFlagKeyIndexComplete
	}
	if s.checkpoint {
		flags |= sidecarFlagCheckpoint
	}
	if dense {
		flags |= sidecarFlagDenseOffsets
	}
	if s.dataSynced {
		flags |= sidecarFlagDataSynced
	}
	binary.LittleEndian.PutUint16(buf[idxOffFlags:], flags)
	binary.LittleEndian.PutUint32(buf[idxOffHeaderSize:], sidecarHeaderSize)
	binary.LittleEndian.PutUint64(buf[idxOffSeq:], s.seq)
	binary.LittleEndian.PutUint64(buf[idxOffBaseLSN:], s.baseLSN)
	binary.LittleEndian.PutUint64(buf[idxOffLastLSN:], s.lastLSN)
	binary.LittleEndian.PutUint64(buf[idxOffRecordCount:], s.recordCount)
	binary.LittleEndian.PutUint64(buf[idxOffSegmentBytes:], s.segmentBytes)
	binary.LittleEndian.PutUint64(buf[idxOffMinTime:], uint64(s.minTime))
	binary.LittleEndian.PutUint64(buf[idxOffMaxTime:], uint64(s.maxTime))
	binary.LittleEndian.PutUint32(buf[idxOffSegmentCRC:], s.segmentCRC)
	binary.LittleEndian.PutUint32(buf[idxOffSparseCount:], uint32(sparseCount))
	binary.LittleEndian.PutUint64(buf[idxOffKeyCount:], uint64(keyCount))
	binary.LittleEndian.PutUint32(buf[idxOffDedupRefs:], s.dedupRefs)
	binary.LittleEndian.PutUint32(buf[idxOffCompressed:], s.compressed)
	copy(buf[idxOffWalID:], s.walID[:])
	binary.LittleEndian.PutUint64(buf[idxOffCommitSeq:], s.commitSeq)
	if dense {
		var count [8]byte
		binary.LittleEndian.PutUint64(count[:], uint64(len(s.offsets)))
		buf = append(buf, count[:]...)
		for _, off := range s.offsets {
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], off)
			buf = append(buf, b[:]...)
		}
	}
	for _, sp := range s.sparse {
		var entry [sidecarEntrySize]byte
		binary.LittleEndian.PutUint64(entry[0:], sp.lsn)
		binary.LittleEndian.PutUint64(entry[8:], uint64(sp.offset))
		binary.LittleEndian.PutUint64(entry[16:], uint64(sp.timestamp))
		buf = append(buf, entry[:]...)
	}
	for _, k := range s.keyOrder {
		lsns := s.keyIndex[k]
		var hdr [8]byte
		binary.LittleEndian.PutUint32(hdr[0:], uint32(len(k)))
		binary.LittleEndian.PutUint32(hdr[4:], uint32(len(lsns)))
		buf = append(buf, hdr[:]...)
		buf = append(buf, k...)
		for _, lsn := range lsns {
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], lsn)
			buf = append(buf, b[:]...)
		}
	}
	var crc [4]byte
	binary.LittleEndian.PutUint32(crc[:], checksum(buf))
	return append(buf, crc[:]...)
}

// decodeSidecar decodes and validates one .idx file. Section sizes are checked
// before any allocation or map construction. | decodeSidecar 解码并校验一个 .idx
// 文件；在任何分配或 map 构建之前校验各段长度。
func decodeSidecar(data []byte) (*sidecar, error) {
	if len(data) < int(sidecarHeaderSize)+sidecarTrailer {
		return nil, errs.Detail(ErrCorrupt, "sidecar is only %[1]d bytes | 侧车仅 %[1]d 字节", len(data))
	}
	if string(data[idxOffMagic:idxOffMagic+8]) != sidecarMagic {
		return nil, errs.Detail(ErrCorrupt, "bad sidecar magic | 侧车 magic 非法")
	}
	version := binary.LittleEndian.Uint16(data[idxOffVersion:])
	if (version != sidecarVersion && version != sidecarVersionV1) ||
		binary.LittleEndian.Uint32(data[idxOffHeaderSize:]) != sidecarHeaderSize {
		return nil, errs.Detail(ErrUnsupported, "unsupported sidecar version/layout | 不支持的侧车版本/布局")
	}
	flags := binary.LittleEndian.Uint16(data[idxOffFlags:])
	if flags&^sidecarKnownFlags != 0 {
		return nil, errs.Detail(ErrUnsupported, "unknown sidecar flags 0x%[1]04x | 未知侧车 flags 0x%[1]04x", flags)
	}
	if version == sidecarVersionV1 && flags&(sidecarFlagDenseOffsets|sidecarFlagDataSynced) != 0 {
		return nil, errs.Detail(ErrCorrupt, "v1 sidecar carries v2-only flags | v1 侧车携带仅 v2 支持的 flags")
	}
	if flags&sidecarFlagKeyIndexComplete != 0 && flags&sidecarFlagKeyIndex == 0 {
		return nil, errs.Detail(ErrCorrupt, "sidecar marks a complete key index without a key index | 侧车标记完整 Key 索引但未标记存在 Key 索引")
	}
	body := data[:len(data)-sidecarTrailer]
	if got, want := binary.LittleEndian.Uint32(data[len(data)-sidecarTrailer:]), checksum(body); got != want {
		return nil, errs.Detail(ErrCorrupt, "sidecar CRC mismatch | 侧车 CRC 不匹配")
	}
	s := &sidecar{
		seq:              binary.LittleEndian.Uint64(data[idxOffSeq:]),
		baseLSN:          binary.LittleEndian.Uint64(data[idxOffBaseLSN:]),
		lastLSN:          binary.LittleEndian.Uint64(data[idxOffLastLSN:]),
		recordCount:      binary.LittleEndian.Uint64(data[idxOffRecordCount:]),
		segmentBytes:     binary.LittleEndian.Uint64(data[idxOffSegmentBytes:]),
		minTime:          int64(binary.LittleEndian.Uint64(data[idxOffMinTime:])),
		maxTime:          int64(binary.LittleEndian.Uint64(data[idxOffMaxTime:])),
		segmentCRC:       binary.LittleEndian.Uint32(data[idxOffSegmentCRC:]),
		dedupRefs:        binary.LittleEndian.Uint32(data[idxOffDedupRefs:]),
		compressed:       binary.LittleEndian.Uint32(data[idxOffCompressed:]),
		commitSeq:        binary.LittleEndian.Uint64(data[idxOffCommitSeq:]),
		checkpoint:       flags&sidecarFlagCheckpoint != 0,
		hasKeyIndex:      flags&sidecarFlagKeyIndex != 0,
		keyIndexComplete: flags&sidecarFlagKeyIndexComplete != 0,
		dataSynced:       flags&sidecarFlagDataSynced != 0,
	}
	copy(s.walID[:], data[idxOffWalID:])
	if s.seq == 0 || s.baseLSN == 0 || s.segmentBytes < uint64(segmentHeaderSize) || s.walID == ([16]byte{}) {
		return nil, errs.Detail(ErrCorrupt, "sidecar has invalid seq/baseLSN/segmentBytes/walID | 侧车的 seq/baseLSN/segmentBytes/walID 非法")
	}
	if s.lastLSN < s.baseLSN-1 {
		return nil, errs.Detail(ErrCorrupt, "sidecar lastLSN %[1]d is below baseLSN-1 | 侧车 lastLSN %[1]d 小于 baseLSN-1", s.lastLSN)
	}
	sparseCount := int(binary.LittleEndian.Uint32(data[idxOffSparseCount:]))
	keyCount := binary.LittleEndian.Uint64(data[idxOffKeyCount:])
	off := int(sidecarHeaderSize)
	if flags&sidecarFlagDenseOffsets != 0 {
		if off+8 > len(body) {
			return nil, errs.Detail(ErrCorrupt, "truncated sidecar dense-offset header | 侧车稠密偏移头被截断")
		}
		denseCount := binary.LittleEndian.Uint64(body[off:])
		off += 8
		if denseCount != s.recordCount || denseCount > uint64(maxDenseRecords) ||
			denseCount > uint64((len(body)-off)/8) {
			return nil, errs.Detail(ErrCorrupt, "sidecar dense-offset count %[1]d is invalid | 侧车稠密偏移计数 %[1]d 非法", denseCount)
		}
		s.offsets = make([]uint64, denseCount)
		var prev uint64
		for i := range s.offsets {
			cur := binary.LittleEndian.Uint64(body[off:])
			off += 8
			if cur <= prev || cur < uint64(segmentHeaderSize) || cur >= s.segmentBytes {
				return nil, errs.Detail(ErrCorrupt, "sidecar dense offset %[1]d is invalid | 侧车稠密偏移 %[1]d 非法", cur)
			}
			prev = cur
			s.offsets[i] = cur
		}
	}
	if sparseCount < 0 || sparseCount > (len(body)-off)/sidecarEntrySize {
		return nil, errs.Detail(ErrCorrupt, "sidecar sparse count %[1]d exceeds the file | 侧车稀疏计数 %[1]d 超出文件范围", sparseCount)
	}
	if keyCount > uint64(len(body)-off)/8 {
		return nil, errs.Detail(ErrCorrupt, "sidecar key count %[1]d exceeds the file | 侧车 Key 计数 %[1]d 超出文件范围", keyCount)
	}
	if keyCount > s.recordCount && s.recordCount > 0 {
		return nil, errs.Detail(ErrCorrupt, "sidecar key count %[1]d exceeds record count %[2]d | 侧车 Key 计数 %[1]d 超过记录数 %[2]d",
			keyCount, s.recordCount)
	}
	s.sparse = make([]sparseEntry, 0, sparseCount)
	var prevOffset int64 = -1
	var prevLSN uint64
	for i := 0; i < sparseCount; i++ {
		p := body[off : off+sidecarEntrySize]
		off += sidecarEntrySize
		sp := sparseEntry{
			lsn:       binary.LittleEndian.Uint64(p[0:]),
			offset:    int64(binary.LittleEndian.Uint64(p[8:])),
			timestamp: int64(binary.LittleEndian.Uint64(p[16:])),
		}
		if sp.offset < int64(segmentHeaderSize) || sp.offset >= int64(s.segmentBytes) {
			return nil, errs.Detail(ErrCorrupt, "sparse offset %[1]d is outside the segment | 稀疏偏移 %[1]d 超出分段范围", sp.offset)
		}
		if sp.offset <= prevOffset || (i > 0 && sp.lsn <= prevLSN) {
			return nil, errs.Detail(ErrCorrupt, "sparse index is not strictly increasing | 稀疏索引未严格递增")
		}
		if len(s.sparse) == 0 && sp.lsn != s.baseLSN {
			return nil, errs.Detail(ErrCorrupt, "first sparse LSN %[1]d is not baseLSN %[2]d | 首个稀疏 LSN %[1]d 不是 baseLSN %[2]d", sp.lsn, s.baseLSN)
		}
		if sp.lsn < s.baseLSN || sp.lsn > s.lastLSN {
			return nil, errs.Detail(ErrCorrupt, "sparse LSN %[1]d is outside [baseLSN,lastLSN] | 稀疏 LSN %[1]d 超出 [baseLSN,lastLSN]", sp.lsn)
		}
		prevOffset, prevLSN = sp.offset, sp.lsn
		s.sparse = append(s.sparse, sp)
	}
	if s.hasKeyIndex {
		hint := keyCount
		if hint > maxSidecarKeyHint {
			hint = maxSidecarKeyHint
		}
		s.keyIndex = make(map[string][]uint64, int(hint))
		var prevKey string
		for i := uint64(0); i < keyCount; i++ {
			if off+8 > len(body) {
				return nil, errs.Detail(ErrCorrupt, "truncated sidecar key header | 侧车 Key 头被截断")
			}
			keyLen := int(binary.LittleEndian.Uint32(body[off:]))
			count := int(binary.LittleEndian.Uint32(body[off+4:]))
			off += 8
			if keyLen < 0 || count < 0 || keyLen > len(body)-off || count > (len(body)-off-keyLen)/8 {
				return nil, errs.Detail(ErrCorrupt, "sidecar key entry exceeds the file | 侧车 Key 条目超出文件范围")
			}
			key := string(body[off : off+keyLen])
			off += keyLen
			if i > 0 && key <= prevKey {
				return nil, errs.Detail(ErrCorrupt, "sidecar keys are not strictly sorted | 侧车 Key 未严格排序")
			}
			prevKey = key
			lsns := make([]uint64, count)
			var prev uint64
			for j := 0; j < count; j++ {
				lsn := binary.LittleEndian.Uint64(body[off:])
				off += 8
				if lsn < s.baseLSN || lsn > s.lastLSN || (j > 0 && lsn <= prev) {
					return nil, errs.Detail(ErrCorrupt, "sidecar key LSN is invalid | 侧车 Key LSN 非法")
				}
				prev = lsn
				lsns[j] = lsn
			}
			s.keyIndex[key] = lsns
			s.keyOrder = append(s.keyOrder, key)
		}
	}
	if off != len(body) {
		return nil, errs.Detail(ErrCorrupt, "sidecar has %[1]d trailing bytes | 侧车有 %[1]d 个多余字节", len(body)-off)
	}
	return s, nil
}

// loadSidecar reads and decodes one .idx file. | loadSidecar 读取并解码一个 .idx 文件。
func loadSidecar(path string) (*sidecar, error) {
	return loadSidecarCtx(context.Background(), path)
}

// loadSidecarCtx reads and decodes one .idx file, honoring ctx between chunks.
// | loadSidecarCtx 读取并解码一个 .idx 文件，并在分块之间响应 ctx。
func loadSidecarCtx(ctx context.Context, path string) (*sidecar, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxSidecarBytes {
		return nil, errs.Detail(ErrTooLarge, "sidecar %[1]s has %[2]d bytes | 侧车 %[1]s 有 %[2]d 字节", path, info.Size())
	}
	data := make([]byte, info.Size())
	const chunk = 1 << 20
	for off := 0; off < len(data); off += chunk {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		end := off + chunk
		if end > len(data) {
			end = len(data)
		}
		if err := readAtFull(f, data[off:end], int64(off)); err != nil {
			return nil, err
		}
	}
	return decodeSidecar(data)
}

// sortedKeys returns the key order used by encodeSidecar. | sortedKeys 返回 encodeSidecar 使用的键顺序。
func (s *sidecar) sortedKeys() []string {
	keys := make([]string, 0, len(s.keyIndex))
	for k := range s.keyIndex {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
