package wal

import (
	"context"
	"encoding/binary"
	"sort"

	"github.com/shibingli/ydx/errs"
)

// Sidecar (.idx) layout constants. | 侧车 (.idx) 布局常量。
const (
	sidecarMagic = "YDXIDX01"
	// sidecarFlagMAC appends a truncated HMAC-SHA256 tag after the CRC. It
	// authenticates the sparse/key index when the WAL uses metadata MACs, so a
	// CRC-valid but tampered sidecar cannot silently hide Query results. MAC
	// presence is a flag, not a separate version. | sidecarFlagMAC 在 CRC 后追加
	// 截断的 HMAC-SHA256 标签。WAL 启用元数据 MAC 时它认证稀疏/Key 索引，使 CRC
	// 有效但被篡改的侧车无法静默隐藏 Query 结果。MAC 存在与否由标志位表示，而不是
	// 独立版本号。
	sidecarFlagMAC    = uint16(1 << 5)
	sidecarHeaderSize = uint32(120)
	sidecarTrailer    = 4
	sidecarMACSize    = metadataMACSize
	sidecarEntrySize  = 24

	sidecarFlagKeyIndex         = uint16(1 << 0)
	sidecarFlagCheckpoint       = uint16(1 << 1)
	sidecarFlagKeyIndexComplete = uint16(1 << 2)
	// sidecarFlagDenseOffsets marks a sidecar that carries one offset per
	// user record, enabling exact positional key hits. |
	// sidecarFlagDenseOffsets 标记携带每条用户记录偏移的侧车，使 Key 命中可
	// 直接定位读取。
	sidecarFlagDenseOffsets = uint16(1 << 3)
	// sidecarFlagDataSynced proves the segment bytes were synchronized before the
	// sidecar was written. Sealed metadata without it is rescanned by NoSync
	// recovery instead of being trusted. | sidecarFlagDataSynced 证明侧车写入前
	// 分段字节已同步；缺少它的封段元数据在 NoSync 恢复时会被重新扫描而不是信任。
	sidecarFlagDataSynced = uint16(1 << 4)
	sidecarKnownFlags     = sidecarFlagKeyIndex | sidecarFlagCheckpoint |
		sidecarFlagKeyIndexComplete | sidecarFlagDenseOffsets | sidecarFlagDataSynced |
		sidecarFlagMAC | formatFlagUnified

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

// encodeSidecar encodes one unauthenticated .idx file. | encodeSidecar 编码一个未认证 .idx 文件。
func encodeSidecar(s *sidecar) []byte {
	return encodeSidecarVersion(s, false)
}

// encodeSidecarMAC encodes an authenticated .idx file. The tag covers the
// complete file including its CRC, so neither the sparse table nor the key
// index can be altered without the metadata key. | encodeSidecarMAC 编码已认证
// 已认证 .idx 文件。标签覆盖含 CRC 的完整文件，因此没有元数据密钥无法修改稀疏表或 Key
// 索引。
func encodeSidecarMAC(s *sidecar, mac *metadataMAC, activeKeyID uint32) ([]byte, error) {
	if mac == nil || !mac.enabled {
		return nil, errs.Detail(ErrAuth, "sidecar MAC requires a metadata key | 侧车 MAC 需要元数据密钥")
	}
	data := encodeSidecarVersion(s, true)
	tag, err := mac.sign(metadataMACDomainSidecar, data, activeKeyID)
	if err != nil {
		return nil, err
	}
	if len(tag) < sidecarMACSize {
		return nil, errs.Detail(ErrInvalidKey, "metadata MAC is enabled but no signing key is available | 元数据 MAC 已启用但没有可用签名密钥")
	}
	return append(data, tag[:sidecarMACSize]...), nil
}

// encodeSidecarVersion encodes one .idx file in the requested version. |
// encodeSidecarVersion 按指定版本编码一个 .idx 文件。
func encodeSidecarVersion(s *sidecar, withMAC bool) []byte {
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
	binary.LittleEndian.PutUint16(buf[idxOffVersion:], FormatVersion)
	flags := formatFlagUnified
	if withMAC {
		flags |= sidecarFlagMAC
	}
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
	return decodeSidecarWithMAC(data, nil)
}

// decodeSidecarWithMAC decodes one .idx file and verifies an authentication tag when the WAL
// uses metadata MACs. An authenticated sidecar without a key or with a bad tag fails closed;
// an unauthenticated sidecar is rejected when a key is configured, because a CRC-only
// index could otherwise hide records from Query. | decodeSidecarWithMAC 解码
// 一个 .idx 文件，并在 WAL 使用元数据 MAC 时校验认证标签。已认证侧车缺少密钥或标签
// 错误会失败关闭；配置密钥时拒绝未认证侧车，否则仅 CRC 的索引可能从 Query 中隐藏
// 记录。
func decodeSidecarWithMAC(data []byte, mac *metadataMAC) (*sidecar, error) {
	if len(data) < int(sidecarHeaderSize)+sidecarTrailer {
		return nil, errs.Detail(ErrCorrupt, "sidecar is only %[1]d bytes | 侧车仅 %[1]d 字节", len(data))
	}
	if string(data[idxOffMagic:idxOffMagic+8]) != sidecarMagic {
		return nil, errs.Detail(ErrCorrupt, "bad sidecar magic | 侧车 magic 非法")
	}
	version := binary.LittleEndian.Uint16(data[idxOffVersion:])
	flags := binary.LittleEndian.Uint16(data[idxOffFlags:])
	trailer := sidecarTrailer
	authenticated := flags&sidecarFlagMAC != 0
	if authenticated {
		trailer += sidecarMACSize
	}
	if len(data) < int(sidecarHeaderSize)+trailer {
		return nil, errs.Detail(ErrCorrupt, "sidecar is only %[1]d bytes | 侧车仅 %[1]d 字节", len(data))
	}
	// CRC before version interpretation so a torn version byte is a damaged
	// derived index, not a fatal forward-format error. | 先校验 CRC 再解释版本，使
	// 撕裂的版本字节成为损坏的派生索引，而不是致命的向前格式错误。
	body := data[:len(data)-trailer]
	if got, want := binary.LittleEndian.Uint32(data[len(data)-trailer:]), checksum(body); got != want {
		return nil, errs.Detail(ErrCorrupt, "sidecar CRC mismatch | 侧车 CRC 不匹配")
	}
	if err := checkFormatVersion(version, flags); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(data[idxOffHeaderSize:]) != sidecarHeaderSize {
		return nil, errs.Detail(ErrUnsupported, "unsupported sidecar layout | 不支持的侧车布局")
	}
	if flags&^sidecarKnownFlags != 0 {
		return nil, errs.Detail(ErrUnsupported, "unknown sidecar flags 0x%04x | 未知侧车 flags 0x%04x", flags, flags)
	}
	flags &^= formatFlagUnified
	if mac != nil && mac.enabled && !authenticated {
		return nil, errs.Detail(ErrAuth,
			"sidecar is not authenticated but the WAL uses metadata MACs | 侧车未认证但 WAL 使用元数据 MAC")
	}
	if authenticated {
		if mac == nil || !mac.enabled {
			return nil, errs.Detail(ErrAuth, "authenticated sidecar requires a metadata key | 已认证侧车需要元数据密钥")
		}
		tagStart := len(data) - sidecarMACSize
		if !mac.verify(metadataMACDomainSidecar, data[:tagStart], data[tagStart:]) {
			return nil, errs.Detail(ErrAuth, "sidecar authentication tag mismatch | 侧车认证标签不匹配")
		}
	}
	if flags&sidecarFlagKeyIndexComplete != 0 && flags&sidecarFlagKeyIndex == 0 {
		return nil, errs.Detail(ErrCorrupt, "sidecar marks a complete key index without a key index | 侧车标记完整 Key 索引但未标记存在 Key 索引")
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

// sidecarVersionAt reports the declared version of a sidecar file without
// decoding it and applies the unified version window. Open uses it to fail
// closed on a legacy or newer sidecar instead of rebuilding it with the current
// layout and silently dropping or misreading fields. | sidecarVersionAt 在不完整
// 解码的情况下报告侧车声明的版本并应用统一版本窗口。Open 用它拒绝历史或未来侧车，
// 而不是按当前布局重建并静默丢弃或误读字段。
func sidecarVersionAt(path string) (uint16, error) {
	f, err := openMetadataRead(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var hdr [12]byte
	if err := readFullAt(f, hdr[:], 0); err != nil {
		return 0, err
	}
	if string(hdr[:8]) != sidecarMagic {
		return 0, errs.Detail(ErrCorrupt, "bad sidecar magic | 侧车 magic 非法")
	}
	version := binary.LittleEndian.Uint16(hdr[8:])
	flags := binary.LittleEndian.Uint16(hdr[10:])
	versionErr := checkFormatVersion(version, flags)
	unknownFlags := flags&^sidecarKnownFlags != 0
	if versionErr == nil && !unknownFlags {
		return version, nil
	}
	// A version or flag set outside this build's window may be a torn byte. Only
	// a CRC-valid artifact is treated as a genuine future/legacy sidecar;
	// otherwise the caller sees a damaged derived index and rebuilds it. |
	// 版本或标志超出本构建窗口可能是撕裂字节。只有 CRC 有效的产物才视为真正的
	// 未来/历史侧车；否则调用方视为损坏的派生索引并重建。
	data, rerr := readFileLimited(path, maxSidecarBytes)
	if rerr != nil {
		return 0, rerr
	}
	trailer := sidecarTrailer
	if flags&sidecarFlagMAC != 0 {
		trailer += sidecarMACSize
	}
	if len(data) < int(sidecarHeaderSize)+trailer {
		return 0, errs.Detail(ErrCorrupt, "sidecar is only %[1]d bytes | 侧车仅 %[1]d 字节", len(data))
	}
	body := data[:len(data)-trailer]
	if binary.LittleEndian.Uint32(data[len(data)-trailer:]) != checksum(body) {
		return 0, errs.Detail(ErrCorrupt, "sidecar CRC mismatch | 侧车 CRC 不匹配")
	}
	if versionErr != nil {
		return version, versionErr
	}
	return version, errs.Detail(ErrUnsupported,
		"sidecar flags 0x%[1]04x are newer than this reader | 侧车 flags 0x%[1]04x 高于本读取方支持", flags)
}

// loadSidecar reads and decodes one .idx file. | loadSidecar 读取并解码一个 .idx 文件。
func loadSidecar(path string) (*sidecar, error) {
	return loadSidecarCtx(context.Background(), path)
}

// loadSidecarCtx reads and decodes one .idx file, honoring ctx between chunks.
// | loadSidecarCtx 读取并解码一个 .idx 文件，并在分块之间响应 ctx。
func loadSidecarCtx(ctx context.Context, path string) (*sidecar, error) {
	return loadSidecarCtxMAC(ctx, path, nil)
}

// loadSidecarCtxMAC reads and authenticates one .idx file when mac is enabled.
// | loadSidecarCtxMAC 在 mac 启用时读取并认证一个 .idx 文件。
func loadSidecarCtxMAC(ctx context.Context, path string, mac *metadataMAC) (*sidecar, error) {
	f, err := openMetadataRead(path)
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
	return decodeSidecarWithMAC(data, mac)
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
