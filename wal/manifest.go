package wal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/shibingli/ydx/errs"
)

// Manifest format constants. | MANIFEST 格式常量。
const (
	manifestMagic      = "YDXMAN01"
	manifestHeaderSize = uint32(120)
	manifestCRCOffset  = 116
	// maxManifestShardRecords bounds the write option and, independently of it,
	// the read limit. A directory written with a larger shard count must remain
	// readable after a deployment changes the option. | maxManifestShardRecords
	// 限制写入选项，并独立于该选项限制读取上限。写入时使用更大分片数的目录，在部署
	// 修改选项后必须仍可读取。
	maxManifestShardRecords = 32768
	// maxManifestReadBytes is an independent hard read cap. v0.3.16 allowed
	// WithManifestShardRecords above the new 32768 write limit and wrote larger
	// shards; those directories must remain readable. 64 MiB covers more than
	// 500k records while bounding a hostile metadata allocation. |
	// maxManifestReadBytes 是独立的读取硬上限。v0.3.16 允许
	// WithManifestShardRecords 超过新的 32768 写入上限并写出更大的分片；这些目录
	// 必须仍可读取。64 MiB 可覆盖 50 万条以上记录，同时限制恶意元数据分配。
	maxManifestReadBytes = int64(64 << 20)

	manifestKindSegment    = byte(1)
	manifestKindRetire     = byte(2)
	manifestKindCheckpoint = byte(3)
	manifestKindTruncate   = byte(4)
	manifestKindCreated    = byte(5)

	// manifestFlagDataSynced marks a sealed segment whose bytes were synced
	// before this record was written. Old readers ignore the unused flag byte;
	// NoSync recovery requires it before trusting a sealed summary. |
	// manifestFlagDataSynced 标记封段字节在写入本记录前已同步。旧读取方会忽略
	// 该未使用标志字节；NoSync 恢复只信任带此标志的封段摘要。
	manifestFlagDataSynced = byte(1 << 0)
	// manifestFlagMAC marks a v9 record covered by the shard's sibling .mac
	// file. A shard is authenticated only when every record carries it and the
	// .mac tags verify. | manifestFlagMAC 标记由分片旁挂 .mac 文件覆盖的 v9
	// 记录。只有每条记录都携带该位且 .mac 标签校验通过，分片才算已认证。
	manifestFlagMAC = byte(1 << 6)
	// manifestFlagUnified mirrors formatFlagUnified in the one-byte flags field.
	// | manifestFlagUnified 在单字节 flags 中对应 formatFlagUnified。
	manifestFlagUnified = byte(1 << 7)
)

// Authenticated MANIFEST layout. Each v9 shard NNNNNNNN.mf is covered by a
// sibling NNNNNNNN.mac file: a 24-byte header followed by one 24-byte truncated
// HMAC-SHA256 tag per record. The sidecar leaves the 120-byte record stride and
// every published field offset unchanged. Tags bind the shard index, record
// index, active key ID and record bytes, so a record cannot be reordered or
// moved to another shard undetected. |
// 已认证 MANIFEST 布局。每个 v9 分片 NNNNNNNN.mf 由旁挂的 NNNNNNNN.mac 覆盖：
// 24 字节头部，其后每条记录一个 24 字节截断 HMAC-SHA256 标签。旁挂文件保持
// 120 字节记录步长与全部已发布字段偏移不变。标签绑定分片索引、记录索引、活动
// 密钥 ID 与记录字节，因此记录重排或跨分片搬移都会被检测。
const (
	manifestMACMagic      = "YDXMFM01"
	manifestMACHeaderSize = 24
	manifestMACCRCOffset  = 20
	manifestMACSize       = metadataMACSize
	// manifestMACFlag is the header bit claiming a valid authentication tag
	// stream. | manifestMACFlag 是头部声明有效标签流的标志位。
	manifestMACFlag = uint16(1 << 0)
	// manifestMACDomain separates MANIFEST tags from every other metadata tag.
	// | manifestMACDomain 把 MANIFEST 标签与其它元数据标签域分离。
	manifestMACDomain = "ydx/wal/manifest/mac/v1"
	// manifestMACMinFormatVersion is the first container version where record
	// flag bit 6 and .mac sidecars exist. | manifestMACMinFormatVersion 是记录
	// 标志 bit 6 与 .mac 旁挂文件存在的最小容器版本。
	manifestMACMinFormatVersion uint16 = 9
	// maxManifestMACReadBytes caps a sidecar read at one tag per readable record.
	// | maxManifestMACReadBytes 按每条可读记录一个标签限制旁挂文件读取。
	maxManifestMACReadBytes = maxManifestReadBytes/int64(manifestHeaderSize)*int64(manifestMACSize) + int64(manifestMACHeaderSize)
)

// .mac header offsets. | .mac 头部偏移。
const (
	macOffMagic       = 0
	macOffVersion     = 8
	macOffFlags       = 10
	macOffShardIndex  = 12
	macOffActiveKeyID = 16
	macOffCRC         = 20

	// Test-visible aliases. | 测试可见别名。
	manifestMACOffFlags       = macOffFlags
	manifestMACOffShardIndex  = macOffShardIndex
	manifestMACOffActiveKeyID = macOffActiveKeyID
)

// manifestMACHeader is the fixed .mac header. | manifestMACHeader 是 .mac 固定头部。
type manifestMACHeader struct {
	version     uint16
	flags       uint16
	shardIndex  uint32
	activeKeyID uint32
}

// encodeManifestMACHeader fills one 24-byte sidecar header. |
// encodeManifestMACHeader 填充一个 24 字节旁挂头部。
func encodeManifestMACHeader(dst []byte, h manifestMACHeader) {
	for i := range dst[:manifestMACHeaderSize] {
		dst[i] = 0
	}
	copy(dst[macOffMagic:], manifestMACMagic)
	binary.LittleEndian.PutUint16(dst[macOffVersion:], FormatVersion)
	binary.LittleEndian.PutUint16(dst[macOffFlags:], h.flags|formatFlagUnified|manifestMACFlag)
	binary.LittleEndian.PutUint32(dst[macOffShardIndex:], h.shardIndex)
	binary.LittleEndian.PutUint32(dst[macOffActiveKeyID:], h.activeKeyID)
	binary.LittleEndian.PutUint32(dst[macOffCRC:], checksum(dst[:manifestMACCRCOffset]))
}

// decodeManifestMACHeader validates one sidecar header. A CRC-valid header with
// an unknown flag bit or a version outside the unified window is a newer
// writer's claim this build cannot honor. | decodeManifestMACHeader 校验一个旁挂
// 头部。CRC 有效但含未知标志位或版本在统一窗口之外的头部，属于本构建无法兑现的
// 更新写入方声明。
func decodeManifestMACHeader(p []byte) (manifestMACHeader, error) {
	if len(p) < manifestMACHeaderSize {
		return manifestMACHeader{}, errs.Detail(ErrAuth, "manifest .mac header has %[1]d bytes | MANIFEST .mac 头部仅 %[1]d 字节", len(p))
	}
	if string(p[macOffMagic:macOffMagic+8]) != manifestMACMagic {
		return manifestMACHeader{}, errs.Detail(ErrAuth, "bad manifest .mac magic | MANIFEST .mac magic 非法")
	}
	if got, want := binary.LittleEndian.Uint32(p[macOffCRC:]), checksum(p[:manifestMACCRCOffset]); got != want {
		return manifestMACHeader{}, errs.Detail(ErrAuth, "manifest .mac header CRC mismatch | MANIFEST .mac 头部 CRC 不匹配")
	}
	h := manifestMACHeader{
		version:     binary.LittleEndian.Uint16(p[macOffVersion:]),
		flags:       binary.LittleEndian.Uint16(p[macOffFlags:]),
		shardIndex:  binary.LittleEndian.Uint32(p[macOffShardIndex:]),
		activeKeyID: binary.LittleEndian.Uint32(p[macOffActiveKeyID:]),
	}
	if err := checkFormatVersion(h.version, h.flags); err != nil {
		return manifestMACHeader{}, err
	}
	if h.flags&manifestMACFlag == 0 {
		return manifestMACHeader{}, errs.Detail(ErrAuth, "manifest .mac header lacks the MAC flag | MANIFEST .mac 头部缺少 MAC 标志")
	}
	if h.flags&^(formatFlagUnified|manifestMACFlag) != 0 {
		return manifestMACHeader{}, errs.Detail(ErrUnsupported,
			"manifest .mac flags 0x%[1]04x are newer than this reader | MANIFEST .mac flags 0x%[1]04x 高于本读取方支持",
			h.flags)
	}
	return h, nil
}

// manifestMACData builds the domain-separated tag input in dst. Fixed-width
// fields keep a shard index from being reinterpreted as part of a record index.
// The caller provides the scratch buffer so verification allocates nothing per
// record. | manifestMACData 在 dst 中构建域分离的标签输入。定宽字段防止分片
// 索引被重新解释为记录索引的一部分。调用方提供暂存缓冲区，使逐记录校验零分配。
func manifestMACData(dst []byte, shardIndex uint32, recordIndex int, activeKeyID uint32, record []byte) []byte {
	dst = dst[:12+len(record)]
	binary.LittleEndian.PutUint32(dst[0:4], shardIndex)
	binary.LittleEndian.PutUint32(dst[4:8], uint32(recordIndex))
	binary.LittleEndian.PutUint32(dst[8:12], activeKeyID)
	copy(dst[12:], record)
	return dst
}

// manifestMACName returns %08d.mac. | manifestMACName 返回 %08d.mac。
func manifestMACName(index int) string { return fmt.Sprintf("%08d.mac", index) }

// parseManifestMACIndex parses an 8-digit .mac sidecar name without fmt. |
// parseManifestMACIndex 不经过 fmt 解析 8 位数字的 .mac 旁挂名。
func parseManifestMACIndex(name string) (int, bool) {
	if len(name) != 12 || name[8:] != ".mac" {
		return 0, false
	}
	idx := 0
	for i := 0; i < 8; i++ {
		c := name[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		idx = idx*10 + int(c-'0')
	}
	return idx, true
}

// Manifest record offsets. | MANIFEST 记录字段偏移。
const (
	mfOffMagic        = 0
	mfOffVersion      = 8
	mfOffKind         = 10
	mfOffFlags        = 11
	mfOffHeaderSize   = 12
	mfOffSeq          = 16
	mfOffBaseLSN      = 24
	mfOffLastLSN      = 32
	mfOffSegmentBytes = 40
	mfOffRecordCount  = 48
	mfOffMinTime      = 56
	mfOffMaxTime      = 64
	mfOffSegmentCRC   = 72
	mfOffIdxCRC       = 76
	mfOffWalID        = 80
	mfOffCreatedNano  = 96
	mfOffCommitSeq    = 104
	mfOffDataVersion  = 112
	mfOffReserved     = 114
	mfOffCRC          = 116
)

// manifestRecord is one 120-byte manifest entry. | manifestRecord 是一条 120 字节 MANIFEST 记录。
type manifestRecord struct {
	kind         byte
	flags        byte
	seq          uint64
	baseLSN      uint64
	lastLSN      uint64
	segmentBytes uint64
	recordCount  uint64
	minTime      int64
	maxTime      int64
	segmentCRC   uint32
	idxCRC       uint32
	walID        [16]byte
	createdNano  int64
	commitSeq    uint64
	// dataVersion is the backup data-semantics version, independent of the
	// container FormatVersion. Encode always writes BackupDataVersion; decode
	// returns the value found in the record and validates its window. |
	// dataVersion 是备份数据语义版本，独立于容器 FormatVersion。编码总是写
	// BackupDataVersion；解码返回记录中的值并校验窗口。
	dataVersion uint16
}

// encodeManifestRecord fills one 120-byte record. | encodeManifestRecord 填充一条 120 字节记录。
func encodeManifestRecord(dst []byte, r manifestRecord) {
	encodeManifestRecordFlags(dst, r, 0)
}

// encodeManifestRecordFlags fills one record with caller-selected flags. The
// unified marker is always added; extra carries the shard's MAC flag when the
// writer has a metadata key. | encodeManifestRecordFlags 用调用方选择的标志填充
// 一条记录。统一标记总会加上；写入方有元数据密钥时 extra 携带该分片的 MAC 标志。
func encodeManifestRecordFlags(dst []byte, r manifestRecord, extra byte) {
	for i := range dst[:manifestHeaderSize] {
		dst[i] = 0
	}
	copy(dst[mfOffMagic:], manifestMagic)
	binary.LittleEndian.PutUint16(dst[mfOffVersion:], FormatVersion)
	dst[mfOffKind] = r.kind
	dst[mfOffFlags] = r.flags | extra | manifestFlagUnified
	binary.LittleEndian.PutUint32(dst[mfOffHeaderSize:], manifestHeaderSize)
	binary.LittleEndian.PutUint64(dst[mfOffSeq:], r.seq)
	binary.LittleEndian.PutUint64(dst[mfOffBaseLSN:], r.baseLSN)
	binary.LittleEndian.PutUint64(dst[mfOffLastLSN:], r.lastLSN)
	binary.LittleEndian.PutUint64(dst[mfOffSegmentBytes:], r.segmentBytes)
	binary.LittleEndian.PutUint64(dst[mfOffRecordCount:], r.recordCount)
	binary.LittleEndian.PutUint64(dst[mfOffMinTime:], uint64(r.minTime))
	binary.LittleEndian.PutUint64(dst[mfOffMaxTime:], uint64(r.maxTime))
	binary.LittleEndian.PutUint32(dst[mfOffSegmentCRC:], r.segmentCRC)
	binary.LittleEndian.PutUint32(dst[mfOffIdxCRC:], r.idxCRC)
	copy(dst[mfOffWalID:], r.walID[:])
	binary.LittleEndian.PutUint64(dst[mfOffCreatedNano:], uint64(r.createdNano))
	binary.LittleEndian.PutUint64(dst[mfOffCommitSeq:], r.commitSeq)
	// Writers always emit the highest backup data version. | 写方总是写最高备份数据版本。
	binary.LittleEndian.PutUint16(dst[mfOffDataVersion:], BackupDataVersion)
	binary.LittleEndian.PutUint32(dst[mfOffCRC:], checksum(dst[:manifestCRCOffset]))
}

// decodeManifestRecord decodes and validates one record. | decodeManifestRecord 解码并校验一条记录。
func decodeManifestRecord(p []byte) (manifestRecord, error) {
	if len(p) < int(manifestHeaderSize) {
		return manifestRecord{}, errs.Detail(ErrCorrupt, "manifest record has %[1]d bytes | MANIFEST 记录仅 %[1]d 字节", len(p))
	}
	if string(p[mfOffMagic:mfOffMagic+8]) != manifestMagic {
		return manifestRecord{}, errs.Detail(ErrCorrupt, "bad manifest magic | MANIFEST magic 非法")
	}
	version := binary.LittleEndian.Uint16(p[mfOffVersion:])
	// CRC before version interpretation: a torn append can persist the magic and
	// a partial version while the CRC still describes the previous bytes. Only a
	// CRC-valid future record is ErrUnsupported; a torn future-looking version
	// byte is a corrupt tail that recovery may truncate. |
	// 先校验 CRC 再解释版本：撕裂追加可能持久化 magic 与部分版本，而 CRC 仍描述
	// 旧字节。只有 CRC 有效的未来记录才返回 ErrUnsupported；看似未来版本的撕裂字节
	// 属于可被恢复截断的损坏尾。
	if got, want := binary.LittleEndian.Uint32(p[mfOffCRC:]), checksum(p[:manifestCRCOffset]); got != want {
		return manifestRecord{}, errs.Detail(ErrCorrupt, "manifest record CRC mismatch | MANIFEST 记录 CRC 不匹配")
	}
	if err := checkFormatVersion(version, uint16(p[mfOffFlags]&manifestFlagUnified)<<8); err != nil {
		// Manifest flags are one byte; the unified marker is the high bit. |
		// MANIFEST flags 只有一个字节；统一标记是其最高位。
		return manifestRecord{}, err
	}
	if version < manifestMACMinFormatVersion && p[mfOffFlags]&manifestFlagMAC != 0 {
		// Record flag bit 6 was introduced together with the .mac sidecar in
		// v9; an older version claiming it is an inconsistent newer writer. |
		// 记录标志 bit 6 与 .mac 旁挂文件在 v9 一起引入；旧版本声称拥有该位属于
		// 自相矛盾的更新写入方。
		return manifestRecord{}, errs.Detail(ErrUnsupported,
			"manifest MAC flag appears in format version %[1]d before %[2]d | MANIFEST MAC 标志出现在早于 %[2]d 的格式版本 %[1]d",
			version, manifestMACMinFormatVersion)
	}
	if binary.LittleEndian.Uint32(p[mfOffHeaderSize:]) != manifestHeaderSize {
		return manifestRecord{}, errs.Detail(ErrCorrupt, "unsupported manifest layout | 不支持的 MANIFEST 布局")
	}
	dataVersion := binary.LittleEndian.Uint16(p[mfOffDataVersion:])
	if err := checkBackupDataVersion(dataVersion); err != nil {
		return manifestRecord{}, err
	}
	if binary.LittleEndian.Uint16(p[mfOffReserved:]) != 0 {
		// The remaining reserved bytes must stay zero; a nonzero value is a newer
		// field this build cannot interpret. | 其余保留字节必须为零；非零值是本构建
		// 无法解释的更新字段。
		return manifestRecord{}, errs.Detail(ErrUnsupported,
			"manifest reserved field 0x%[1]04x is newer than this reader | MANIFEST 保留字段 0x%[1]04x 高于本读取方支持",
			binary.LittleEndian.Uint16(p[mfOffReserved:]))
	}
	r := manifestRecord{
		kind:         p[mfOffKind],
		flags:        p[mfOffFlags] &^ manifestFlagUnified,
		seq:          binary.LittleEndian.Uint64(p[mfOffSeq:]),
		baseLSN:      binary.LittleEndian.Uint64(p[mfOffBaseLSN:]),
		lastLSN:      binary.LittleEndian.Uint64(p[mfOffLastLSN:]),
		segmentBytes: binary.LittleEndian.Uint64(p[mfOffSegmentBytes:]),
		recordCount:  binary.LittleEndian.Uint64(p[mfOffRecordCount:]),
		minTime:      int64(binary.LittleEndian.Uint64(p[mfOffMinTime:])),
		maxTime:      int64(binary.LittleEndian.Uint64(p[mfOffMaxTime:])),
		segmentCRC:   binary.LittleEndian.Uint32(p[mfOffSegmentCRC:]),
		idxCRC:       binary.LittleEndian.Uint32(p[mfOffIdxCRC:]),
		createdNano:  int64(binary.LittleEndian.Uint64(p[mfOffCreatedNano:])),
		commitSeq:    binary.LittleEndian.Uint64(p[mfOffCommitSeq:]),
		dataVersion:  dataVersion,
	}
	copy(r.walID[:], p[mfOffWalID:])
	if r.flags&^(manifestFlagDataSynced|manifestFlagMAC) != 0 {
		// r.flags excludes the unified marker because it is parsed from the same
		// byte; the marker is validated above. | r.flags 不含统一标记（它与 flags
		// 同字节，已在上方校验）。
		// DataSynced and MAC are the only defined flags. Unknown bits are a newer
		// writer's claims that this binary cannot honor; treat the directory as
		// unreadable rather than silently dropping them. | DataSynced 与 MAC 是仅有的
		// 已定义标志。未知位是更新写入方提出、本二进制无法兑现的声明；按不可读处理，
		// 而不是静默丢弃。
		return manifestRecord{}, errs.Detail(ErrUnsupported,
			"manifest flags 0x%[1]02x are newer than this reader | MANIFEST flags 0x%[1]02x 高于本读取方支持",
			r.flags)
	}
	switch r.kind {
	case manifestKindSegment, manifestKindRetire, manifestKindCheckpoint, manifestKindTruncate, manifestKindCreated:
	default:
		return manifestRecord{}, errs.Detail(ErrUnsupported, "unknown manifest kind %[1]d | 未知 MANIFEST 类型 %[1]d", r.kind)
	}
	if r.walID == ([16]byte{}) {
		return manifestRecord{}, errs.Detail(ErrCorrupt, "manifest walID is zero | MANIFEST walID 为零")
	}
	if r.kind != manifestKindTruncate && r.seq == 0 {
		return manifestRecord{}, errs.Detail(ErrCorrupt, "manifest segment record has seq 0 | MANIFEST 分段记录 seq 为 0")
	}
	if r.kind == manifestKindTruncate && r.baseLSN == 0 {
		return manifestRecord{}, errs.Detail(ErrCorrupt, "manifest truncate watermark has baseLSN 0 | MANIFEST 截断水位 baseLSN 为 0")
	}
	if r.kind != manifestKindTruncate && r.kind != manifestKindRetire &&
		(r.baseLSN == 0 || r.lastLSN < r.baseLSN-1) {
		return manifestRecord{}, errs.Detail(ErrCorrupt,
			"manifest record seq %d has invalid LSN range %d..%d | MANIFEST 记录 seq %d 的 LSN 区间 %d..%d 非法",
			r.seq, r.baseLSN, r.lastLSN, r.seq, r.baseLSN, r.lastLSN)
	}
	return r, nil
}

// manifestData is the in-memory segment directory built from the manifest. | manifestData
// 是从 MANIFEST 构建的内存段目录。
type manifestData struct {
	segments map[uint64]*segment
	retired  map[uint64]bool
	// retireFloor is the highest retired sequence. Retirement is prefix
	// monotonic (truncation/retention always removes the oldest segments), so
	// compaction may keep only this one kind=2 record and replay must treat
	// every sequence at or below it as retired. Without this floor, a compacted
	// shard would resurrect older segments whose files were already deleted. |
	// retireFloor 是最高退休序号。退休按前缀单调（截断/保留总是从最旧段开始），
	// 因此压缩可以只保留这一条 kind=2 记录，回放必须把所有小于等于它的序号都
	// 视为退休；否则压缩后的分片会让文件已删除的旧段复活。
	retireFloor   uint64
	maxSeq        uint64
	maxCreatedSeq uint64
	firstLSN      uint64
	commitSeq     uint64
	walID         [16]byte
	walIDSet      bool
	// dataVersion is the backup data-semantics version shared by every record.
	// | dataVersion 是所有记录共享的备份数据语义版本。
	dataVersion    uint16
	dataVersionSet bool
}

// retired reports whether seq was retired, including the compacted floor. |
// retired 返回 seq 是否已退休，包含压缩后的水位。
func (d *manifestData) retiredAt(seq uint64) bool {
	return seq <= d.retireFloor || d.retired[seq]
}

// retiredSet is the recovery view of retirement: an explicit set plus the
// prefix-monotonic floor. | retiredSet 是恢复侧的退休视图：显式集合加上
// 前缀单调水位。
type retiredSet struct {
	m     map[uint64]bool
	floor uint64
}

// newRetiredSet returns an empty retirement set. | newRetiredSet 返回空退休集合。
func newRetiredSet() *retiredSet {
	return &retiredSet{m: make(map[uint64]bool)}
}

// has reports whether seq is retired. | has 返回 seq 是否已退休。
func (r *retiredSet) has(seq uint64) bool {
	if r == nil {
		return false
	}
	return seq <= r.floor || r.m[seq]
}

// mark records one retired sequence, advancing the floor when possible. | mark
// 记录一个退休序号，并在可能时推进水位。
func (r *retiredSet) mark(seq uint64) {
	if r == nil {
		return
	}
	if r.m == nil {
		r.m = make(map[uint64]bool)
	}
	r.m[seq] = true
	if seq > r.floor {
		r.floor = seq
	}
}

// union merges another retirement set. | union 合并另一个退休集合。
func (r *retiredSet) union(other *retiredSet) {
	if r == nil || other == nil {
		return
	}
	if other.floor > r.floor {
		r.floor = other.floor
	}
	for seq := range other.m {
		r.mark(seq)
	}
}

// seqs returns explicit sequences at or above the floor, sorted ascending. |
// seqs 返回水位及以上的显式序号（升序）。
func (r *retiredSet) seqs() []uint64 {
	if r == nil {
		return nil
	}
	out := make([]uint64, 0, len(r.m))
	for seq := range r.m {
		if seq > r.floor {
			out = append(out, seq)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// newManifestData returns empty data. | newManifestData 返回空数据。
func newManifestData() manifestData {
	return manifestData{segments: make(map[uint64]*segment), retired: make(map[uint64]bool)}
}

// dataVersionOf returns the data-semantics version of this manifest view, or
// the current version when no record is present. | dataVersionOf 返回该 MANIFEST
// 视图的数据语义版本；没有任何记录时返回当前版本。
func (d *manifestData) dataVersionOf() uint16 {
	if d.dataVersionSet {
		return d.dataVersion
	}
	return BackupDataVersion
}

// apply merges one record into the in-memory directory. | apply 把一条记录合并进内存目录。
func (d *manifestData) apply(r manifestRecord, dir string) error {
	// In-memory writer records leave the field zero; encoding writes the current
	// version. Decoded records always carry a validated nonzero version. |
	// 内存中的写入记录该字段为零，编码时写入当前版本；解码记录总是带已校验的非零值。
	dataVersion := r.dataVersion
	if dataVersion == 0 {
		dataVersion = BackupDataVersion
	}
	if !d.dataVersionSet {
		d.dataVersion = dataVersion
		d.dataVersionSet = true
	} else if d.dataVersion != dataVersion {
		return errs.Detail(ErrCorrupt,
			"manifest data version changed from %[1]d to %[2]d | MANIFEST 数据版本从 %[1]d 变为 %[2]d",
			d.dataVersion, dataVersion)
	}
	if r.walID != ([16]byte{}) {
		if !d.walIDSet {
			d.walID = r.walID
			d.walIDSet = true
		} else if d.walID != r.walID {
			return errs.Detail(ErrCorrupt, "manifest walID changed | MANIFEST walID 改变")
		}
	}
	if r.seq > d.maxSeq {
		d.maxSeq = r.seq
	}
	switch r.kind {
	case manifestKindTruncate:
		if r.baseLSN > d.firstLSN {
			d.firstLSN = r.baseLSN
		}
		if r.commitSeq > d.commitSeq {
			d.commitSeq = r.commitSeq
		}
		return nil
	case manifestKindRetire:
		d.retired[r.seq] = true
		if r.seq > d.retireFloor {
			d.retireFloor = r.seq
		}
		return nil
	case manifestKindCreated:
		if r.seq > d.maxCreatedSeq {
			d.maxCreatedSeq = r.seq
		}
		if _, ok := d.segments[r.seq]; !ok {
			s := newSegmentSummary(r.seq, r.baseLSN, r.baseLSN-1, int64(segmentHeaderSize), r.walID, dir)
			s.createdNano = r.createdNano
			d.segments[r.seq] = s
		}
		return nil
	case manifestKindSegment, manifestKindCheckpoint:
		if r.seq > d.maxCreatedSeq {
			d.maxCreatedSeq = r.seq
		}
		s, ok := d.segments[r.seq]
		if !ok {
			s = newSegmentSummary(r.seq, r.baseLSN, r.baseLSN-1, int64(r.segmentBytes), r.walID, dir)
			d.segments[r.seq] = s
		}
		// A stale checkpoint must never regress a later full description. | 陈旧检查点不得回退更晚的完整描述。
		if r.segmentBytes < uint64(s.size) || r.lastLSN < s.lastLSN || r.commitSeq < s.commitSeq {
			return nil
		}
		s.metaMu.Lock()
		s.baseLSN = r.baseLSN
		s.lastLSN = r.lastLSN
		s.recordCount = r.recordCount
		s.size = int64(r.segmentBytes)
		s.minTime = r.minTime
		s.maxTime = r.maxTime
		s.crc = r.segmentCRC
		s.idxCRC = r.idxCRC
		s.commitSeq = r.commitSeq
		s.createdNano = r.createdNano
		s.syncedSeal = r.kind == manifestKindSegment && r.flags&manifestFlagDataSynced != 0
		s.prefixSynced = r.kind == manifestKindCheckpoint && r.flags&manifestFlagDataSynced != 0
		s.metaMu.Unlock()
		if r.kind == manifestKindSegment {
			s.setState(segmentSealed)
		}
		if r.commitSeq > d.commitSeq {
			d.commitSeq = r.commitSeq
		}
	}
	return nil
}

// manifestShardName returns %08d.mf. | manifestShardName 返回 %08d.mf。
func manifestShardName(index int) string { return fmt.Sprintf("%08d.mf", index) }

// parseManifestShardIndex parses an 8-digit .mf shard name without fmt. |
// parseManifestShardIndex 不经过 fmt 解析 8 位数字的 .mf 分片名。
func parseManifestShardIndex(name string) (int, bool) {
	if len(name) != 11 || name[8:] != ".mf" {
		return 0, false
	}
	idx := 0
	for i := 0; i < 8; i++ {
		c := name[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		idx = idx*10 + int(c-'0')
	}
	return idx, true
}

// manifestAuth carries the metadata MAC key material for one MANIFEST open.
// keyID returns the WAL's current active key ID once recovery has resolved it;
// during an Open-time migration it is still zero and keyIDHint supplies the key
// that signs the rewritten shards. | manifestAuth 携带一次 MANIFEST 打开的元数据
// MAC 密钥材料。keyID 在恢复解析后返回 WAL 当前活动密钥 ID；打开期迁移时它仍为
// 零，由 keyIDHint 提供重写分片的签名密钥。
type manifestAuth struct {
	mac       *metadataMAC
	keyID     func() uint32
	keyIDHint uint32
}

// manifest is the append-only sharded segment directory. | manifest 是只追加的分片段目录。
type manifest struct {
	// poisoned records an unrecoverable MANIFEST sync failure. Appends stop and
	// Close never compacts a poisoned manifest. | poisoned 记录不可恢复的
	// MANIFEST 同步失败；其后停止追加，Close 不再压缩。
	poisoned error

	file         *os.File
	dir          string
	total        []int
	data         manifestData
	shardRecords int
	compactRatio float64
	current      int
	offset       int64
	count        int

	summaryMu sync.RWMutex

	appendMu sync.Mutex
	fileMode os.FileMode

	// mac authenticates every shard and its .mac tags; nil or disabled means
	// this WAL writes CRC-only shards. keyID reads the live active key ID and
	// keyIDHint is the migration-time fallback. authenticated records whether
	// openManifest verified every record of every shard. |
	// mac 认证每个分片及其 .mac 标签；nil 或未启用表示本 WAL 写仅 CRC 分片。
	// keyID 读取实时活动密钥 ID，keyIDHint 是迁移期回退；authenticated 记录
	// openManifest 是否校验了每个分片的每条记录。
	mac           *metadataMAC
	keyID         func() uint32
	keyIDHint     uint32
	authenticated bool

	enabled bool
	// stale records whether any retire/checkpoint/truncate record exists, which
	// is what makes a Close-time compaction worth its I/O. | stale 表示是否存在
	// 退休/检查点/截断记录，即 Close 时压缩是否值得 I/O。
	stale bool
	// sawOldFormat and sawOldDataVersion record records written below the
	// current versions. A writable Open migrates the format version and refuses
	// to append until an unsupported data-semantics version is migrated. |
	// sawOldFormat 与 sawOldDataVersion 记录低于当前版本的记录。可写 Open 会迁移
	// 格式版本；不支持的数据语义版本在迁移前拒绝追加。
	sawOldFormat      bool
	sawOldDataVersion bool
}

// openManifest loads all shards. A missing or empty manifest is not an error;
// the caller falls back to a directory scan and may rebuild it. authenticated
// reports whether every record of every non-empty shard verified against its
// .mac sidecar under auth.mac. | openManifest 加载全部分片；MANIFEST 缺失或为空
// 不是错误，调用方回退目录扫描并可重建。authenticated 表示每个非空分片的每条
// 记录都在 auth.mac 下通过了 .mac 旁挂文件校验。
func openManifest(dir string, enabled bool, shardRecords int, ratio float64, fileMode os.FileMode, readOnly bool, auth manifestAuth) (*manifest, bool, bool, bool, error) {
	m := &manifest{
		dir:          filepath.Join(dir, manifestDirName),
		enabled:      enabled,
		shardRecords: shardRecords,
		compactRatio: ratio,
		fileMode:     fileMode,
		data:         newManifestData(),
		keyID:        auth.keyID,
		keyIDHint:    auth.keyIDHint,
	}
	if auth.mac != nil && auth.mac.enabled {
		m.mac = auth.mac
	}
	if !enabled {
		return m, false, false, false, nil
	}
	if _, err := os.Stat(filepath.Join(m.dir, manifestRebuild)); err == nil {
		return m, false, true, false, nil
	}
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return m, false, false, false, nil
		}
		return nil, false, false, false, errs.WrapDetail(err, ErrStorage, "read manifest directory | 读取 MANIFEST 目录失败")
	}
	var names []string
	maxIndex := -1
	for _, e := range entries {
		if e.IsDir() {
			if !readOnly && strings.HasPrefix(e.Name(), ".migrate-") {
				// A crashed migration leaves only its staging copy; the live
				// shards are authoritative until the switch. |
				// 崩溃的迁移只留下暂存副本；切换前存活分片始终权威。
				_ = os.RemoveAll(filepath.Join(m.dir, e.Name()))
			}
			continue
		}
		if isTempFileName(e.Name()) {
			// A leftover atomic-write temp file is never a live shard. Remove it
			// opportunistically; no other writer can be active under the directory
			// lock. | 原子写残留的临时文件不是存活 shard；目录锁保证没有其它写入者，
			// 可直接清理。
			if !readOnly {
				_ = os.Remove(filepath.Join(m.dir, e.Name()))
			}
			continue
		}
		idx, ok := parseManifestShardIndex(e.Name())
		if e.IsDir() || !ok {
			continue
		}
		names = append(names, e.Name())
		if idx > maxIndex {
			maxIndex = idx
		}
	}
	if len(names) == 0 {
		if !readOnly {
			// A .mac without its shard is a stale sidecar; remove it so a
			// later rebuild cannot inherit a mismatched tag stream. |
			// 没有对应分片的 .mac 属于陈旧旁挂文件；删除它，避免后续重建继承错配
			// 的标签流。
			for _, e := range entries {
				if _, ok := parseManifestMACIndex(e.Name()); ok {
					_ = os.Remove(filepath.Join(m.dir, e.Name()))
				}
			}
		}
		return m, false, false, false, nil
	}
	sort.Strings(names)
	// Shards are created contiguously from index 0 and only a full rewrite (which
	// is guarded by .rebuild) removes them. A missing index means the directory
	// is damaged; reading around it would silently drop records from that shard. |
	// shard 从 0 开始连续创建，只有受 .rebuild 保护的整体重写才会删除；缺失索引
	// 说明目录损坏，绕过它读取会静默丢失该分片的记录。
	for i, name := range names {
		idx, _ := parseManifestShardIndex(name)
		if idx != i {
			return m, true, true, false, nil
		}
	}
	corrupt := false
	validRecords := 0
	authenticated := m.mac != nil
	validEnds := make([]int64, 0, len(names))
	shardBytes := make([]int64, 0, len(names))
	for _, name := range names {
		index, _ := parseManifestShardIndex(name)
		path := filepath.Join(m.dir, name)
		data, err := readFileLimited(path, m.shardLimit())
		if err != nil {
			return nil, false, false, false, errs.WrapDetail(err, ErrStorage, "read %s | 读取 %s 失败", path, path)
		}
		shardBytes = append(shardBytes, int64(len(data)))
		var (
			macRaw       []byte
			macHeader    manifestMACHeader
			macHeaderErr error
			macPresent   bool
			macTagCount  int
		)
		if m.mac != nil {
			macPath := filepath.Join(m.dir, manifestMACName(index))
			macRaw, err = readFileLimited(macPath, maxManifestMACReadBytes)
			switch {
			case err == nil:
				macPresent = true
				if len(macRaw) < manifestMACHeaderSize || (len(macRaw)-manifestMACHeaderSize)%manifestMACSize != 0 {
					macHeaderErr = errs.Detail(ErrAuth,
						"manifest .mac %[1]d has invalid length %[2]d | MANIFEST .mac %[1]d 长度 %[2]d 非法",
						index, len(macRaw))
					break
				}
				macHeader, macHeaderErr = decodeManifestMACHeader(macRaw[:manifestMACHeaderSize])
				if macHeaderErr == nil && macHeader.shardIndex != uint32(index) {
					macHeaderErr = errs.Detail(ErrAuth,
						"manifest .mac %[1]d claims shard %[2]d | MANIFEST .mac %[1]d 声称分片 %[2]d",
						index, macHeader.shardIndex)
				}
				macTagCount = (len(macRaw) - manifestMACHeaderSize) / manifestMACSize
				if macHeaderErr == nil && m.keyIDHint == 0 && macHeader.activeKeyID != 0 {
					// A signed header is the only key identity available when META
					// is gone; carry it into the rewrite so a derived key can sign. |
					// META 丢失时已签头部是唯一可用的密钥身份；带入重写，使派生密钥
					// 可以签名。
					m.keyIDHint = macHeader.activeKeyID
				}
			case os.IsNotExist(err):
				// A missing sidecar makes the manifest unauthenticated, never
				// corrupt: the directory scan remains authoritative. |
				// 缺少旁挂文件只让 MANIFEST 未认证，绝不视为损坏：目录扫描仍然权威。
			default:
				return nil, false, false, false, errs.WrapDetail(err, ErrStorage, "read %s | 读取 %s 失败", macPath, macPath)
			}
		}
		validInShard := 0
		flaggedInShard := 0
		var macInput [12 + int(manifestHeaderSize)]byte
		off := 0
		for ; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			rec := data[off : off+int(manifestHeaderSize)]
			r, err := decodeManifestRecord(rec)
			if err != nil {
				if errors.Is(err, ErrUnsupported) {
					// Never truncate records written by a newer binary: that would
					// destroy forward-compatible evidence. | 绝不截断更新版本写入的
					// 记录：那会破坏向前兼容的证据。
					return nil, false, false, false, err
				}
				// A valid record after the invalid one means middle corruption; a
				// pure tail is an append that was never confirmed. | 无效记录之后仍有
				// 有效记录说明中间损坏；单纯的尾部是未确认的追加。
				if hasValidManifestAfter(data, off+int(manifestHeaderSize)) {
					corrupt = true
				}
				break
			}
			if r.flags&manifestFlagMAC != 0 {
				flaggedInShard++
				if m.mac != nil && macPresent && macHeaderErr == nil && validInShard < macTagCount {
					tagOff := manifestMACHeaderSize + validInShard*manifestMACSize
					input := manifestMACData(macInput[:], uint32(index), validInShard, macHeader.activeKeyID, rec)
					if !m.mac.verify(manifestMACDomain, input, macRaw[tagOff:tagOff+manifestMACSize]) {
						return nil, false, false, false, errs.Detail(ErrAuth,
							"manifest shard %[1]d record %[2]d failed MAC verification | MANIFEST 分片 %[1]d 记录 %[2]d MAC 校验失败",
							index, validInShard)
					}
				}
			}
			if v := binary.LittleEndian.Uint16(data[off+8:]); v < FormatVersion {
				m.sawOldFormat = true
			}
			if r.dataVersion < BackupDataVersion {
				m.sawOldDataVersion = true
			}
			if err := m.data.apply(r, dir); err != nil {
				return nil, false, false, false, err
			}
			if r.kind == manifestKindRetire || r.kind == manifestKindCheckpoint || r.kind == manifestKindTruncate {
				m.stale = true
			}
			validInShard++
			validRecords++
		}
		if m.mac != nil && validInShard > 0 {
			switch {
			case flaggedInShard == 0 || flaggedInShard != validInShard:
				// Old or mixed shards are not authenticated; a writable open
				// rewrites them with MAC flags and fresh tags. |
				// 旧分片或混合分片未认证；可写打开会把它们重写为 MAC 标志与新标签。
				authenticated = false
			case !macPresent:
				authenticated = false
			case macHeaderErr != nil:
				return nil, false, false, false, macHeaderErr
			case macTagCount < validInShard:
				// A shorter tag stream is the crash window between the shard
				// fsync and the .mac fsync. The verified prefix is still
				// trustworthy evidence that this shard is not fully authenticated;
				// fall back to the directory scan instead of failing Open, and a
				// writable open regenerates the tags. Extra tags are a mismatch and
				// stay fatal. | 较短的标签流是分片 fsync 与 .mac fsync 之间的崩溃
				// 窗口。已校验前缀仍证明该分片未完全认证；回退目录扫描而不是让 Open
				// 失败，可写打开会重新生成标签。多余标签属于不一致，仍然致命。
				authenticated = false
			case macTagCount > validInShard:
				return nil, false, false, false, errs.Detail(ErrAuth,
					"manifest .mac %[1]d has %[2]d tags for %[3]d records | MANIFEST .mac %[1]d 有 %[2]d 个标签但记录数为 %[3]d",
					index, macTagCount, validInShard)
			}
		}
		m.total = append(m.total, validInShard)
		validEnds = append(validEnds, int64(off))
		if corrupt {
			break
		}
	}
	// A manifest directory with shards but no CRC-valid record is damaged, not
	// an empty manifest. Treating it as empty would silently discard the
	// directory's high-water evidence. | 有分片但没有任何 CRC 有效记录的
	// MANIFEST 属于损坏而非空 MANIFEST；把它当空会静默丢失高水位证据。
	if !corrupt && validRecords == 0 {
		corrupt = true
	}
	if corrupt {
		return m, true, true, false, nil
	}
	if !readOnly {
		// Discard an unconfirmed tail so a later append cannot place valid
		// records after an invalid one (which would look like middle
		// corruption). | 丢弃未确认尾部，避免后续追加把有效记录写在无效记录
		// 之后（否则会被判为中间损坏）。
		for i, end := range validEnds {
			if end >= shardBytes[i] {
				continue
			}
			path := filepath.Join(m.dir, names[i])
			f, err := os.OpenFile(path, os.O_RDWR, fileMode)
			if err != nil {
				return nil, false, false, false, errs.WrapDetail(err, ErrStorage, "open manifest shard for truncate | 打开待截断 MANIFEST 分片失败")
			}
			if err := f.Truncate(end); err != nil {
				_ = f.Close()
				return nil, false, false, false, wrapStorage("truncate manifest shard", err)
			}
			if err := f.Sync(); err != nil {
				_ = f.Close()
				return nil, false, false, false, wrapStorage("sync truncated manifest shard", err)
			}
			if err := f.Close(); err != nil {
				return nil, false, false, false, wrapStorage("close truncated manifest shard", err)
			}
		}
	}
	if m.mac == nil {
		authenticated = false
	}
	if m.sawOldDataVersion {
		if readOnly {
			// Read-only opens may inspect old semantics without converting. |
			// 只读打开可在不转换的情况下查看旧语义。
			m.sawOldFormat = true
		} else {
			converted, err := convertManifestDataVersion(m.data, m.data.dataVersion)
			if err != nil {
				return nil, false, false, false, err
			}
			m.data = converted
			// Force the rewrite even when only the data version was old. |
			// 即使只有数据版本旧，也强制重写。
			m.sawOldFormat = true
		}
	}
	if !readOnly && m.sawOldFormat {
		// Rewrite every shard at the current container version, then re-read and
		// compare a canonical digest before the directory is served. |
		// 以当前容器版本重写全部分片，随后重新读取并比对规范摘要，才对外服务。
		want, err := digestManifestData(m.data)
		if err != nil {
			return nil, false, false, false, err
		}
		// Stage a copy of the old shards so a failed rewrite or digest mismatch
		// restores the original bytes instead of leaving a half-migrated
		// manifest. | 暂存旧分片副本，使重写失败或摘要不一致时恢复原始字节，而不是
		// 留下半迁移的 MANIFEST。
		staged, err := m.stageShards()
		if err != nil {
			return nil, false, false, false, err
		}
		if err := m.rewrite(m.data); err != nil {
			if rerr := m.restoreShards(staged); rerr != nil {
				return nil, false, false, false, errs.WrapDetail(rerr, ErrCorrupt, "restore MANIFEST after failed migration | 迁移失败后恢复 MANIFEST 失败")
			}
			return nil, false, false, false, err
		}
		got, err := readManifestDigest(m.dir, fileMode)
		if err != nil || got != want {
			if rerr := m.restoreShards(staged); rerr != nil {
				return nil, false, false, false, errs.WrapDetail(rerr, ErrCorrupt, "restore MANIFEST after digest mismatch | 摘要不一致后恢复 MANIFEST 失败")
			}
			if err != nil {
				return nil, false, false, false, err
			}
			return nil, false, false, false, errs.Detail(ErrCorrupt,
				"MANIFEST migration digest mismatch | MANIFEST 迁移摘要不一致")
		}
		if m.mac != nil {
			// A migrated shard is only served after its tags verify. |
			// 迁移后的分片只有在标签校验通过后才对外服务。
			if err := verifyManifestMACDir(m.dir, m.mac); err != nil {
				if rerr := m.restoreShards(staged); rerr != nil {
					return nil, false, false, false, errs.WrapDetail(rerr, ErrCorrupt, "restore MANIFEST after MAC verification failure | MAC 校验失败后恢复 MANIFEST 失败")
				}
				return nil, false, false, false, err
			}
			authenticated = true
		} else {
			authenticated = false
		}
		_ = os.RemoveAll(staged)
		m.authenticated = authenticated
		return m, true, false, authenticated, nil
	}
	m.authenticated = authenticated
	m.current = maxIndex
	return m, true, false, authenticated, nil
}

// macEnabled reports whether this manifest writes authenticated shards. |
// macEnabled 报告本 MANIFEST 是否写已认证分片。
func (m *manifest) macEnabled() bool {
	return m.mac != nil && m.mac.enabled
}

// signingKeyID returns the key ID used for new .mac tags. The live WAL active
// key wins once recovery has resolved it; migration uses the hint recorded from
// META or an existing signed header. | signingKeyID 返回新 .mac 标签使用的密钥
// ID。恢复解析后以 WAL 实时活动密钥为准；迁移使用 META 或既有已签头部记录的提示。
func (m *manifest) signingKeyID() uint32 {
	if m.keyID != nil {
		if id := m.keyID(); id != 0 {
			return id
		}
	}
	return m.keyIDHint
}

// buildMACFile builds one complete .mac sidecar for records (a whole shard of
// exact 120-byte records). | buildMACFile 为 records（完整的 120 字节记录分片）
// 构建一个完整的 .mac 旁挂文件。
func (m *manifest) buildMACFile(index int, records []byte, keyID uint32) ([]byte, error) {
	count := len(records) / int(manifestHeaderSize)
	out := make([]byte, manifestMACHeaderSize, manifestMACHeaderSize+count*manifestMACSize)
	encodeManifestMACHeader(out, manifestMACHeader{version: FormatVersion, shardIndex: uint32(index), activeKeyID: keyID})
	var macInput [12 + int(manifestHeaderSize)]byte
	for i := 0; i < count; i++ {
		rec := records[i*int(manifestHeaderSize) : (i+1)*int(manifestHeaderSize)]
		tag, err := m.mac.sign(manifestMACDomain, manifestMACData(macInput[:], uint32(index), i, keyID, rec), keyID)
		if err != nil {
			return nil, err
		}
		if len(tag) < manifestMACSize {
			return nil, errs.Detail(ErrInvalidKey, "metadata MAC produced %[1]d bytes | 元数据 MAC 仅产生 %[1]d 字节", len(tag))
		}
		out = append(out, tag[:manifestMACSize]...)
	}
	return out, nil
}

// appendMACTagsLocked appends tags for records that were just written at
// firstIndex in shard index. A missing, stale or key-retired sidecar is rebuilt
// from the shard bytes so the writable path always leaves a consistent pair. |
// appendMACTagsLocked 为刚写入分片 index 中 firstIndex 起的记录追加标签。缺失、
// 陈旧或密钥已退役的旁挂文件会从分片字节重建，使可写路径始终留下一致的一对文件。
func (m *manifest) appendMACTagsLocked(index, firstIndex int, records []byte) error {
	path := filepath.Join(m.dir, manifestMACName(index))
	keyID := m.signingKeyID()
	// Do not create an empty sidecar here: a crash before its first tag would
	// leave a present-but-unauthenticated file. A missing sidecar is instead
	// rebuilt atomically from the already-synced shard bytes. |
	// 这里不创建空旁挂文件：若在写入首个标签前崩溃，会留下存在但无法认证的文件。
	// 缺失的旁挂文件改为从已同步的分片字节原子重建。
	f, err := os.OpenFile(path, os.O_RDWR, m.fileMode)
	if err != nil {
		if !os.IsNotExist(err) {
			return wrapStorage("open manifest .mac", err)
		}
		return m.rebuildMACLocked(index, keyID)
	}
	closeWithErr := func(err error) error {
		_ = f.Close()
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return closeWithErr(wrapStorage("stat manifest .mac", err))
	}
	size := info.Size()
	rebuild := size < manifestMACHeaderSize || (size-manifestMACHeaderSize)%manifestMACSize != 0
	var hdr manifestMACHeader
	if !rebuild {
		var raw [manifestMACHeaderSize]byte
		if err := readFullAt(f, raw[:], 0); err != nil {
			return closeWithErr(wrapStorage("read manifest .mac header", err))
		}
		hdr, err = decodeManifestMACHeader(raw[:])
		if err != nil || hdr.shardIndex != uint32(index) {
			rebuild = true
		} else if tagCount := int((size - manifestMACHeaderSize) / manifestMACSize); tagCount != firstIndex {
			rebuild = true
		} else if keyID != 0 && hdr.activeKeyID != keyID {
			// The active key rotated. Rebuild the sidecar under the new identity
			// so retiring the old key does not make this shard unverifiable. |
			// 活动密钥已轮换。以新身份重建旁挂文件，使退役旧密钥后该分片仍可校验。
			rebuild = true
		}
	}
	if !rebuild {
		// Tags bind the header's key ID. With an explicit key the active ID may
		// legitimately be zero; continue under the header's identity then. |
		// 标签绑定头部密钥 ID。显式密钥下活动 ID 可以合法为零；此时沿用头部身份。
		buf := make([]byte, 0, (len(records)/int(manifestHeaderSize))*manifestMACSize)
		var macInput [12 + int(manifestHeaderSize)]byte
		for i := 0; i < len(records)/int(manifestHeaderSize); i++ {
			rec := records[i*int(manifestHeaderSize) : (i+1)*int(manifestHeaderSize)]
			tag, terr := m.mac.sign(manifestMACDomain, manifestMACData(macInput[:], uint32(index), firstIndex+i, hdr.activeKeyID, rec), hdr.activeKeyID)
			if terr != nil {
				rebuild = true
				break
			}
			buf = append(buf, tag[:manifestMACSize]...)
		}
		if !rebuild {
			if err := writeFullAt(f, buf, size); err != nil {
				return closeWithErr(wrapStorage("append manifest .mac tags", err))
			}
			if err := f.Sync(); err != nil {
				return closeWithErr(wrapStorage("sync manifest .mac tags", err))
			}
			return f.Close()
		}
	}
	if err := f.Close(); err != nil {
		return wrapStorage("close manifest .mac", err)
	}
	return m.rebuildMACLocked(index, keyID)
}

// rebuildMACLocked atomically replaces one .mac sidecar from the complete shard
// bytes. | rebuildMACLocked 从完整分片字节原子替换一个 .mac 旁挂文件。
func (m *manifest) rebuildMACLocked(index int, keyID uint32) error {
	shard, err := readFileLimited(filepath.Join(m.dir, manifestShardName(index)), m.shardLimit())
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "read manifest shard for .mac rebuild | 读取分片以重建 .mac 失败")
	}
	data, err := m.buildMACFile(index, shard, keyID)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(m.dir, manifestMACName(index)), data, m.fileMode)
}

// resignMAC rewrites every authenticated shard's .mac sidecar under keyID.
// SetActiveKey calls it so retiring the previous metadata key cannot make a
// manifest unreadable. Shards without MAC-flagged records are left untouched. |
// resignMAC 用 keyID 重写每个已认证分片的 .mac 旁挂文件。SetActiveKey 调用它，
// 使退役旧元数据密钥后 MANIFEST 仍可读。没有 MAC 标志记录的分片保持不变。
func (m *manifest) resignMAC(mac *metadataMAC, keyID uint32) error {
	if m == nil || !m.enabled || mac == nil || !mac.enabled {
		return nil
	}
	m.appendMu.Lock()
	defer m.appendMu.Unlock()
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return errs.WrapDetail(err, ErrStorage, "read manifest directory | 读取 MANIFEST 目录失败")
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		index, ok := parseManifestShardIndex(e.Name())
		if !ok {
			continue
		}
		raw, err := readFileLimited(filepath.Join(m.dir, e.Name()), maxManifestReadBytes)
		if err != nil {
			return errs.WrapDetail(err, ErrStorage, "read %s | 读取 %s 失败", e.Name(), e.Name())
		}
		flagged := false
		for off := 0; off+int(manifestHeaderSize) <= len(raw); off += int(manifestHeaderSize) {
			if raw[off+mfOffFlags]&manifestFlagMAC != 0 {
				flagged = true
				break
			}
		}
		if !flagged {
			continue
		}
		data, err := m.buildMACFile(index, raw, keyID)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(filepath.Join(m.dir, manifestMACName(index)), data, m.fileMode); err != nil {
			return errs.WrapDetail(err, ErrStorage, "rewrite manifest .mac %d | 重写 MANIFEST .mac %d 失败", index, index)
		}
	}
	return syncDir(m.dir)
}

// verifyManifestMACDir re-reads every shard and its .mac sidecar after a
// migration and proves the tag stream covers every record. |
// verifyManifestMACDir 在迁移后重读每个分片及其 .mac 旁挂文件，并证明标签流覆盖
// 每条记录。
func verifyManifestMACDir(dir string, mac *metadataMAC) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "read manifest directory | 读取 MANIFEST 目录失败")
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseManifestShardIndex(e.Name()); ok {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		index, _ := parseManifestShardIndex(name)
		raw, err := readFileLimited(filepath.Join(dir, name), maxManifestReadBytes)
		if err != nil {
			return errs.WrapDetail(err, ErrStorage, "read %s | 读取 %s 失败", name, name)
		}
		if len(raw)%int(manifestHeaderSize) != 0 {
			return errs.Detail(ErrCorrupt, "manifest shard %[1]s is truncated | MANIFEST 分片 %[1]s 被截断", name)
		}
		macRaw, err := readFileLimited(filepath.Join(dir, manifestMACName(index)), maxManifestMACReadBytes)
		if err != nil {
			return errs.WrapDetail(err, ErrStorage, "read manifest .mac %d | 读取 MANIFEST .mac %d 失败", index, index)
		}
		if err := verifyManifestShardMAC(mac, index, raw, macRaw); err != nil {
			return err
		}
	}
	return nil
}

// verifyManifestShardMAC verifies one shard's sidecar against raw shard bytes. |
// verifyManifestShardMAC 用原始分片字节校验一个分片的旁挂文件。
func verifyManifestShardMAC(mac *metadataMAC, index int, raw, macRaw []byte) error {
	if len(macRaw) < manifestMACHeaderSize || (len(macRaw)-manifestMACHeaderSize)%manifestMACSize != 0 {
		return errs.Detail(ErrAuth, "manifest .mac %[1]d has invalid length %[2]d | MANIFEST .mac %[1]d 长度 %[2]d 非法",
			index, len(macRaw))
	}
	h, err := decodeManifestMACHeader(macRaw[:manifestMACHeaderSize])
	if err != nil {
		return err
	}
	if h.shardIndex != uint32(index) {
		return errs.Detail(ErrAuth, "manifest .mac %[1]d claims shard %[2]d | MANIFEST .mac %[1]d 声称分片 %[2]d",
			index, h.shardIndex)
	}
	records := len(raw) / int(manifestHeaderSize)
	tags := (len(macRaw) - manifestMACHeaderSize) / manifestMACSize
	if tags != records {
		return errs.Detail(ErrAuth, "manifest .mac %[1]d has %[2]d tags for %[3]d records | MANIFEST .mac %[1]d 有 %[2]d 个标签但记录数为 %[3]d",
			index, tags, records)
	}
	var macInput [12 + int(manifestHeaderSize)]byte
	for i := 0; i < records; i++ {
		rec := raw[i*int(manifestHeaderSize) : (i+1)*int(manifestHeaderSize)]
		if rec[mfOffFlags]&manifestFlagMAC == 0 {
			return errs.Detail(ErrAuth, "manifest shard %[1]d record %[2]d lacks the MAC flag | MANIFEST 分片 %[1]d 记录 %[2]d 缺少 MAC 标志", index, i)
		}
		tagOff := manifestMACHeaderSize + i*manifestMACSize
		input := manifestMACData(macInput[:], uint32(index), i, h.activeKeyID, rec)
		if !mac.verify(manifestMACDomain, input, macRaw[tagOff:tagOff+manifestMACSize]) {
			return errs.Detail(ErrAuth, "manifest shard %[1]d record %[2]d failed MAC verification | MANIFEST 分片 %[1]d 记录 %[2]d MAC 校验失败", index, i)
		}
	}
	return nil
}

// stageShards copies every live shard into a temporary directory under the
// manifest root. The directory name is not a shard, so readers ignore it. |
// stageShards 把每个存活分片复制到 MANIFEST 根下的临时目录；目录名不是分片，
// 读取方会忽略它。
func (m *manifest) stageShards() (string, error) {
	dir, err := os.MkdirTemp(m.dir, ".migrate-")
	if err != nil {
		return "", errs.WrapDetail(err, ErrStorage, "create migration staging directory | 创建迁移暂存目录失败")
	}
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", errs.WrapDetail(err, ErrStorage, "read manifest directory | 读取 MANIFEST 目录失败")
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		_, shard := parseManifestShardIndex(e.Name())
		_, sidecar := parseManifestMACIndex(e.Name())
		if !shard && !sidecar {
			continue
		}
		if err := copyFile(filepath.Join(m.dir, e.Name()), filepath.Join(dir, e.Name())); err != nil {
			_ = os.RemoveAll(dir)
			return "", err
		}
	}
	if err := syncDir(dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// restoreShards replaces the live shards with the staged copy. |
// restoreShards 用暂存副本替换存活分片。
func (m *manifest) restoreShards(staged string) error {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "read manifest directory | 读取 MANIFEST 目录失败")
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		_, shard := parseManifestShardIndex(e.Name())
		_, sidecar := parseManifestMACIndex(e.Name())
		if shard || sidecar {
			if err := os.Remove(filepath.Join(m.dir, e.Name())); err != nil && !os.IsNotExist(err) {
				return errs.Wrap(err, ErrStorage)
			}
		}
	}
	restored, err := os.ReadDir(staged)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "read staged shards | 读取暂存分片失败")
	}
	for _, e := range restored {
		if e.IsDir() {
			continue
		}
		_, shard := parseManifestShardIndex(e.Name())
		_, sidecar := parseManifestMACIndex(e.Name())
		if !shard && !sidecar {
			continue
		}
		if err := copyFile(filepath.Join(staged, e.Name()), filepath.Join(m.dir, e.Name())); err != nil {
			return err
		}
	}
	_ = os.Remove(filepath.Join(m.dir, manifestRebuild))
	if err := syncDir(m.dir); err != nil {
		return err
	}
	return os.RemoveAll(staged)
}

// copyFile copies one small metadata file and synchronizes it. |
// copyFile 复制一个小型元数据文件并同步。
func copyFile(src, dst string) error {
	in, err := openMetadataRead(src)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "open %s | 打开 %s 失败", src, src)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "create %s | 创建 %s 失败", dst, dst)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return errs.WrapDetail(err, ErrStorage, "copy %s | 复制 %s 失败", src, src)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return errs.WrapDetail(err, ErrStorage, "sync %s | 同步 %s 失败", dst, dst)
	}
	return out.Close()
}

// digestManifestData computes a canonical digest of the manifest view. It is
// used to prove that a version migration preserved every record's meaning. |
// digestManifestData 计算 MANIFEST 视图的规范摘要，用于证明版本迁移保留了每条
// 记录的含义。
func digestManifestData(d manifestData) ([32]byte, error) {
	h := sha256.New()
	var b [8]byte
	put := func(v uint64) {
		binary.LittleEndian.PutUint64(b[:], v)
		_, _ = h.Write(b[:])
	}
	putBool := func(v bool) {
		if v {
			put(1)
			return
		}
		put(0)
	}
	_, _ = h.Write(d.walID[:])
	put(uint64(d.dataVersionOf()))
	put(d.maxSeq)
	put(d.maxCreatedSeq)
	put(d.firstLSN)
	put(d.commitSeq)
	put(d.retireFloor)
	seqs := make([]uint64, 0, len(d.segments))
	for seq := range d.segments {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	put(uint64(len(seqs)))
	for _, seq := range seqs {
		s := d.segments[seq]
		put(seq)
		put(s.baseLSN)
		put(s.lastLSN)
		put(uint64(s.size))
		put(s.recordCount)
		put(uint64(s.crc))
		put(uint64(s.idxCRC))
		put(s.commitSeq)
		put(uint64(s.createdNano))
		put(uint64(s.minTime))
		put(uint64(s.maxTime))
		putBool(s.syncedSeal)
		putBool(s.prefixSynced)
	}
	// Retirement is prefix monotonic: a rewrite collapses every explicit retire
	// sequence into the floor already written above. The explicit retired map is
	// therefore intentionally omitted so a multi-retire manifest compares equal
	// before and after migration. | 退休按前缀单调：重写会把所有显式退休序号坍缩为
	// 上方已写入的水位。因此摘要故意不包含显式退休映射，使多条退休记录的 MANIFEST
	// 在迁移前后比较相等。
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// readManifestDigest re-reads every shard from disk and returns its canonical
// digest. | readManifestDigest 从磁盘重读全部分片并返回规范摘要。
func readManifestDigest(dir string, fileMode os.FileMode) ([32]byte, error) {
	var zero [32]byte
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return digestManifestData(newManifestData())
		}
		return zero, errs.WrapDetail(err, ErrStorage, "read manifest directory | 读取 MANIFEST 目录失败")
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseManifestShardIndex(e.Name()); ok {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	data := newManifestData()
	for _, name := range names {
		raw, err := readFileLimited(filepath.Join(dir, name), maxManifestReadBytes)
		if err != nil {
			return zero, errs.WrapDetail(err, ErrStorage, "read %s | 读取 %s 失败", name, name)
		}
		if len(raw)%int(manifestHeaderSize) != 0 {
			return zero, errs.Detail(ErrCorrupt, "manifest shard %[1]s is truncated | MANIFEST 分片 %[1]s 被截断", name)
		}
		for off := 0; off < len(raw); off += int(manifestHeaderSize) {
			r, err := decodeManifestRecord(raw[off : off+int(manifestHeaderSize)])
			if err != nil {
				return zero, err
			}
			if err := data.apply(r, filepath.Dir(dir)); err != nil {
				return zero, err
			}
		}
	}
	return digestManifestData(data)
}

// hasValidManifestAfter searches for a valid record after off. | hasValidManifestAfter
// 在 off 之后搜索一条有效记录。
func hasValidManifestAfter(data []byte, off int) bool {
	for ; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
		if _, err := decodeManifestRecord(data[off : off+int(manifestHeaderSize)]); err == nil {
			return true
		}
	}
	return false
}

// append writes and synchronizes one record, applying it to memory. | append
// 写入并同步一条记录，然后应用到内存。
func (m *manifest) append(r manifestRecord) error {
	return m.appendBatch([]manifestRecord{r})
}

// appendBatch writes and synchronizes consecutive records with one write and
// one sync per shard, applying them to memory in order. Rotation uses it to
// commit the sealed and created records together instead of paying two fsyncs.
// A batch that crosses the configured shard boundary is split, and each shard is
// made durable before the next one is opened, so a crash can never leave a
// synced later shard behind an unsynced earlier one. | appendBatch 按分片用一次
// 写、一次同步提交连续记录，并按顺序应用到内存。轮转用它把封段与 created 记录一起
// 提交，避免两次 fsync。跨分片边界的批次会被拆分，且每个分片在打开下一个之前先
// 持久化，因此崩溃绝不会留下“后一个分片已同步、前一个分片未同步”的状态。
func (m *manifest) appendBatch(records []manifestRecord) error {
	if !m.enabled || len(records) == 0 {
		return nil
	}
	m.appendMu.Lock()
	defer m.appendMu.Unlock()
	if m.poisoned != nil {
		return m.poisoned
	}
	for i := 0; i < len(records); {
		if m.file == nil {
			if err := m.openCurrentLocked(); err != nil {
				return err
			}
		}
		if m.count >= m.shardRecords {
			_ = m.closeCurrentLocked()
			m.current++
			if err := m.openCurrentLocked(); err != nil {
				return err
			}
		}
		n := len(records) - i
		room := m.shardRecords - m.count
		if room < 1 {
			// A shard can already exceed the configured count after an older run.
			// Write at least one record instead of spinning on a zero-sized batch. |
			// 旧版本运行后分片可能已超过配置记录数；至少写入一条记录，避免零大小
			// 批次空转。
			room = 1
		}
		if n > room {
			n = room
		}
		buf := make([]byte, 0, n*int(manifestHeaderSize))
		for _, r := range records[i : i+n] {
			if m.macEnabled() {
				r.flags |= manifestFlagMAC
			} else {
				r.flags &^= manifestFlagMAC
			}
			var rec [manifestHeaderSize]byte
			encodeManifestRecord(rec[:], r)
			buf = append(buf, rec[:]...)
		}
		good := m.offset
		if err := writeFullAt(m.file, buf, good); err != nil {
			werr := wrapStorage("manifest batch write", err)
			if terr := m.file.Truncate(good); terr != nil {
				m.poisoned = werr
				return werr
			}
			if serr := m.file.Sync(); serr != nil {
				m.poisoned = werr
				return werr
			}
			return werr
		}
		if err := syncMetaFile(m.file); err != nil {
			// An fsync failure is unrecoverable: the on-disk state is unknown, so
			// stop appending instead of rolling back and continuing. | fsync 失败
			// 不可恢复：磁盘状态未知，停止追加，不能回退后继续。
			m.poisoned = wrapStorage("manifest batch sync", err)
			return m.poisoned
		}
		if m.macEnabled() {
			// The shard bytes are durable; now make their tags durable. A crash
			// between the two files leaves a tag stream that is shorter than the
			// records, which the next open treats as unauthenticated instead of
			// trusting unsigned bytes. | 分片字节已持久；随后让标签持久。两文件之间
			// 崩溃会留下短于记录数的标签流，下次打开按未认证处理，而不是信任未签名
			// 字节。
			firstIndex := int(good / int64(manifestHeaderSize))
			if err := m.appendMACTagsLocked(m.current, firstIndex, buf); err != nil {
				// Roll the records back so the shard and its tags stay paired. The
				// sidecar is removed as well: a partially rewritten tag stream must
				// degrade to an unauthenticated (directory-scanned) manifest on the
				// next open, never to a mismatched one. |
				// 回退记录，使分片与标签保持配对。同时删除旁挂文件：部分重写的标签流
				// 必须在下一次打开时降级为未认证（目录扫描）MANIFEST，绝不能留下错配。
				if terr := m.file.Truncate(good); terr != nil {
					m.poisoned = err
					return err
				}
				if serr := m.file.Sync(); serr != nil {
					m.poisoned = err
					return err
				}
				if rerr := removeIfExists(filepath.Join(m.dir, manifestMACName(m.current))); rerr != nil {
					m.poisoned = err
					return err
				}
				return err
			}
		}
		m.offset += int64(len(buf))
		m.count += n
		m.summaryMu.Lock()
		for _, r := range records[i : i+n] {
			if err := m.data.apply(r, filepath.Dir(m.dir)); err != nil {
				m.summaryMu.Unlock()
				return err
			}
			if r.kind == manifestKindRetire || r.kind == manifestKindCheckpoint || r.kind == manifestKindTruncate {
				m.stale = true
			}
		}
		m.summaryMu.Unlock()
		i += n
	}
	return nil
}

// openCurrentLocked opens or creates the current shard. | openCurrentLocked 打开或创建当前 shard。
func (m *manifest) openCurrentLocked() error {
	if err := ensureDir(m.dir, 0o700); err != nil {
		return err
	}
	name := manifestShardName(m.current)
	path := filepath.Join(m.dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, m.fileMode)
	if err != nil {
		return wrapStorage("open manifest shard", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return wrapStorage("stat manifest shard", err)
	}
	if rem := info.Size() % int64(manifestHeaderSize); rem != 0 {
		// A failed append truncates back to goodOffset; if the process died before
		// that, discard the unconfirmed tail here. | 失败追加会回退到 goodOffset；
		// 若进程在此之前崩溃，这里丢弃未确认的尾部。
		good := info.Size() - rem
		if err := f.Truncate(good); err != nil {
			_ = f.Close()
			return wrapStorage("truncate manifest shard", err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return wrapStorage("sync truncated manifest shard", err)
		}
		info, err = f.Stat()
		if err != nil {
			_ = f.Close()
			return wrapStorage("stat manifest shard", err)
		}
	}
	m.file = f
	m.offset = info.Size()
	m.count = int(info.Size() / int64(manifestHeaderSize))
	if len(m.total) <= m.current {
		m.total = append(m.total, m.count)
	} else {
		m.total[m.current] = m.count
	}
	if info.Size() == 0 {
		if err := syncDir(m.dir); err != nil {
			return wrapStorage("sync manifest directory", err)
		}
	}
	return nil
}

// closeCurrentLocked closes the current shard and compacts it if needed. | closeCurrentLocked
// 关闭当前 shard，并在需要时压缩。
func (m *manifest) closeCurrentLocked() error {
	if m.file == nil {
		return nil
	}
	if err := m.file.Close(); err != nil {
		m.file = nil
		return wrapStorage("close manifest shard", err)
	}
	m.file = nil
	idx := m.current
	if ratio := m.staleRatio(idx); ratio >= m.compactRatio {
		_ = m.compactShardLocked(idx)
	}
	return nil
}

// shardLimit bounds one manifest shard for reads. It is deliberately
// independent of both the local write threshold and the current 32768 write
// cap: v0.3.16 could persist larger shards, and rejecting them would brick an
// upgrade. The fixed 64 MiB cap still prevents a hostile file from exhausting
// memory. | shardLimit 限制读取单个 manifest 分片。它有意独立于本地写入阈值与
// 当前 32768 写入上限：v0.3.16 可能持久化更大的分片，拒绝它们会让升级后无法启动。
// 固定的 64 MiB 上限仍能防止恶意文件耗尽内存。
func (m *manifest) shardLimit() int64 {
	return maxManifestReadBytes
}

// staleRatio estimates the stale ratio of a closed shard. | staleRatio 估算已关闭 shard 的陈旧比例。
func (m *manifest) staleRatio(index int) float64 {
	path := filepath.Join(m.dir, manifestShardName(index))
	data, err := readFileLimited(path, m.shardLimit())
	if err != nil || len(data) == 0 {
		return 0
	}
	total := len(data) / int(manifestHeaderSize)
	if total == 0 {
		return 0
	}
	live := m.liveRecordCount(index, data)
	return 1 - float64(live)/float64(total)
}

// liveRecordCount counts records that a compaction would keep. | liveRecordCount
// 统计压缩后会保留的记录数。
func (m *manifest) liveRecordCount(index int, data []byte) int {
	seen := make(map[string]bool)
	var maxRetire, maxCreated uint64
	var lastTruncate int
	for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
		r, err := decodeManifestRecord(data[off : off+int(manifestHeaderSize)])
		if err != nil {
			break
		}
		switch r.kind {
		case manifestKindSegment, manifestKindCheckpoint:
			seen[fmt.Sprintf("%d/%d", r.seq, r.kind)] = true
		case manifestKindRetire:
			if r.seq > maxRetire {
				maxRetire = r.seq
			}
		case manifestKindCreated:
			if r.seq > maxCreated {
				maxCreated = r.seq
			}
		case manifestKindTruncate:
			lastTruncate = off
		}
	}
	n := len(seen)
	if maxRetire != 0 {
		n++
	}
	if maxCreated != 0 {
		n++
	}
	if lastTruncate != 0 {
		n++
	}
	return n
}

// compactShardLocked rewrites one closed shard with only live records. | compactShardLocked
// 只保留 live 记录重写一个已关闭 shard。
func (m *manifest) compactShardLocked(index int) error {
	path := filepath.Join(m.dir, manifestShardName(index))
	data, err := readFileLimited(path, m.shardLimit())
	if err != nil {
		return err
	}
	latest := make(map[string]int)
	latestTruncate := -1
	var maxRetire, maxCreated int = -1, -1
	var retireSeq, createdSeq uint64
	type parsed struct {
		rec manifestRecord
		off int
	}
	var records []parsed
	for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
		r, err := decodeManifestRecord(data[off : off+int(manifestHeaderSize)])
		if err != nil {
			return err
		}
		records = append(records, parsed{rec: r, off: off})
		switch r.kind {
		case manifestKindSegment, manifestKindCheckpoint:
			latest[fmt.Sprintf("%d/%d", r.seq, r.kind)] = len(records) - 1
		case manifestKindRetire:
			if r.seq > retireSeq {
				retireSeq = r.seq
				maxRetire = len(records) - 1
			}
		case manifestKindCreated:
			if r.seq > createdSeq {
				createdSeq = r.seq
				maxCreated = len(records) - 1
			}
		case manifestKindTruncate:
			latestTruncate = len(records) - 1
		}
	}
	keep := make(map[int]bool)
	for _, i := range latest {
		keep[i] = true
	}
	if maxRetire >= 0 {
		keep[maxRetire] = true
	}
	if maxCreated >= 0 {
		keep[maxCreated] = true
	}
	if latestTruncate >= 0 {
		keep[latestTruncate] = true
	}
	out := make([]byte, 0, len(keep)*int(manifestHeaderSize))
	for i, rec := range records {
		if keep[i] {
			r := rec.rec
			if m.macEnabled() {
				r.flags |= manifestFlagMAC
			} else {
				r.flags &^= manifestFlagMAC
			}
			var b [manifestHeaderSize]byte
			encodeManifestRecord(b[:], r)
			out = append(out, b[:]...)
		}
	}
	if bytes.Equal(out, data) {
		return nil
	}
	macPath := filepath.Join(m.dir, manifestMACName(index))
	// A compaction rewrites the shard and its tag stream as two files. A crash
	// between them would pair new records with old tags, so guard the pair with
	// the same .rebuild marker a full rewrite uses; a crashed compaction then
	// falls back to the directory scan instead of failing authentication. |
	// 压缩把分片与其标签流写成两个文件，中间崩溃会把新记录与旧标签配对；因此用
	// 整体重写相同的 .rebuild 标记保护这对文件，崩溃后的压缩会回退目录扫描，而不是
	// 认证失败。
	guarded := m.macEnabled()
	if !guarded {
		if _, err := os.Stat(macPath); err == nil {
			guarded = true
		}
	}
	marker := filepath.Join(m.dir, manifestRebuild)
	if guarded {
		if err := writeFileAtomic(marker, nil, m.fileMode); err != nil {
			return err
		}
	}
	if err := writeFileAtomic(path, out, m.fileMode); err != nil {
		return err
	}
	if m.macEnabled() {
		macData, err := m.buildMACFile(index, out, m.signingKeyID())
		if err != nil {
			return err
		}
		if err := writeFileAtomic(macPath, macData, m.fileMode); err != nil {
			return err
		}
	} else if err := removeIfExists(macPath); err != nil {
		return err
	}
	if guarded {
		if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
			return err
		}
		return syncDir(m.dir)
	}
	return nil
}

// poisonErr returns the unrecoverable sync failure, if any. | poisonErr 返回
// 不可恢复的同步失败。
func (m *manifest) poisonErr() error {
	m.appendMu.Lock()
	defer m.appendMu.Unlock()
	return m.poisoned
}

// closeHandle releases the current shard without compacting. It is used when
// Open fails and the directory must not be mutated. | closeHandle 关闭当前 shard
// 且不压缩；用于 Open 失败、不得修改目录的场景。
func (m *manifest) closeHandle() {
	if m == nil {
		return
	}
	m.appendMu.Lock()
	if m.file != nil {
		_ = m.file.Close()
		m.file = nil
	}
	m.appendMu.Unlock()
}

// close closes the current shard and compacts every shard. | close 关闭当前 shard 并压缩全部 shard。
func (m *manifest) close() error {
	if !m.enabled {
		return nil
	}
	m.appendMu.Lock()
	defer m.appendMu.Unlock()
	var first error
	if m.file != nil {
		if err := m.file.Close(); err != nil && first == nil {
			first = err
		}
		m.file = nil
	}
	if m.poisoned != nil {
		return first
	}
	if !m.stale {
		// No retire/checkpoint/truncate records: compaction would rewrite every
		// shard unchanged, so skip the I/O on clean shutdown. | 没有退休/检查点/
		// 截断记录时，压缩只会原样重写每个分片；干净关闭跳过该 I/O。
		return first
	}
	entries, err := os.ReadDir(m.dir)
	if err == nil {
		for _, e := range entries {
			idx, ok := parseManifestShardIndex(e.Name())
			if e.IsDir() || !ok {
				continue
			}
			if err := m.compactShardLocked(idx); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}

// rewrite rebuilds the manifest directory from the in-memory data. | rewrite
// 从内存数据重建 MANIFEST 目录。
func (m *manifest) rewrite(data manifestData) error {
	if !m.enabled {
		return nil
	}
	m.appendMu.Lock()
	defer m.appendMu.Unlock()
	if m.file != nil {
		_ = m.file.Close()
		m.file = nil
	}
	seqs := make([]uint64, 0, len(data.segments))
	for seq := range data.segments {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	var records []manifestRecord
	// Retirement is prefix monotonic, so one watermark record replaces every
	// per-segment kind=2 record. This keeps a rewritten manifest small even
	// after millions of segments were truncated. | 退休按前缀单调，因此一条水位
	// 记录即可替代所有逐段 kind=2 记录；即使截断过百万段，重写后的 MANIFEST
	// 也保持紧凑。
	retireFloor := data.retireFloor
	for seq := range data.retired {
		if seq > retireFloor {
			retireFloor = seq
		}
	}
	if retireFloor > 0 {
		records = append(records, manifestRecord{kind: manifestKindRetire, seq: retireFloor, walID: data.walID})
	}
	for _, seq := range seqs {
		s := data.segments[seq]
		baseLSN := s.baseLSN
		walID := s.walID
		created := s.createdNano
		if s.currentState() == segmentSealed || s.recordCount > 0 || s.size > int64(segmentHeaderSize) {
			// Preserve checkpoint-only sync evidence: a prefix-synced segment
			// without a full seal must stay a checkpoint record, otherwise a
			// rewrite would upgrade partial durability to a full seal and change
			// the migration digest. | 保留仅检查点的同步证据：只有前缀同步、没有完整
			// 封印的分段必须保持检查点记录，否则重写会把部分持久性升级为完整封印并
			// 改变迁移摘要。
			kind := manifestKindSegment
			flags := sealedFlags(s)
			if s.prefixSynced && !s.syncedSeal {
				kind = manifestKindCheckpoint
				flags = manifestFlagDataSynced
			}
			records = append(records, manifestRecord{
				kind: kind, flags: flags, seq: seq, baseLSN: baseLSN, lastLSN: s.lastLSN,
				segmentBytes: uint64(s.size), recordCount: s.recordCount, minTime: s.minTime,
				maxTime: s.maxTime, segmentCRC: s.crc, idxCRC: s.idxCRC, walID: walID,
				createdNano: created, commitSeq: s.commitSeq,
			})
		} else {
			records = append(records, manifestRecord{
				kind: manifestKindCreated, seq: seq, baseLSN: baseLSN, lastLSN: baseLSN - 1,
				segmentBytes: uint64(segmentHeaderSize), walID: walID, createdNano: created,
			})
		}
	}
	if data.firstLSN > 1 {
		// firstLSN == 1 is the default and needs no persisted truncate
		// watermark; writing one would make every clean manifest stale. |
		// firstLSN == 1 是默认值，无需持久化截断水位；写入会让每个干净
		// MANIFEST 被误判为存在陈旧记录。
		records = append(records, manifestRecord{kind: manifestKindTruncate, baseLSN: data.firstLSN, commitSeq: data.commitSeq, walID: data.walID})
	}
	if len(records) == 0 {
		_ = os.Remove(filepath.Join(m.dir, manifestRebuild))
		// An empty rebuild must also remove stale shards; otherwise a corrupt or
		// obsolete shard survives forever for an empty WAL and every Open keeps
		// falling back to a directory scan. | 空重建也必须删除陈旧 shard，否则空
		// WAL 上损坏/过期的 shard 会永久残留，每次 Open 都回退目录扫描。
		if entries, err := os.ReadDir(m.dir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				if filepath.Ext(e.Name()) == ".mf" || filepath.Ext(e.Name()) == ".mac" {
					_ = os.Remove(filepath.Join(m.dir, e.Name()))
				}
			}
		}
		m.current = 0
		m.offset = 0
		m.count = 0
		m.total = nil
		m.stale = false
		m.summaryMu.Lock()
		m.data = data
		m.summaryMu.Unlock()
		if _, err := os.Stat(m.dir); err == nil {
			return syncDir(m.dir)
		}
		return nil
	}
	if err := ensureDir(m.dir, 0o700); err != nil {
		return err
	}
	marker := filepath.Join(m.dir, manifestRebuild)
	if err := writeFileAtomic(marker, nil, m.fileMode); err != nil {
		return err
	}
	// Remove old shards, then write new ones. The .rebuild marker makes a crash fall back to readdir. | 删除旧 shard 后写新 shard；崩溃时 .rebuild 标记使下次回退 readdir。
	entries, _ := os.ReadDir(m.dir)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if filepath.Ext(e.Name()) == ".mf" || filepath.Ext(e.Name()) == ".mac" {
			_ = os.Remove(filepath.Join(m.dir, e.Name()))
		}
	}
	for i := 0; i*m.shardRecords < len(records); i++ {
		end := (i + 1) * m.shardRecords
		if end > len(records) {
			end = len(records)
		}
		var buf []byte
		for _, r := range records[i*m.shardRecords : end] {
			if m.macEnabled() {
				r.flags |= manifestFlagMAC
			} else {
				r.flags &^= manifestFlagMAC
			}
			var b [manifestHeaderSize]byte
			encodeManifestRecord(b[:], r)
			buf = append(buf, b[:]...)
		}
		if err := writeFileAtomic(filepath.Join(m.dir, manifestShardName(i)), buf, m.fileMode); err != nil {
			return err
		}
		if m.macEnabled() {
			macData, err := m.buildMACFile(i, buf, m.signingKeyID())
			if err != nil {
				return err
			}
			if err := writeFileAtomic(filepath.Join(m.dir, manifestMACName(i)), macData, m.fileMode); err != nil {
				return err
			}
		}
	}
	if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := syncDir(m.dir); err != nil {
		return err
	}
	// Open-time migration appends after the rewrite, so the write cursor must
	// point at the last shard, not shard 0; count and offset follow the records
	// just written. | Open 期迁移会在重写后继续追加，因此写游标必须指向最后一个
	// shard 而不是 shard 0；count 与 offset 与刚写入的记录一致。
	numShards := (len(records) + m.shardRecords - 1) / m.shardRecords
	m.total = make([]int, numShards)
	for i := range m.total {
		remaining := len(records) - i*m.shardRecords
		if remaining > m.shardRecords {
			remaining = m.shardRecords
		}
		m.total[i] = remaining
	}
	m.current = numShards - 1
	m.count = m.total[m.current]
	m.offset = int64(m.count) * int64(manifestHeaderSize)
	m.file = nil
	m.stale = false
	m.summaryMu.Lock()
	m.data = data
	m.summaryMu.Unlock()
	return nil
}

// sealedFlags encodes durable seal evidence for a kind=1 record. | sealedFlags
// 编码 kind=1 记录的封段持久性证据。
func sealedFlags(s *segment) byte {
	s.metaMu.RLock()
	synced := s.syncedSeal
	s.metaMu.RUnlock()
	if synced {
		return manifestFlagDataSynced
	}
	return 0
}

// hasDataVersionEvidence reports whether at least one decoded manifest record
// carried a data-semantics version. | hasDataVersionEvidence 报告是否至少有一条
// 已解码 MANIFEST 记录携带数据语义版本。
func (m *manifest) hasDataVersionEvidence() bool {
	if m == nil {
		return false
	}
	m.summaryMu.RLock()
	defer m.summaryMu.RUnlock()
	return m.data.dataVersionSet
}

// dataVersion returns the backup data-semantics version of the manifest view.
// | dataVersion 返回 MANIFEST 视图的备份数据语义版本。
func (m *manifest) dataVersion() uint16 {
	if m == nil {
		return BackupDataVersion
	}
	m.summaryMu.RLock()
	defer m.summaryMu.RUnlock()
	return m.data.dataVersionOf()
}

// segmentCount returns the number of known segment summaries. | segmentCount
// 返回已知分段摘要数量。
func (m *manifest) segmentCount() uint64 {
	m.summaryMu.RLock()
	defer m.summaryMu.RUnlock()
	return uint64(len(m.data.segments))
}

// snapshot returns a deep copy of the segment directory. | snapshot 返回段目录的深拷贝。
func (m *manifest) snapshot() manifestData {
	m.summaryMu.RLock()
	defer m.summaryMu.RUnlock()
	out := manifestData{
		segments:      make(map[uint64]*segment, len(m.data.segments)),
		retired:       make(map[uint64]bool, len(m.data.retired)),
		retireFloor:   m.data.retireFloor,
		maxSeq:        m.data.maxSeq,
		maxCreatedSeq: m.data.maxCreatedSeq,
		firstLSN:      m.data.firstLSN,
		commitSeq:     m.data.commitSeq,
		walID:         m.data.walID,
		walIDSet:      m.data.walIDSet,
	}
	for k, v := range m.data.segments {
		out.segments[k] = v.cloneSummary()
	}
	for k, v := range m.data.retired {
		out.retired[k] = v
	}
	return out
}
