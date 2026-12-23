package wal

import (
	"crypto/hmac"
	"encoding/binary"
	"math"
	"sort"

	"github.com/shibingli/ydx/errs"
)

// Backup snapshot wire format. The set metadata is written last by a
// SnapshotBackup implementation, so its presence is the commit point of a
// restore-complete backup. | 备份快照线格式。集合元数据由 SnapshotBackup 实现
// 最后写入，因此它的存在就是完整恢复集的提交点。
const (
	backupSnapshotMagic      = "YDXBSN01"
	backupSnapshotHeaderSize = uint32(104)
	// backupSegmentEntrySize is the v10 entry: the v9 fields are unchanged and a
	// 32-byte segment HMAC follows them. Readers select the entry width from the
	// container version, so a v9 snapshot stays readable. |
	// backupSegmentEntrySize 是 v10 条目：v9 字段保持不变，其后追加 32 字节分段
	// HMAC。读取方按容器版本选择条目宽度，因此 v9 快照仍可读取。
	backupSegmentEntrySize   = 112
	backupSegmentEntryV9Size = 80
	backupGapEntrySize       = 16
	backupSnapshotTrailer    = 4
	backupSnapshotMACSize    = metadataMACSize
	// backupSegmentHMACDomain separates the backup segment tag from every other
	// metadata tag. | backupSegmentHMACDomain 把备份分段标签与其它元数据标签域分离。
	backupSegmentHMACDomain = "ydx/wal/backup/segment/v1"
	// backupSegmentHMACOffset is the HMAC position inside a v10 entry. |
	// backupSegmentHMACOffset 是 v10 条目内 HMAC 的偏移。
	backupSegmentHMACOffset = 80
)

// Backup snapshot header offsets. | 备份快照头字段偏移。
const (
	bsOffMagic        = 0
	bsOffVersion      = 8
	bsOffFlags        = 10
	bsOffHeaderSize   = 12
	bsOffWalID        = 16
	bsOffCreatedNano  = 32
	bsOffFirstLSN     = 40
	bsOffLastLSN      = 48
	bsOffNextLSN      = 56
	bsOffNextSeq      = 64
	bsOffCommitSeq    = 72
	bsOffActiveKeyID  = 80
	bsOffSegmentCount = 84
	bsOffActiveKCV    = 88
	bsOffGapCount     = 96
	bsOffReserved     = 100
)

// validateBackupSet checks the invariants required for a restore-complete set. |
// validateBackupSet 校验完整恢复集必须满足的不变量。
func validateBackupSet(set BackupSet) error {
	if set.WalID == ([16]byte{}) {
		return errs.Detail(ErrCorrupt, "backup set has zero walID | 备份集 walID 为零")
	}
	if set.FirstLSN == 0 || set.LastLSN < set.FirstLSN-1 {
		return errs.Detail(ErrCorrupt, "backup set LSN range is invalid | 备份集 LSN 区间非法")
	}
	if set.LastLSN == math.MaxUint64 {
		return errs.Detail(ErrCorrupt, "backup set LastLSN is exhausted | 备份集 LastLSN 已耗尽")
	}
	if set.NextLSN < set.LastLSN+1 {
		return errs.Detail(ErrCorrupt, "backup set NextLSN %[1]d is below LastLSN+1 (%[2]d) | 备份集 NextLSN %[1]d 低于 LastLSN+1（%[2]d）",
			set.NextLSN, set.LastLSN+1)
	}
	if set.NextLSN > math.MaxInt64 || set.NextSeq > math.MaxInt64 || set.CommitSeq > math.MaxInt64 {
		return errs.Detail(ErrCorrupt, "backup set counters exceed the format limit | 备份集计数超过格式上限")
	}
	if set.NextSeq == 0 {
		return errs.Detail(ErrCorrupt, "backup set NextSeq is zero | 备份集 NextSeq 为零")
	}
	if set.Encrypted != (set.ActiveKeyID != 0) {
		return errs.Detail(ErrCipherMismatch, "backup set encryption flag and key ID disagree | 备份集加密标志与密钥 ID 不一致")
	}
	if set.Encrypted && set.ActiveKeyKCV == 0 {
		// A restored META with an active key but no check value can never be
		// opened: key resolution would compare the real KCV against zero. Reject
		// the set instead of publishing an unrestorable WAL. | 带活动密钥却无校验值
		// 的 META 永远无法打开：密钥解析会用真实 KCV 与零比较。直接拒绝该集合，
		// 而不是发布一个不可恢复的 WAL。
		return errs.Detail(ErrCipherMismatch, "encrypted backup set has no active key check value | 加密备份集缺少活动密钥校验值")
	}
	if !set.Serializable && set.HashAlgorithm != HashSHA256 {
		return errs.Detail(ErrCorrupt, "backup set hash algorithm set without serializable durability | 备份集未启用可串行化持久化却设置哈希算法")
	}
	if set.HashAlgorithm > HashSM3 {
		return errs.Detail(ErrCorrupt, "backup set hash algorithm %[1]d is invalid | 备份集哈希算法 %[1]d 非法", set.HashAlgorithm)
	}
	// Validate the sorted, non-overlapping gap list before using it, so coverage
	// checks can binary-search instead of rescanning every gap per segment. |
	// 先校验排序且不重叠的缺口列表，使覆盖检查可以二分查找，而不是每个分段重扫全部缺口。
	var prevEnd uint64
	for i, g := range set.Gaps {
		// Gaps may extend beyond LastLSN up to NextLSN-1: that tail range is
		// exactly the high water a restore must preserve. | 缺口可超过 LastLSN
		// 直到 NextLSN-1：该尾部区间正是恢复必须保留的高水位。
		if g.Start == 0 || g.Start > g.End || g.Start < set.FirstLSN || g.End >= set.NextLSN ||
			(i > 0 && g.Start <= prevEnd) {
			return errs.Detail(ErrCorrupt, "backup gap entry %[1]d is invalid | 备份缺口条目 %[1]d 非法", i)
		}
		prevEnd = g.End
	}
	coversGap := func(start, end uint64) bool {
		idx := sort.Search(len(set.Gaps), func(i int) bool { return set.Gaps[i].Start > start })
		if idx == 0 {
			return false
		}
		g := set.Gaps[idx-1]
		return g.Start <= start && g.End >= end
	}
	var maxSeq, maxLast uint64
	prevSeq := uint64(0)
	var prevLast uint64
	for i, m := range set.Segments {
		if m.Seq == 0 || m.BaseLSN == 0 || m.LastLSN < m.BaseLSN-1 ||
			m.Bytes < uint64(segmentHeaderSize) {
			return errs.Detail(ErrCorrupt, "backup segment entry %[1]d is invalid | 备份分段条目 %[1]d 非法", i)
		}
		if i > 0 && m.Seq <= prevSeq {
			return errs.Detail(ErrCorrupt, "backup segments are not strictly ordered | 备份分段未严格排序")
		}
		if i > 0 && m.BaseLSN <= prevLast {
			// Two segments claiming the same LSN makes record ownership, gap
			// accounting, and reader clamping ambiguous. | 两个分段声明同一 LSN
			// 会使记录归属、缺口核算与读取区间收窄产生歧义。
			return errs.Detail(ErrCorrupt, "backup segment %[1]d overlaps the previous segment at LSN %[2]d | 备份分段 %[1]d 与前一分段在 LSN %[2]d 重叠",
				m.Seq, m.BaseLSN)
		}
		if m.WalID != ([16]byte{}) && m.WalID != set.WalID {
			return errs.Detail(ErrCorrupt, "backup segment walID mismatch | 备份分段 walID 不匹配")
		}
		prevSeq = m.Seq
		prevLast = m.LastLSN
		if m.Seq > maxSeq {
			maxSeq = m.Seq
		}
		if m.LastLSN > maxLast {
			maxLast = m.LastLSN
		}
	}
	if len(set.Segments) == 0 {
		if set.LastLSN != set.FirstLSN-1 {
			return errs.Detail(ErrCorrupt, "empty backup set has records | 空备份集却声明了记录")
		}
	} else {
		if set.LastLSN != maxLast {
			return errs.Detail(ErrCorrupt, "backup LastLSN %[1]d does not match segments %[2]d | 备份 LastLSN %[1]d 与分段 %[2]d 不一致",
				set.LastLSN, maxLast)
		}
		if set.FirstLSN > set.LastLSN || set.Segments[0].LastLSN < set.FirstLSN {
			return errs.Detail(ErrCorrupt, "backup segments do not cover FirstLSN %[1]d | 备份分段未覆盖 FirstLSN %[1]d", set.FirstLSN)
		}
		if set.Segments[0].BaseLSN > set.FirstLSN {
			if !coversGap(set.FirstLSN, set.Segments[0].BaseLSN-1) {
				return errs.Detail(ErrCorrupt, "backup head gap is not recorded | 备份头部缺口未记录")
			}
		}
		for i := 1; i < len(set.Segments); i++ {
			prev := set.Segments[i-1].LastLSN
			base := set.Segments[i].BaseLSN
			if base > prev+1 && !coversGap(prev+1, base-1) {
				return errs.Detail(ErrCorrupt, "backup segment gap after %[1]d is not recorded | 备份在 %[1]d 之后的分段缺口未记录", prev)
			}
		}
		if set.NextSeq <= maxSeq {
			return errs.Detail(ErrCorrupt, "backup NextSeq %[1]d does not exceed segment %[2]d | 备份 NextSeq %[1]d 未超过分段 %[2]d",
				set.NextSeq, maxSeq)
		}
	}
	if set.NextLSN > set.LastLSN+1 && !coversGap(set.LastLSN+1, set.NextLSN-1) {
		return errs.Detail(ErrCorrupt,
			"backup tail gap [%[1]d,%[2]d] is not recorded | 备份尾部缺口 [%[1]d,%[2]d] 未记录",
			set.LastLSN+1, set.NextLSN-1)
	}
	return nil
}

// EncodeBackupSet encodes a restore-complete set. The trailing CRC covers
// every preceding byte; when the set carries a metadata key, the snapshot carries
// a truncated HMAC-SHA256 tag is written instead. | EncodeBackupSet 编码完整
// 恢复集。尾部 CRC 覆盖之前全部字节；集合携带元数据密钥时改为写出带截断
// 截断 HMAC-SHA256 标签。
func EncodeBackupSet(set BackupSet) ([]byte, error) {
	return encodeBackupSet(set, set.macKey)
}

// EncodeBackupSetWithMetadataKey encodes a snapshot authenticated with an
// explicit metadata key. The key is expanded with HKDF-SHA256 before use. |
// EncodeBackupSetWithMetadataKey 使用显式元数据密钥编码已认证快照；密钥先经
// HKDF-SHA256 扩展。
func EncodeBackupSetWithMetadataKey(set BackupSet, key []byte) ([]byte, error) {
	derived, err := deriveMetadataKey(key)
	if err != nil {
		return nil, err
	}
	defer zero(derived)
	return encodeBackupSet(set, derived)
}

// encodeBackupSet implements both snapshot versions. | encodeBackupSet 实现两种快照版本。
func encodeBackupSet(set BackupSet, macKey []byte) ([]byte, error) {
	// Writers always emit the highest backup data version; an older set is
	// converted first so no data is relabelled without its converter. |
	// 写方总是写最高备份数据版本；旧数据集先经转换器升级，绝不在没有转换器时重标。
	if set.DataVersion != 0 && set.DataVersion != BackupDataVersion {
		converted, convErr := convertBackupSetDataVersion(set, set.DataVersion)
		if convErr != nil {
			return nil, convErr
		}
		set = converted
	}
	set.DataVersion = BackupDataVersion
	if err := validateBackupSet(set); err != nil {
		return nil, err
	}
	mac := len(macKey) > 0
	trailer := backupSnapshotTrailer
	version := FormatVersion
	if mac {
		trailer += backupSnapshotMACSize
	}
	size := int(backupSnapshotHeaderSize) + len(set.Segments)*backupSegmentEntrySize +
		len(set.Gaps)*backupGapEntrySize + trailer
	buf := make([]byte, size)
	copy(buf[bsOffMagic:], backupSnapshotMagic)
	binary.LittleEndian.PutUint16(buf[bsOffVersion:], version)
	flags := formatFlagUnified
	if mac {
		flags |= metaFlagAuthenticated
	}
	if set.Encrypted {
		flags |= metaFlagEncrypted
	}
	if set.Serializable {
		flags |= metaFlagSerializable
		flags |= (uint16(set.HashAlgorithm) & metaFlagHashMask) << metaFlagHashShift
	}
	if set.DurableHighWater {
		flags |= metaFlagDurableHWM
	}
	binary.LittleEndian.PutUint16(buf[bsOffFlags:], flags)
	binary.LittleEndian.PutUint32(buf[bsOffHeaderSize:], backupSnapshotHeaderSize)
	copy(buf[bsOffWalID:], set.WalID[:])
	binary.LittleEndian.PutUint64(buf[bsOffCreatedNano:], uint64(set.CreatedNano))
	binary.LittleEndian.PutUint64(buf[bsOffFirstLSN:], set.FirstLSN)
	binary.LittleEndian.PutUint64(buf[bsOffLastLSN:], set.LastLSN)
	binary.LittleEndian.PutUint64(buf[bsOffNextLSN:], set.NextLSN)
	binary.LittleEndian.PutUint64(buf[bsOffNextSeq:], set.NextSeq)
	binary.LittleEndian.PutUint64(buf[bsOffCommitSeq:], set.CommitSeq)
	binary.LittleEndian.PutUint32(buf[bsOffActiveKeyID:], set.ActiveKeyID)
	binary.LittleEndian.PutUint32(buf[bsOffSegmentCount:], uint32(len(set.Segments)))
	binary.LittleEndian.PutUint64(buf[bsOffActiveKCV:], set.ActiveKeyKCV)
	binary.LittleEndian.PutUint32(buf[bsOffGapCount:], uint32(len(set.Gaps)))
	// Backup data semantics version lives in the reserved header area, separate
	// from the container FormatVersion. | 备份数据语义版本位于头部保留区，与容器
	// FormatVersion 分离。
	binary.LittleEndian.PutUint16(buf[bsOffReserved:], set.DataVersion)
	off := int(backupSnapshotHeaderSize)
	for _, m := range set.Segments {
		e := buf[off : off+backupSegmentEntrySize]
		binary.LittleEndian.PutUint64(e[0:], m.Seq)
		binary.LittleEndian.PutUint64(e[8:], m.BaseLSN)
		binary.LittleEndian.PutUint64(e[16:], m.LastLSN)
		binary.LittleEndian.PutUint64(e[24:], m.Records)
		binary.LittleEndian.PutUint64(e[32:], m.Bytes)
		binary.LittleEndian.PutUint64(e[40:], uint64(m.MinTime))
		binary.LittleEndian.PutUint64(e[48:], uint64(m.MaxTime))
		binary.LittleEndian.PutUint32(e[56:], m.SegmentCRC)
		binary.LittleEndian.PutUint32(e[60:], m.IdxCRC)
		binary.LittleEndian.PutUint64(e[64:], m.CommitSeq)
		binary.LittleEndian.PutUint64(e[72:], uint64(m.CreatedNano))
		copy(e[backupSegmentHMACOffset:], m.SegmentHMAC[:])
		off += backupSegmentEntrySize
	}
	for _, g := range set.Gaps {
		e := buf[off : off+backupGapEntrySize]
		binary.LittleEndian.PutUint64(e[0:], g.Start)
		binary.LittleEndian.PutUint64(e[8:], g.End)
		off += backupGapEntrySize
	}
	binary.LittleEndian.PutUint32(buf[off:], checksum(buf[:off]))
	if mac {
		tag := hmacSHA256(macKey, metadataMACDomainBackup, buf[:off+backupSnapshotTrailer])
		copy(buf[off+backupSnapshotTrailer:], tag[:backupSnapshotMACSize])
	}
	return buf, nil
}

// DecodeBackupSet decodes and validates a restore-complete set. An
// authenticated snapshot cannot be decoded without a metadata key and fails
// closed with ErrAuth. | DecodeBackupSet 解码并校验完整恢复集。已认证快照
// 没有元数据密钥时无法解码，以 ErrAuth 失败关闭。
func DecodeBackupSet(data []byte) (BackupSet, error) {
	return decodeBackupSet(data, nil)
}

// DecodeBackupSetWithMetadataKey decodes a snapshot authenticated with an
// explicit metadata key. The key is expanded with HKDF-SHA256 before use. |
// DecodeBackupSetWithMetadataKey 使用显式元数据密钥解码已认证快照；密钥先经
// HKDF-SHA256 扩展。
func DecodeBackupSetWithMetadataKey(data []byte, key []byte) (BackupSet, error) {
	derived, err := deriveMetadataKey(key)
	if err != nil {
		return BackupSet{}, err
	}
	defer zero(derived)
	return decodeBackupSet(data, [][]byte{derived})
}

// decodeBackupSet implements both snapshot versions. | decodeBackupSet 实现两种快照版本。
func decodeBackupSet(data []byte, keys [][]byte) (BackupSet, error) {
	if len(data) < int(backupSnapshotHeaderSize)+backupSnapshotTrailer {
		return BackupSet{}, errs.Detail(ErrCorrupt, "backup snapshot is only %[1]d bytes | 备份快照仅 %[1]d 字节", len(data))
	}
	if string(data[bsOffMagic:bsOffMagic+8]) != backupSnapshotMagic {
		return BackupSet{}, errs.Detail(ErrCorrupt, "bad backup snapshot magic | 备份快照 magic 非法")
	}
	version := binary.LittleEndian.Uint16(data[bsOffVersion:])
	headerFlags := binary.LittleEndian.Uint16(data[bsOffFlags:])
	trailer := backupSnapshotTrailer
	authenticated := headerFlags&metaFlagAuthenticated != 0
	durableHWM := headerFlags&metaFlagDurableHWM != 0
	if authenticated {
		trailer += backupSnapshotMACSize
	}
	if len(data) < int(backupSnapshotHeaderSize)+trailer {
		return BackupSet{}, errs.Detail(ErrCorrupt, "backup snapshot is only %[1]d bytes | 备份快照仅 %[1]d 字节", len(data))
	}
	// CRC before version interpretation: a torn version byte must be reported as
	// corruption, not as a future format this build refuses to migrate. Only a
	// CRC-valid future header is ErrUnsupported. | 先校验 CRC 再解释版本：
	// 撕裂的版本字节必须报告为损坏，而不是本构建拒绝迁移的未来格式。只有 CRC 有效的
	// 未来头才返回 ErrUnsupported。
	body := data[:len(data)-trailer]
	if got, want := binary.LittleEndian.Uint32(data[len(data)-trailer:]), checksum(body); got != want {
		return BackupSet{}, errs.Detail(ErrCorrupt, "backup snapshot CRC mismatch | 备份快照 CRC 不匹配")
	}
	if err := checkFormatVersion(version, headerFlags); err != nil {
		return BackupSet{}, err
	}
	dataVersion := binary.LittleEndian.Uint16(data[bsOffReserved:])
	if version < 9 && dataVersion == 0 {
		// The data-version field arrived with the unified v9 container; a
		// v6-v8 snapshot stores zero in the reserved slot and means v1. |
		// 数据版本字段随统一 v9 容器引入；v6-v8 快照的保留槽为零，含义为 v1。
		dataVersion = 1
	}
	if err := checkBackupDataVersion(dataVersion); err != nil {
		return BackupSet{}, err
	}
	if binary.LittleEndian.Uint16(data[bsOffReserved+2:]) != 0 {
		// The remaining reserved bytes must stay zero; nonzero is a newer field
		// this build cannot interpret. | 其余保留字节必须为零；非零是本构建无法解释
		// 的更新字段。
		return BackupSet{}, errs.Detail(ErrUnsupported,
			"backup snapshot reserved field 0x%[1]04x is newer than this reader | 备份快照保留字段 0x%[1]04x 高于本读取方支持",
			binary.LittleEndian.Uint16(data[bsOffReserved+2:]))
	}
	if binary.LittleEndian.Uint32(data[bsOffHeaderSize:]) != backupSnapshotHeaderSize {
		return BackupSet{}, errs.Detail(ErrUnsupported, "unsupported backup snapshot layout | 不支持的备份快照布局")
	}
	if authenticated {
		tagStart := len(data) - backupSnapshotMACSize
		if len(keys) == 0 {
			return BackupSet{}, errs.Detail(ErrAuth,
				"authenticated backup snapshot requires DecodeBackupSetWithMetadataKey | 已认证备份快照需要 DecodeBackupSetWithMetadataKey")
		}
		if !backupMACVerify(keys, data[:tagStart], data[tagStart:]) {
			return BackupSet{}, errs.Detail(ErrAuth, "backup snapshot authentication tag mismatch | 备份快照认证标签不匹配")
		}
	} else if len(keys) > 0 {
		// A caller that supplied a metadata key asked for authentication. A
		// CRC-only snapshot is forgeable by anyone with write access to the
		// backup store, so accepting it would silently defeat the key. Use
		// DecodeBackupSet / RestoreDir explicitly for unauthenticated legacy
		// restores. | 提供元数据密钥的调用方要求认证。仅 CRC 的快照可被任何有备份
		// 存储写权限的人伪造，接受它会静默使密钥失效。需要未认证旧式恢复时请显式使用
		// DecodeBackupSet / RestoreDir。
		return BackupSet{}, errs.Detail(ErrAuth,
			"backup snapshot is not authenticated but a metadata key was supplied | 备份快照未认证但调用方提供了元数据密钥")
	}
	segCount := int(binary.LittleEndian.Uint32(data[bsOffSegmentCount:]))
	gapCount := int(binary.LittleEndian.Uint32(data[bsOffGapCount:]))
	remaining := len(body) - int(backupSnapshotHeaderSize)
	// The container version selects the intended entry width, but a snapshot
	// whose header version was rewritten by tooling must not be misparsed.
	// Accept the alternative width only when it matches the file exactly; when
	// both fit (only possible for zero segments), the version's width wins. |
	// 容器版本选择预期的条目宽度，但头部版本被工具改写过的快照不得误解析。仅当另一种
	// 宽度与文件长度精确匹配时才接受；两者都匹配（只可能为零分段）时以版本宽度为准。
	entrySize := backupSegmentEntrySize
	altSize := backupSegmentEntryV9Size
	if version < 10 {
		entrySize, altSize = backupSegmentEntryV9Size, backupSegmentEntrySize
	}
	fits := func(width int) bool {
		if rem := remaining - segCount*width; rem < 0 || rem%backupGapEntrySize != 0 {
			return false
		}
		return int(backupSnapshotHeaderSize)+segCount*width+gapCount*backupGapEntrySize == len(body)
	}
	if segCount < 0 || gapCount < 0 || remaining < 0 {
		return BackupSet{}, errs.Detail(ErrCorrupt, "backup snapshot section sizes do not match the file | 备份快照各段长度与文件不匹配")
	}
	// Bound the count before any multiplication so a crafted count cannot
	// overflow a 32-bit int in fits(). | 在任何乘法前限制计数，避免构造的计数在
	// fits() 中于 32 位 int 上溢出。
	maxWidth := entrySize
	if altSize > maxWidth {
		maxWidth = altSize
	}
	if segCount > remaining/maxWidth {
		return BackupSet{}, errs.Detail(ErrCorrupt, "backup snapshot segment count %[1]d exceeds the file | 备份快照分段计数 %[1]d 超出文件范围", segCount)
	}
	if !fits(entrySize) && fits(altSize) {
		entrySize = altSize
	}
	// Bound each count before multiplying so a crafted count cannot overflow a
	// 32-bit int and make the size check pass. | 先限制计数再相乘，避免构造的计数
	// 在 32 位 int 上溢出并骗过长度校验。
	if segCount < 0 || gapCount < 0 || remaining < 0 ||
		segCount > remaining/entrySize ||
		gapCount > (remaining-segCount*entrySize)/backupGapEntrySize ||
		int(backupSnapshotHeaderSize)+segCount*entrySize+gapCount*backupGapEntrySize != len(body) {
		return BackupSet{}, errs.Detail(ErrCorrupt, "backup snapshot section sizes do not match the file | 备份快照各段长度与文件不匹配")
	}
	flags := headerFlags &^ formatFlagUnified
	if flags&^metaKnownFlags != 0 {
		return BackupSet{}, errs.Detail(ErrUnsupported, "unknown backup snapshot flags 0x%04x | 未知备份快照 flags 0x%04x", flags, flags)
	}
	set := BackupSet{
		DataVersion:      dataVersion,
		CreatedNano:      int64(binary.LittleEndian.Uint64(data[bsOffCreatedNano:])),
		FirstLSN:         binary.LittleEndian.Uint64(data[bsOffFirstLSN:]),
		LastLSN:          binary.LittleEndian.Uint64(data[bsOffLastLSN:]),
		NextLSN:          binary.LittleEndian.Uint64(data[bsOffNextLSN:]),
		NextSeq:          binary.LittleEndian.Uint64(data[bsOffNextSeq:]),
		CommitSeq:        binary.LittleEndian.Uint64(data[bsOffCommitSeq:]),
		Encrypted:        flags&metaFlagEncrypted != 0,
		Serializable:     flags&metaFlagSerializable != 0,
		DurableHighWater: durableHWM,
		HashAlgorithm:    HashAlgorithm((flags >> metaFlagHashShift) & metaFlagHashMask),
		ActiveKeyID:      binary.LittleEndian.Uint32(data[bsOffActiveKeyID:]),
		ActiveKeyKCV:     binary.LittleEndian.Uint64(data[bsOffActiveKCV:]),
	}
	copy(set.WalID[:], data[bsOffWalID:])
	off := int(backupSnapshotHeaderSize)
	set.Segments = make([]SegmentMeta, segCount)
	for i := 0; i < segCount; i++ {
		e := body[off : off+entrySize]
		set.Segments[i] = SegmentMeta{
			Seq:         binary.LittleEndian.Uint64(e[0:]),
			BaseLSN:     binary.LittleEndian.Uint64(e[8:]),
			LastLSN:     binary.LittleEndian.Uint64(e[16:]),
			Records:     binary.LittleEndian.Uint64(e[24:]),
			Bytes:       binary.LittleEndian.Uint64(e[32:]),
			MinTime:     int64(binary.LittleEndian.Uint64(e[40:])),
			MaxTime:     int64(binary.LittleEndian.Uint64(e[48:])),
			SegmentCRC:  binary.LittleEndian.Uint32(e[56:]),
			IdxCRC:      binary.LittleEndian.Uint32(e[60:]),
			CommitSeq:   binary.LittleEndian.Uint64(e[64:]),
			CreatedNano: int64(binary.LittleEndian.Uint64(e[72:])),
			WalID:       set.WalID,
		}
		if entrySize >= backupSegmentEntrySize {
			copy(set.Segments[i].SegmentHMAC[:], e[backupSegmentHMACOffset:backupSegmentHMACOffset+32])
		}
		off += entrySize
	}
	set.Gaps = make([]BackupGap, gapCount)
	for i := 0; i < gapCount; i++ {
		e := body[off : off+backupGapEntrySize]
		set.Gaps[i] = BackupGap{
			Start: binary.LittleEndian.Uint64(e[0:]),
			End:   binary.LittleEndian.Uint64(e[8:]),
		}
		off += backupGapEntrySize
	}
	if err := validateBackupSet(set); err != nil {
		return BackupSet{}, err
	}
	return set, nil
}

// backupMACVerify accepts tag when any candidate key authenticates data. |
// backupMACVerify 在任意候选密钥能认证 data 时接受 tag。
func backupMACVerify(keys [][]byte, data, tag []byte) bool {
	if len(tag) != backupSnapshotMACSize {
		return false
	}
	for _, key := range keys {
		if len(key) == 0 {
			continue
		}
		want := hmacSHA256(key, metadataMACDomainBackup, data)
		if hmac.Equal(want[:backupSnapshotMACSize], tag) {
			return true
		}
	}
	return false
}

// captureBackupSet builds a consistent set at the current writer boundary. It
// runs on the writer goroutine and never calls user code. | captureBackupSet
// 在写入协程边界构建一致集合；运行于写协程，不调用用户代码。
func (w *WAL) captureBackupSet() *BackupSet {
	w.mu.RLock()
	defer w.mu.RUnlock()
	hash := HashSHA256
	if w.serializableDurable {
		hash = w.hashAlg
	}
	set := &BackupSet{
		WalID: w.walID, CreatedNano: w.createdNano, FirstLSN: w.firstLSN,
		Encrypted: w.encrypted, Serializable: w.serializableDurable,
		DurableHighWater: w.hwmEnabled,
		HashAlgorithm:    hash, ActiveKeyID: w.activeKeyID, ActiveKeyKCV: w.activeKCV,
	}
	if w.metaMAC != nil && w.metaMAC.enabled {
		key, err := w.currentMetadataKey()
		if err != nil {
			// Publishing a CRC-only snapshot after MACs were enabled would be a
			// silent downgrade; poison instead. | 在已启用 MAC 后发布仅含 CRC 的
			// 快照属于静默降级；改为 poison。
			w.setPoison(err)
			return nil
		}
		if len(key) == 0 {
			w.setPoison(errs.Detail(ErrInvalidKey,
				"metadata MAC is enabled but no signing key is available | 元数据 MAC 已启用但没有可用签名密钥"))
			return nil
		}
		// Copy so a later WAL close zeroing derived key material cannot change a
		// snapshot a target still holds. | 复制密钥，避免之后 WAL 关闭清零派生密钥
		// 时改变目标仍持有的快照。
		set.macKey = append([]byte(nil), key...)
	}
	var maxSeq, maxLast uint64
	for _, seg := range w.segments {
		if seg.currentState() != segmentSealed || seg.size <= int64(segmentHeaderSize) {
			continue
		}
		seg.metaMu.RLock()
		m := SegmentMeta{
			Seq: seg.seq, BaseLSN: seg.baseLSN, LastLSN: seg.lastLSN, Records: seg.recordCount,
			Bytes: uint64(seg.size), MinTime: seg.minTime, MaxTime: seg.maxTime,
			SegmentCRC: seg.crc, IdxCRC: seg.idxCRC, CommitSeq: seg.commitSeq,
			CreatedNano: seg.createdNano, WalID: seg.walID,
		}
		seg.metaMu.RUnlock()
		// A purge-all Truncate can leave the active segment with every record
		// below FirstLSN; including it would publish a set that fails its own
		// coverage check. | 清空式 Truncate 可能让活动段的所有记录都低于 FirstLSN；
		// 纳入它会产生无法通过覆盖校验的备份集。
		if m.LastLSN < w.firstLSN {
			continue
		}
		set.Segments = append(set.Segments, m)
		if m.Seq > maxSeq {
			maxSeq = m.Seq
		}
		if m.LastLSN > maxLast {
			maxLast = m.LastLSN
		}
		if m.CommitSeq > set.CommitSeq {
			set.CommitSeq = m.CommitSeq
		}
	}
	sort.Slice(set.Segments, func(i, j int) bool { return set.Segments[i].Seq < set.Segments[j].Seq })
	if len(set.Segments) == 0 {
		set.LastLSN = set.FirstLSN - 1
		set.NextSeq = maxU64(w.nextSeq, 1)
	} else {
		set.LastLSN = maxLast
		// A rotated-but-empty active segment is not captured. Restoring nextSeq
		// above maxSeq+1 would make recovery demand a segment that the backup
		// never contained; the next restore append creates maxSeq+1 instead. |
		// 已轮转但为空的活动段不会被捕获。把 nextSeq 恢复到 maxSeq+1 之上会让恢复
		// 要求备份中不存在的分段；恢复后的下一次追加会创建 maxSeq+1。
		set.NextSeq = maxSeq + 1
	}
	// Preserve the source high water, not just the captured segment tail. A
	// NoSync tail loss or an accepted gap can leave nextLSN/commitSeq above the
	// last sealed record; restoring LastLSN+1 would reuse acknowledged LSNs. |
	// 保留源高水位，而不只是已捕获分段的尾部。NoSync 尾部丢失或已接受缺口会让
	// nextLSN/commitSeq 高于最后封段记录；恢复为 LastLSN+1 会复用已确认的 LSN。
	set.NextLSN = maxU64(w.nextLSN, set.LastLSN+1)
	set.CommitSeq = maxU64(set.CommitSeq, w.commitSeq)
	gaps := newGapSet()
	for _, iv := range w.gaps.snapshot() {
		start, end := iv.Start, iv.End
		if start < set.FirstLSN {
			start = set.FirstLSN
		}
		if end >= set.NextLSN {
			end = set.NextLSN - 1
		}
		if start <= end {
			gaps.add(start, end)
		}
	}
	if set.NextLSN > set.LastLSN+1 {
		gaps.add(set.LastLSN+1, set.NextLSN-1)
	}
	set.Gaps = set.Gaps[:0]
	for _, iv := range gaps.snapshot() {
		set.Gaps = append(set.Gaps, BackupGap{Start: iv.Start, End: iv.End})
	}
	// The version is resolved after the segment list is known: an empty set has
	// no payload to mislabel, while a non-empty v3 set needs durable evidence. |
	// 数据版本在分段列表确定后解析：空集合没有可误标的负载，非空 v3 集合需要持久证据。
	dataVersion, err := backupCaptureDataVersionFor(BackupDataVersion, w.manifest, len(set.Segments) == 0)
	if err != nil {
		w.setPoison(err)
		return nil
	}
	set.DataVersion = dataVersion
	return set
}
