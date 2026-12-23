package wal

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"os"

	"github.com/shibingli/ydx/errs"
)

// Segment attestation layout. A durably sealed segment owns a sibling .att file
// whose HMAC-SHA256 binds the segment identity (sequence, base LSN, creation
// time, walID), its durable size and its payload CRC. The 64-byte segment
// header only carries a CRC32, which anyone with directory access can
// recompute; .att makes a swapped, truncated or edited header detectable
// without reading the whole payload, and a missing .att in an attested
// directory fails closed. |
// 分段认证布局。已持久封印的分段拥有旁挂 .att 文件，其 HMAC-SHA256 绑定分段身份
// （序号、baseLSN、创建时间、walID）、持久长度与负载 CRC。64 字节段头只带 CRC32，
// 任何具备目录写权限的人都能重算；.att 使被替换、截断或改写的段头无需读取整个负载
// 即可被发现，已认证目录中缺失 .att 会失败关闭。
const (
	attestMagic      = "YDXSAT01"
	attestVersion    = FormatVersion
	attestSize       = 128
	attestCRCOffset  = 72
	attestHMACOffset = 80
	attestHMACSize   = sha256.Size
	attestDomain     = "ydx/wal/segment/v1"

	attOffMagic       = 0
	attOffVersion     = 8
	attOffFlags       = 10
	attOffHeaderSize  = 12
	attOffSeq         = 16
	attOffBaseLSN     = 24
	attOffCreatedNano = 32
	attOffSize        = 40
	attOffWalID       = 48
	attOffSegmentCRC  = 64
	attOffKeyID       = 68
	attOffCRC         = 72
	attOffReserved    = 76
	attOffHMAC        = 80
)

// segmentAttestation is one decoded .att file. | segmentAttestation 是一个解码后的 .att 文件。
type segmentAttestation struct {
	version     uint16
	flags       uint16
	seq         uint64
	baseLSN     uint64
	createdNano int64
	size        uint64
	walID       [16]byte
	segmentCRC  uint32
	keyID       uint32
	hmac        [attestHMACSize]byte
}

// encodeSegmentAttestation builds one 128-byte attestation. The CRC covers the
// fixed fields through the key ID; the HMAC covers the fields and that CRC, so
// no published field can be changed without the metadata key. |
// encodeSegmentAttestation 构建一个 128 字节认证文件。CRC 覆盖到 keyID 的定长字段；
// HMAC 覆盖这些字段与该 CRC，因此没有元数据密钥无法修改任何已发布字段。
func encodeSegmentAttestation(a segmentAttestation, mac *metadataMAC) ([]byte, error) {
	if mac == nil || !mac.enabled {
		return nil, errs.Detail(ErrInvalidKey,
			"segment attestation requires a metadata key | 分段认证需要元数据密钥")
	}
	buf := make([]byte, attestSize)
	copy(buf[attOffMagic:], attestMagic)
	binary.LittleEndian.PutUint16(buf[attOffVersion:], attestVersion)
	binary.LittleEndian.PutUint16(buf[attOffFlags:], formatFlagUnified)
	binary.LittleEndian.PutUint32(buf[attOffHeaderSize:], attestSize)
	binary.LittleEndian.PutUint64(buf[attOffSeq:], a.seq)
	binary.LittleEndian.PutUint64(buf[attOffBaseLSN:], a.baseLSN)
	binary.LittleEndian.PutUint64(buf[attOffCreatedNano:], uint64(a.createdNano))
	binary.LittleEndian.PutUint64(buf[attOffSize:], a.size)
	copy(buf[attOffWalID:], a.walID[:])
	binary.LittleEndian.PutUint32(buf[attOffSegmentCRC:], a.segmentCRC)
	binary.LittleEndian.PutUint32(buf[attOffKeyID:], a.keyID)
	binary.LittleEndian.PutUint32(buf[attOffCRC:], checksum(buf[:attestCRCOffset]))
	tag, err := mac.sign(attestDomain, buf[:attOffHMAC], a.keyID)
	if err != nil {
		return nil, err
	}
	if len(tag) < attestHMACSize {
		return nil, errs.Detail(ErrInvalidKey,
			"metadata MAC produced %[1]d bytes for segment attestation | 分段认证的元数据 MAC 仅产生 %[1]d 字节", len(tag))
	}
	copy(buf[attOffHMAC:attOffHMAC+attestHMACSize], tag[:attestHMACSize])
	return buf, nil
}

// decodeSegmentAttestation validates structure, CRC and the full HMAC. A
// verification key is mandatory: an attestation without a configured metadata
// key is an authentication failure, never a CRC-only artifact. |
// decodeSegmentAttestation 校验结构、CRC 与完整 HMAC。校验密钥是必需的：没有配置
// 元数据密钥时认证文件按认证失败处理，绝不降级为仅 CRC 产物。
func decodeSegmentAttestation(data []byte, mac *metadataMAC) (segmentAttestation, error) {
	var a segmentAttestation
	if len(data) != attestSize {
		return a, errs.Detail(ErrAuth, "segment attestation has %[1]d bytes, want %[2]d | 分段认证为 %[1]d 字节，期望 %[2]d",
			len(data), attestSize)
	}
	if string(data[attOffMagic:attOffMagic+8]) != attestMagic {
		return a, errs.Detail(ErrAuth, "bad segment attestation magic | 分段认证 magic 非法")
	}
	version := binary.LittleEndian.Uint16(data[attOffVersion:])
	flags := binary.LittleEndian.Uint16(data[attOffFlags:])
	if got, want := binary.LittleEndian.Uint32(data[attOffCRC:]), checksum(data[:attestCRCOffset]); got != want {
		return a, errs.Detail(ErrAuth, "segment attestation CRC mismatch | 分段认证 CRC 不匹配")
	}
	if err := checkFormatVersion(version, flags); err != nil {
		return a, err
	}
	if version < 10 {
		// .att was introduced with format version 10; an older version claiming
		// one is inconsistent and must not be accepted as evidence. |
		// .att 随格式版本 10 引入；更低版本声称拥有它自相矛盾，不得作为证据接受。
		return a, errs.Detail(ErrUnsupported,
			"segment attestation version %[1]d predates attestation support in %[2]d | 分段认证版本 %[1]d 早于 %[2]d 才引入的认证支持",
			version, FormatVersion)
	}
	if binary.LittleEndian.Uint32(data[attOffHeaderSize:]) != attestSize {
		return a, errs.Detail(ErrUnsupported, "unsupported segment attestation layout | 不支持的分段认证布局")
	}
	if flags&^formatFlagUnified != 0 {
		return a, errs.Detail(ErrUnsupported,
			"segment attestation flags 0x%[1]04x are newer than this reader | 分段认证 flags 0x%[1]04x 高于本读取方支持", flags)
	}
	if binary.LittleEndian.Uint32(data[attOffReserved:]) != 0 {
		return a, errs.Detail(ErrUnsupported,
			"segment attestation reserved field is newer than this reader | 分段认证保留字段高于本读取方支持")
	}
	for _, b := range data[attOffHMAC+attestHMACSize:] {
		if b != 0 {
			return a, errs.Detail(ErrUnsupported,
				"segment attestation tail is newer than this reader | 分段认证尾部高于本读取方支持")
		}
	}
	a.version = version
	a.flags = flags &^ formatFlagUnified
	a.seq = binary.LittleEndian.Uint64(data[attOffSeq:])
	a.baseLSN = binary.LittleEndian.Uint64(data[attOffBaseLSN:])
	a.createdNano = int64(binary.LittleEndian.Uint64(data[attOffCreatedNano:]))
	a.size = binary.LittleEndian.Uint64(data[attOffSize:])
	copy(a.walID[:], data[attOffWalID:])
	a.segmentCRC = binary.LittleEndian.Uint32(data[attOffSegmentCRC:])
	a.keyID = binary.LittleEndian.Uint32(data[attOffKeyID:])
	copy(a.hmac[:], data[attOffHMAC:attOffHMAC+attestHMACSize])
	if a.seq == 0 || a.baseLSN == 0 || a.size < uint64(segmentHeaderSize) || a.walID == ([16]byte{}) {
		return a, errs.Detail(ErrAuth, "segment attestation has invalid identity | 分段认证身份字段非法")
	}
	if !verifyFullMetadataMAC(mac, attestDomain, data[:attOffHMAC], a.hmac[:]) {
		return a, errs.Detail(ErrAuth, "segment attestation authentication tag mismatch | 分段认证标签不匹配")
	}
	return a, nil
}

// verifyFullMetadataMAC accepts a 32-byte HMAC-SHA256 tag when any configured
// key authenticates data. metadataMAC.verify is fixed to the 24-byte metadata
// tag, so full-length artifact tags need this sibling helper. |
// verifyFullMetadataMAC 在任意已配置密钥能认证 data 时接受 32 字节 HMAC-SHA256
// 标签。metadataMAC.verify 固定使用 24 字节元数据标签，因此完整长度产物标签需要
// 这个配套辅助函数。
func verifyFullMetadataMAC(mac *metadataMAC, domain string, data, tag []byte) bool {
	if mac == nil || !mac.enabled || len(tag) != attestHMACSize {
		return false
	}
	for _, key := range mac.candidates {
		if len(key) == 0 {
			continue
		}
		want := hmacSHA256(key, domain, data)
		if hmac.Equal(want[:attestHMACSize], tag) {
			return true
		}
	}
	return false
}

// segmentAttestationMatches reports whether seg has a valid .att bound to its
// summary and to the actual 64-byte segment header. A missing file reports
// (false, nil); a structurally invalid or unauthenticated file reports an
// error. |
// segmentAttestationMatches 返回 seg 是否具有与其摘要及实际 64 字节段头绑定的有效
// .att。文件缺失返回 (false, nil)；结构非法或认证失败返回错误。
func (w *WAL) segmentAttestationMatches(seg *segment) (bool, error) {
	if seg == nil {
		return false, nil
	}
	data, err := readFileLimited(seg.attPath, attestSize)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, errs.WrapDetail(err, ErrStorage, "read segment attestation %s | 读取分段认证 %s 失败", seg.attPath, seg.attPath)
	}
	a, err := decodeSegmentAttestation(data, w.metaMAC)
	if err != nil {
		return false, err
	}
	seg.metaMu.RLock()
	seq, base, created, size, walID, crc := seg.seq, seg.baseLSN, seg.createdNano, seg.size, seg.walID, seg.crc
	seg.metaMu.RUnlock()
	if a.seq != seq || a.baseLSN != base || a.size != uint64(size) ||
		a.walID != walID || a.segmentCRC != crc ||
		(created != 0 && a.createdNano != created) {
		return false, errs.Detail(ErrAuth,
			"segment %[1]d attestation does not match its sealed summary | 分段 %[1]d 认证与封段摘要不匹配", seq)
	}
	h, fileSize, err := readSegmentHeaderFile(seg.path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, errs.WrapDetail(err, ErrCorrupt, "read attested segment %d header | 读取已认证分段 %d 段头失败", seq, seq)
	}
	if h.seq != seq || h.baseLSN != base || h.walID != walID || fileSize != size ||
		(created != 0 && h.createdNano != created) {
		return false, errs.Detail(ErrAuth,
			"segment %[1]d header disagrees with its attestation | 分段 %[1]d 段头与认证不一致", seq)
	}
	return true, nil
}

// attestationKeyID returns the key identity used for a new .att. A derived key
// set needs a concrete ID: recovery may rescan a sealed segment before
// resolveEncryption publishes the active ID, so fall back to the smallest
// derived ID. Verification accepts any candidate key, and SetActiveKey re-signs
// every attestation before a key can be retired. |
// attestationKeyID 返回新 .att 使用的密钥身份。派生密钥集需要具体 ID：恢复可能在
// resolveEncryption 发布活动 ID 之前重扫封段，因此回退到最小派生 ID。校验接受任意
// 候选密钥，且 SetActiveKey 会在密钥退役前重签全部认证。
func (m *metadataMAC) attestationKeyID(preferred uint32) uint32 {
	if m == nil || m.explicit != nil || preferred != 0 {
		return preferred
	}
	best := uint32(0)
	for id := range m.derived {
		if best == 0 || id < best {
			best = id
		}
	}
	return best
}

// writeSegmentAttestation writes seg's sibling .att from its sealed summary. A
// sync write fsyncs the file and directory; callers use it before any durable
// metadata can reference the seal. |
// writeSegmentAttestation 依据封段摘要写出 seg 的旁挂 .att。同步写会 fsync 文件与
// 目录；调用方在任何持久元数据引用该封印前使用它。
func (w *WAL) writeSegmentAttestation(seg *segment, sync bool) error {
	if seg == nil || w.metaMAC == nil || !w.metaMAC.enabled {
		return nil
	}
	seg.metaMu.RLock()
	a := segmentAttestation{
		seq: seg.seq, baseLSN: seg.baseLSN, createdNano: seg.createdNano,
		size: uint64(seg.size), walID: seg.walID, segmentCRC: seg.crc,
		keyID: w.metaMAC.attestationKeyID(w.activeKeyID),
	}
	seg.metaMu.RUnlock()
	if a.size < uint64(segmentHeaderSize) {
		return nil
	}
	data, err := encodeSegmentAttestation(a, w.metaMAC)
	if err != nil {
		return err
	}
	if sync {
		if err := writeFileAtomic(seg.attPath, data, w.opts.fileMode); err != nil {
			return err
		}
	} else if err := writeFileAtomicNoSync(seg.attPath, data, w.opts.fileMode); err != nil {
		return err
	}
	ok, err := w.segmentAttestationMatches(seg)
	if err != nil {
		return err
	}
	if !ok {
		return errs.Detail(ErrAuth, "segment %[1]d attestation failed read-back verification | 分段 %[1]d 认证重读校验失败", seg.seq)
	}
	return nil
}

// attestSealedSegment scans a sealed segment once, proves its payload CRC and
// header identity against the summary, writes its .att, and verifies the file
// by reading it back. It is the migration path for segments sealed before the
// attestation flag existed. |
// attestSealedSegment 对封段执行一次全文件扫描，证明负载 CRC 与段头身份和摘要一致，
// 写出 .att 并重读校验。它是认证标志存在之前封印分段的迁移路径。
func (w *WAL) attestSealedSegment(seg *segment) error {
	if seg == nil {
		return nil
	}
	info, err := os.Stat(seg.path)
	if err != nil {
		if os.IsNotExist(err) {
			return errs.Detail(ErrMissingSegment, "sealed segment %[1]d is missing while attesting | 认证时分段 %[1]d 缺失", seg.seq)
		}
		return errs.WrapDetail(err, ErrStorage, "stat sealed segment %d | 检查封段 %d 失败", seg.seq, seg.seq)
	}
	seg.metaMu.RLock()
	size, wantCRC, created, base, walID := seg.size, seg.crc, seg.createdNano, seg.baseLSN, seg.walID
	seg.metaMu.RUnlock()
	if info.Size() != size {
		return errs.Detail(ErrCorrupt,
			"sealed segment %[1]d is %[2]d bytes, summary says %[3]d | 封段 %[1]d 为 %[2]d 字节，摘要声明 %[3]d",
			seg.seq, info.Size(), size)
	}
	h, fileSize, err := readSegmentHeaderFile(seg.path)
	if err != nil {
		return err
	}
	if fileSize != size || h.seq != seg.seq || h.baseLSN != base || h.walID != walID ||
		(created != 0 && h.createdNano != created) {
		return errs.Detail(ErrCorrupt, "sealed segment %[1]d header identity changed during attestation | 认证期间封段 %[1]d 段头身份改变", seg.seq)
	}
	crc, err := segmentFileCRC(context.Background(), seg.path)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "checksum sealed segment %d | 校验封段 %d 失败", seg.seq, seg.seq)
	}
	if wantCRC != 0 && crc != wantCRC {
		return errs.Detail(ErrCorrupt,
			"sealed segment %[1]d CRC 0x%[2]08x disagrees with summary 0x%[3]08x | 封段 %[1]d CRC 0x%[2]08x 与摘要 0x%[3]08x 不一致",
			seg.seq, crc, wantCRC)
	}
	seg.metaMu.Lock()
	seg.crc = crc
	seg.metaMu.Unlock()
	return w.writeSegmentAttestation(seg, true)
}

// reconcileSegmentAttestations attests every eligible sealed segment on a
// writable metadata-authenticated Open and publishes the sticky flag only after
// every file verified. Segments whose bytes were never proven durable are left
// unattested and clear the flag, because claiming full attestation while an
// unsynced seal exists would be false. |
// reconcileSegmentAttestations 在可写且启用元数据认证的 Open 上为每个合格封段建立
// 认证，并仅在全部文件校验通过后发布粘性标志。字节从未证明持久的分段不会认证并会
// 清除该标志，因为存在未同步封印时声称完整认证是不真实的。
func (w *WAL) reconcileSegmentAttestations() error {
	if w.opts.readOnly || w.dir == "" || w.metaMAC == nil || !w.metaMAC.enabled {
		return nil
	}
	if w.attested {
		// Recovery enforced every sealed summary already; nothing changed. |
		// 恢复阶段已强制校验了每个封段摘要，状态未变。
		return nil
	}
	all := true
	wrote := false
	w.mu.RLock()
	segs := append([]*segment(nil), w.segments...)
	w.mu.RUnlock()
	for _, seg := range segs {
		if seg == nil {
			continue
		}
		if seg.missing {
			// An accepted ghost has no bytes to attest; never publish full
			// attestation while a live summary has no file. |
			// 已接受幽灵段没有可认证的字节；存在无文件存活摘要时绝不发布完整认证。
			all = false
			continue
		}
		if seg.currentState() != segmentSealed {
			continue
		}
		seg.metaMu.RLock()
		synced, size := seg.syncedSeal, seg.size
		seg.metaMu.RUnlock()
		if !synced || size < int64(segmentHeaderSize) {
			all = false
			continue
		}
		ok, err := w.segmentAttestationMatches(seg)
		if err != nil {
			return err
		}
		if ok {
			continue
		}
		if err := w.attestSealedSegment(seg); err != nil {
			return err
		}
		wrote = true
	}
	if wrote {
		// Creating an attestation is an on-disk metadata migration; report it so
		// a replica gate does not treat the directory as untouched. |
		// 创建认证属于磁盘元数据迁移；记录下来，避免副本门禁把目录当作未改动。
		w.noteOldFormatVersion(0)
	}
	if all {
		w.attested = true
	}
	return nil
}

// verifyAttestedSealedSegments enforces the sticky attestation flag at recovery
// time: every durable sealed segment must carry a valid .att. A missing or
// mismatched file fails closed with ErrAuth instead of falling back to the
// CRC-only segment header. |
// verifyAttestedSealedSegments 在恢复期强制粘性认证标志：每个已持久封印的分段都
// 必须带有有效 .att。缺失或不匹配会以 ErrAuth 失败关闭，而不是退回仅 CRC 的段头。
func (w *WAL) verifyAttestedSealedSegments() error {
	if !w.attested || w.dir == "" || w.metaMAC == nil || !w.metaMAC.enabled {
		return nil
	}
	for _, seg := range w.segments {
		if seg == nil || seg.currentState() != segmentSealed || seg.missing {
			continue
		}
		seg.metaMu.RLock()
		synced, size := seg.syncedSeal, seg.size
		seg.metaMu.RUnlock()
		if !synced || size < int64(segmentHeaderSize) {
			continue
		}
		ok, err := w.segmentAttestationMatches(seg)
		if err != nil {
			return errs.Detail(ErrAuth,
				"sealed segment %[1]d has an invalid attestation: %[2]v | 封段 %[1]d 的认证无效：%[2]v", seg.seq, err)
		}
		if !ok {
			return errs.Detail(ErrAuth,
				"sealed segment %[1]d is missing a valid .att in an attested directory | 已认证目录中的封段 %[1]d 缺少有效 .att", seg.seq)
		}
	}
	return nil
}

// writeRestoredSegmentAttestation publishes .att for a segment that restore
// copied and CRC-verified. The restored directory must not depend on a backup
// directory's .att bytes: restore regenerates them under the restore key. |
// writeRestoredSegmentAttestation 为恢复复制并通过 CRC 校验的分段发布 .att。
// 恢复目录不得依赖备份目录的 .att 字节：恢复会在恢复密钥下重新生成。
func writeRestoredSegmentAttestation(path string, meta SegmentMeta, mac *metadataMAC, keyID uint32) error {
	if mac == nil || !mac.enabled {
		return nil
	}
	a := segmentAttestation{
		seq: meta.Seq, baseLSN: meta.BaseLSN, createdNano: meta.CreatedNano,
		size: meta.Bytes, walID: meta.WalID, segmentCRC: meta.SegmentCRC,
		keyID: mac.attestationKeyID(keyID),
	}
	data, err := encodeSegmentAttestation(a, mac)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		return err
	}
	got, err := readFileLimited(path, attestSize)
	if err != nil {
		return err
	}
	decoded, err := decodeSegmentAttestation(got, mac)
	if err != nil {
		return err
	}
	if decoded.seq != a.seq || decoded.baseLSN != a.baseLSN || decoded.size != a.size ||
		decoded.walID != a.walID || decoded.segmentCRC != a.segmentCRC {
		return errs.Detail(ErrAuth, "restored segment %[1]d attestation read-back mismatch | 恢复分段 %[1]d 认证重读不一致", meta.Seq)
	}
	return nil
}

// resignSegmentAttestations rewrites every sealed segment's .att under the
// current active key, mirroring manifest and sidecar re-signing after a key
// rotation. Explicit metadata keys never rotate, so they are skipped. |
// resignSegmentAttestations 用当前活动密钥重写每个封段的 .att，与密钥轮换后重签
// MANIFEST 和侧车一致。显式元数据密钥不轮换，因此跳过。
func (w *WAL) resignSegmentAttestations() error {
	if w.metaMAC == nil || !w.metaMAC.enabled || w.metaMAC.explicit != nil {
		return nil
	}
	w.mu.RLock()
	segs := append([]*segment(nil), w.segments...)
	w.mu.RUnlock()
	for _, seg := range segs {
		if seg == nil || seg.missing || seg.currentState() != segmentSealed {
			continue
		}
		seg.metaMu.RLock()
		synced, size := seg.syncedSeal, seg.size
		seg.metaMu.RUnlock()
		if !synced || size < int64(segmentHeaderSize) {
			continue
		}
		if err := w.writeSegmentAttestation(seg, true); err != nil {
			return err
		}
	}
	return nil
}
