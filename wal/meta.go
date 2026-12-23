package wal

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"

	"github.com/shibingli/ydx/errs"
)

// META layout constants. | META 布局常量。
const (
	metaMagic      = "YDXMETA1"
	metaHeaderSize = uint32(128)
	metaSlotSize   = 128
	metaFileSize   = 256
	metaCRCOffset  = 124
	// metaMACOffset and metaMACSize locate the truncated HMAC-SHA256 tag inside
	// the reserved area. | metaMACOffset 与 metaMACSize 定位保留区内的截断
	// HMAC-SHA256 标签。
	metaMACOffset = 100
	metaMACSize   = metadataMACSize

	metaFlagEncrypted    = uint16(1 << 0)
	metaFlagSerializable = uint16(1 << 1)
	metaFlagHashShift    = 2
	metaFlagHashMask     = uint16(0x3)
	// metaFlagAnchor records that a recovery anchor existed when this META
	// generation was written; it lets clean opens skip an anchor stat. |
	// metaFlagAnchor 记录写入本 META 代次时恢复锚点已存在，使干净打开可以跳过
	// 一次锚点 stat。
	metaFlagAnchor = uint16(1 << 4)
	// metaFlagDurableHWM records that the WAL maintains the TAIL high-water
	// witness. The bit is sticky: it may be added but never cleared, so a later
	// Open cannot silently drop rollback detection. Bit 5 stays unknown so the
	// historical transition-rule test continues to exercise an unknown bit. |
	// metaFlagDurableHWM 记录 WAL 维护 TAIL 高水位见证。该位具有粘性：只可新增、
	// 绝不清除，避免后续 Open 静默放弃回滚检测。bit5 保持未知，使历史迁移规则测试
	// 仍覆盖未知位。
	metaFlagDurableHWM = uint16(1 << 6)
	// metaFlagAuthenticated is a sticky marker written with every authenticated
	// META slot and anchor. It lets recovery distinguish a directory that was once
	// protected by metadata MACs from a pre-MAC directory, so replacing all
	// authenticated slots with CRC-only slots cannot silently downgrade it. |
	// metaFlagAuthenticated 随每个已认证 META 槽与锚点写入，具有粘性。它让恢复区分
	// “曾经受元数据 MAC 保护”的目录与 MAC 之前的目录，使把全部已认证槽替换为仅 CRC
	// 的仅 CRC 槽无法静默降级。
	metaFlagAuthenticated = uint16(1 << 7)
	// metaFlagAttested records that every durable sealed segment in this
	// directory has a verified sibling .att attestation at the current format
	// version. The bit is sticky: it may be added but never cleared, so a later
	// open cannot silently drop segment-header authentication. It is only set
	// after every eligible .att write was synchronized and read back. |
	// metaFlagAttested 记录本目录内每个已持久封印的分段都具有当前格式版本且校验通过的
	// 旁挂 .att。该位具有粘性：只可新增、绝不清除，避免后续打开静默放弃段头认证。
	// 只有全部合格 .att 写入同步并重读校验通过后才会置位。
	metaFlagAttested = uint16(1 << 8)
	metaKnownFlags   = uint16(0x81DF)
)

// META field offsets inside one 128-byte slot. | 单个 128 字节槽内的字段偏移。
const (
	metaOffMagic        = 0
	metaOffVersion      = 8
	metaOffFlags        = 10
	metaOffHeaderSize   = 12
	metaOffGeneration   = 16
	metaOffNextSeq      = 24
	metaOffNextLSN      = 32
	metaOffWalID        = 40
	metaOffActiveKeyID  = 56
	metaOffCreatedNano  = 60
	metaOffFirstLSN     = 68
	metaOffCommitSeq    = 76
	metaOffGapFloor     = 84
	metaOffActiveKeyKCV = 92
	metaOffReserved     = 100
)

// zeroMetaSlot is the all-zero slot used for torn-slot detection. | zeroMetaSlot
// 是用于撕裂槽检测的全零槽。
var zeroMetaSlot [metaSlotSize]byte

// metaState is the complete META state. | metaState 是完整的 META 状态。
type metaState struct {
	generation   uint64
	nextSeq      uint64
	nextLSN      uint64
	createdNano  int64
	firstLSN     uint64
	commitSeq    uint64
	gapFloor     uint64
	activeKeyKCV uint64
	walID        [16]byte
	activeKeyID  uint32
	flags        uint16
}

// encrypted reports the WAL encryption policy. | encrypted 返回 WAL 加密策略。
func (m metaState) encrypted() bool { return m.flags&metaFlagEncrypted != 0 }

// serializable reports whether write-key digests are persisted. | serializable
// 返回是否持久化写键摘要。
func (m metaState) serializable() bool { return m.flags&metaFlagSerializable != 0 }

// hashAlgorithm returns the persisted write-key digest algorithm. | hashAlgorithm
// 返回持久化的写键摘要算法。
func (m metaState) hashAlgorithm() HashAlgorithm {
	return HashAlgorithm((m.flags >> metaFlagHashShift) & metaFlagHashMask)
}

// setHashAlgorithm stores the write-key digest algorithm in flags. | setHashAlgorithm
// 把写键摘要算法写入 flags。
func (m *metaState) setHashAlgorithm(h HashAlgorithm) {
	m.flags &^= metaFlagHashMask << metaFlagHashShift
	m.flags |= (uint16(h) & metaFlagHashMask) << metaFlagHashShift
}

// encodeMetaSlot encodes one slot and computes its CRC. | encodeMetaSlot 编码一个槽并计算 CRC。
func encodeMetaSlot(dst []byte, st metaState) {
	for i := range dst[:metaSlotSize] {
		dst[i] = 0
	}
	copy(dst[metaOffMagic:], metaMagic)
	binary.LittleEndian.PutUint16(dst[metaOffVersion:], FormatVersion)
	binary.LittleEndian.PutUint16(dst[metaOffFlags:], st.flags|formatFlagUnified)
	binary.LittleEndian.PutUint32(dst[metaOffHeaderSize:], metaHeaderSize)
	binary.LittleEndian.PutUint64(dst[metaOffGeneration:], st.generation)
	binary.LittleEndian.PutUint64(dst[metaOffNextSeq:], st.nextSeq)
	binary.LittleEndian.PutUint64(dst[metaOffNextLSN:], st.nextLSN)
	copy(dst[metaOffWalID:], st.walID[:])
	binary.LittleEndian.PutUint32(dst[metaOffActiveKeyID:], st.activeKeyID)
	binary.LittleEndian.PutUint64(dst[metaOffCreatedNano:], uint64(st.createdNano))
	binary.LittleEndian.PutUint64(dst[metaOffFirstLSN:], st.firstLSN)
	binary.LittleEndian.PutUint64(dst[metaOffCommitSeq:], st.commitSeq)
	binary.LittleEndian.PutUint64(dst[metaOffGapFloor:], st.gapFloor)
	binary.LittleEndian.PutUint64(dst[metaOffActiveKeyKCV:], st.activeKeyKCV)
	binary.LittleEndian.PutUint32(dst[metaCRCOffset:], checksum(dst[:metaCRCOffset]))
}

// encodeMetaSlotMAC encodes one authenticated META slot. The tag covers every
// published field from the magic through activeKeyKCV; the trailing CRC then
// covers the fields and the tag so a torn or altered slot fails structure
// checks before authentication. | encodeMetaSlotMAC 编码一个已认证的 META 槽。
// 标签覆盖从 magic 到 activeKeyKCV 的全部已发布字段；尾部 CRC 随后覆盖字段与标签，
// 使撕裂或改动的槽在认证前先失败结构校验。
func encodeMetaSlotMAC(dst []byte, st metaState, mac *metadataMAC) error {
	st.flags |= metaFlagAuthenticated
	encodeMetaSlot(dst, st)
	tag, err := mac.sign(metadataMACDomainMeta, dst[:metaMACOffset], st.activeKeyID)
	if err != nil {
		return err
	}
	if len(tag) == 0 {
		return errs.Detail(ErrInvalidKey, "metadata MAC is enabled but no signing key is available | 元数据 MAC 已启用但没有可用签名密钥")
	}
	copy(dst[metaMACOffset:metaMACOffset+metaMACSize], tag[:metaMACSize])
	binary.LittleEndian.PutUint32(dst[metaCRCOffset:], checksum(dst[:metaCRCOffset]))
	return nil
}

// decodeMetaSlot decodes one unauthenticated slot. A valid=false slot is torn
// or zero-filled and may be ignored; an error means the slot is structurally
// unsupported, authenticated without a key, or corrupt. | decodeMetaSlot 解码
// 一个未认证槽。valid=false 表示槽是撕裂或全零，可忽略；返回错误表示槽结构不受
// 支持、需要认证但没有密钥，或已损坏。
func decodeMetaSlot(slot []byte) (metaState, bool, error) {
	return decodeMetaSlotWithMAC(slot, nil)
}

// decodeMetaSlotWithMAC decodes one slot and verifies its CRC and, when the
// authenticated flag is set, its HMAC. A MAC failure is fatal: the caller must never fall back to a CRC-only
// interpretation of a slot that claims authentication. | decodeMetaSlotWithMAC
// 解码一个槽并校验 CRC；带认证标志的槽还要校验 HMAC。MAC 失败是致命错误：调用方绝不把
// 声称已认证的槽退回为仅校验 CRC 的解释。
func decodeMetaSlotWithMAC(slot []byte, mac *metadataMAC) (metaState, bool, error) {
	if len(slot) < metaSlotSize {
		return metaState{}, false, nil
	}
	if bytes.Equal(slot[:metaSlotSize], zeroMetaSlot[:]) {
		return metaState{}, false, nil
	}
	if string(slot[metaOffMagic:metaOffMagic+8]) != metaMagic {
		return metaState{}, false, nil
	}
	version := binary.LittleEndian.Uint16(slot[metaOffVersion:])
	headerSize := binary.LittleEndian.Uint32(slot[metaOffHeaderSize:])
	// CRC before version interpretation: a single corrupted version bit must not
	// invalidate an otherwise intact redundant slot. A valid CRC with a future
	// version is a genuine forward-format slot; a bad CRC is a torn slot. |
	// 在解释版本前校验 CRC：单个版本位损坏不得让本来完好的冗余槽失效。CRC 有效且
	// 版本更高才是真正的向前格式槽；CRC 无效属于撕裂槽。
	if got, want := binary.LittleEndian.Uint32(slot[metaCRCOffset:]), checksum(slot[:metaCRCOffset]); got != want {
		return metaState{}, false, nil
	}
	flags := binary.LittleEndian.Uint16(slot[metaOffFlags:])
	// Version before layout: a future layout must be ErrUnsupported rather than
	// ignored as a damaged slot. | 先解释版本再解释布局：未来布局必须返回
	// ErrUnsupported，而不是被当作损坏槽忽略。
	if err := checkFormatVersion(version, flags); err != nil {
		return metaState{}, false, err
	}
	if headerSize != metaHeaderSize {
		return metaState{}, false, nil
	}
	if flags&metaFlagAuthenticated != 0 {
		if mac == nil || !mac.enabled {
			return metaState{}, false, errs.Detail(ErrAuth, "authenticated META requires WithMetadataKey or WithMetadataMAC | 已认证 META 需要 WithMetadataKey 或 WithMetadataMAC")
		}
		if !mac.verify(metadataMACDomainMeta, slot[:metaMACOffset], slot[metaMACOffset:metaMACOffset+metaMACSize]) {
			return metaState{}, false, errs.Detail(ErrAuth, "META authentication tag mismatch | META 认证标签不匹配")
		}
	}
	var st metaState
	st.flags = flags &^ formatFlagUnified
	st.generation = binary.LittleEndian.Uint64(slot[metaOffGeneration:])
	st.nextSeq = binary.LittleEndian.Uint64(slot[metaOffNextSeq:])
	st.nextLSN = binary.LittleEndian.Uint64(slot[metaOffNextLSN:])
	copy(st.walID[:], slot[metaOffWalID:])
	st.activeKeyID = binary.LittleEndian.Uint32(slot[metaOffActiveKeyID:])
	st.createdNano = int64(binary.LittleEndian.Uint64(slot[metaOffCreatedNano:]))
	st.firstLSN = binary.LittleEndian.Uint64(slot[metaOffFirstLSN:])
	st.commitSeq = binary.LittleEndian.Uint64(slot[metaOffCommitSeq:])
	st.gapFloor = binary.LittleEndian.Uint64(slot[metaOffGapFloor:])
	st.activeKeyKCV = binary.LittleEndian.Uint64(slot[metaOffActiveKeyKCV:])
	if st.flags&^metaKnownFlags != 0 {
		return metaState{}, false, errs.Detail(ErrUnsupported, "unknown META flags 0x%04x | 未知 META flags 0x%04x", st.flags, st.flags)
	}
	hashAlg := (st.flags >> metaFlagHashShift) & metaFlagHashMask
	if st.flags&metaFlagSerializable == 0 && hashAlg != 0 {
		return metaState{}, false, errs.Detail(ErrCorrupt, "META hash algorithm set without serializable durability | META 未启用可串行化持久化却设置了哈希算法")
	}
	if hashAlg > uint16(HashSM3) {
		return metaState{}, false, errs.Detail(ErrCorrupt, "unknown META hash algorithm %[1]d | 未知 META 哈希算法 %[1]d", hashAlg)
	}
	if (st.flags&metaFlagEncrypted != 0) != (st.activeKeyID != 0) {
		return metaState{}, false, errs.Detail(ErrCipherMismatch, "META encryption flag and activeKeyID disagree | META 加密标志与 activeKeyID 不一致")
	}
	if st.generation == 0 || st.nextSeq == 0 || st.firstLSN == 0 {
		return metaState{}, false, errs.Detail(ErrCorrupt, "META has zero generation/nextSeq/firstLSN | META 的 generation/nextSeq/firstLSN 为零")
	}
	if st.nextLSN < st.firstLSN {
		return metaState{}, false, errs.Detail(ErrCorrupt, "META nextLSN %[1]d is below firstLSN %[2]d | META nextLSN %[1]d 小于 firstLSN %[2]d",
			st.nextLSN, st.firstLSN)
	}
	if st.walID == ([16]byte{}) {
		return metaState{}, false, errs.Detail(ErrCorrupt, "META walID is zero | META walID 为零")
	}
	return st, true, nil
}

// metaSlotRecord is one valid slot found during Open. | metaSlotRecord 是 Open 期间发现的一个有效槽。
type metaSlotRecord struct {
	state   metaState
	raw     [metaSlotSize]byte
	file    int
	slot    int
	version uint16
}

// metaFile is one of META or META.mirror. | metaFile 是 META 或 META.mirror 之一。
type metaFile struct {
	f        *os.File
	path     string
	state    metaState
	current  int
	exists   bool
	hasValid bool
	version  uint16
}

// metaStore owns the two mirrored META files. It is written by exactly one
// goroutine at a time. | metaStore 管理两个镜像 META 文件；同一时刻只有一个协程写入。
type metaStore struct {
	files    [2]*metaFile
	mac      *metadataMAC
	dir      string
	state    metaState
	fileMode os.FileMode
	hasState bool
	// macSeen records that at least one slot was authenticated in this store;
	// it lets recovery require the same protection from the anchor and TAIL. |
	// macSeen 记录本存储至少有一个槽已认证，使恢复对锚点与 TAIL 要求同等保护。
	macSeen bool
	// upgrade forces one rewrite when the selected slot is older than preferred. |
	// upgrade 在选中的槽低于 preferred 时强制重写一次。
	upgrade bool
	// sawOldVersion records a valid slot written below FormatVersion. A writable
	// Open rewrites both slots at the current version before serving. |
	// sawOldVersion 记录发现低于 FormatVersion 的有效槽；可写 Open 在服务前把两个
	// 槽重写为当前版本。
	sawOldVersion bool
	// oldVersion is the lowest valid slot version below FormatVersion. | oldVersion
	// 是低于 FormatVersion 的最低有效槽版本。
	oldVersion uint16
	// forceRewrite requires writing both slots with one generation, so a
	// sanctioned NoSync rollback does not leave an older higher-generation slot
	// that the next Open would reject. | forceRewrite 要求把同一代次写入两个槽，
	// 避免被允许的 NoSync 回退在旧槽留下更高代次，导致下次打开被拒绝。
	forceRewrite bool
	// untrusted marks a state loaded from a CRC-only META that recovery refused
	// to trust in an authenticated directory. Transition checks compare against
	// attacker-controlled watermarks, so the next write must only preserve the
	// generation ordering and then replace the untrusted state. |
	// untrusted 标记从仅 CRC META 读取、但恢复在已认证目录中拒绝信任的状态。
	// 代次转换检查会比较受攻击者控制的水位，因此下一次写入只保留代次顺序，随后替换
	// 该不可信状态。
	untrusted bool
}

// markUntrusted prevents watermark transition checks against a CRC-only state
// that recovery rejected. Generation ordering is still enforced by write. |
// markUntrusted 阻止针对恢复拒绝的仅 CRC 状态进行水位转换检查；写入仍强制代次顺序。
func (s *metaStore) markUntrusted() {
	if s != nil {
		s.untrusted = true
	}
}

// openMetaStore reads both META files and selects the newest valid generation. | openMetaStore
// 读取两个 META 文件并选择最新的有效代。An optional metadata MAC verifier
// authenticates flagged slots; an authenticated slot without a usable key fails
// closed. | 可选的元数据 MAC 校验器认证带标志的槽；已认证槽没有可用密钥时失败关闭。
func openMetaStore(dir string, fileMode os.FileMode, macs ...*metadataMAC) (*metaStore, error) {
	s := &metaStore{
		dir:      dir,
		fileMode: fileMode,
		files: [2]*metaFile{
			{path: filepath.Join(dir, metaFileName)},
			{path: filepath.Join(dir, metaMirrorName)},
		},
	}
	if len(macs) > 0 {
		s.mac = macs[0]
	}
	var records [4]metaSlotRecord
	nrec := 0
	anyMAC := false
	var buf [metaFileSize + 1]byte
	for i, mf := range s.files {
		f, err := openMetadataRead(mf.path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, errs.WrapDetail(err, ErrStorage, "open %s | 打开 %s 失败", mf.path, mf.path)
		}
		n, readErr := f.ReadAt(buf[:], 0)
		_ = f.Close()
		if readErr != nil && readErr != io.EOF {
			return nil, errs.WrapDetail(readErr, ErrStorage, "read %s | 读取 %s 失败", mf.path, mf.path)
		}
		data := buf[:n]
		mf.exists = true
		if len(data) > metaFileSize {
			// A future writer may have grown the slot layout. Fail closed instead
			// of silently rewriting it as the current size; an overgrown file with
			// a known version is merely a damaged or extended copy and may be
			// ignored. | 未来写者可能扩展了槽布局。必须失败关闭，而不是静默按当前
			// 大小重写；版本已知的超长文件只是损坏或扩展副本，可以忽略。
			if len(data) >= metaSlotSize && string(data[metaOffMagic:metaOffMagic+8]) == metaMagic {
				if v := binary.LittleEndian.Uint16(data[metaOffVersion:]); v > FormatVersion {
					return nil, errs.Detail(ErrUnsupported,
						"META version %[1]d is newer than %[2]d | META 版本 %[1]d 高于 %[2]d", v, FormatVersion)
				}
			}
			continue
		}
		haveBest := false
		for slot := 0; slot < 2; slot++ {
			off := slot * metaSlotSize
			if off+metaSlotSize > len(data) {
				continue
			}
			state, valid, err := decodeMetaSlotWithMAC(data[off:off+metaSlotSize], s.mac)
			if err != nil {
				return nil, err
			}
			if !valid {
				continue
			}
			version := binary.LittleEndian.Uint16(data[off+metaOffVersion:])
			if version < FormatVersion {
				s.sawOldVersion = true
				if s.oldVersion == 0 || version < s.oldVersion {
					s.oldVersion = version
				}
			}
			if state.flags&metaFlagAuthenticated != 0 {
				anyMAC = true
			}
			records[nrec] = metaSlotRecord{
				state: state, file: i, slot: slot,
				version: version,
			}
			copy(records[nrec].raw[:], data[off:off+metaSlotSize])
			nrec++
			if !haveBest || state.generation > mf.state.generation {
				mf.hasValid = true
				mf.current = slot
				mf.state = state
				mf.version = version
				haveBest = true
			}
		}
	}
	if nrec == 0 {
		return s, nil
	}
	// Find the newest generation (ties prefer file then slot order). | 找出最新
	// generation；同代按文件、槽顺序取首个。
	top := 0
	for i := 1; i < nrec; i++ {
		if records[i].state.generation > records[top].state.generation {
			top = i
		}
	}
	// An authenticated generation is a monotonic marker: a newer CRC-only slot
	// can only be a downgrade attempt, never a legitimate write. |
	// 已认证代次是单调标记：更新却仅含 CRC 的槽只可能是降级尝试，绝不是合法写入。
	if anyMAC && records[top].state.flags&metaFlagAuthenticated == 0 {
		return nil, errs.Detail(ErrAuth, "META generation %[1]d is newer than an authenticated slot but lacks a MAC | META 代次 %[1]d 比已认证槽更新却缺少 MAC",
			records[top].state.generation)
	}
	for i := 0; i < nrec; i++ {
		if i == top || records[i].state.generation != records[top].state.generation {
			continue
		}
		if !bytes.Equal(records[i].raw[:], records[top].raw[:]) {
			return nil, errs.Detail(ErrCorrupt, "META slots at generation %[1]d differ | generation %[1]d 的 META 槽内容不一致",
				records[top].state.generation)
		}
	}
	// Validate the newest against the next-newest distinct generation. | 用次新
	// 的不同 generation 校验最新代。
	next := -1
	for i := 0; i < nrec; i++ {
		if records[i].state.generation >= records[top].state.generation {
			continue
		}
		if next < 0 || records[i].state.generation > records[next].state.generation {
			next = i
		}
	}
	if next >= 0 {
		if err := checkMetaTransition(records[top].state, records[next].state); err != nil {
			return nil, err
		}
	}
	s.state = records[top].state
	s.hasState = true
	s.macSeen = anyMAC
	s.upgrade = false
	if s.sawOldVersion {
		// Both slots must move to the current version before any append; a
		// half-migrated pair would keep an old slot authoritative. |
		// 任何追加前两个槽都必须迁移到当前版本；只迁移一半会让旧槽继续权威。
		s.forceRewrite = true
	}
	return s, nil
}

// metaStatesEqual compares every persisted META field. | metaStatesEqual 比较所有
// 持久化 META 字段。
func metaStatesEqual(a, b metaState) bool {
	return a.generation == b.generation && a.nextSeq == b.nextSeq &&
		a.nextLSN == b.nextLSN && a.createdNano == b.createdNano &&
		a.firstLSN == b.firstLSN && a.commitSeq == b.commitSeq &&
		a.gapFloor == b.gapFloor && a.activeKeyKCV == b.activeKeyKCV &&
		a.walID == b.walID && a.activeKeyID == b.activeKeyID &&
		a.flags == b.flags
}

// verifyMetaFormat re-reads both META files after a version migration and
// compares the authoritative fields with the in-memory state. |
// verifyMetaFormat 在版本迁移后重读两个 META 文件，并把权威字段与内存状态比较。
func (w *WAL) verifyMetaFormat() error {
	if w.meta == nil || !w.meta.sawOldVersion {
		return nil
	}
	check, err := openMetaStore(w.dir, w.opts.fileMode, w.metaMAC)
	if err != nil {
		return err
	}
	if check.sawOldVersion || !check.hasState {
		return errs.Detail(ErrCorrupt, "META migration did not reach the current version | META 迁移未到达当前版本")
	}
	want, got := w.meta.state, check.state
	if want.walID != got.walID || want.nextLSN != got.nextLSN ||
		want.nextSeq != got.nextSeq || want.firstLSN != got.firstLSN ||
		want.commitSeq != got.commitSeq || want.gapFloor != got.gapFloor ||
		want.activeKeyID != got.activeKeyID || want.activeKeyKCV != got.activeKeyKCV ||
		want.flags != got.flags {
		return errs.Detail(ErrCorrupt, "META migration verification mismatch | META 迁移校验不一致")
	}
	w.meta.sawOldVersion = false
	return nil
}

// checkMetaTransition rejects generation/flag/high-water rollback. On an
// existing WAL a flag bit may never be cleared; the only permitted additions
// are the anchor and durable-high-water bits at any time and, on an empty WAL,
// serializable durability or encryption turning from off to on. The digest
// algorithm may only change while serializable durability itself is being
// enabled, because persisted write-key digests of different algorithms must
// never be mixed. | checkMetaTransition 拒绝代次/标志/高水位回退。已有 WAL 上任何
// 标志位都不得被清除；唯一允许新增的是任意时刻的锚点位与持久高水位位，以及空 WAL
// 上可串行化持久化位或加密位由 0 置 1。哈希算法只能在同时启用可串行化持久化时
// 确定，绝不能混用不同算法的持久写键摘要。
func checkMetaTransition(newer, older metaState) error {
	if newer.walID != older.walID {
		return errs.Detail(ErrCorrupt, "META walID changed across generations | META walID 跨代改变")
	}
	if newer.flags != older.flags {
		if newer.flags&older.flags != older.flags {
			return errs.Detail(ErrCorrupt, "META flags were cleared across generations | META flags 跨代被清除")
		}
		added := newer.flags &^ older.flags
		allowed := metaFlagAnchor | metaFlagDurableHWM | metaFlagAuthenticated | metaFlagAttested
		enableSerializable := added&metaFlagSerializable != 0
		if enableSerializable {
			// SHA256 is encoded as 0, so only nonzero hash bits are additions. |
			// SHA256 编码为 0，因此只有非零哈希位才是新增位。
			allowed |= metaFlagSerializable | (metaFlagHashMask << metaFlagHashShift)
		}
		if added&metaFlagEncrypted != 0 {
			allowed |= metaFlagEncrypted
		}
		if added&^allowed != 0 {
			return errs.Detail(ErrCorrupt, "META flags changed across generations | META flags 跨代改变")
		}
		if enableSerializable || added&metaFlagEncrypted != 0 {
			empty := newer.nextLSN == older.nextLSN && newer.firstLSN == older.firstLSN && newer.commitSeq == older.commitSeq
			if !empty {
				return errs.Detail(ErrCorrupt, "META flags changed on a non-empty WAL | 非空 WAL 上 META flags 发生改变")
			}
		}
	}
	if newer.nextSeq < older.nextSeq || newer.nextLSN < older.nextLSN ||
		newer.firstLSN < older.firstLSN || newer.commitSeq < older.commitSeq ||
		newer.gapFloor < older.gapFloor {
		return errs.Detail(ErrCorrupt, "META high-water mark rolled back | META 高水位回退")
	}
	return nil
}

// encodeStoreSlot encodes st at the unified format version. | encodeStoreSlot
// 以统一格式版本编码 st。
func (s *metaStore) encodeStoreSlot(dst []byte, st metaState) error {
	if s.mac != nil && s.mac.enabled {
		return encodeMetaSlotMAC(dst, st, s.mac)
	}
	encodeMetaSlot(dst, st)
	return nil
}

// write persists st with a new generation. | write 以新 generation 持久化 st。
func (s *metaStore) write(st metaState) error {
	if s.mac != nil && s.mac.enabled {
		st.flags |= metaFlagAuthenticated
	}
	if s.hasState {
		if !s.untrusted {
			if err := checkMetaTransition(st, s.state); err != nil {
				return err
			}
		}
		if st.generation <= s.state.generation {
			st.generation = s.state.generation + 1
		}
	} else if st.generation == 0 {
		st.generation = 1
	}
	if st.walID == ([16]byte{}) {
		return errs.Detail(ErrCorrupt, "refusing to persist zero walID | 拒绝持久化全零 walID")
	}
	var slot [metaSlotSize]byte
	if err := s.encodeStoreSlot(slot[:], st); err != nil {
		return err
	}
	// Verify the encoded slot before overwriting either file, so an encoding bug
	// cannot destroy the last good copy. | 覆盖任一文件前校验编码槽，使编码缺陷不会
	// 破坏最后一份好副本。
	if got, ok, err := decodeMetaSlotWithMAC(slot[:], s.mac); err != nil || !ok || !metaStatesEqual(got, st) {
		if err != nil {
			return err
		}
		return errs.Detail(ErrCorrupt, "encoded META slot failed verification | 编码后的 META 槽校验失败")
	}
	var firstErr error
	committed := false
	for _, mf := range s.files {
		var err error
		if mf.hasValid {
			err = s.writeSlot(mf, slot[:])
		} else {
			err = s.createMetaFile(mf, slot[:])
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		mf.hasValid = true
		mf.state = st
		mf.version = FormatVersion
		if !committed {
			s.state = st
			s.hasState = true
			committed = true
		}
	}
	if committed {
		s.upgrade = false
		s.untrusted = false
	}
	return firstErr
}

// writeBoth persists one state into both slots of both META files. It is used
// only after a sanctioned NoSync rollback: leaving the previous generation's
// higher high-water in the alternate slot would fail the next transition check.
// | writeBoth 把同一状态写入两个 META 文件的两个槽。仅用于被允许的 NoSync 回退：
// 若另一槽保留上一代的更高水位，下一次代次检查会失败。
func (s *metaStore) writeBoth(st metaState) error {
	if s.mac != nil && s.mac.enabled {
		// Keep the in-memory state identical to the encoded slot so migration
		// verification compares the authenticated flag too. | 让内存状态与编码槽一致，
		// 使迁移校验也覆盖认证标志。
		st.flags |= metaFlagAuthenticated
	}
	if s.hasState {
		if st.generation <= s.state.generation {
			st.generation = s.state.generation + 1
		}
	} else if st.generation == 0 {
		st.generation = 1
	}
	if st.walID == ([16]byte{}) {
		return errs.Detail(ErrCorrupt, "refusing to persist zero walID | 拒绝持久化全零 walID")
	}
	var slot [metaSlotSize]byte
	if err := s.encodeStoreSlot(slot[:], st); err != nil {
		return err
	}
	// Verify the encoded slot before overwriting either file, so an encoding bug
	// cannot destroy the last good copy. | 覆盖任一文件前校验编码槽，使编码缺陷不会
	// 破坏最后一份好副本。
	if got, ok, err := decodeMetaSlotWithMAC(slot[:], s.mac); err != nil || !ok || !metaStatesEqual(got, st) {
		if err != nil {
			return err
		}
		return errs.Detail(ErrCorrupt, "encoded META slot failed verification | 编码后的 META 槽校验失败")
	}
	var firstErr error
	committed := false
	for _, mf := range s.files {
		if !mf.hasValid {
			if err := s.createMetaFile(mf, slot[:]); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
		}
		if mf.f == nil {
			f, err := os.OpenFile(mf.path, os.O_RDWR, s.fileMode)
			if err != nil {
				if firstErr == nil {
					firstErr = errs.WrapDetail(err, ErrStorage, "open %s | 打开 %s 失败", mf.path, mf.path)
				}
				continue
			}
			mf.f = f
		}
		ok := true
		for idx := 0; idx < 2; idx++ {
			if _, err := mf.f.WriteAt(slot[:], int64(idx*metaSlotSize)); err != nil {
				ok = false
				if firstErr == nil {
					firstErr = errs.WrapDetail(err, ErrStorage, "write %s slot %d | 写入 %s 槽 %d 失败", mf.path, idx, mf.path, idx)
				}
				break
			}
		}
		if ok {
			if err := mf.f.Sync(); err != nil {
				ok = false
				if firstErr == nil {
					firstErr = errs.WrapDetail(err, ErrStorage, "sync %s | 同步 %s 失败", mf.path, mf.path)
				}
			}
		}
		if !ok {
			continue
		}
		mf.current = 1
		mf.hasValid = true
		mf.state = st
		mf.version = FormatVersion
		if !committed {
			s.state = st
			s.hasState = true
			committed = true
		}
	}
	if committed {
		s.upgrade = false
		s.forceRewrite = false
	}
	return firstErr
}

// writeSlot writes one slot in place and synchronizes the file. | writeSlot 原位写入一个槽并同步文件。
func (s *metaStore) writeSlot(mf *metaFile, slot []byte) error {
	if mf.f == nil {
		f, err := os.OpenFile(mf.path, os.O_RDWR, s.fileMode)
		if err != nil {
			return errs.WrapDetail(err, ErrStorage, "open %s | 打开 %s 失败", mf.path, mf.path)
		}
		mf.f = f
	}
	target := 1 - mf.current
	if _, err := mf.f.WriteAt(slot, int64(target*metaSlotSize)); err != nil {
		return errs.WrapDetail(err, ErrStorage, "write %s slot %d | 写入 %s 槽 %d 失败", mf.path, target, mf.path, target)
	}
	if err := mf.f.Sync(); err != nil {
		return errs.WrapDetail(err, ErrStorage, "sync %s | 同步 %s 失败", mf.path, mf.path)
	}
	mf.current = target
	return nil
}

// createMetaFile atomically creates a missing or slot-less META file. | createMetaFile
// 原子创建缺失或无有效槽的 META 文件。
func (s *metaStore) createMetaFile(mf *metaFile, slot []byte) error {
	var buf [metaFileSize]byte
	copy(buf[:metaSlotSize], slot)
	if err := writeFileAtomic(mf.path, buf[:], s.fileMode); err != nil {
		return err
	}
	mf.exists = true
	mf.current = 0
	mf.version = FormatVersion
	if mf.f != nil {
		_ = mf.f.Close()
		mf.f = nil
	}
	f, err := os.OpenFile(mf.path, os.O_RDWR, s.fileMode)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "open %s | 打开 %s 失败", mf.path, mf.path)
	}
	mf.f = f
	return nil
}

// close releases the META file handles. | close 释放 META 文件句柄。
func (s *metaStore) close() error {
	var first error
	for _, mf := range s.files {
		if mf.f != nil {
			if err := mf.f.Close(); err != nil && first == nil {
				first = err
			}
			mf.f = nil
		}
	}
	return first
}
