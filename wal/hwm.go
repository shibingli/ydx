package wal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/shibingli/ydx/errs"
)

// Durable high-water layout. TAIL is an independent two-slot file written in
// place after the data it describes is durable. The slot with the higher
// generation wins, so a torn update leaves the previous high water intact. |
// 持久高水位布局。TAIL 是一个独立双槽文件，在它所描述的数据持久化后原位写入。
// generation 更高的槽获胜，因此撕裂更新不会破坏上一份高水位。
const (
	hwmFileName   = "TAIL"
	hwmMagic      = "YDXHWM01"
	hwmSlotSize   = 160
	hwmFileSize   = 2 * hwmSlotSize
	hwmHeaderSize = uint32(68)
	hwmCRCOffset  = 64
	hwmMACOffset  = 128
	// hwmMACSize matches metadataMACSize: every metadata artifact stores the
	// same truncated 24-byte tag, and metadataMAC.verify rejects any other
	// length. | hwmMACSize 与 metadataMACSize 一致：所有元数据产物都存储相同的
	// 24 字节截断标签，metadataMAC.verify 拒绝其它长度。
	hwmMACSize = metadataMACSize

	hwmFlagMAC = uint16(1 << 0)
)

// hwmState is one durable high-water generation. | hwmState 是一个持久高水位代次。
type hwmState struct {
	generation uint64
	firstLSN   uint64
	nextLSN    uint64
	commitSeq  uint64
	walID      [16]byte
	flags      uint16
}

// hwmPath returns the TAIL file path. | hwmPath 返回 TAIL 文件路径。
func hwmPath(dir string) string { return filepath.Join(dir, hwmFileName) }

// encodeHWMState encodes one slot. The CRC covers every field; when a metadata
// key is available the optional tag covers the fields and the CRC. | encodeHWMState
// 编码一个槽。CRC 覆盖全部字段；有元数据密钥时，可选标签覆盖字段与 CRC。
func encodeHWMState(dst []byte, st hwmState, mac *metadataMAC, activeKeyID uint32) error {
	for i := range dst[:hwmSlotSize] {
		dst[i] = 0
	}
	copy(dst[0:8], hwmMagic)
	binary.LittleEndian.PutUint16(dst[8:], FormatVersion)
	flags := (st.flags &^ hwmFlagMAC) | formatFlagUnified
	if mac != nil && mac.enabled {
		flags |= hwmFlagMAC
	}
	binary.LittleEndian.PutUint16(dst[10:], flags)
	binary.LittleEndian.PutUint32(dst[12:], hwmHeaderSize)
	binary.LittleEndian.PutUint64(dst[16:], st.generation)
	copy(dst[24:], st.walID[:])
	binary.LittleEndian.PutUint64(dst[40:], st.firstLSN)
	binary.LittleEndian.PutUint64(dst[48:], st.nextLSN)
	binary.LittleEndian.PutUint64(dst[56:], st.commitSeq)
	binary.LittleEndian.PutUint32(dst[hwmCRCOffset:], checksum(dst[:hwmCRCOffset]))
	if flags&hwmFlagMAC != 0 {
		tag, err := mac.sign(metadataMACDomainTail, dst[:hwmCRCOffset+4], activeKeyID)
		if err != nil {
			return err
		}
		if len(tag) == 0 {
			return errs.Detail(ErrInvalidKey, "metadata MAC is enabled but no signing key is available | 元数据 MAC 已启用但没有可用签名密钥")
		}
		copy(dst[hwmMACOffset:hwmMACOffset+hwmMACSize], tag[:hwmMACSize])
	}
	return nil
}

// zeroHWMSlot is the all-zero slot used for torn-slot detection. | zeroHWMSlot
// 是用于撕裂槽检测的全零槽。
var zeroHWMSlot [hwmSlotSize]byte

// decodeHWMState decodes one slot. A CRC failure is a torn slot and reports
// valid=false; a bad authentication tag or a MAC slot without a key is fatal. |
// decodeHWMState 解码一个槽。CRC 失败表示撕裂槽并返回 valid=false；认证标签错误
// 或 MAC 槽缺少密钥是致命错误。
func decodeHWMState(slot []byte, mac *metadataMAC) (hwmState, bool, bool, error) {
	var st hwmState
	if len(slot) < hwmSlotSize {
		return st, false, false, nil
	}
	if bytes.Equal(slot[:hwmSlotSize], zeroHWMSlot[:]) {
		return st, false, false, nil
	}
	if string(slot[0:8]) != hwmMagic {
		return st, false, false, nil
	}
	version := binary.LittleEndian.Uint16(slot[8:])
	// Verify CRC before interpreting the version so one corrupted version bit
	// cannot discard an intact redundant slot. | 在解释版本前校验 CRC，使单个
	// 版本位损坏不会丢弃完好的冗余槽。
	if got, want := binary.LittleEndian.Uint32(slot[hwmCRCOffset:]), checksum(slot[:hwmCRCOffset]); got != want {
		return st, false, false, nil
	}
	flags := binary.LittleEndian.Uint16(slot[10:])
	// Version before layout: a future layout must fail as unsupported. |
	// 先解释版本再解释布局：未来布局必须作为不支持失败。
	if err := checkFormatVersion(version, flags); err != nil {
		return st, false, false, err
	}
	if binary.LittleEndian.Uint32(slot[12:]) != hwmHeaderSize {
		return st, false, false, nil
	}
	if flags&^(hwmFlagMAC|formatFlagUnified) != 0 {
		return st, false, false, errs.Detail(ErrUnsupported, "unknown durable high-water flags 0x%04x | 未知持久高水位 flags 0x%04x", flags, flags)
	}
	flags &^= formatFlagUnified
	hasMAC := flags&hwmFlagMAC != 0
	if hasMAC {
		if mac == nil || !mac.enabled {
			return st, false, false, errs.Detail(ErrAuth, "authenticated high water requires a metadata key | 已认证高水位需要元数据密钥")
		}
		if !mac.verify(metadataMACDomainTail, slot[:hwmCRCOffset+4], slot[hwmMACOffset:hwmMACOffset+hwmMACSize]) {
			return st, false, false, errs.Detail(ErrAuth, "high-water authentication tag mismatch | 高水位认证标签不匹配")
		}
	}
	st.flags = flags
	st.generation = binary.LittleEndian.Uint64(slot[16:])
	copy(st.walID[:], slot[24:])
	st.firstLSN = binary.LittleEndian.Uint64(slot[40:])
	st.nextLSN = binary.LittleEndian.Uint64(slot[48:])
	st.commitSeq = binary.LittleEndian.Uint64(slot[56:])
	if st.generation == 0 || st.walID == ([16]byte{}) || st.firstLSN == 0 || st.nextLSN < st.firstLSN {
		return hwmState{}, false, false, errs.Detail(ErrCorrupt, "high-water slot is structurally invalid | 高水位槽结构非法")
	}
	return st, true, hasMAC, nil
}

// hwmStore owns the TAIL file. | hwmStore 管理 TAIL 文件。
type hwmStore struct {
	f     *os.File
	mac   *metadataMAC
	path  string
	state hwmState
	slot  int
	mu    sync.Mutex
	mode  os.FileMode
	has   bool
	// hasMAC records that the selected slot was authenticated. | hasMAC 记录
	// 选中的槽已认证。
	hasMAC bool
	// sawOldVersion records a slot written below FormatVersion. | sawOldVersion
	// 记录发现低于 FormatVersion 的槽。
	sawOldVersion bool
	// oldVersion is the lowest valid slot version below FormatVersion. |
	// oldVersion 是低于 FormatVersion 的最低有效槽版本。
	oldVersion uint16
}

// openHWMStore reads both TAIL slots. A missing file is an empty store; an
// oversized or structurally unusable file is ErrCorrupt because TAIL is
// security state, not a redundant copy that may be silently discarded. |
// openHWMStore 读取两个 TAIL 槽。文件缺失返回空存储；超大或结构不可用的文件返回
// ErrCorrupt，因为 TAIL 是安全状态，不是可静默丢弃的冗余副本。
func openHWMStore(path string, mode os.FileMode, mac *metadataMAC) (*hwmStore, error) {
	s := &hwmStore{path: path, mode: mode, mac: mac, slot: -1}
	data, err := readFileLimited(path, int64(hwmFileSize))
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		if errors.Is(err, ErrCorrupt) {
			return nil, err
		}
		return nil, errs.WrapDetail(err, ErrStorage, "read durable high water | 读取持久高水位失败")
	}
	if len(data) != hwmFileSize {
		// Every writer publishes a complete two-slot file atomically; any other
		// size means the witness was truncated or extended externally. |
		// 每个写者都以原子方式发布完整双槽文件；其它大小意味着见证被外部截断或扩展。
		return nil, errs.Detail(ErrCorrupt, "durable high water is %[1]d bytes, want %[2]d | 持久高水位为 %[1]d 字节，期望 %[2]d",
			len(data), hwmFileSize)
	}
	anyMAC := false
	var slotErr error
	for slot := 0; slot < 2; slot++ {
		off := slot * hwmSlotSize
		if off >= len(data) {
			continue
		}
		st, valid, slotMAC, err := decodeHWMState(data[off:], mac)
		if err != nil {
			// A torn tag or CRC invalidates only this slot. A future version
			// remains fatal so an old reader cannot silently downgrade. |
			// 撕裂的标签或 CRC 只使该槽失效；未来版本仍然致命，避免旧读者静默降级。
			if errors.Is(err, ErrUnsupported) {
				return nil, err
			}
			if slotErr == nil {
				slotErr = err
			}
			continue
		}
		if !valid {
			continue
		}
		if v := binary.LittleEndian.Uint16(data[off+8:]); v < FormatVersion {
			s.sawOldVersion = true
			if s.oldVersion == 0 || v < s.oldVersion {
				s.oldVersion = v
			}
		}
		if slotMAC {
			anyMAC = true
		}
		if !s.has || st.generation > s.state.generation {
			s.state = st
			s.has = true
			s.slot = slot
			s.hasMAC = slotMAC
		}
	}
	if !s.has {
		if slotErr != nil {
			return nil, slotErr
		}
		return nil, errs.Detail(ErrCorrupt, "durable high water has no valid slot | 持久高水位没有有效槽")
	}
	// A newer unauthenticated slot than an authenticated one is a downgrade
	// attempt, never a legitimate write. | 比已认证槽更新的未认证槽是降级尝试，
	// 绝不是合法写入。
	if anyMAC && !s.hasMAC {
		return nil, errs.Detail(ErrAuth, "durable high-water generation %[1]d is newer than an authenticated slot but lacks a MAC | 持久高水位代次 %[1]d 比已认证槽更新却缺少 MAC",
			s.state.generation)
	}
	return s, nil
}

// authenticatedAnchorSticky reports whether a surviving authenticated anchor
// recorded that durable high water was enabled. It is consulted only when TAIL
// is absent, so the extra anchor read is off the normal hot path. |
// authenticatedAnchorSticky 报告幸存的已认证锚点是否记录持久高水位已启用。仅在
// TAIL 缺失时查询，因此额外锚点读取不在常规热路径上。
func (w *WAL) authenticatedAnchorSticky() bool {
	if w.metaMAC == nil || !w.metaMAC.enabled {
		return false
	}
	af, err := openAnchorStore(anchorPath(w.dir), 0, w.metaMAC)
	if err != nil {
		return false
	}
	defer af.close()
	return af.has && af.macSeen && af.state.flags&metaFlagDurableHWM != 0
}

// write advances the stored high water. Values never move backwards; a state
// whose values are already covered by the stored generation is a no-op. |
// write 推进已存高水位。数值绝不回退；已被已存代次覆盖的状态不做写入。
func (s *hwmStore) write(st hwmState, activeKeyID uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.firstLSN == 0 || st.walID == ([16]byte{}) {
		return errs.Detail(ErrCorrupt, "refusing to persist an incomplete high water | 拒绝持久化不完整的高水位")
	}
	if s.has && st.walID != s.state.walID {
		return errs.Detail(ErrCorrupt, "refusing to mix high water from two WALs | 拒绝混用两个 WAL 的高水位")
	}
	if st.nextLSN < st.firstLSN {
		st.nextLSN = st.firstLSN
	}
	if s.has {
		merged := st
		merged.firstLSN = maxU64(st.firstLSN, s.state.firstLSN)
		merged.nextLSN = maxU64(st.nextLSN, s.state.nextLSN)
		merged.commitSeq = maxU64(st.commitSeq, s.state.commitSeq)
		if merged.nextLSN < merged.firstLSN {
			merged.nextLSN = merged.firstLSN
		}
		st = merged
		if st.firstLSN == s.state.firstLSN && st.nextLSN == s.state.nextLSN && st.commitSeq == s.state.commitSeq {
			return nil
		}
		st.generation = s.state.generation + 1
	} else {
		st.generation = 1
	}
	var slot [hwmSlotSize]byte
	if err := encodeHWMState(slot[:], st, s.mac, activeKeyID); err != nil {
		return err
	}
	if !s.has {
		buf := make([]byte, hwmFileSize)
		copy(buf[:hwmSlotSize], slot[:])
		if err := writeFileAtomic(s.path, buf, s.mode); err != nil {
			return err
		}
		f, err := os.OpenFile(s.path, os.O_RDWR, s.mode)
		if err != nil {
			return errs.WrapDetail(err, ErrStorage, "open durable high water | 打开持久高水位失败")
		}
		s.f = f
		s.slot = 0
		s.state = st
		s.has = true
		s.hasMAC = st.flags&hwmFlagMAC != 0
		return nil
	}
	if s.f == nil {
		f, err := os.OpenFile(s.path, os.O_RDWR, s.mode)
		if err != nil {
			return errs.WrapDetail(err, ErrStorage, "open durable high water | 打开持久高水位失败")
		}
		s.f = f
	}
	target := 1 - s.slot
	if _, err := s.f.WriteAt(slot[:], int64(target*hwmSlotSize)); err != nil {
		return errs.WrapDetail(err, ErrStorage, "write durable high water | 写入持久高水位失败")
	}
	if err := syncMetaFile(s.f); err != nil {
		return errs.WrapDetail(err, ErrStorage, "sync durable high water | 同步持久高水位失败")
	}
	s.slot = target
	s.state = st
	s.hasMAC = st.flags&hwmFlagMAC != 0
	return nil
}

// rewrite writes both TAIL slots with one generation and one synchronized key,
// so a metadata-key rotation leaves no slot signed by a retired key. |
// rewrite 用同一代次与同一签名密钥写两个 TAIL 槽，使元数据密钥轮换后不留下由退役
// 密钥签名的槽。
func (s *hwmStore) rewrite(st hwmState, activeKeyID uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		f, err := os.OpenFile(s.path, os.O_CREATE|os.O_RDWR, s.mode)
		if err != nil {
			return errs.WrapDetail(err, ErrStorage, "open durable high water for rewrite | 打开持久高水位重写失败")
		}
		s.f = f
	}
	if s.has && st.generation <= s.state.generation {
		st.generation = s.state.generation + 1
	}
	if st.generation == 0 {
		st.generation = 1
	}
	var slot [hwmSlotSize]byte
	if err := encodeHWMState(slot[:], st, s.mac, activeKeyID); err != nil {
		return err
	}
	if err := s.f.Truncate(hwmFileSize); err != nil {
		return errs.WrapDetail(err, ErrStorage, "size durable high water | 调整持久高水位大小失败")
	}
	for i := 0; i < 2; i++ {
		if _, err := s.f.WriteAt(slot[:], int64(i*hwmSlotSize)); err != nil {
			return errs.WrapDetail(err, ErrStorage, "write durable high water | 写入持久高水位失败")
		}
	}
	if err := syncMetaFile(s.f); err != nil {
		return errs.WrapDetail(err, ErrStorage, "sync durable high water | 同步持久高水位失败")
	}
	s.slot = 1
	s.state = st
	s.has = true
	s.hasMAC = s.mac != nil && s.mac.enabled
	return nil
}

// close releases the TAIL handle. | close 释放 TAIL 句柄。
func (s *hwmStore) close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f != nil {
		err := s.f.Close()
		s.f = nil
		return err
	}
	return nil
}

// initDurableHighWater validates TAIL against the recovered state. It runs at
// the end of recovery, after the WAL ID, LSN range, and commit sequence are
// known. A rollback never reuses an LSN: it fails Open, including read-only
// opens. | initDurableHighWater 用恢复状态校验 TAIL。它在恢复末尾运行，此时
// WAL ID、LSN 区间与提交序号已知。回滚绝不复用 LSN：Open 失败，只读打开同样失败。
func (w *WAL) initDurableHighWater(stateFlags uint16, metaValid bool) error {
	metaEnabled := w.opts.durableHighWater || stateFlags&metaFlagDurableHWM != 0
	// Without a metadata key the sticky-anchor check below is a no-op, so a
	// missing TAIL can be established with one stat instead of opening (and
	// reading both slots of) a file that does not exist on every clean Open. |
	// 没有元数据密钥时下方的粘性锚点检查是空操作，因此干净 Open 可用一次 stat
	// 确认 TAIL 缺失，而不必对不存在的文件执行打开并读取两个槽。
	if !metaEnabled && (w.metaMAC == nil || !w.metaMAC.enabled) {
		if _, statErr := os.Stat(hwmPath(w.dir)); os.IsNotExist(statErr) {
			return nil
		}
	}
	mode := w.opts.fileMode
	if w.opts.readOnly {
		mode = 0
	}
	st, err := openHWMStore(hwmPath(w.dir), mode, w.metaMAC)
	if err != nil {
		if !metaEnabled {
			// A stray or damaged TAIL in a directory that never enabled the
			// feature must not brick Open; ignore it and leave rollback detection
			// off. | 从未启用该特性的目录中的孤立或损坏 TAIL 不能让 Open 失败；忽略
			// 它并保持回滚检测关闭。
			w.queueRecoveryReport(err)
			return nil
		}
		return err
	}
	w.hwm = st
	if !metaEnabled {
		// A structurally valid TAIL whose walID matches the recovered WAL proves
		// the directory once had the feature enabled. Losing META, the anchor,
		// and MANIFEST must not silently turn rollback detection off. |
		// 结构有效且 walID 与恢复 WAL 匹配的 TAIL 证明目录曾启用该特性。丢失 META、
		// 锚点与 MANIFEST 不得静默关闭回滚检测。
		if !st.has {
			if w.authenticatedAnchorSticky() {
				return errs.Detail(ErrCorrupt,
					"durable high water is missing but an authenticated anchor recorded it as enabled | 持久高水位缺失但已认证锚点记录其已启用")
			}
			return nil
		}
		if st.state.walID != w.walID {
			return nil
		}
		w.hwmEnabled = true
		w.queueRecoveryReport(errs.Detail(ErrCorrupt,
			"durable high water survived metadata loss; keeping rollback detection enabled | 持久高水位在元数据丢失后仍存在；保持回滚检测启用"))
	} else {
		w.hwmEnabled = true
	}
	w.hwmReady = true
	if !st.has {
		if stateFlags&metaFlagDurableHWM != 0 {
			return errs.Detail(ErrCorrupt,
				"durable high water is missing but META recorded it as enabled | 持久高水位缺失但 META 记录其已启用")
		}
		// The clean-open fast path may skip the anchor. If an authenticated
		// anchor records the sticky flag, deleting TAIL while replaying older
		// META must still fail closed instead of silently disabling rollback
		// detection. | 干净打开快路径可能跳过锚点。若已认证锚点记录粘性位，则在
		// 重放旧 META 的同时删除 TAIL 仍必须失败关闭，而不是静默关闭回滚检测。
		if w.authenticatedAnchorSticky() {
			return errs.Detail(ErrCorrupt,
				"durable high water is missing but an authenticated anchor recorded it as enabled | 持久高水位缺失但已认证锚点记录其已启用")
		}
		if w.nextLSN > w.firstLSN || w.commitSeq > 0 {
			// An old directory has no high-water evidence by definition. Opening
			// is required for the upgrade path; the baseline is established below
			// so future truncation is detectable. | 旧目录本就没有高水位证据。升级
			// 路径要求允许打开；下方建立基线，使之后的截断可被检测。
			w.queueRecoveryReport(errs.Detail(ErrCorrupt,
				"durable high water is missing; establishing a baseline at nextLSN %[1]d commitSeq %[2]d | 持久高水位缺失；在 nextLSN %[1]d commitSeq %[2]d 建立基线",
				w.nextLSN, w.commitSeq))
		}
		return nil
	}
	if st.state.walID != w.walID {
		// A stale TAIL on a truly reused empty directory is indistinguishable
		// from an attack or an accidental cleanup that deleted every data file,
		// META copy, anchor, and MANIFEST while leaving the witness behind.
		// Reusing LSN 1 after a durable nextLSN would silently break downstream
		// cursors, so fail closed unless the caller explicitly resets it. |
		// 真正复用的空目录上的陈旧 TAIL，与删除全部数据文件、META 副本、锚点和
		// MANIFEST 却留下见证的攻击或误清理无法区分。在持久 nextLSN 之后复用 LSN 1
		// 会静默破坏下游游标，因此默认失败关闭，除非调用方显式重置。
		empty := w.firstLSN == 1 && w.nextLSN == 1 && w.commitSeq == 0 && len(w.segments) == 0
		if empty && !metaValid && w.opts.resetStaleHighWater {
			w.queueRecoveryReport(errs.Detail(ErrCorrupt,
				"discarding a stale high-water file from another WAL on an empty directory (WithResetStaleHighWater) | 在空目录上丢弃来自其它 WAL 的陈旧高水位文件（WithResetStaleHighWater）"))
			st.has = false
			st.state = hwmState{}
			st.hasMAC = false
			return nil
		}
		if empty && !metaValid {
			return errs.Detail(ErrLSNRollback,
				"durable high water records nextLSN %[1]d commitSeq %[2]d but every data and metadata file is missing; refusing to reuse LSNs (use WithResetStaleHighWater only to recycle an empty directory) | 持久高水位记录 nextLSN %[1]d commitSeq %[2]d，但全部数据与元数据文件缺失；拒绝复用 LSN（仅在回收空目录时使用 WithResetStaleHighWater）",
				st.state.nextLSN, st.state.commitSeq)
		}
		return errs.Detail(ErrCorrupt, "durable high water belongs to another WAL | 持久高水位属于另一个 WAL")
	}
	authenticated := (w.meta != nil && w.meta.macSeen) || (w.anchorFile != nil && w.anchorFile.macSeen)
	if w.metaMAC != nil && w.metaMAC.enabled && !st.hasMAC && authenticated {
		return errs.Detail(ErrAuth,
			"durable high water lacks a MAC while META or the anchor is authenticated | 持久高水位缺少 MAC 而 META 或锚点已认证")
	}
	if st.state.nextLSN > w.nextLSN || st.state.commitSeq > w.commitSeq || st.state.firstLSN > w.firstLSN {
		return errs.Detail(ErrLSNRollback,
			"recovered nextLSN %[1]d commitSeq %[2]d firstLSN %[3]d is below durable nextLSN %[4]d commitSeq %[5]d firstLSN %[6]d | 恢复的 nextLSN %[1]d commitSeq %[2]d firstLSN %[3]d 低于持久 nextLSN %[4]d commitSeq %[5]d firstLSN %[6]d",
			w.nextLSN, w.commitSeq, w.firstLSN, st.state.nextLSN, st.state.commitSeq, st.state.firstLSN)
	}
	return nil
}

// persistDurableHWM writes the current in-memory high water. Callers are the
// writer after a SyncAlways group commit, rotation/truncation metadata
// persistence, Open, and Close. | persistDurableHWM 写入当前内存高水位。调用方
// 是 SyncAlways 组提交后的写协程、轮转/截断元数据持久化、Open 与 Close。
func (w *WAL) persistDurableHWM() error {
	if !w.hwmEnabled || w.opts.readOnly || w.hwm == nil || w.walID == ([16]byte{}) {
		return nil
	}
	first := w.firstLSNAtomic.Load()
	if first == 0 {
		first = w.firstLSN
	}
	st := hwmState{
		firstLSN:  first,
		nextLSN:   w.nextLSN,
		commitSeq: w.commitSeq,
		walID:     w.walID,
	}
	if st.nextLSN < st.firstLSN {
		st.nextLSN = st.firstLSN
	}
	w.hwmMu.Lock()
	defer w.hwmMu.Unlock()
	if w.hwm.sawOldVersion {
		// Verify the encoded slots before replacing the old pair. |
		// 替换旧槽对前校验编码后的槽。
		probe := st
		probe.generation = 1
		if w.hwm.has && w.hwm.state.generation >= probe.generation {
			probe.generation = w.hwm.state.generation + 1
		}
		var slot [hwmSlotSize]byte
		if err := encodeHWMState(slot[:], probe, w.metaMAC, w.activeKeyID); err != nil {
			return err
		}
		got, ok, _, derr := decodeHWMState(slot[:], w.metaMAC)
		if derr != nil || !ok || got.walID != st.walID || got.firstLSN != st.firstLSN ||
			got.nextLSN != st.nextLSN || got.commitSeq != st.commitSeq {
			return errs.Detail(ErrCorrupt, "durable high-water migration verification failed | 持久高水位迁移校验失败")
		}
		if err := w.hwm.rewrite(st, w.activeKeyID); err != nil {
			return err
		}
		check, err := openHWMStore(hwmPath(w.dir), w.opts.fileMode, w.metaMAC)
		if err != nil {
			return err
		}
		if !check.has || check.state.walID != st.walID ||
			check.state.firstLSN != st.firstLSN || check.state.nextLSN != st.nextLSN ||
			check.state.commitSeq != st.commitSeq {
			return errs.Detail(ErrCorrupt, "durable high-water migration verification failed | 持久高水位迁移校验失败")
		}
		w.hwm.sawOldVersion = false
		return nil
	}
	return w.hwm.write(st, w.activeKeyID)
}

// persistDurableHighWaterSync records the last synchronized prefix on an
// explicit Sync. It reads syncedLSN/syncedCommitSeq under commitMu so a later
// unsynchronized commit can never be recorded as durable. | persistDurableHighWaterSync
// 在显式 Sync 时记录最近已同步前缀。它在 commitMu 下读取 syncedLSN/syncedCommitSeq，
// 使之后未同步的提交绝不会被记录为持久。
func (w *WAL) persistDurableHighWaterSync() error {
	if !w.hwmEnabled || w.opts.readOnly || w.hwm == nil {
		return nil
	}
	w.commitMu.Lock()
	first := w.firstLSNAtomic.Load()
	st := hwmState{firstLSN: first, nextLSN: w.nextLSN, commitSeq: w.commitSeq, walID: w.walID}
	if w.active != nil {
		st.nextLSN = w.syncedLSN + 1
		st.commitSeq = w.syncedCommitSeq
	}
	keyID := w.activeKeyID
	w.commitMu.Unlock()
	if st.firstLSN == 0 {
		return nil
	}
	if st.nextLSN < st.firstLSN {
		st.nextLSN = st.firstLSN
	}
	w.hwmMu.Lock()
	defer w.hwmMu.Unlock()
	return w.hwm.write(st, keyID)
}
