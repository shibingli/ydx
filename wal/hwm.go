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
	hwmVersion    = uint16(1)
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
	binary.LittleEndian.PutUint16(dst[8:], hwmVersion)
	flags := st.flags &^ hwmFlagMAC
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
	if version != hwmVersion {
		return st, false, false, errs.Detail(ErrUnsupported, "durable high-water version %[1]d | 持久高水位版本 %[1]d", version)
	}
	if binary.LittleEndian.Uint32(slot[12:]) != hwmHeaderSize {
		return st, false, false, nil
	}
	if got, want := binary.LittleEndian.Uint32(slot[hwmCRCOffset:]), checksum(slot[:hwmCRCOffset]); got != want {
		return st, false, false, nil
	}
	flags := binary.LittleEndian.Uint16(slot[10:])
	if flags&^(hwmFlagMAC) != 0 {
		return st, false, false, errs.Detail(ErrUnsupported, "unknown durable high-water flags 0x%[1]04x | 未知持久高水位 flags 0x%[1]04x", flags)
	}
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
	for slot := 0; slot < 2; slot++ {
		off := slot * hwmSlotSize
		if off >= len(data) {
			continue
		}
		st, valid, slotMAC, err := decodeHWMState(data[off:], mac)
		if err != nil {
			return nil, err
		}
		if !valid {
			continue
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
		return nil, errs.Detail(ErrCorrupt, "durable high water has no valid slot | 持久高水位没有有效槽")
	}
	// A newer unauthenticated slot than an authenticated one is a downgrade
	// attempt, never a legitimate write. | 比已认证槽更新的未认证槽是降级尝试，
	// 绝不是合法写入。
	if anyMAC && !s.hasMAC {
		return nil, errs.Detail(ErrCorrupt, "durable high-water generation %[1]d is newer than an authenticated slot but lacks a MAC | 持久高水位代次 %[1]d 比已认证槽更新却缺少 MAC",
			s.state.generation)
	}
	return s, nil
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
	w.hwmEnabled = w.opts.durableHighWater || stateFlags&metaFlagDurableHWM != 0
	if !w.hwmEnabled {
		return nil
	}
	mode := w.opts.fileMode
	if w.opts.readOnly {
		mode = 0
	}
	st, err := openHWMStore(hwmPath(w.dir), mode, w.metaMAC)
	if err != nil {
		return err
	}
	w.hwm = st
	w.hwmReady = true
	if !st.has {
		if stateFlags&metaFlagDurableHWM != 0 {
			return errs.Detail(ErrCorrupt,
				"durable high water is missing but META recorded it as enabled | 持久高水位缺失但 META 记录其已启用")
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
		// A reused empty directory may carry a stale TAIL from an earlier WAL.
		// Anything else is a copy from another WAL and must not be trusted. |
		// 复用的空目录可能带有更早 WAL 的陈旧 TAIL；其余情况属于其它 WAL 的副本，
		// 绝不能信任。
		empty := w.firstLSN == 1 && w.nextLSN == 1 && w.commitSeq == 0 && len(w.segments) == 0
		if empty && !metaValid {
			w.queueRecoveryReport(errs.Detail(ErrCorrupt,
				"discarding a stale high-water file from another WAL on an empty directory | 在空目录上丢弃来自其它 WAL 的陈旧高水位文件"))
			st.has = false
			st.state = hwmState{}
			st.hasMAC = false
			return nil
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
