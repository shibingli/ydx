package wal

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/shibingli/ydx/errs"
)

// Recovery anchor layout. The anchor is an independent, low-frequency copy of
// the durable high-water state. It exists so that losing META and MANIFEST at
// the same time cannot force a refusal to open: segment headers, sidecars and
// the anchor together always reconstruct a safe next LSN/sequence. | 恢复锚点
// 布局。锚点是持久高水位状态的独立低频副本；META 与 MANIFEST 同时丢失时，
// 段头、侧车与锚点仍能重建安全的 nextLSN/nextSeq，避免拒绝打开。
const (
	anchorMagic       = "YDXREC01"
	anchorHeaderSize  = uint32(100)
	anchorTrailerSize = 4
	anchorMACSize     = metadataMACSize
	anchorMaxGaps     = 1024
	anchorMaxGapsMAC  = 1022

	// The anchor uses two fixed-size slots written in place, mirroring META.
	// In-place slot updates avoid the Windows rename/AV interference that a
	// tmp+rename scheme sees on every rotation, and a torn slot leaves the
	// other generation intact. | 锚点使用两个固定大小槽原位写入，与 META 一致。
	// 原位槽更新避免每次轮转都遇到 Windows rename/杀软干扰；撕裂槽不会破坏
	// 另一代。
	anchorSlotMaxSize  = int(anchorHeaderSize) + anchorMaxGaps*ancGapSize + anchorTrailerSize
	anchorFileSize     = 2 * anchorSlotMaxSize
	anchorFileMaxBytes = int64(anchorFileSize)
)

// Anchor field offsets. | 锚点字段偏移。
const (
	ancOffMagic       = 0
	ancOffVersion     = 8
	ancOffFlags       = 10
	ancOffHeaderSize  = 12
	ancOffGeneration  = 16
	ancOffWalID       = 24
	ancOffCreatedNano = 40
	ancOffNextSeq     = 48
	ancOffNextLSN     = 56
	ancOffFirstLSN    = 64
	ancOffCommitSeq   = 72
	ancOffActiveKeyID = 80
	ancOffGapCount    = 84
	ancOffActiveKCV   = 88
	ancOffReserved    = 96
	ancGapSize        = 16
)

// lsnGap is one accepted missing LSN interval, inclusive. | lsnGap 是一个已接受
// 的缺失 LSN 闭区间。
type lsnGap struct {
	Start uint64
	End   uint64
}

// gapSet is a sorted, merged set of accepted LSN gaps. It replaces the v1
// single gapFloor upper bound, which could not distinguish a known gap from a
// new lower gap. | gapSet 是排序并合并后的已接受 LSN 缺口集合，替代 v1 的
// 单 gapFloor 上界——后者无法区分已知缺口与新出现的低地址缺口。
type gapSet struct {
	intervals []lsnGap
	mu        sync.Mutex
	degraded  bool
}

// newGapSet returns an empty gap set. | newGapSet 返回空缺口集合。
func newGapSet() *gapSet { return &gapSet{} }

// covers reports whether [start,end] is already inside one accepted interval. |
// covers 返回 [start,end] 是否已包含在某个已接受区间内。
func (g *gapSet) covers(start, end uint64) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.coversLocked(start, end)
}

// coversLocked is the lock-free form. | coversLocked 是无锁形式。
func (g *gapSet) coversLocked(start, end uint64) bool {
	if start > end {
		return false
	}
	for _, iv := range g.intervals {
		if iv.Start <= start && iv.End >= end {
			return true
		}
	}
	return false
}

// add merges [start,end] into the set and reports whether the set changed. |
// add 把 [start,end] 合并进集合，并返回集合是否变化。
func (g *gapSet) add(start, end uint64) bool {
	if g == nil || start > end {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.addLocked(start, end)
}

// addLocked is the lock-free form. | addLocked 是无锁形式。
func (g *gapSet) addLocked(start, end uint64) bool {
	if g.degraded {
		// Once collapsed to [1,floor], only a higher floor changes the set. |
		// 坍缩为 [1,floor] 后，只有更高的上界会改变集合。
		if len(g.intervals) == 0 {
			g.intervals = []lsnGap{{Start: 1, End: end}}
			return true
		}
		if end > g.intervals[0].End {
			g.intervals[0].End = end
			return true
		}
		return false
	}
	if g.coversLocked(start, end) {
		return false
	}
	out := make([]lsnGap, 0, len(g.intervals)+1)
	for _, iv := range g.intervals {
		disjoint := iv.End < start && start-iv.End > 1 || end < iv.Start && iv.Start-end > 1
		if disjoint {
			out = append(out, iv)
			continue
		}
		if iv.Start < start {
			start = iv.Start
		}
		if iv.End > end {
			end = iv.End
		}
	}
	out = append(out, lsnGap{Start: start, End: end})
	// The merge loop may have widened start/end after an interval was
	// appended; sort and merge once more to keep the invariant exact. | 合并
	// 可能在后追加区间后继续扩大范围；再排序合并一次，严格保持不重叠。
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	g.intervals = mergeGaps(out)
	if len(g.intervals) > anchorMaxGaps {
		// Severe loss: collapse to a floor and mark the set degraded. This is
		// reported through Stats; it is deliberately the last resort. | 严重
		// 丢失：坍缩为水位并标记降级，通过 Stats 报告；这是最后手段。
		g.intervals = []lsnGap{{Start: 1, End: g.intervals[len(g.intervals)-1].End}}
		g.degraded = true
	}
	return true
}

// merge merges another set. | merge 合并另一个集合。
func (g *gapSet) merge(other []lsnGap) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, iv := range other {
		if iv.Start > iv.End {
			continue
		}
		g.addLocked(iv.Start, iv.End)
	}
}

// maxEnd returns the highest accepted gap end. | maxEnd 返回已接受缺口的最高上界。
func (g *gapSet) maxEnd() uint64 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.intervals) == 0 {
		return 0
	}
	return g.intervals[len(g.intervals)-1].End
}

// count returns the interval count. | count 返回区间数量。
func (g *gapSet) count() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.intervals)
}

// isDegraded reports whether the set collapsed to a floor. | isDegraded 返回集合
// 是否已坍缩为水位。
func (g *gapSet) isDegraded() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.degraded
}

// pruneBefore drops or clamps intervals below first, which is no longer
// readable. | pruneBefore 删除或裁剪低于 first 的区间，这些 LSN 已不可读。
func (g *gapSet) pruneBefore(first uint64) {
	if g == nil || first == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.intervals) == 0 {
		return
	}
	out := g.intervals[:0]
	for _, iv := range g.intervals {
		if iv.End < first {
			continue
		}
		if iv.Start < first {
			iv.Start = first
		}
		out = append(out, iv)
	}
	g.intervals = out
}

// collapseToFloor replaces every interval with [1, highest end] and marks the
// set degraded. It is used only when an authenticated anchor cannot fit the
// full interval list in its fixed slot. | collapseToFloor 用 [1,最高上界] 替换
// 全部区间并标记降级；仅在已认证锚点的固定槽放不下完整区间列表时使用。
func (g *gapSet) collapseToFloor() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.intervals) == 0 {
		return false
	}
	if g.degraded && len(g.intervals) == 1 && g.intervals[0].Start == 1 {
		return false
	}
	g.intervals = []lsnGap{{Start: 1, End: g.intervals[len(g.intervals)-1].End}}
	g.degraded = true
	return true
}

// snapshot returns a copy of the intervals. | snapshot 返回区间副本。
func (g *gapSet) snapshot() []lsnGap {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]lsnGap(nil), g.intervals...)
}

// mergeGaps merges sorted, possibly adjacent intervals. | mergeGaps 合并排序后的
// 相邻/重叠区间。
func mergeGaps(in []lsnGap) []lsnGap {
	if len(in) == 0 {
		return nil
	}
	out := make([]lsnGap, 0, len(in))
	cur := in[0]
	for _, iv := range in[1:] {
		if iv.Start <= cur.End+1 {
			if iv.End > cur.End {
				cur.End = iv.End
			}
			continue
		}
		out = append(out, cur)
		cur = iv
	}
	out = append(out, cur)
	return out
}

// anchorState is the decoded recovery anchor. | anchorState 是解码后的恢复锚点。
type anchorState struct {
	gaps         []lsnGap
	generation   uint64
	createdNano  int64
	nextSeq      uint64
	nextLSN      uint64
	firstLSN     uint64
	commitSeq    uint64
	activeKeyKCV uint64
	activeKeyID  uint32
	flags        uint16
	walID        [16]byte
}

// metaState converts the anchor to the META view used by recovery. The META
// generation is intentionally left zero so the first healed write assigns a
// fresh generation. | metaState 把锚点转换为恢复使用的 META 视图；META
// generation 故意留零，让第一次自愈写入分配新代次。
func (a *anchorState) metaState() metaState {
	if a == nil {
		return metaState{}
	}
	return metaState{
		nextSeq: a.nextSeq, nextLSN: a.nextLSN, createdNano: a.createdNano,
		firstLSN: a.firstLSN, commitSeq: a.commitSeq, gapFloor: gapsMaxEnd(a.gaps),
		activeKeyKCV: a.activeKeyKCV, walID: a.walID, activeKeyID: a.activeKeyID,
		flags: a.flags,
	}
}

// gapsMaxEnd returns the highest end. | gapsMaxEnd 返回最高上界。
func gapsMaxEnd(g []lsnGap) uint64 {
	if len(g) == 0 {
		return 0
	}
	return g[len(g)-1].End
}

// anchorPath returns the anchor file path. | anchorPath 返回锚点文件路径。
func anchorPath(dir string) string { return filepath.Join(dir, recoveryFileName) }

// encodeAnchor encodes one anchor with a trailing CRC. | encodeAnchor 编码一个
// 带尾部 CRC 的锚点。
func encodeAnchor(a anchorState) []byte {
	size := int(anchorHeaderSize) + len(a.gaps)*ancGapSize + anchorTrailerSize
	buf := make([]byte, size)
	writeAnchorFields(buf, a)
	binary.LittleEndian.PutUint32(buf[int(anchorHeaderSize)+len(a.gaps)*ancGapSize:], checksum(buf[:int(anchorHeaderSize)+len(a.gaps)*ancGapSize]))
	return buf
}

// writeAnchorFields fills the fixed header and gap list of one anchor buffer.
// The caller sizes the buffer and writes the trailer. | writeAnchorFields 填充
// 锚点缓冲的固定头与缺口列表；调用方确定缓冲大小并写入尾部。
func writeAnchorFields(buf []byte, a anchorState) {
	copy(buf[ancOffMagic:], anchorMagic)
	binary.LittleEndian.PutUint16(buf[ancOffVersion:], FormatVersion)
	binary.LittleEndian.PutUint16(buf[ancOffFlags:], a.flags|formatFlagUnified)
	binary.LittleEndian.PutUint32(buf[ancOffHeaderSize:], anchorHeaderSize)
	binary.LittleEndian.PutUint64(buf[ancOffGeneration:], a.generation)
	copy(buf[ancOffWalID:], a.walID[:])
	binary.LittleEndian.PutUint64(buf[ancOffCreatedNano:], uint64(a.createdNano))
	binary.LittleEndian.PutUint64(buf[ancOffNextSeq:], a.nextSeq)
	binary.LittleEndian.PutUint64(buf[ancOffNextLSN:], a.nextLSN)
	binary.LittleEndian.PutUint64(buf[ancOffFirstLSN:], a.firstLSN)
	binary.LittleEndian.PutUint64(buf[ancOffCommitSeq:], a.commitSeq)
	binary.LittleEndian.PutUint32(buf[ancOffActiveKeyID:], a.activeKeyID)
	binary.LittleEndian.PutUint32(buf[ancOffGapCount:], uint32(len(a.gaps)))
	binary.LittleEndian.PutUint64(buf[ancOffActiveKCV:], a.activeKeyKCV)
	off := int(anchorHeaderSize)
	for _, iv := range a.gaps {
		binary.LittleEndian.PutUint64(buf[off:], iv.Start)
		binary.LittleEndian.PutUint64(buf[off+8:], iv.End)
		off += ancGapSize
	}
}

// encodeAnchorMAC encodes one authenticated anchor. The tag covers the
// header, gaps, and CRC; the slot layout is unchanged. | encodeAnchorMAC 编码一个
// 已认证锚点。标签覆盖头部、缺口与 CRC；槽布局不变。
func encodeAnchorMAC(a anchorState, mac *metadataMAC) ([]byte, error) {
	a.flags |= metaFlagAuthenticated
	// Authenticated anchors reserve tag space inside the fixed slot, so an
	// extreme gap list collapses to one conservative interval first. | 已认证
	// 锚点在固定槽内预留标签空间，因此极端缺口列表先坍缩为一个保守区间。
	if len(a.gaps) > anchorMaxGapsMAC {
		a.gaps = []lsnGap{{Start: 1, End: gapsMaxEnd(a.gaps)}}
	}
	body := int(anchorHeaderSize) + len(a.gaps)*ancGapSize
	size := body + anchorTrailerSize + anchorMACSize
	buf := make([]byte, size)
	writeAnchorFields(buf, a)
	binary.LittleEndian.PutUint32(buf[body:], checksum(buf[:body]))
	tag, err := mac.sign(metadataMACDomainAnchor, buf[:body+anchorTrailerSize], a.activeKeyID)
	if err != nil {
		return nil, err
	}
	if len(tag) == 0 {
		return nil, errs.Detail(ErrInvalidKey, "metadata MAC is enabled but no signing key is available | 元数据 MAC 已启用但没有可用签名密钥")
	}
	copy(buf[body+anchorTrailerSize:], tag[:anchorMACSize])
	return buf, nil
}

// decodeAnchor decodes and validates one unauthenticated anchor. A CRC or magic
// failure is reported as absent (valid=false) because the anchor is redundant
// state; an unsupported version is an error so an older binary never overwrites
// a newer format. | decodeAnchor 解码并校验一个未认证锚点。CRC/magic 失败按
// “不存在”处理（锚点是冗余状态）；未知版本返回错误，避免旧二进制覆盖新格式。
func decodeAnchor(data []byte) (anchorState, bool, error) {
	return decodeAnchorWithMAC(data, nil)
}

// decodeAnchorWithMAC decodes and validates one anchor, authenticating flagged
// anchors with mac. An authenticated anchor without a usable key or with a bad tag fails
// closed. | decodeAnchorWithMAC 解码并校验一个锚点，带认证标志的锚点使用 mac 认证。
// 已认证锚点没有可用密钥或标签错误时失败关闭。
func decodeAnchorWithMAC(data []byte, mac *metadataMAC) (anchorState, bool, error) {
	if len(data) < int(anchorHeaderSize)+anchorTrailerSize {
		return anchorState{}, false, nil
	}
	if string(data[ancOffMagic:ancOffMagic+8]) != anchorMagic {
		return anchorState{}, false, nil
	}
	version := binary.LittleEndian.Uint16(data[ancOffVersion:])
	flags := binary.LittleEndian.Uint16(data[ancOffFlags:])
	authenticated := flags&metaFlagAuthenticated != 0
	trailer := anchorTrailerSize
	maxGaps := anchorMaxGaps
	if authenticated {
		trailer = anchorTrailerSize + anchorMACSize
		maxGaps = anchorMaxGapsMAC
	}
	gapCount := int(binary.LittleEndian.Uint32(data[ancOffGapCount:]))
	bodyLen := int(anchorHeaderSize) + gapCount*ancGapSize
	if gapCount < 0 || gapCount > maxGaps || bodyLen+trailer > len(data) {
		return anchorState{}, false, nil
	}
	// CRC before version interpretation: a torn version byte must not make a
	// redundant slot fatal; only a CRC-valid future version is ErrUnsupported. |
	// 先校验 CRC 再解释版本：撕裂的版本字节不能让冗余槽致命；只有 CRC 有效的
	// 未来版本才是 ErrUnsupported。
	body := data[:bodyLen]
	if got, want := binary.LittleEndian.Uint32(data[bodyLen:]), checksum(body); got != want {
		return anchorState{}, false, nil
	}
	if err := checkFormatVersion(version, flags); err != nil {
		return anchorState{}, false, err
	}
	if binary.LittleEndian.Uint32(data[ancOffHeaderSize:]) != anchorHeaderSize {
		return anchorState{}, false, nil
	}
	if authenticated {
		if mac == nil || !mac.enabled {
			return anchorState{}, false, errs.Detail(ErrAuth, "authenticated recovery anchor requires a metadata key | 已认证恢复锚点需要元数据密钥")
		}
		tagStart := bodyLen + anchorTrailerSize
		if !mac.verify(metadataMACDomainAnchor, data[:tagStart], data[tagStart:tagStart+anchorMACSize]) {
			return anchorState{}, false, errs.Detail(ErrAuth, "recovery anchor authentication tag mismatch | 恢复锚点认证标签不匹配")
		}
	}
	a := anchorState{
		flags:        flags &^ formatFlagUnified,
		generation:   binary.LittleEndian.Uint64(data[ancOffGeneration:]),
		createdNano:  int64(binary.LittleEndian.Uint64(data[ancOffCreatedNano:])),
		nextSeq:      binary.LittleEndian.Uint64(data[ancOffNextSeq:]),
		nextLSN:      binary.LittleEndian.Uint64(data[ancOffNextLSN:]),
		firstLSN:     binary.LittleEndian.Uint64(data[ancOffFirstLSN:]),
		commitSeq:    binary.LittleEndian.Uint64(data[ancOffCommitSeq:]),
		activeKeyID:  binary.LittleEndian.Uint32(data[ancOffActiveKeyID:]),
		activeKeyKCV: binary.LittleEndian.Uint64(data[ancOffActiveKCV:]),
	}
	copy(a.walID[:], data[ancOffWalID:])

	if a.flags&^metaKnownFlags != 0 {
		// Unknown flag bits mean the anchor was written by a newer binary. Fail
		// closed instead of silently discarding the only surviving copy when META
		// and MANIFEST are later lost. | 未知标志位表示锚点由更新版本写入。失败关闭，
		// 而不是在 META 与 MANIFEST 之后丢失时静默丢弃唯一存活的副本。
		return anchorState{}, false, errs.Detail(ErrUnsupported,
			"recovery anchor flags 0x%04x | 恢复锚点 flags 0x%04x", a.flags, a.flags)
	}
	if a.generation == 0 || a.nextSeq == 0 ||
		a.firstLSN == 0 || a.nextLSN < a.firstLSN || a.walID == ([16]byte{}) {
		return anchorState{}, false, nil
	}
	if (a.flags&metaFlagEncrypted != 0) != (a.activeKeyID != 0) {
		return anchorState{}, false, nil
	}
	hashAlg := (a.flags >> metaFlagHashShift) & metaFlagHashMask
	if a.flags&metaFlagSerializable == 0 && hashAlg != 0 {
		return anchorState{}, false, nil
	}
	if hashAlg > uint16(HashSM3) {
		return anchorState{}, false, nil
	}
	off := int(anchorHeaderSize)
	var prevEnd uint64
	for i := 0; i < gapCount; i++ {
		g := lsnGap{
			Start: binary.LittleEndian.Uint64(body[off:]),
			End:   binary.LittleEndian.Uint64(body[off+8:]),
		}
		off += ancGapSize
		if g.Start == 0 || g.Start > g.End || g.End >= a.nextLSN || (i > 0 && g.Start <= prevEnd+1) {
			return anchorState{}, false, nil
		}
		prevEnd = g.End
		a.gaps = append(a.gaps, g)
	}
	return a, true, nil
}

// decodeAnchorSlot decodes the variable-length anchor stored at the start of
// one fixed slot using an unauthenticated interpretation. | decodeAnchorSlot
// 以未认证解释解码固定槽起始处的变长锚点。
func decodeAnchorSlot(data []byte) (anchorState, bool, error) {
	return decodeAnchorSlotWithMAC(data, nil)
}

// decodeAnchorSlotWithMAC decodes one fixed-slot anchor and authenticates flagged anchors with mac. | decodeAnchorSlotWithMAC 解码一个固定槽锚点，带认证标志的锚点使用 mac
// 认证。
func decodeAnchorSlotWithMAC(data []byte, mac *metadataMAC) (anchorState, bool, error) {
	if len(data) < int(anchorHeaderSize) {
		return anchorState{}, false, nil
	}
	if string(data[ancOffMagic:ancOffMagic+8]) != anchorMagic {
		// A zero, torn, or reused slot is absent state, not a format error. |
		// 全零、撕裂或复用的槽属于缺失状态，而不是格式错误。
		return anchorState{}, false, nil
	}
	version := binary.LittleEndian.Uint16(data[ancOffVersion:])
	if version == 0 {
		return anchorState{}, false, nil
	}
	flags := binary.LittleEndian.Uint16(data[ancOffFlags:])
	trailer := anchorTrailerSize
	maxGaps := anchorMaxGaps
	if flags&metaFlagAuthenticated != 0 {
		trailer += anchorMACSize
		maxGaps = anchorMaxGapsMAC
	}
	gapCount := int(binary.LittleEndian.Uint32(data[ancOffGapCount:]))
	if gapCount < 0 || gapCount > maxGaps {
		return anchorState{}, false, nil
	}
	encLen := int(anchorHeaderSize) + gapCount*ancGapSize + trailer
	if encLen > len(data) {
		return anchorState{}, false, nil
	}
	// CRC before version: a torn version byte must not be fatal. |
	// 先校验 CRC 再解释版本：撕裂的版本字节不得致命。
	bodyLen := int(anchorHeaderSize) + gapCount*ancGapSize
	if binary.LittleEndian.Uint32(data[bodyLen:]) != checksum(data[:bodyLen]) {
		return anchorState{}, false, nil
	}
	if err := checkFormatVersion(version, flags); err != nil {
		return anchorState{}, false, err
	}
	return decodeAnchorWithMAC(data[:encLen], mac)
}

// anchorStore owns the two-slot recovery anchor file. Writes alternate slots
// and are synchronized in place, so a torn slot never destroys the previous
// generation. | anchorStore 管理双槽恢复锚点文件；写入交替使用两个槽并原位
// 同步，因此撕裂槽不会破坏上一代。
type anchorStore struct {
	f     *os.File
	mac   *metadataMAC
	path  string
	state anchorState
	slot  int
	mu    sync.Mutex
	mode  os.FileMode
	has   bool
	// macSeen records that the selected slot was authenticated. | macSeen
	// 记录选中的槽已认证。
	macSeen bool
	// rewriteAll forces the next write to replace both slots. It is set when an
	// unauthenticated slot was rejected in a MAC directory so neither slot can
	// retain forged values. | rewriteAll 强制下一次写入替换两个槽；MAC 目录中
	// 拒绝未认证槽时置位，避免任一槽保留伪造值。
	rewriteAll bool
	// sawOldVersion records a valid slot written below FormatVersion. |
	// sawOldVersion 记录发现低于 FormatVersion 的有效槽。
	sawOldVersion bool
	// oldVersion is the lowest valid slot version below FormatVersion. |
	// oldVersion 是低于 FormatVersion 的最低有效槽版本。
	oldVersion uint16
}

// invalidate discards the selected slot without trusting any of its values and
// marks both slots for replacement on the next persist. |
// invalidate 丢弃选中槽且不信任其任何值，并标记下一次持久化替换两个槽。
func (s *anchorStore) invalidate() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.state = anchorState{}
	s.has = false
	s.slot = -1
	s.macSeen = false
	s.rewriteAll = true
	s.mu.Unlock()
}

// anchorFileValid reports whether the anchor file exists and contains at least
// one decodable slot. With metadata MACs enabled, an unauthenticated anchor
// is not considered valid, so the next Open rewrites it with a tag. A clean
// open that only infers presence from META or stat uses this to avoid
// advertising an anchor that is actually torn, zeroed, or unauthenticated. |
// anchorFileValid 报告锚点文件是否存在且至少有一个可解码槽。启用元数据 MAC 时，
// 未认证的锚点不算有效，使下一次 Open 用标签重写。仅凭 META 或 stat 推断
// 存在性的干净打开用它避免声明一个实际撕裂、全零或未认证的锚点。
func anchorFileValid(dir string, macs ...*metadataMAC) bool {
	st, err := openAnchorStore(anchorPath(dir), 0, macs...)
	if err != nil || !st.has {
		return false
	}
	if len(macs) > 0 && macs[0] != nil && macs[0].enabled && !st.macSeen {
		return false
	}
	return true
}

// openAnchorStore reads both anchor slots. A missing file is an empty store. |
// openAnchorStore 读取两个锚点槽；文件缺失时返回空存储。
func openAnchorStore(path string, mode os.FileMode, macs ...*metadataMAC) (*anchorStore, error) {
	s := &anchorStore{path: path, mode: mode, slot: -1}
	if len(macs) > 0 {
		s.mac = macs[0]
	}
	f, err := openMetadataRead(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		if errors.Is(err, ErrCorrupt) {
			// The anchor is a redundant copy; an oversized or structurally
			// unusable file is rebuilt from META/MANIFEST instead of blocking Open.
			// Writable opens also shrink it so it can accept the next generation;
			// otherwise the file would stay unreadable forever while META keeps
			// claiming an anchor exists. | 锚点是冗余副本；超大或结构不可用的文件会从
			// META/MANIFEST 重建，而不是阻塞 Open。可写打开还会收缩该文件，使其能接受
			// 下一代；否则 META 一直声称存在锚点，而文件永远不可读。
			if mode != 0 {
				f, openErr := os.OpenFile(path, os.O_RDWR, mode)
				if openErr != nil {
					return nil, errs.WrapDetail(openErr, ErrStorage, "open oversized recovery anchor | 打开超大恢复锚点失败")
				}
				truncErr := f.Truncate(int64(anchorFileSize))
				if truncErr == nil {
					truncErr = f.Sync()
				}
				_ = f.Close()
				if truncErr != nil {
					return nil, errs.WrapDetail(truncErr, ErrStorage, "shrink oversized recovery anchor | 收缩超大恢复锚点失败")
				}
				return s, nil
			}
			return s, nil
		}
		return nil, errs.WrapDetail(err, ErrStorage, "read recovery anchor | 读取恢复锚点失败")
	}
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, errs.WrapDetail(err, ErrStorage, "stat recovery anchor | 检查恢复锚点失败")
	}
	if info.Size() > anchorFileMaxBytes {
		// Oversized anchors are rebuilt rather than decoded, and writable opens
		// shrink them in place so the fixed slot layout is readable again. |
		// 超大锚点直接重建而不解码；可写打开会就地收缩，使固定槽布局重新可读。
		_ = f.Close()
		f = nil
		if mode != 0 {
			wf, openErr := os.OpenFile(path, os.O_RDWR, mode)
			if openErr != nil {
				return nil, errs.WrapDetail(openErr, ErrStorage, "open oversized recovery anchor | 打开超大恢复锚点失败")
			}
			truncErr := wf.Truncate(int64(anchorFileSize))
			if truncErr == nil {
				truncErr = wf.Sync()
			}
			_ = wf.Close()
			if truncErr != nil {
				return nil, errs.WrapDetail(truncErr, ErrStorage, "shrink oversized recovery anchor | 收缩超大恢复锚点失败")
			}
		}
		return s, nil
	}
	// Read each slot's meaningful prefix instead of the full fixed-size file.
	// Both slots are padded to anchorSlotMaxSize, but an anchor usually carries
	// no gaps, so a 32 KiB full read copied 32 KiB of zero padding on every
	// Open. Reading the header, then only the recorded gap body, keeps the same
	// CRC/MAC coverage. | 只读取每个槽的有效前缀，而不是整个定长文件。两个槽都
	// 填充到 anchorSlotMaxSize，但锚点通常没有缺口；每次 Open 读满 32 KiB 会复制
	// 32 KiB 零填充。先读头部、再按记录的缺口数读取正文，CRC/MAC 覆盖范围不变。
	size := info.Size()
	anyMAC := false
	var slotErr error
	for slot := 0; slot < 2; slot++ {
		off := int64(slot * anchorSlotMaxSize)
		if off >= size {
			continue
		}
		data, rerr := readAnchorSlot(f, off, size)
		if rerr != nil {
			return nil, errs.WrapDetail(rerr, ErrStorage, "read recovery anchor slot | 读取恢复锚点槽失败")
		}
		if data == nil {
			continue
		}
		st, ok, err := decodeAnchorSlotWithMAC(data, s.mac)
		if err != nil {
			// A torn tag or CRC invalidates this slot, not the surviving copy.
			// A future version is different: refusing it prevents a downgrade. |
			// 撕裂的标签或 CRC 只使该槽失效，不影响幸存副本；未来版本不同，必须拒绝
			// 以防降级。
			if errors.Is(err, ErrUnsupported) {
				return nil, err
			}
			if slotErr == nil {
				slotErr = err
			}
			continue
		}
		if !ok {
			continue
		}
		if v := binary.LittleEndian.Uint16(data[ancOffVersion:]); v < FormatVersion {
			s.sawOldVersion = true
			if s.oldVersion == 0 || v < s.oldVersion {
				s.oldVersion = v
			}
		}
		slotMAC := st.flags&metaFlagAuthenticated != 0
		if slotMAC {
			anyMAC = true
		}
		if !s.has || st.generation > s.state.generation {
			s.state = st
			s.has = true
			s.slot = slot
			s.macSeen = slotMAC
		}
	}
	if f != nil {
		_ = f.Close()
	}
	// A newer unauthenticated slot than an authenticated one can only be a
	// downgrade attempt; legitimate writes never move back to an unauthenticated slot. |
	// 比已认证槽更新的未认证槽只可能是降级尝试；合法写入绝不退回未认证槽。
	if anyMAC && s.has && !s.macSeen {
		return nil, errs.Detail(ErrAuth, "recovery anchor generation %[1]d is newer than an authenticated slot but lacks a MAC | 恢复锚点代次 %[1]d 比已认证槽更新却缺少 MAC",
			s.state.generation)
	}
	if !s.has && slotErr != nil {
		return nil, slotErr
	}
	return s, nil
}

// readAnchorSlot reads one slot's header and records-only body. It returns nil
// when the slot is absent, torn, or declares an impossible gap count; the
// caller treats those exactly like a slot that failed decoding. | readAnchorSlot
// 读取一个槽的头部与按记录长度确定的正文。槽缺失、撕裂或声明的缺口数不可信时
// 返回 nil；调用方按解码失败同样处理。
func readAnchorSlot(f *os.File, off, size int64) ([]byte, error) {
	if f == nil || off >= size {
		return nil, nil
	}
	const probeSize = int64(anchorHeaderSize) + anchorTrailerSize + anchorMACSize
	var probe [probeSize]byte
	n := probeSize
	if off+n > size {
		n = size - off
	}
	if n < int64(anchorHeaderSize)+anchorTrailerSize {
		// A slot shorter than header plus trailer cannot carry CRC/MAC. | 短于
		// 头部加尾部的槽无法携带 CRC/MAC。
		return nil, nil
	}
	if err := readFullAt(f, probe[:n], off); err != nil {
		return nil, err
	}
	if string(probe[ancOffMagic:ancOffMagic+8]) != anchorMagic {
		return nil, nil
	}
	flags := binary.LittleEndian.Uint16(probe[ancOffFlags:])
	trailer := int64(anchorTrailerSize)
	maxGaps := anchorMaxGaps
	if flags&metaFlagAuthenticated != 0 {
		trailer += anchorMACSize
		maxGaps = anchorMaxGapsMAC
	}
	gapCount := int(binary.LittleEndian.Uint32(probe[ancOffGapCount:]))
	if gapCount < 0 || gapCount > maxGaps {
		return nil, nil
	}
	need := int64(anchorHeaderSize) + int64(gapCount)*ancGapSize + trailer
	if need > int64(anchorSlotMaxSize) || off+need > size {
		// A truncated slot is invalid; the other slot can still survive. |
		// 截断的槽无效；另一个槽仍可能幸存。
		return nil, nil
	}
	if need <= n {
		return probe[:need], nil
	}
	data := make([]byte, need)
	copy(data, probe[:n])
	if err := readFullAt(f, data[n:], off+n); err != nil {
		return nil, err
	}
	return data, nil
}

// write stores st in the slot not holding the current generation. | write 把 st
// 写入不持有当前代的槽。
func (s *anchorStore) write(st anchorState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	newFile := false
	if s.f == nil {
		if _, statErr := os.Stat(s.path); os.IsNotExist(statErr) {
			newFile = true
		}
		f, err := os.OpenFile(s.path, os.O_CREATE|os.O_RDWR, s.mode)
		if err != nil {
			return errs.WrapDetail(err, ErrStorage, "open recovery anchor for write | 打开恢复锚点写入失败")
		}
		s.f = f
	}
	info, err := s.f.Stat()
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "stat recovery anchor | 检查恢复锚点失败")
	}
	if info.Size() < int64(anchorFileSize) {
		if err := s.f.Truncate(int64(anchorFileSize)); err != nil {
			return errs.WrapDetail(err, ErrStorage, "size recovery anchor | 扩展恢复锚点失败")
		}
	} else if info.Size() > int64(anchorFileSize) {
		// A previous version or external writer left an oversized file. Shrink it
		// before the in-place slot write so the next open can decode it again. |
		// 旧版本或外部写入方留下了超大文件。在写入槽前收缩，使下次打开能再次解码。
		if err := s.f.Truncate(int64(anchorFileSize)); err != nil {
			return errs.WrapDetail(err, ErrStorage, "shrink recovery anchor | 收缩恢复锚点失败")
		}
		s.has = false
		s.slot = -1
	}
	slot := 0
	if s.has {
		slot = 1 - s.slot
	}
	var data []byte
	if s.mac != nil && s.mac.enabled {
		data, err = encodeAnchorMAC(st, s.mac)
		if err != nil {
			return err
		}
	} else {
		data = encodeAnchor(st)
	}
	if _, err := s.f.WriteAt(data, int64(slot*anchorSlotMaxSize)); err != nil {
		return errs.WrapDetail(err, ErrStorage, "write recovery anchor | 写入恢复锚点失败")
	}
	if err := syncMetaFile(s.f); err != nil {
		return errs.WrapDetail(err, ErrStorage, "sync recovery anchor | 同步恢复锚点失败")
	}
	if newFile {
		if err := syncDir(filepath.Dir(s.path)); err != nil {
			return errs.WrapDetail(err, ErrStorage, "sync recovery anchor directory | 同步恢复锚点目录失败")
		}
	}
	s.slot = slot
	s.state = st
	s.has = true
	s.macSeen = s.mac != nil && s.mac.enabled
	s.rewriteAll = false
	return nil
}

// rewrite writes both slots with one generation and one synchronized key, so a
// metadata-key rotation leaves no slot signed by a retired key. |
// rewrite 用同一代次与同一签名密钥写两个槽，使元数据密钥轮换后不留下由退役密钥
// 签名的槽。
func (s *anchorStore) rewrite(st anchorState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		f, err := os.OpenFile(s.path, os.O_CREATE|os.O_RDWR, s.mode)
		if err != nil {
			return errs.WrapDetail(err, ErrStorage, "open recovery anchor for rewrite | 打开恢复锚点重写失败")
		}
		s.f = f
	}
	if s.has && st.generation <= s.state.generation {
		st.generation = s.state.generation + 1
	}
	if st.generation == 0 {
		st.generation = 1
	}
	var data []byte
	var err error
	if s.mac != nil && s.mac.enabled {
		data, err = encodeAnchorMAC(st, s.mac)
		if err != nil {
			return err
		}
	} else {
		data = encodeAnchor(st)
	}
	if err := s.f.Truncate(int64(anchorFileSize)); err != nil {
		return errs.WrapDetail(err, ErrStorage, "size recovery anchor | 调整恢复锚点大小失败")
	}
	for slot := 0; slot < 2; slot++ {
		if _, err := s.f.WriteAt(data, int64(slot*anchorSlotMaxSize)); err != nil {
			return errs.WrapDetail(err, ErrStorage, "write recovery anchor | 写入恢复锚点失败")
		}
	}
	if err := syncMetaFile(s.f); err != nil {
		return errs.WrapDetail(err, ErrStorage, "sync recovery anchor | 同步恢复锚点失败")
	}
	if err := syncDir(filepath.Dir(s.path)); err != nil {
		return errs.WrapDetail(err, ErrStorage, "sync recovery anchor directory | 同步恢复锚点目录失败")
	}
	s.slot = 1
	s.state = st
	s.has = true
	s.macSeen = s.mac != nil && s.mac.enabled
	s.rewriteAll = false
	return nil
}

// close releases the anchor handle. | close 释放锚点句柄。
func (s *anchorStore) close() error {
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

// loadAnchor reads the anchor file. A missing or corrupt anchor is absent. |
// loadAnchor 读取锚点文件；缺失或损坏视为不存在。
func loadAnchor(dir string, macs ...*metadataMAC) (anchorState, bool, error) {
	s, err := openAnchorStore(anchorPath(dir), defaultFileMode, macs...)
	if err != nil {
		return anchorState{}, false, err
	}
	defer s.close()
	return s.state, s.has, nil
}

// writeAnchorFile creates a fresh two-slot anchor file, used by restore. |
// writeAnchorFile 创建全新的双槽锚点文件，供恢复使用。
func writeAnchorFile(path string, st anchorState, mode os.FileMode) error {
	data := make([]byte, anchorFileSize)
	copy(data[:anchorSlotMaxSize], encodeAnchor(st))
	return writeFileAtomic(path, data, mode)
}

// anchorSnapshot builds the current durable state for the recovery anchor. |
// anchorSnapshot 构建恢复锚点所需的当前持久状态。
func (w *WAL) anchorSnapshot() anchorState {
	meta := w.metaSnapshot()
	return anchorState{
		flags:        meta.flags &^ metaFlagAnchor,
		walID:        w.walID,
		createdNano:  w.createdNano,
		nextSeq:      w.nextSeq,
		nextLSN:      w.nextLSN,
		firstLSN:     w.firstLSN,
		commitSeq:    w.commitSeq,
		activeKeyID:  w.activeKeyID,
		activeKeyKCV: w.activeKCV,
		gaps:         w.gaps.snapshot(),
	}
}

// migrateAnchorFormat rewrites an anchor written below FormatVersion at the
// current version and verifies the result before the WAL serves writes. It
// first max-merges the surviving anchor so an anchor that leads META is never
// lowered by the migration. | migrateAnchorFormat 在 WAL 对外写入前，把低于
// FormatVersion 的锚点重写为当前版本并校验结果。它先对存活锚点做最大值合并，
// 确保领先于 META 的锚点不会被迁移降低。
func (w *WAL) migrateAnchorFormat() error {
	if w.opts.readOnly || w.dir == "" {
		return nil
	}
	w.anchorMu.Lock()
	defer w.anchorMu.Unlock()
	oldVersion, hasOld := anchorMinVersionAt(anchorPath(w.dir))
	if w.anchorFile == nil {
		if !hasOld || oldVersion >= FormatVersion {
			return nil
		}
		st, err := openAnchorStore(anchorPath(w.dir), w.opts.fileMode, w.metaMAC)
		if err != nil {
			return err
		}
		st.sawOldVersion = true
		w.anchorFile = st
	}
	if w.anchorFile == nil {
		return nil
	}
	if !w.anchorFile.sawOldVersion {
		if !hasOld || oldVersion >= FormatVersion {
			return nil
		}
		w.anchorFile.sawOldVersion = true
	}
	// Record the exact version before the rewrite clears the flag; recovery's
	// clean fast path may have skipped opening the anchor. |
	// 在重写清除标志前记录精确版本；恢复的干净快路径可能跳过了锚点读取。
	if hasOld {
		w.noteOldFormatVersion(oldVersion)
	}
	// Max-merge the surviving anchor exactly like persistAnchorIfChanged: an
	// anchor may legitimately lead META after a crash between the two writes. |
	// 像 persistAnchorIfChanged 一样对存活锚点做最大值合并：两次写之间崩溃时，
	// 锚点合法地可能领先 META。
	if w.anchorFile.has && w.anchorFile.state.walID == w.walID {
		a := w.anchorFile.state
		if a.firstLSN > w.firstLSN {
			w.firstLSN = a.firstLSN
			w.firstLSNAtomic.Store(a.firstLSN)
		}
		if !w.metaRollback {
			if a.nextLSN > w.nextLSN {
				w.nextLSN = a.nextLSN
			}
			if a.commitSeq > w.commitSeq {
				w.commitSeq = a.commitSeq
			}
		}
		if a.nextSeq > w.nextSeq {
			w.nextSeq = a.nextSeq
		}
		if w.createdNano == 0 {
			w.createdNano = a.createdNano
		}
		if w.activeKeyID == 0 && a.activeKeyID != 0 {
			w.activeKeyID = a.activeKeyID
			w.activeKCV = a.activeKeyKCV
		}
		w.gaps.merge(a.gaps)
	}
	maxGaps := anchorMaxGaps
	if w.metaMAC != nil && w.metaMAC.enabled {
		maxGaps = anchorMaxGapsMAC
	}
	if w.gaps.count() > maxGaps {
		// Keep the encoded anchor decodable before the verification compares it.
		// | 在校验比较前保证编码后的锚点可解码。
		w.gaps.collapseToFloor()
	}
	snap := w.anchorSnapshot()
	if snap.walID == ([16]byte{}) || snap.firstLSN == 0 {
		return errs.Detail(ErrCorrupt, "refusing to migrate an incomplete recovery anchor | 拒绝迁移不完整的恢复锚点")
	}
	// The anchor must advance its generation; a zero generation is decoded as an
	// invalid slot. | 锚点必须推进 generation；零代次会被解码为无效槽。
	snap.generation = 1
	if w.anchorFile.has && w.anchorFile.state.generation >= snap.generation {
		snap.generation = w.anchorFile.state.generation + 1
	}
	var encoded []byte
	if w.metaMAC != nil && w.metaMAC.enabled {
		var err error
		encoded, err = encodeAnchorMAC(snap, w.metaMAC)
		if err != nil {
			return err
		}
	} else {
		encoded = encodeAnchor(snap)
	}
	if len(encoded) > anchorSlotMaxSize {
		return errs.Detail(ErrTooLarge, "migrated anchor slot is %[1]d bytes, limit %[2]d | 迁移后的锚点槽为 %[1]d 字节，上限 %[2]d", len(encoded), anchorSlotMaxSize)
	}
	data := make([]byte, anchorFileSize)
	copy(data[:anchorSlotMaxSize], encoded)
	copy(data[anchorSlotMaxSize:], encoded)
	// Verify the new bytes before replacing the old file, so a verification
	// failure never destroys a usable anchor. | 替换旧文件前校验新字节，使校验失败
	// 绝不破坏可用锚点。
	got, ok, err := decodeAnchorSlotWithMAC(data[:anchorSlotMaxSize], w.metaMAC)
	if err != nil || !ok || !anchorStatesEquivalent(got, snap) {
		return errs.Detail(ErrCorrupt, "recovery anchor migration verification failed | 恢复锚点迁移校验失败")
	}
	if err := writeFileAtomic(anchorPath(w.dir), data, w.opts.fileMode); err != nil {
		return err
	}
	check, err := openAnchorStore(anchorPath(w.dir), w.opts.fileMode, w.metaMAC)
	if err != nil {
		return err
	}
	if !check.has || !anchorStatesEquivalent(check.state, snap) {
		return errs.Detail(ErrCorrupt, "recovery anchor migration verification failed | 恢复锚点迁移校验失败")
	}
	w.anchorFile = check
	w.anchorFile.sawOldVersion = false
	w.anchor = &w.anchorFile.state
	return nil
}

// anchorMinVersionAt reports the lowest version across the two anchor slots,
// considering a slot present when it starts with the anchor magic. |
// anchorMinVersionAt 返回两个锚点槽中的最低版本；以锚点 magic 开头的槽视为存在。
func anchorMinVersionAt(path string) (uint16, bool) {
	f, err := openMetadataRead(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, false
	}
	var min uint16
	found := false
	var hdr [12]byte
	for slot := 0; slot < 2; slot++ {
		off := int64(slot * anchorSlotMaxSize)
		if off+int64(len(hdr)) > info.Size() {
			break
		}
		if err := readFullAt(f, hdr[:], off); err != nil {
			break
		}
		if string(hdr[:8]) != anchorMagic {
			continue
		}
		v := binary.LittleEndian.Uint16(hdr[8:])
		if !found || v < min {
			min = v
		}
		found = true
	}
	return min, found
}

// anchorStatesEquivalent compares the persisted anchor fields that carry
// meaning (generation is intentionally excluded because a rewrite advances it).
// | anchorStatesEquivalent 比较锚点中有含义的持久字段（generation 会被重写推进，
// 故意排除）。
func anchorStatesEquivalent(a, b anchorState) bool {
	if a.walID != b.walID || a.createdNano != b.createdNano ||
		a.nextSeq != b.nextSeq || a.nextLSN != b.nextLSN ||
		a.firstLSN != b.firstLSN || a.commitSeq != b.commitSeq ||
		a.activeKeyID != b.activeKeyID || a.activeKeyKCV != b.activeKeyKCV ||
		len(a.gaps) != len(b.gaps) {
		return false
	}
	for i := range a.gaps {
		if a.gaps[i] != b.gaps[i] {
			return false
		}
	}
	return true
}

// persistAnchorIfChanged writes the recovery anchor when the durable state
// differs from the last copy. It is called only from the single writer,
// Open, and Close. | persistAnchorIfChanged 在持久状态与上一份副本不同时写入
// 恢复锚点；只由单写协程、Open 与 Close 调用。
func (w *WAL) persistAnchorIfChanged() error {
	if w.opts.readOnly || w.dir == "" {
		return nil
	}
	if w.metaMAC != nil && w.metaMAC.enabled && w.gaps.count() > anchorMaxGapsMAC {
		w.gaps.collapseToFloor()
	}
	cur := w.anchorSnapshot()
	if cur.firstLSN == 0 || cur.nextLSN < cur.firstLSN || cur.walID == ([16]byte{}) {
		return errs.Detail(ErrCorrupt, "refusing to persist an incomplete recovery anchor | 拒绝持久化不完整的恢复锚点")
	}
	w.anchorMu.Lock()
	defer w.anchorMu.Unlock()
	if w.anchorFile == nil {
		st, err := openAnchorStore(anchorPath(w.dir), w.opts.fileMode, w.metaMAC)
		if err != nil {
			return err
		}
		w.anchorFile = st
		if st.has {
			w.anchor = &st.state
		}
	}
	// An unauthenticated anchor is CRC-only and may have been forged by an attacker with
	// directory access. Never merge its firstLSN/nextLSN/commitSeq into an
	// authenticated slot: invalidate the selected slot and rewrite both slots from the
	// authoritative META/directory state. This closes the laundering path even
	// when recover skipped the anchor read on a clean open. | 未认证锚点仅含 CRC，
	// 可能被具备目录访问权限的攻击者伪造。绝不把其 firstLSN/nextLSN/commitSeq
	// 合并进认证槽：使选中槽失效，并用权威 META/目录状态重写两个槽。这堵住了干净
	// 打开跳过锚点读取时的洗白路径。
	if w.metaMAC != nil && w.metaMAC.enabled && w.anchorFile.has && !w.anchorFile.macSeen {
		w.anchorFile.invalidate()
		w.anchor = nil
	}
	if w.anchorFile.has && w.anchorFile.state.walID == cur.walID {
		// Never overwrite a newer anchor with older high-water values when the
		// clean open deferred the anchor read. | 干净打开延迟读取锚点时，绝不能用
		// 更旧的高水位覆盖更新的锚点。
		a := w.anchorFile.state
		cur.firstLSN = maxU64(cur.firstLSN, a.firstLSN)
		if !w.metaRollback {
			cur.nextLSN = maxU64(cur.nextLSN, a.nextLSN)
			cur.commitSeq = maxU64(cur.commitSeq, a.commitSeq)
		}
		// A sanctioned NoSync rollback keeps the recovered high water; max-merging
		// the stale anchor would undo the META repair. | 被允许的 NoSync 回退保留
		// 恢复水位；对陈旧锚点取最大值会抵消 META 修复。
		cur.nextSeq = maxU64(cur.nextSeq, a.nextSeq)
		if cur.createdNano == 0 {
			cur.createdNano = a.createdNano
		}
		if cur.activeKeyID == 0 {
			cur.activeKeyID = a.activeKeyID
			cur.activeKeyKCV = a.activeKeyKCV
		}
		gaps := newGapSet()
		gaps.merge(cur.gaps)
		gaps.merge(a.gaps)
		cur.gaps = gaps.snapshot()
		if w.metaRollback {
			// Drop stale anchor gaps that now lie at or beyond the recovered high
			// water; anchor decoding rejects such intervals. | 丢弃位于恢复水位或
			// 之后的陈旧锚点缺口；锚点解码会拒绝这类区间。
			kept := cur.gaps[:0]
			for _, g := range cur.gaps {
				if g.End < cur.nextLSN {
					kept = append(kept, g)
				}
			}
			cur.gaps = kept
		}
	}
	if w.anchor != nil && anchorEqual(*w.anchor, cur) {
		w.anchorPersisted = true
		w.stateDirty.Store(false)
		// The anchor may already be current, but the TAIL witness must still
		// advance after rotation, truncation, and Open. | 锚点可能已是最新，但
		// TAIL 见证仍须在轮转、截断与 Open 后推进。
		return w.persistDurableHWM()
	}
	if w.anchorFile.has {
		cur.generation = w.anchorFile.state.generation + 1
	} else {
		cur.generation = 1
	}
	var writeErr error
	if w.anchorFile.rewriteAll {
		writeErr = w.anchorFile.rewrite(cur)
	} else {
		writeErr = w.anchorFile.write(cur)
	}
	if writeErr != nil {
		return writeErr
	}
	w.anchor = &w.anchorFile.state
	w.anchorPersisted = true
	w.stateDirty.Store(false)
	return w.persistDurableHWM()
}

// queueRecoveryReport records a recovery event for the ErrorHandler. Reports
// are delivered after Open completes, never from inside the recovery scan. |
// queueRecoveryReport 记录一个恢复事件交给 ErrorHandler；在 Open 完成后投递，
// 绝不在恢复扫描内部调用用户回调。
func (w *WAL) queueRecoveryReport(err error) {
	if err != nil {
		w.recoveryReports = append(w.recoveryReports, err)
	}
}

// flushRecoveryReports delivers queued recovery events. | flushRecoveryReports
// 投递排队的恢复事件。
func (w *WAL) flushRecoveryReports() {
	for _, err := range w.recoveryReports {
		w.reportAsync(err)
	}
	w.recoveryReports = nil
}

// anchorEqual reports whether two anchors carry the same durable state. The
// generation is deliberately ignored. | anchorEqual 返回两个锚点是否携带相同
// 持久状态；generation 故意忽略。
func anchorEqual(a, b anchorState) bool {
	if a.flags != b.flags || a.walID != b.walID || a.createdNano != b.createdNano ||
		a.nextSeq != b.nextSeq || a.nextLSN != b.nextLSN || a.firstLSN != b.firstLSN ||
		a.commitSeq != b.commitSeq || a.activeKeyID != b.activeKeyID ||
		a.activeKeyKCV != b.activeKeyKCV || len(a.gaps) != len(b.gaps) {
		return false
	}
	for i := range a.gaps {
		if a.gaps[i] != b.gaps[i] {
			return false
		}
	}
	return true
}
