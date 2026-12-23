package wal

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/shibingli/ydx/errs"
)

// detectOldSidecars scans the directory for a sidecar written below
// FormatVersion. It runs only when recovery took the MANIFEST fast path and did
// not already scan sidecars. | detectOldSidecars 扫描目录中低于 FormatVersion 的
// 侧车；只在恢复走 MANIFEST 快路径、尚未扫描侧车时运行。
func (w *WAL) detectOldSidecars() error {
	if w.opts.readOnly || w.dir == "" || w.sawOldSidecars {
		return nil
	}
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "read directory for sidecar versions | 读取目录以检查侧车版本失败")
	}
	var lowest uint16
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), indexSuffix); !ok {
			continue
		}
		v, verr := sidecarVersionAt(filepath.Join(w.dir, e.Name()))
		if errors.Is(verr, ErrUnsupported) {
			// A future or pre-unification sidecar must fail closed on a writable
			// open: rebuilding it would silently downgrade its fields. |
			// 可写打开遇到未来或统一之前的侧车必须失败关闭：重建会静默降级其字段。
			return verr
		}
		if verr == nil && v < FormatVersion && (lowest == 0 || v < lowest) {
			lowest = v
		}
	}
	if lowest != 0 {
		w.sawOldSidecars = true
		w.noteOldFormatVersion(lowest)
	}
	return nil
}

// migrateSidecars rewrites every readable sidecar below FormatVersion at the
// current version and verifies each rewrite by decoding it again. Sidecars are
// derived indexes: an unreadable one is left for the normal rebuild path
// instead of failing Open. | migrateSidecars 把每个可读的低版本侧车重写为当前
// 版本，并通过再次解码校验。侧车是派生索引：不可读的侧车留给正常重建路径，而不是
// 让 Open 失败。
func (w *WAL) migrateSidecars() error {
	if w.opts.readOnly || !w.sawOldSidecars {
		return nil
	}
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "read directory for sidecar migration | 读取目录以迁移侧车失败")
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		seq, ok := parseSequence(e.Name(), indexSuffix)
		if !ok {
			continue
		}
		path := filepath.Join(w.dir, e.Name())
		v, verr := sidecarVersionAt(path)
		if errors.Is(verr, ErrUnsupported) {
			// Never overwrite a sidecar whose flags or version this build cannot
			// honor; migration would silently downgrade it. | 绝不覆盖本构建无法
			// 兑现的侧车版本或标志；迁移会静默降级它。
			return verr
		}
		if verr != nil || v >= FormatVersion {
			continue
		}
		old, err := loadSidecarCtxMAC(context.Background(), path, w.metaMAC)
		if err != nil {
			// A derived index that cannot be authenticated or decoded cannot be
			// migrated. Remove it so it is rebuilt at the current version instead
			// of leaving an unusable old artifact; transient storage errors are
			// left for the next attempt. | 无法认证或解码的派生索引无法迁移；删除它，
			// 使按当前版本重建，而不是留下不可用的旧产物；瞬时存储错误留待下次尝试。
			if errors.Is(err, ErrAuth) || errors.Is(err, ErrCorrupt) {
				if rmErr := os.Remove(path); rmErr == nil {
					w.queueRecoveryReport(errs.Detail(ErrCorrupt,
						"removed unusable legacy sidecar %[1]d; it will be rebuilt | 已删除不可用的旧侧车 %[1]d，将按需重建", seq))
				}
			}
			continue
		}
		var data []byte
		if w.metaMAC != nil && w.metaMAC.enabled {
			data, err = encodeSidecarMAC(old, w.metaMAC, w.activeKeyID)
		} else {
			data = encodeSidecar(old)
		}
		if err != nil {
			return err
		}
		// Verify the encoded bytes before replacing the old file. |
		// 替换旧文件前校验编码后的字节。
		encoded, err := decodeSidecarWithMAC(data, w.metaMAC)
		if err != nil || !sidecarsEquivalent(old, encoded) {
			return errs.Detail(ErrCorrupt, "sidecar %[1]d failed pre-write migration verification | 侧车 %[1]d 写入前迁移校验失败", seq)
		}
		if err := writeFileAtomic(path, data, w.opts.fileMode); err != nil {
			return errs.WrapDetail(err, ErrStorage, "rewrite sidecar %d | 重写侧车 %d 失败", seq, seq)
		}
		got, err := loadSidecarCtxMAC(context.Background(), path, w.metaMAC)
		if err != nil {
			return errs.WrapDetail(err, ErrCorrupt, "verify migrated sidecar %d | 校验迁移后的侧车 %d 失败", seq, seq)
		}
		if !sidecarsEquivalent(old, got) {
			return errs.Detail(ErrCorrupt, "sidecar %[1]d migration changed its contents | 侧车 %[1]d 迁移后内容改变", seq)
		}
	}
	w.sawOldSidecars = false
	return nil
}

// sidecarsEquivalent compares the semantic contents of two decoded sidecars. |
// sidecarsEquivalent 比较两个已解码侧车的语义内容。
func sidecarsEquivalent(a, b *sidecar) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.seq != b.seq || a.baseLSN != b.baseLSN || a.lastLSN != b.lastLSN ||
		a.recordCount != b.recordCount || a.segmentBytes != b.segmentBytes ||
		a.segmentCRC != b.segmentCRC || a.commitSeq != b.commitSeq ||
		a.checkpoint != b.checkpoint || a.hasKeyIndex != b.hasKeyIndex ||
		a.keyIndexComplete != b.keyIndexComplete || a.dataSynced != b.dataSynced ||
		a.walID != b.walID ||
		len(a.sparse) != len(b.sparse) || len(a.offsets) != len(b.offsets) ||
		len(a.keyIndex) != len(b.keyIndex) {
		return false
	}
	for i := range a.sparse {
		if a.sparse[i] != b.sparse[i] {
			return false
		}
	}
	for i := range a.offsets {
		if a.offsets[i] != b.offsets[i] {
			return false
		}
	}
	for key, lsns := range a.keyIndex {
		other, ok := b.keyIndex[key]
		if !ok || len(lsns) != len(other) {
			return false
		}
		for i := range lsns {
			if lsns[i] != other[i] {
				return false
			}
		}
	}
	return true
}
