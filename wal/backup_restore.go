package wal

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/shibingli/ydx/errs"
)

// RestoreDir restores a restore-complete backup set into walDir. The
// destination must not exist or must be an empty directory. Segments, META,
// the recovery anchor, and (when present) sidecars are written into a private
// sibling directory and published with one rename, so an interrupted restore
// never leaves a half-valid WAL. An authenticated BACKUP.snap requires
// RestoreDirWithMetadataKey. | RestoreDir 把完整恢复集还原到 walDir；
// 目标必须不存在或为空目录。分段、META、恢复锚点与（存在时）侧车先写入私有
// 兄弟目录，再用一次 rename 发布；中途失败不会留下半有效 WAL。已认证
// BACKUP.snap 需使用 RestoreDirWithMetadataKey。
func RestoreDir(ctx context.Context, backupDir, walDir string) error {
	return restoreDir(ctx, backupDir, walDir, nil)
}

// restoreMACFromKeys wraps explicit verification keys for callers that only
// have key material. The first key signs, matching the historical explicit-key
// restore behavior. | restoreMACFromKeys 为只有密钥材料的调用方包装显式校验
// 密钥；第一个密钥用于签名，与历史的显式密钥恢复行为一致。
func restoreMACFromKeys(keys [][]byte) *metadataMAC {
	if len(keys) == 0 {
		return nil
	}
	return &metadataMAC{
		explicit:   append([]byte(nil), keys[0]...),
		candidates: keys,
		enabled:    true,
	}
}

// RestoreDirWithMetadataKey restores a backup whose BACKUP.snap carries a
// metadata authentication tag. key is the explicit metadata secret; it is
// expanded with HKDF-SHA256 before verification. | RestoreDirWithMetadataKey
// 还原 BACKUP.snap 带元数据认证标签的备份。key 是显式元数据秘密；校验前先经
// HKDF-SHA256 扩展。
func RestoreDirWithMetadataKey(ctx context.Context, backupDir, walDir string, key []byte) error {
	derived, err := deriveMetadataKey(key)
	if err != nil {
		return err
	}
	defer zero(derived)
	return restoreDir(ctx, backupDir, walDir, [][]byte{derived})
}

// restoreDir implements RestoreDir with optional metadata verification keys. |
// restoreDir 实现带可选元数据校验密钥的 RestoreDir。
func restoreDir(ctx context.Context, backupDir, walDir string, metadataKeys [][]byte) error {
	return restoreDirWithMAC(ctx, backupDir, walDir, restoreMACFromKeys(metadataKeys), false)
}

// restoreDirWithMAC implements restoreDir with full metadata key identity.
// allowLegacySegments relaxes the data-version 3 segment-HMAC requirement for an
// explicit one-time migration of a v1/v2 snapshot. |
// restoreDirWithMAC 用完整的元数据密钥身份实现 restoreDir。allowLegacySegments
// 为显式的一次性 v1/v2 快照迁移放宽数据版本 3 分段 HMAC 要求。
func restoreDirWithMAC(ctx context.Context, backupDir, walDir string, mac *metadataMAC, allowLegacySegments bool) error {
	if backupDir == "" || walDir == "" {
		return errs.Detail(ErrInvalidOptions, "backup and WAL directories must not be empty | 备份目录与 WAL 目录不得为空")
	}
	// A trailing separator makes filepath.Dir return the destination itself and
	// would place the restore temp directory inside it. | 尾部分隔符会让
	// filepath.Dir 返回目标目录自身，并把恢复临时目录建在其中。
	backupDir = filepath.Clean(backupDir)
	walDir = filepath.Clean(walDir)
	if ctx == nil {
		ctx = context.Background()
	}
	data, err := readFileLimited(filepath.Join(backupDir, backupSnapshotName), maxBackupSnapshotBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return errs.Detail(ErrNotFound, "backup snapshot is missing in %s | 备份目录 %s 缺少 BACKUP.snap", backupDir, backupDir)
		}
		return errs.WrapDetail(err, ErrStorage, "read backup snapshot | 读取备份快照失败")
	}
	var metadataKeys [][]byte
	if mac != nil {
		metadataKeys = mac.candidates
	}
	set, err := decodeBackupSet(data, metadataKeys)
	if err != nil {
		return err
	}
	// A v1/v2 snapshot authenticates only SegmentCRC, which is a linear checksum
	// anyone can solve. An authenticated restore of such a set must be an
	// explicit one-time decision, never a silent downgrade. |
	// v1/v2 快照只认证 SegmentCRC，而它是任何人都能解方程的线性校验和。此类集合的
	// 已认证恢复必须是一次显式决定，绝不能静默降级。
	if mac != nil && mac.enabled && set.DataVersion < 3 && !allowLegacySegments {
		return errs.Detail(ErrAuth,
			"backup snapshot data version %[1]d has no segment HMACs; restore it explicitly with WithAllowLegacyBackupSegments | 备份快照数据版本 %[1]d 没有分段 HMAC；需显式使用 WithAllowLegacyBackupSegments 恢复",
			set.DataVersion)
	}
	if mac != nil && mac.enabled && set.DataVersion >= 3 {
		var zero [32]byte
		for _, m := range set.Segments {
			if m.SegmentHMAC == zero {
				return errs.Detail(ErrAuth,
					"backup segment %[1]d has no segment HMAC in a v3 snapshot | 备份分段 %[1]d 在 v3 快照中没有分段 HMAC", m.Seq)
			}
		}
	}
	if set.DataVersion != BackupDataVersion {
		converted, convErr := convertBackupSetDataVersion(set, set.DataVersion)
		if convErr != nil {
			return convErr
		}
		set = converted
	}
	if info, statErr := os.Stat(walDir); statErr == nil {
		if !info.IsDir() {
			return errs.Detail(ErrInvalidOptions, "%s is not a directory | %s 不是目录", walDir, walDir)
		}
		entries, readErr := os.ReadDir(walDir)
		if readErr != nil {
			return errs.WrapDetail(readErr, ErrStorage, "read destination directory | 读取目标目录失败")
		}
		if len(entries) != 0 {
			return errs.Detail(ErrInvalidOptions, "destination %s is not empty | 目标目录 %s 非空", walDir, walDir)
		}
	} else if !os.IsNotExist(statErr) {
		return errs.WrapDetail(statErr, ErrStorage, "stat destination | 检查目标目录失败")
	}
	parent := filepath.Dir(walDir)
	if err := ensureDir(parent, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, filepath.Base(walDir)+".restore-")
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "create restore temp directory | 创建恢复临时目录失败")
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(tmp)
		}
	}()
	for _, m := range set.Segments {
		src := filepath.Join(backupDir, zeroPad20(m.Seq)+segmentSuffix)
		dst := filepath.Join(tmp, zeroPad20(m.Seq)+segmentSuffix)
		if err := copyBackupSegment(ctx, src, dst, m, mac, set.ActiveKeyID); err != nil {
			return err
		}
		idxSrc := filepath.Join(backupDir, zeroPad20(m.Seq)+indexSuffix)
		idxDst := filepath.Join(tmp, zeroPad20(m.Seq)+indexSuffix)
		if err := copyBackupIndex(ctx, idxSrc, idxDst, m.IdxCRC, mac); err != nil {
			return err
		}
	}
	if err := writeRestoredMetadata(tmp, set, mac); err != nil {
		return err
	}
	if err := syncDir(tmp); err != nil {
		return errs.WrapDetail(err, ErrStorage, "sync restored directory | 同步恢复目录失败")
	}
	if info, statErr := os.Stat(walDir); statErr == nil {
		entries, readErr := os.ReadDir(walDir)
		if readErr != nil {
			return errs.WrapDetail(readErr, ErrStorage, "recheck destination | 复查目标目录失败")
		}
		if !info.IsDir() || len(entries) != 0 {
			return errs.Detail(ErrInvalidOptions, "destination %s changed during restore | 恢复期间目标目录 %s 发生变化", walDir, walDir)
		}
		if err := os.Remove(walDir); err != nil {
			return errs.WrapDetail(err, ErrStorage, "remove empty destination | 删除空目标目录失败")
		}
	}
	if err := os.Rename(tmp, walDir); err != nil {
		return errs.WrapDetail(err, ErrStorage, "publish restored directory | 发布恢复目录失败")
	}
	keep = true
	if err := syncDir(parent); err != nil {
		return errs.WrapDetail(err, ErrStorage, "sync restore parent directory | 同步恢复父目录失败")
	}
	return nil
}

// RestoreBackup restores backupDir into walDir and opens the result. An
// authenticated BACKUP.snap is verified with the metadata key from opts
// (WithMetadataKey or WithMetadataMAC plus WithEncryption). | RestoreBackup
// 把 backupDir 还原到 walDir 并打开结果。已认证 BACKUP.snap 使用 opts 中的
// 元数据密钥校验（WithMetadataKey，或 WithMetadataMAC 加 WithEncryption）。
func RestoreBackup(ctx context.Context, backupDir, walDir string, opts ...Option) (*WAL, error) {
	mac, err := metadataMACForOptions(opts)
	if err != nil {
		return nil, err
	}
	if mac != nil {
		defer mac.close()
	}
	if err := restoreDirWithMAC(ctx, backupDir, walDir, mac, allowLegacyBackupSegmentsFromOptions(opts)); err != nil {
		return nil, err
	}
	return Open(walDir, opts...)
}

// allowLegacyBackupSegmentsFromOptions evaluates the restore-only relaxation
// option. A normalization error is deliberately ignored here: Open reports it
// with full context after the restore, and silently enabling the relaxation on
// a malformed option set would be worse than failing later. |
// allowLegacyBackupSegmentsFromOptions 评估仅用于恢复的放宽选项。这里故意忽略
// 归一化错误：Open 会在恢复后带完整上下文报告；在选项非法时静默启用放宽比稍后失败
// 更糟。
func allowLegacyBackupSegmentsFromOptions(opts []Option) bool {
	o := defaultOptions()
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}
	if err := o.normalize(); err != nil {
		return false
	}
	return o.allowLegacyBackupSegments
}

// copyBackupSegment copies one .wal file and verifies its size and CRC, the
// data-version 3 segment HMAC when required, and regenerates the .att
// attestation for the restored directory. |
// copyBackupSegment 复制一个 .wal 文件并校验大小与 CRC；需要时校验数据版本 3
// 分段 HMAC，并为恢复目录重新生成 .att 认证。
func copyBackupSegment(ctx context.Context, src, dst string, m SegmentMeta, mac *metadataMAC, keyID uint32) error {
	in, err := openMetadataRead(src)
	if err != nil {
		return errs.WrapDetail(err, ErrBackup, "open backup segment %d | 打开备份分段 %d 失败", m.Seq, m.Seq)
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "stat backup segment | 检查备份分段失败")
	}
	if uint64(info.Size()) != m.Bytes {
		return errs.Detail(ErrBackup, "backup segment %[1]d size %[2]d, want %[3]d | 备份分段 %[1]d 大小 %[2]d，期望 %[3]d",
			m.Seq, info.Size(), m.Bytes)
	}
	// The set's CRC proves the file bytes match the set, not that the file is
	// the segment the set names. Check the self-describing header too, so a
	// swapped or renamed segment cannot be published under the wrong seq/LSN
	// range. | 集合 CRC 只能证明文件字节与集合一致，不能证明文件就是集合所指的
	// 分段。这里同时校验自描述段头，避免被调换或改名的分段以错误 seq/LSN
	// 区间发布。
	var hdrBuf [segmentHeaderSize]byte
	if err := readAtFull(in, hdrBuf[:], 0); err != nil {
		return errs.WrapDetail(err, ErrBackup, "read backup segment header %d | 读取备份分段 %d 头失败", m.Seq, m.Seq)
	}
	hdr, err := decodeSegmentHeader(hdrBuf[:])
	if err != nil {
		return errs.WrapDetail(err, ErrBackup, "decode backup segment header %d | 解码备份分段 %d 头失败", m.Seq, m.Seq)
	}
	if hdr.seq != m.Seq || hdr.baseLSN != m.BaseLSN || (m.WalID != ([16]byte{}) && hdr.walID != m.WalID) {
		return errs.Detail(ErrBackup,
			"backup segment %[1]d header identity does not match the set | 备份分段 %[1]d 段头标识与集合不匹配", m.Seq)
	}
	// A positional read advances the shared cursor on Windows blocking handles.
	// Rewind so the sequential copy below starts at byte zero on every platform.
	// | Windows 阻塞句柄上的位置读会推进共享游标；回退到起点，保证下面的顺序复制
	// 在所有平台都从第 0 字节开始。
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return errs.WrapDetail(err, ErrBackup, "rewind backup segment %d | 回退备份分段 %d 失败", m.Seq, m.Seq)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "create restored segment | 创建恢复分段失败")
	}
	ok := false
	defer func() {
		_ = out.Close()
		if !ok {
			_ = os.Remove(dst)
		}
	}()
	buf := make([]byte, 64<<10)
	var off int64
	var crc uint32
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, rerr := in.Read(buf)
		if n > 0 {
			if err := writeAll(out, buf[:n]); err != nil {
				return errs.WrapDetail(err, ErrStorage, "write restored segment | 写入恢复分段失败")
			}
			if off+int64(n) > int64(segmentHeaderSize) {
				start := 0
				if off < int64(segmentHeaderSize) {
					start = int(int64(segmentHeaderSize) - off)
				}
				crc = appendCRC(crc, buf[start:n])
			}
			off += int64(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return errs.WrapDetail(rerr, ErrStorage, "read backup segment | 读取备份分段失败")
		}
	}
	if off != int64(m.Bytes) || crc != m.SegmentCRC {
		return errs.Detail(ErrBackup, "backup segment %[1]d failed size/CRC verification | 备份分段 %[1]d 大小/CRC 校验失败", m.Seq)
	}
	// Restore publishes a current-format WAL. Rewrite an older compatible
	// segment header before publication; the segment CRC covers bytes after the
	// header, so migrating the header changes neither the payload CRC nor the
	// sidecar metadata. | 恢复发布当前格式的 WAL。发布前把低版本兼容段头重写为当前
	// 版本；分段 CRC 只覆盖段头之后的字节，因此迁移段头不改变负载 CRC 与侧车元数据。
	var hdrVersion [2]byte
	if _, err := out.ReadAt(hdrVersion[:], segOffVersion); err != nil {
		return errs.WrapDetail(err, ErrStorage, "read restored segment version | 读取恢复分段版本失败")
	}
	if binary.LittleEndian.Uint16(hdrVersion[:]) < FormatVersion {
		var newHdr [segmentHeaderSize]byte
		encodeSegmentHeader(newHdr[:], segmentHeader{
			seq: hdr.seq, baseLSN: hdr.baseLSN, createdNano: hdr.createdNano, walID: hdr.walID,
		})
		if _, err := out.WriteAt(newHdr[:], 0); err != nil {
			return errs.WrapDetail(err, ErrStorage, "migrate restored segment header | 迁移恢复分段段头失败")
		}
	}
	if err := out.Sync(); err != nil {
		return errs.WrapDetail(err, ErrStorage, "sync restored segment | 同步恢复分段失败")
	}
	if err := out.Close(); err != nil {
		return errs.WrapDetail(err, ErrStorage, "close restored segment | 关闭恢复分段失败")
	}
	if mac != nil && mac.enabled {
		var zero [32]byte
		if m.SegmentHMAC != zero {
			// The tag covers the complete segment bytes; verify the copied file,
			// not the source handle, so a torn copy cannot pass. |
			// 标签覆盖完整分段字节；校验复制后的文件而不是源句柄，撕裂副本无法通过。
			if err := verifyBackupSegmentHMACFile(ctx, dst, m, mac); err != nil {
				return err
			}
		}
		attPath := filepath.Join(filepath.Dir(dst), zeroPad20(m.Seq)+attestSuffix)
		if err := writeRestoredSegmentAttestation(attPath, m, mac, keyID); err != nil {
			return err
		}
	}
	ok = true
	return nil
}

// copyBackupIndex copies an optional sidecar and verifies its CRC. | copyBackupIndex
// 复制可选侧车并校验其 CRC。
func copyBackupIndex(ctx context.Context, src, dst string, wantCRC uint32, mac *metadataMAC) error {
	data, err := readFileLimited(src, maxSidecarBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return errs.WrapDetail(err, ErrStorage, "read backup sidecar | 读取备份侧车失败")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) < 12 || string(data[:8]) != sidecarMagic {
		// Optional derived index; a missing or unreadable one is rebuilt. |
		// 可选派生索引；缺失或不可读时会重建。
		return nil
	}
	if v := binary.LittleEndian.Uint16(data[8:]); v < FormatVersion ||
		binary.LittleEndian.Uint16(data[10:])&formatFlagUnified == 0 {
		// Older sidecars are not copied into a current-format restore; the
		// segment is re-indexed on demand. | 低版本侧车不复制进当前格式的恢复目录；
		// 需要时从分段重建。
		return nil
	}
	if _, err := decodeSidecarWithMAC(data, mac); err != nil {
		// An index that does not authenticate or decode under the restore's key
		// policy is not published; the segment is re-indexed on demand. |
		// 在恢复密钥策略下无法认证或解码的索引不发布；分段会按需重建索引。
		return nil
	}
	if wantCRC == 0 {
		// The backup set carries no sidecar checksum. Publishing an
		// unverifiable index would let a damaged sparse table steer reads to
		// wrong offsets; a missing sidecar is rebuilt from the verified segment
		// instead. | 备份集没有侧车校验和时，发布不可校验的索引会让损坏的偏移表
		// 把读取引向错误位置；缺失的侧车会从已校验分段重建，因此直接跳过。
		return nil
	}
	if checksum(data) != wantCRC {
		return errs.Detail(ErrBackup, "backup sidecar %s CRC mismatch | 备份侧车 %s CRC 不匹配", src, src)
	}
	return writeFileAtomic(dst, data, 0o600)
}

// writeRestoredMetadata writes META, META.mirror, and the recovery anchor
// reconstructed from the backup set. | writeRestoredMetadata 根据备份集重建并
// 写入 META、META.mirror 与恢复锚点。
func writeRestoredMetadata(dir string, set BackupSet, mac *metadataMAC) error {
	if mac != nil && mac.enabled {
		// Sign restored metadata with the key that protects the data, not
		// necessarily the smallest ring ID. A rotation can leave older keys in
		// the ring; using one of them makes the restored directory unopenable
		// once that key is retired. | 用保护数据的密钥签署恢复元数据，而不是必然
		// 使用环中最小的 ID。轮换期间环中可能保留旧密钥；用旧密钥签名会让恢复目录在
		// 该密钥退役后无法打开。
		key, err := mac.signingKey(set.ActiveKeyID)
		if err != nil {
			return err
		}
		if len(key) == 0 {
			return errs.Detail(ErrInvalidKey,
				"no metadata key for active key %[1]d | 活动密钥 %[1]d 没有元数据密钥", set.ActiveKeyID)
		}
		mac = &metadataMAC{
			explicit:   key,
			candidates: mac.candidates,
			enabled:    true,
		}
	}
	var flags uint16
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
	if mac != nil && mac.enabled {
		// Restore attests every segment it publishes; publish the sticky flag in
		// the same metadata generation so the first Open enforces it. |
		// 恢复会认证它发布的每个分段；在同一元数据代次发布粘性标志，使首次 Open 即
		// 强制校验。
		flags |= metaFlagAttested
	}
	created := set.CreatedNano
	if created == 0 {
		created = time.Now().UnixNano()
	}
	gapSet := newGapSet()
	for _, g := range set.Gaps {
		gapSet.add(g.Start, g.End)
	}
	maxGaps := anchorMaxGaps
	if mac != nil && mac.enabled {
		maxGaps = anchorMaxGapsMAC
	}
	if gapSet.count() > maxGaps {
		// A forged or oversized backup set must not produce an anchor slot that
		// cannot be decoded; collapse to the conservative floor like a normal
		// persist does. | 伪造或超大的备份集不得产出无法解码的锚点槽；像正常持久化
		// 一样坍缩为保守水位。
		gapSet.collapseToFloor()
	}
	gapEnd := gapSet.maxEnd()
	gaps := gapSet.snapshot()
	st := metaState{
		generation: 1, nextSeq: set.NextSeq, nextLSN: set.NextLSN, createdNano: created,
		firstLSN: set.FirstLSN, commitSeq: set.CommitSeq, gapFloor: gapEnd,
		activeKeyKCV: set.ActiveKeyKCV, walID: set.WalID, activeKeyID: set.ActiveKeyID,
		flags: flags,
	}
	var slot [metaSlotSize]byte
	if mac != nil && mac.enabled {
		if err := encodeMetaSlotMAC(slot[:], st, mac); err != nil {
			return err
		}
	} else {
		encodeMetaSlot(slot[:], st)
	}
	buf := make([]byte, metaFileSize)
	copy(buf[:metaSlotSize], slot[:])
	if err := writeFileAtomic(filepath.Join(dir, metaFileName), buf, 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, metaMirrorName), buf, 0o600); err != nil {
		return err
	}
	// Publish the lock file with the restored directory so a later read-only
	// open takes a shared lock instead of racing a writer that creates it. |
	// 随恢复目录一起发布锁文件，使之后的只读打开获取共享锁，而不是与创建锁文件
	// 的写者竞争。
	if err := writeFileAtomic(filepath.Join(dir, lockFileName), nil, 0o600); err != nil {
		return err
	}
	anchor := anchorState{
		generation: 1, flags: flags, walID: set.WalID, createdNano: created,
		nextSeq: set.NextSeq, nextLSN: set.NextLSN, firstLSN: set.FirstLSN,
		commitSeq: set.CommitSeq, activeKeyID: set.ActiveKeyID, activeKeyKCV: set.ActiveKeyKCV,
		gaps: gaps,
	}
	if mac != nil && mac.enabled {
		encoded, err := encodeAnchorMAC(anchor, mac)
		if err != nil {
			return err
		}
		data := make([]byte, anchorFileSize)
		copy(data[:anchorSlotMaxSize], encoded)
		copy(data[anchorSlotMaxSize:], data[:anchorSlotMaxSize])
		if err := writeFileAtomic(anchorPath(dir), data, 0o600); err != nil {
			return err
		}
	} else if err := writeAnchorFile(anchorPath(dir), anchor, 0o600); err != nil {
		return err
	}
	if set.DurableHighWater {
		// Publish the witness with the restored directory so the first Open can
		// verify it instead of treating a missing TAIL as a crash window. |
		// 随恢复目录一起发布见证，使首次 Open 能校验它，而不是把缺失的 TAIL 当作
		// 崩溃窗口。
		hs := hwmState{
			generation: 1, firstLSN: set.FirstLSN, nextLSN: set.NextLSN,
			commitSeq: set.CommitSeq, walID: set.WalID,
		}
		var hbuf [hwmSlotSize]byte
		if err := encodeHWMState(hbuf[:], hs, mac, set.ActiveKeyID); err != nil {
			return err
		}
		data := make([]byte, hwmFileSize)
		copy(data[:hwmSlotSize], hbuf[:])
		if err := writeFileAtomic(hwmPath(dir), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}
