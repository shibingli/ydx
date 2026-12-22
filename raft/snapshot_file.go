package raft

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/shibingli/ydx/errs"
)

// snapshotPath returns the canonical file name for an index and term. | snapshotPath
// 返回索引与任期的规范文件名。
func (s *FileStorage) snapshotPath(index, term uint64) string {
	return filepath.Join(s.snapDir, fmt.Sprintf(snapshotNameFormat, index, term))
}

// WriteSnapshotFile writes and fsyncs one local snapshot image without touching
// the WAL. The caller must later call PersistLocalSnapshotMarker to make the
// image trusted by recovery. It is safe to run while WAL appends continue. |
// WriteSnapshotFile 写入并 fsync 一个本地快照镜像，不接触 WAL。调用方随后必须调用
// PersistLocalSnapshotMarker 使恢复信任该镜像。它可以与 WAL 追加并发执行。
func (s *FileStorage) WriteSnapshotFile(snap *Snapshot) error {
	if snap == nil {
		return errs.Detail(ErrInvalidConfig, "nil snapshot")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrStopped
	}
	if !s.loaded {
		if _, err := s.loadLocked(); err != nil {
			s.mu.Unlock()
			return err
		}
	}
	noSync := s.noSync
	s.mu.Unlock()
	// The image is uniquely named and independent of the WAL. Do not hold the
	// storage mutex across the large fsync; WAL appends must continue. | 镜像名
	// 唯一且与 WAL 独立，不在大 fsync 期间持有存储锁，WAL 追加可以继续。
	return s.writeSnapshotFile(snap, noSync)
}

// PersistLocalSnapshotMarker appends the WAL marker for a local image written
// by WriteSnapshotFile. It is serialized with WAL appends and ignores an image
// older than the current snapshot base. | PersistLocalSnapshotMarker 为
// WriteSnapshotFile 写好的本地镜像追加 WAL 标记。它与 WAL 追加串行，并忽略比当前
// 快照基点更旧的镜像。
func (s *FileStorage) PersistLocalSnapshotMarker(snap *Snapshot, hs *HardState) error {
	return s.PersistLocalSnapshotMarkerBatch(snap, PersistBatch{HardState: hs})
}

// PersistLocalSnapshotMarkerBatch appends the deferred marker and the queued WAL
// batch in one WAL record. One write and one fsync cover both, so an ongoing
// proposal stream pays no extra snapshot fsync. Entry ordering is unchanged: the
// marker precedes entries in the record and recovery applies it first. |
// PersistLocalSnapshotMarkerBatch 将延迟标记与排队的 WAL 批次写入同一条 WAL
// 记录；一次 write 与一次 fsync 覆盖两者，因此持续提案流不再为快照多付一次 fsync。
// 日志项顺序不变：记录中标记在日志项之前，恢复也先应用标记。
func (s *FileStorage) PersistLocalSnapshotMarkerBatch(snap *Snapshot, batch PersistBatch) error {
	if snap == nil {
		return errs.Detail(ErrInvalidConfig, "nil snapshot")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrStopped
	}
	if !s.loaded {
		if _, err := s.loadLocked(); err != nil {
			return err
		}
	}
	if s.snapshot != nil && snap.Index <= s.snapshot.Index {
		if batch.HardState == nil && batch.Truncate == 0 && len(batch.Entries) == 0 {
			return nil
		}
		return s.wlog.append(batch)
	}
	batch.Snapshot = &Snapshot{Index: snap.Index, Term: snap.Term}
	batch.SnapshotReplacesLog = false
	if err := s.wlog.append(batch); err != nil {
		return err
	}
	// Only metadata is retained; the image file itself is already durable. |
	// 仅保留元数据；镜像文件本身已持久化。
	s.snapshot = &Snapshot{Index: snap.Index, Term: snap.Term}
	s.pruneSnapshotsLocked()
	return nil
}

// writeSnapshotFile atomically writes one snapshot image. Memory, raw staged
// and already-finalized file-backed sources are supported: a finalized image is
// decrypted or read through its payload and re-encoded into this storage's
// canonical image, so a snapshot exported from FileStorage.Load can be
// persisted by another store. | writeSnapshotFile 原子写入一个快照镜像。支持内存、
// 原始暂存与已定稿文件镜像三种来源：已定稿镜像通过其负载读取或解密后重新编码为本存储
// 的规范镜像，因此 FileStorage.Load 导出的快照可由另一个存储持久化。
func (s *FileStorage) writeSnapshotFile(snap *Snapshot, noSync bool) error {
	switch {
	case snap.file != "" && snap.dataOffset > 0:
		// A finalized image stores its payload at dataOffset. Open it through the
		// authenticating payload reader instead of treating it as a raw stream. |
		// 已定稿镜像的负载从 dataOffset 开始。通过认证负载读取器打开，而不是当作原始
		// 字节流。
		payload, err := openSnapshotPayload(snap)
		if err != nil {
			return err
		}
		if snap.dataSize < 0 {
			_ = payload.Close()
			return errs.Detail(ErrStorage, "invalid snapshot length %d | 快照长度非法 %d",
				snap.dataSize, snap.dataSize)
		}
		return s.writeSnapshotStream(snap, payload, snap.dataSize, false, noSync)
	case snap.file != "":
		src, err := os.Open(snap.file)
		if err != nil {
			return errs.Wrap(err, ErrStorage)
		}
		dataLen := snap.dataSize
		if dataLen <= 0 {
			if info, statErr := src.Stat(); statErr == nil {
				dataLen = info.Size()
			}
		}
		if dataLen < 0 {
			_ = src.Close()
			return errs.Detail(ErrStorage, "invalid staged snapshot length %d | 暂存快照长度非法 %d", dataLen, dataLen)
		}
		return s.writeSnapshotStream(snap, src, dataLen, true, noSync)
	default:
		return s.writeSnapshotStream(snap, io.NopCloser(bytes.NewReader(snap.Data)), int64(len(snap.Data)), false, noSync)
	}
}

// writeSnapshotStream writes one image from src with the normal
// header/checksum/encryption pipeline. rawStaged keeps snap.file pointing at the
// staged payload and records the final fields for the persistence callback;
// other sources become the snapshot's file-backed image directly. |
// writeSnapshotStream 用正常的头部/校验/加密流程从 src 写入一个镜像。rawStaged 保持
// snap.file 指向暂存负载，并记录供持久化回调使用的最终字段；其它来源直接成为快照的
// 文件镜像。
func (s *FileStorage) writeSnapshotStream(snap *Snapshot, dataSrc io.ReadCloser, dataLen int64, rawStaged bool, noSync bool) error {
	// The source is closed as soon as the payload is copied, before the rename.
	// Windows opens files without FILE_SHARE_DELETE, so re-encoding a finalized
	// image over its own path requires the source handle to be gone first; the
	// deferred close covers early-return error paths. | 负载复制完成后、重命名之前
	// 立即关闭来源。Windows 打开文件时不带 FILE_SHARE_DELETE，因此把已定稿镜像重新
	// 编码回自身路径要求先释放来源句柄；延迟关闭用于覆盖提前返回的错误路径。
	defer dataSrc.Close()
	conf := appendConfState(nil, snap.ConfState)
	if len(conf) > maxConfBytes {
		return errs.Detail(ErrTooLarge, "snapshot conf state %d bytes", len(conf))
	}
	// Compute checksums while the payload is written, not in separate full
	// passes over a potentially large image. CRC-only mode skips the SHA-256
	// scan entirely. | 在写入负载时计算校验和，避免对可能很大的镜像做多次完整扫描。
	// 仅 CRC 模式完全跳过 SHA-256 扫描。
	tmp, err := os.CreateTemp(s.snapDir, snapshotTempPattern)
	if err != nil {
		return errs.Wrap(err, ErrStorage)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return errs.Wrap(err, ErrStorage)
	}
	useSHA := s.snapshotChecksum != SnapshotChecksumCRC32C
	encrypted := s.cipher.encrypts(EncryptSnapshots)
	headerLen := snapshotHeaderSize(len(conf), useSHA)
	if encrypted {
		headerLen = encryptedSnapshotHeaderSize(len(conf))
	}
	if _, err := tmp.Write(make([]byte, headerLen)); err != nil {
		return errs.Wrap(err, ErrStorage)
	}
	dataCRC := crc32.New(castagnoli)
	sink := io.Writer(tmp)
	var meta *snapshotCrypto
	var seal *snapshotSealWriter
	if encrypted {
		key := s.cipher.activeKey()
		if key == nil {
			return errs.Detail(ErrInvalidKey, "snapshot encryption key is unavailable | 快照加密密钥不可用")
		}
		salt, err := snapshotSalt()
		if err != nil {
			return err
		}
		kcv := key.kcv()
		meta = &snapshotCrypto{
			cipher:    s.cipher,
			keyID:     key.id,
			suite:     key.suite,
			salt:      salt,
			kcv:       kcv,
			chunkSize: s.cipher.chunkSize,
			index:     snap.Index,
			term:      snap.Term,
			dataLen:   dataLen,
			headerLen: int64(headerLen),
			hasKCV:    true,
			prefixHash: snapshotPrefixHash(snapshotVersionEncrypted, snap.Index, snap.Term, key.id,
				key.suite, snapshotChecksumFlag(useSHA), salt, s.cipher.chunkSize, kcv, true, conf),
		}
		seal, err = newSnapshotSealWriter(tmp, meta)
		if err != nil {
			return err
		}
		sink = seal
	}
	writers := []io.Writer{sink, dataCRC}
	var dataHash hash.Hash
	if useSHA {
		dataHash = sha256.New()
		writers = append(writers, dataHash)
	}
	written, writeErr := io.Copy(io.MultiWriter(writers...), dataSrc)
	if writeErr != nil {
		return errs.Wrap(writeErr, ErrStorage)
	}
	// Release the source before finalizing and renaming (critical on Windows for
	// in-place re-encoding). | 在定稿与重命名前释放来源（Windows 上就地重新编码时
	// 尤其关键）。
	if err := dataSrc.Close(); err != nil {
		return errs.Wrap(err, ErrStorage)
	}
	if written != dataLen {
		return errs.Detail(ErrStorage, "short snapshot write %d/%d | 快照写入不完整 %d/%d", written, dataLen, written, dataLen)
	}
	if seal != nil {
		if err := seal.Close(uint64(dataLen)); err != nil {
			return errs.Wrap(err, ErrStorage)
		}
	}
	var sum []byte
	if dataHash != nil {
		sum = dataHash.Sum(nil)
	}
	var header []byte
	if encrypted {
		header = encodeEncryptedSnapshotHeader(make([]byte, 0, headerLen), conf,
			snap.Index, snap.Term, uint64(dataLen), dataCRC.Sum32(), sum, useSHA,
			meta.keyID, meta.suite, meta.salt, meta.chunkSize, meta.kcv)
	} else {
		header = encodeSnapshotFileHeader(make([]byte, 0, headerLen), conf,
			snap.Index, snap.Term, uint64(dataLen), dataCRC.Sum32(), sum, useSHA)
	}
	if len(header) != headerLen {
		return errs.Detail(ErrStorage, "snapshot header size %d, want %d | 快照头部长度 %d，期望 %d",
			len(header), headerLen, len(header), headerLen)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return errs.Wrap(err, ErrStorage)
	}
	if _, err := tmp.Write(header); err != nil {
		return errs.Wrap(err, ErrStorage)
	}
	if !noSync {
		if err := syncFile(tmp); err != nil {
			return errs.Wrap(err, ErrStorage)
		}
	}
	if err := tmp.Close(); err != nil {
		return errs.Wrap(err, ErrStorage)
	}
	final := s.snapshotPath(snap.Index, snap.Term)
	// os.Rename replaces the destination atomically on Unix and uses
	// MOVEFILE_REPLACE_EXISTING on Windows. Removing the destination first would
	// leave a window where a crash loses the only snapshot referenced by the WAL.
	// | 在 Unix 上 os.Rename 原子替换目标，在 Windows 上使用
	// MOVEFILE_REPLACE_EXISTING。先删除目标会在崩溃时留下丢失 WAL 所引用唯一快照的
	// 窗口。
	if err := os.Rename(tmpName, final); err != nil {
		return errs.Wrap(err, ErrStorage)
	}
	cleanup = false
	if !noSync {
		if err := syncDir(s.snapDir); err != nil {
			return errs.Wrap(err, ErrStorage)
		}
	}
	if rawStaged {
		// The input was a staged raw payload. Keep snap.file pointing at it for
		// the apply restore; the event loop publishes the final image fields
		// after this write is acknowledged. | 输入是暂存的原始负载。保持 snap.file
		// 指向它供 apply 还原；事件循环在写入确认后发布最终镜像字段。
		snap.finalFile = final
		snap.finalOffset = int64(headerLen)
		snap.finalCrypto = meta
		return nil
	}
	// Record the backing file so a completed local image can release its heap
	// payload and later senders can read it on demand. A finalized source is
	// replaced by this store's re-encoded canonical image. | 记录底层文件，使完成的
	// 本地镜像可释放堆负载，后续发送方也能按需读取。已定稿来源被本存储重新编码的规范
	// 镜像替换。
	snap.file = final
	snap.dataSize = dataLen
	snap.dataOffset = int64(headerLen)
	snap.crypto = meta
	snap.finalFile = ""
	snap.finalOffset = 0
	snap.finalCrypto = nil
	return nil
}

// readSnapshotFileWith loads and validates one snapshot image, decrypting an
// encrypted image when cipher is configured. | readSnapshotFileWith 加载并校验快照
// 镜像；配置 cipher 时解密加密镜像。
func readSnapshotFileWith(path string, cipher *dataCipher) (*Snapshot, error) {
	return readSnapshotFile(path, cipher, true)
}

// readSnapshotMetadataWith validates a snapshot image and returns its file-backed
// metadata without retaining the payload. The caller must keep the image file
// and the storage directory lock for as long as it uses the snapshot. |
// readSnapshotMetadataWith 校验快照镜像并返回文件支持的元数据，不保留负载。使用该
// 快照期间，调用方必须保持镜像文件与存储目录锁。
func readSnapshotMetadataWith(path string, cipher *dataCipher) (*Snapshot, error) {
	return readSnapshotFile(path, cipher, false)
}

// readSnapshotFile parses one image header, verifies every checksum and
// authenticates encrypted chunks, optionally retaining the payload. Old v1/v2
// plaintext and v3 encrypted files remain readable; new files carry a header
// digest covering index, term, configuration, flags and checksums. |
// readSnapshotFile 解析一个镜像头部、校验全部校验和并认证加密分块，可选保留负载。
// 旧 v1/v2 明文与 v3 加密文件仍可读取；新文件带覆盖索引、任期、配置、标志与校验和的
// 头部摘要。
func readSnapshotFile(path string, cipher *dataCipher, retain bool) (*Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errs.Wrap(err, ErrStorage)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, errs.Wrap(err, ErrStorage)
	}
	var prefix [9]byte
	if _, err := io.ReadFull(f, prefix[:]); err != nil {
		return nil, errs.Detail(ErrCorrupt, "short snapshot header %s", path)
	}
	if string(prefix[:8]) != snapshotMagic {
		return nil, errs.Detail(ErrCorrupt, "bad snapshot magic %s", path)
	}
	version := prefix[8]
	switch version {
	case snapshotVersionLegacySHA, snapshotVersionLegacyCRC, snapshotVersion,
		snapshotVersionEncryptedLegacy, snapshotVersionEncrypted:
	default:
		return nil, errs.Detail(ErrUnsupported, "snapshot version %d", version)
	}
	encrypted := version == snapshotVersionEncryptedLegacy || version == snapshotVersionEncrypted
	if !encrypted && cipher != nil && cipher.encrypts(EncryptSnapshots) && !cipher.allowPlaintextFiles {
		return nil, errs.Detail(ErrInvalidConfig,
			"plaintext snapshot with snapshot encryption enabled | 启用快照加密时遇到明文快照")
	}
	if encrypted && cipher == nil {
		return nil, errs.Detail(ErrInvalidConfig,
			"encrypted snapshot requires encryption keys | 加密快照需要加密密钥")
	}
	var fixed [20]byte
	if _, err := io.ReadFull(f, fixed[:]); err != nil {
		return nil, errs.Detail(ErrCorrupt, "short snapshot header %s", path)
	}
	index := binary.LittleEndian.Uint64(fixed[0:8])
	term := binary.LittleEndian.Uint64(fixed[8:16])
	confLen := int(binary.LittleEndian.Uint32(fixed[16:20]))
	if confLen < 0 || confLen > maxConfBytes {
		return nil, errs.Detail(ErrCorrupt, "snapshot conf length %d", confLen)
	}
	confData := make([]byte, confLen)
	if _, err := io.ReadFull(f, confData); err != nil {
		return nil, errs.Detail(ErrCorrupt, "short snapshot conf %s", path)
	}
	conf, err := decodeConfStateBytes(confData)
	if err != nil {
		return nil, err
	}
	var tail [8 + 4]byte
	if _, err := io.ReadFull(f, tail[:]); err != nil {
		return nil, errs.Detail(ErrCorrupt, "short snapshot header %s", path)
	}
	dataLen := binary.LittleEndian.Uint64(tail[:8])
	wantCRC := binary.LittleEndian.Uint32(tail[8:12])
	headerHash := sha256.New()
	headerHash.Write(prefix[:])
	headerHash.Write(fixed[:])
	headerHash.Write(confData)
	headerHash.Write(tail[:])
	hasSHA := false
	var wantSum [32]byte
	var headerLen int64
	var meta *snapshotCrypto
	switch version {
	case snapshotVersionLegacySHA:
		if _, err := io.ReadFull(f, wantSum[:]); err != nil {
			return nil, errs.Detail(ErrCorrupt, "short snapshot header %s", path)
		}
		hasSHA = true
		headerLen = int64(9 + 20 + confLen + 12 + 32)
	case snapshotVersionLegacyCRC, snapshotVersion:
		var flags [1]byte
		if _, err := io.ReadFull(f, flags[:]); err != nil {
			return nil, errs.Detail(ErrCorrupt, "short snapshot flags %s", path)
		}
		if flags[0]&^snapshotFlagSHA256 != 0 {
			return nil, errs.Detail(ErrCorrupt, "snapshot checksum flags %d", flags[0])
		}
		hasSHA = flags[0]&snapshotFlagSHA256 != 0
		if _, err := io.ReadFull(f, wantSum[:]); err != nil {
			return nil, errs.Detail(ErrCorrupt, "short snapshot header %s", path)
		}
		headerLen = int64(9 + 20 + confLen + 12 + 1 + 32)
		if version == snapshotVersion {
			var wantDigest [snapshotHeaderDigestSize]byte
			if _, err := io.ReadFull(f, wantDigest[:]); err != nil {
				return nil, errs.Detail(ErrCorrupt, "short snapshot header digest %s", path)
			}
			headerHash.Write(flags[:])
			headerHash.Write(wantSum[:])
			if !bytes.Equal(headerHash.Sum(nil), wantDigest[:]) {
				return nil, errs.Detail(ErrCorrupt, "snapshot header digest mismatch %s", path)
			}
			headerLen += snapshotHeaderDigestSize
		}
	case snapshotVersionEncryptedLegacy, snapshotVersionEncrypted:
		var flags [1]byte
		if _, err := io.ReadFull(f, flags[:]); err != nil {
			return nil, errs.Detail(ErrCorrupt, "short snapshot flags %[1]s | 快照标志过短 %[1]s", path)
		}
		if flags[0]&^snapshotFlagSHA256 != 0 {
			return nil, errs.Detail(ErrCorrupt, "snapshot checksum flags %[1]d | 快照校验标志 %[1]d", flags[0])
		}
		hasSHA = flags[0]&snapshotFlagSHA256 != 0
		var enc [4 + 1 + streamSaltSize + 4]byte
		if _, err := io.ReadFull(f, enc[:]); err != nil {
			return nil, errs.Detail(ErrCorrupt, "short snapshot encryption header %[1]s | 快照加密头部过短 %[1]s", path)
		}
		keyID := binary.LittleEndian.Uint32(enc[0:4])
		suite := EncryptionSuite(enc[4])
		if !suite.valid() {
			return nil, errs.Detail(ErrCorrupt, "snapshot suite %[1]d | 快照套件 %[1]d", enc[4])
		}
		var salt [streamSaltSize]byte
		copy(salt[:], enc[5:21])
		chunkSize := int(binary.LittleEndian.Uint32(enc[21:25]))
		if chunkSize <= 0 || chunkSize > maxEncryptionChunkSize {
			return nil, errs.Detail(ErrCorrupt, "snapshot chunk size %[1]d | 快照分块大小 %[1]d", chunkSize)
		}
		if _, err := io.ReadFull(f, wantSum[:]); err != nil {
			return nil, errs.Detail(ErrCorrupt, "short snapshot SHA-256 %[1]s | 快照 SHA-256 过短 %[1]s", path)
		}
		var kcv [snapshotKCVSize]byte
		headerHash.Write(flags[:])
		headerHash.Write(enc[:])
		headerHash.Write(wantSum[:])
		if version == snapshotVersionEncrypted {
			if _, err := io.ReadFull(f, kcv[:]); err != nil {
				return nil, errs.Detail(ErrCorrupt, "short snapshot key check value %[1]s | 快照密钥校验值过短 %[1]s", path)
			}
			var wantDigest [snapshotHeaderDigestSize]byte
			if _, err := io.ReadFull(f, wantDigest[:]); err != nil {
				return nil, errs.Detail(ErrCorrupt, "short snapshot header digest %[1]s | 快照头部摘要过短 %[1]s", path)
			}
			headerHash.Write(kcv[:])
			if !bytes.Equal(headerHash.Sum(nil), wantDigest[:]) {
				return nil, errs.Detail(ErrCorrupt, "snapshot header digest mismatch %[1]s | 快照头部摘要不匹配 %[1]s", path)
			}
			headerLen = int64(encryptedSnapshotHeaderSize(confLen))
		} else {
			headerLen = int64(encryptedSnapshotLegacyHeaderSize(confLen))
		}
		if pos, err := f.Seek(0, io.SeekCurrent); err != nil || pos != headerLen {
			return nil, errs.Detail(ErrCorrupt, "snapshot header position %d, want %d | 快照头部位置 %d，期望 %d",
				pos, headerLen, pos, headerLen)
		}
		hasKCV := version == snapshotVersionEncrypted
		meta = &snapshotCrypto{
			cipher:     cipher,
			keyID:      keyID,
			suite:      suite,
			salt:       salt,
			kcv:        kcv,
			chunkSize:  chunkSize,
			index:      index,
			term:       term,
			dataLen:    int64(dataLen),
			headerLen:  headerLen,
			hasKCV:     hasKCV,
			prefixHash: snapshotPrefixHash(version, index, term, keyID, suite, flags[0], salt, chunkSize, kcv, hasKCV, confData),
		}
	}
	if index == 0 || term == 0 {
		return nil, errs.Detail(ErrCorrupt, "snapshot index=%d term=%d", index, term)
	}
	if encrypted {
		if err := validateEncryptedSnapshotSize(info.Size(), meta); err != nil {
			return nil, err
		}
		if !retain {
			gotCRC, sum, err := verifyEncryptedSnapshotPayload(f, info.Size(), meta, hasSHA)
			if err != nil {
				return nil, err
			}
			if gotCRC != wantCRC {
				return nil, errs.Detail(ErrCorrupt, "snapshot CRC mismatch %[1]s | 快照 CRC 不匹配 %[1]s", path)
			}
			if hasSHA && !bytes.Equal(sum, wantSum[:]) {
				return nil, errs.Detail(ErrCorrupt, "snapshot SHA-256 mismatch %[1]s | 快照 SHA-256 不匹配 %[1]s", path)
			}
			return &Snapshot{Index: index, Term: term, ConfState: conf, file: path,
				dataSize: int64(dataLen), dataOffset: headerLen, crypto: meta}, nil
		}
		payload, err := readSnapshotPayloadWhole(f, meta)
		if err != nil {
			return nil, err
		}
		if crc32.Checksum(payload, castagnoli) != wantCRC {
			return nil, errs.Detail(ErrCorrupt, "snapshot CRC mismatch %[1]s | 快照 CRC 不匹配 %[1]s", path)
		}
		if hasSHA {
			sum := sha256.Sum256(payload)
			if !bytes.Equal(sum[:], wantSum[:]) {
				return nil, errs.Detail(ErrCorrupt, "snapshot SHA-256 mismatch %[1]s | 快照 SHA-256 不匹配 %[1]s", path)
			}
		}
		return &Snapshot{Index: index, Term: term, ConfState: conf, Data: payload, crypto: meta}, nil
	}
	if headerLen > info.Size() || dataLen != uint64(info.Size()-headerLen) {
		return nil, errs.Detail(ErrCorrupt, "snapshot data length %d", dataLen)
	}
	if dataLen > uint64(math.MaxInt) {
		return nil, errs.Detail(ErrCorrupt, "snapshot data length %d", dataLen)
	}
	gotCRC := crc32.New(castagnoli)
	writers := []io.Writer{gotCRC}
	var gotHash hash.Hash
	if hasSHA {
		gotHash = sha256.New()
		writers = append(writers, gotHash)
	}
	if !retain {
		n, err := io.CopyN(io.MultiWriter(writers...), f, int64(dataLen))
		if err != nil || n != int64(dataLen) {
			return nil, errs.Detail(ErrCorrupt, "short snapshot payload %s", path)
		}
		if gotCRC.Sum32() != wantCRC {
			return nil, errs.Detail(ErrCorrupt, "snapshot CRC mismatch %s", path)
		}
		if hasSHA && !bytes.Equal(gotHash.Sum(nil), wantSum[:]) {
			return nil, errs.Detail(ErrCorrupt, "snapshot SHA-256 mismatch %s", path)
		}
		return &Snapshot{Index: index, Term: term, ConfState: conf, file: path,
			dataSize: int64(dataLen), dataOffset: headerLen}, nil
	}
	payload := make([]byte, int(dataLen))
	if _, err := io.ReadFull(io.TeeReader(f, io.MultiWriter(writers...)), payload); err != nil {
		return nil, errs.Detail(ErrCorrupt, "short snapshot payload %s", path)
	}
	if gotCRC.Sum32() != wantCRC {
		return nil, errs.Detail(ErrCorrupt, "snapshot CRC mismatch %s", path)
	}
	if hasSHA && !bytes.Equal(gotHash.Sum(nil), wantSum[:]) {
		return nil, errs.Detail(ErrCorrupt, "snapshot SHA-256 mismatch %s", path)
	}
	return &Snapshot{Index: index, Term: term, ConfState: conf, Data: payload}, nil
}

// pruneSnapshotsLocked removes old snapshot files beyond the retention count.
// | pruneSnapshotsLocked 删除超出保留数量的旧快照文件。
func (s *FileStorage) pruneSnapshotsLocked() {
	entries, err := os.ReadDir(s.snapDir)
	if err != nil {
		return
	}
	type snapFile struct {
		name  string
		index uint64
		term  uint64
	}
	var files []snapFile
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), snapshotFileSuffix) {
			continue
		}
		base := strings.TrimSuffix(entry.Name(), snapshotFileSuffix)
		parts := strings.Split(base, "-")
		if len(parts) != 2 {
			continue
		}
		index, err1 := strconv.ParseUint(parts[0], 10, 64)
		term, err2 := strconv.ParseUint(parts[1], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		files = append(files, snapFile{name: entry.Name(), index: index, term: term})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].index != files[j].index {
			return files[i].index > files[j].index
		}
		return files[i].term > files[j].term
	})
	current := ""
	if s.snapshot != nil {
		current = filepath.Base(s.snapshotPath(s.snapshot.Index, s.snapshot.Term))
	}
	kept := 0
	for _, f := range files {
		if f.name == current {
			kept++
			continue
		}
		if kept < s.snapshotKeep {
			kept++
			continue
		}
		_ = os.Remove(filepath.Join(s.snapDir, f.name))
	}
}
