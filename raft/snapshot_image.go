package raft

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"hash/crc32"
	"io"
	"os"

	"github.com/shibingli/ydx/errs"
)

// snapshotImage is a streaming image target. The apply goroutine writes the
// state machine's bytes, Seal closes the data section, and Finalize performs the
// expensive header write and fsync on a separate goroutine. | snapshotImage 是
// 流式镜像目标。apply 协程写入状态机字节，Seal 关闭数据段，Finalize 在独立协程
// 完成开销较大的头部写入与 fsync。
type snapshotImage interface {
	io.Writer
	Seal() error
	Finalize() error
	Abort()
	// TempName returns the temporary path while the image is uncommitted. |
	// TempName 返回镜像未提交时的临时路径。
	TempName() string
}

// streamingSnapshotStorage opens a streaming snapshot image. | streamingSnapshotStorage
// 打开一个流式快照镜像。
type streamingSnapshotStorage interface {
	NewSnapshotImage(snap *Snapshot, conf ConfState) (snapshotImage, error)
}

// snapshotHeaderSize returns the fixed header plus configuration size for the
// current plaintext layout. | snapshotHeaderSize 返回当前明文布局的固定头部加配置
// 字节数。
func snapshotHeaderSize(confLen int, _ bool) int {
	return 8 + 1 + 8 + 8 + 4 + confLen + 8 + 4 + 1 + 32 + snapshotHeaderDigestSize
}

// encodeSnapshotFileHeader serializes the plaintext snapshot header. The flags
// byte selects the payload digest and the trailing header digest covers every
// preceding header byte. | encodeSnapshotFileHeader 序列化明文快照头部。标志字节
// 选择负载摘要，尾部头部摘要覆盖此前所有头部字节。
func encodeSnapshotFileHeader(dst []byte, conf []byte, index, term, dataLen uint64, crc uint32, sum []byte, useSHA bool) []byte {
	start := len(dst)
	dst = append(dst, snapshotMagic...)
	dst = append(dst, snapshotVersion)
	dst = binary.LittleEndian.AppendUint64(dst, index)
	dst = binary.LittleEndian.AppendUint64(dst, term)
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(conf)))
	dst = append(dst, conf...)
	dst = binary.LittleEndian.AppendUint64(dst, dataLen)
	dst = binary.LittleEndian.AppendUint32(dst, crc)
	dst = append(dst, snapshotChecksumFlag(useSHA))
	if useSHA {
		dst = append(dst, sum...)
	} else {
		dst = append(dst, make([]byte, 32)...)
	}
	digest := sha256.Sum256(dst[start:])
	return append(dst, digest[:]...)
}

// fileSnapshotImage streams one local image into a temporary file. The file is
// not renamed into place until Finalize succeeds, so recovery never trusts a
// partial image. | fileSnapshotImage 将一个本地镜像流式写入临时文件，直到
// Finalize 成功才重命名就位，因此恢复不会信任不完整镜像。
type fileSnapshotImage struct {
	crc       hash.Hash32
	sha       hash.Hash
	storage   *FileStorage
	snap      *Snapshot
	seal      *snapshotSealWriter
	enc       *snapshotCrypto
	tmp       *os.File
	tmpName   string
	confState ConfState
	conf      []byte
	size      int64
	header    int
	sealed    bool
	done      bool
	useSHA    bool
}

// NewSnapshotImage creates a temporary image writer for one snapshot. | NewSnapshotImage
// 为一个快照创建临时镜像写入器。
func (s *FileStorage) NewSnapshotImage(snap *Snapshot, conf ConfState) (snapshotImage, error) {
	if snap == nil {
		return nil, errs.Detail(ErrInvalidConfig, "nil snapshot")
	}
	confBytes := appendConfState(nil, conf)
	if len(confBytes) > maxConfBytes {
		return nil, errs.Detail(ErrTooLarge, "snapshot conf state %d bytes", len(confBytes))
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrStopped
	}
	if !s.loaded {
		if _, err := s.loadLocked(); err != nil {
			s.mu.Unlock()
			return nil, err
		}
	}
	dir := s.snapDir
	useSHA := s.snapshotChecksum != SnapshotChecksumCRC32C
	encrypted := s.cipher.encrypts(EncryptSnapshots)
	s.mu.Unlock()
	tmp, err := os.CreateTemp(dir, snapshotTempPattern)
	if err != nil {
		return nil, errs.Wrap(err, ErrStorage)
	}
	header := snapshotHeaderSize(len(confBytes), useSHA)
	if encrypted {
		header = encryptedSnapshotHeaderSize(len(confBytes))
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, errs.Wrap(err, ErrStorage)
	}
	// Reserve the header without allocating or writing zeros. The current file
	// offset must move past the sparse prefix before payload writes. | 以稀疏方式
	// 预留头部，无需分配或写入零；写负载前必须把当前偏移移动到前缀之后。
	if err := tmp.Truncate(int64(header)); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, errs.Wrap(err, ErrStorage)
	}
	if _, err := tmp.Seek(int64(header), io.SeekStart); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, errs.Wrap(err, ErrStorage)
	}
	img := &fileSnapshotImage{
		storage:   s,
		snap:      snap,
		conf:      append([]byte(nil), confBytes...),
		confState: conf.clone(),
		tmp:       tmp,
		tmpName:   tmp.Name(),
		crc:       crc32.New(castagnoli),
		header:    header,
		useSHA:    useSHA,
	}
	if encrypted {
		key := s.cipher.activeKey()
		if key == nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return nil, errs.Detail(ErrInvalidKey, "snapshot encryption key is unavailable | 快照加密密钥不可用")
		}
		salt, err := snapshotSalt()
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return nil, err
		}
		kcv := key.kcv()
		img.enc = &snapshotCrypto{
			cipher:    s.cipher,
			keyID:     key.id,
			suite:     key.suite,
			salt:      salt,
			kcv:       kcv,
			chunkSize: s.cipher.chunkSize,
			index:     snap.Index,
			term:      snap.Term,
			headerLen: int64(header),
			hasKCV:    true,
			prefixHash: snapshotPrefixHash(snapshotVersionEncrypted, snap.Index, snap.Term, key.id,
				key.suite, snapshotChecksumFlag(useSHA), salt, s.cipher.chunkSize, kcv, true, confBytes),
		}
		img.seal, err = newSnapshotSealWriter(tmp, img.enc)
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return nil, err
		}
	}
	if useSHA {
		img.sha = sha256.New()
	}
	return img, nil
}

// Write implements io.Writer. | Write 实现 io.Writer。
func (w *fileSnapshotImage) Write(p []byte) (int, error) {
	if w.tmp == nil || w.sealed || w.done {
		return 0, errs.Detail(ErrStorage, "snapshot image is closed | 快照镜像已关闭")
	}
	var n int
	var err error
	if w.seal != nil {
		n, err = w.seal.Write(p)
	} else {
		n, err = w.tmp.Write(p)
	}
	if n > 0 {
		_, _ = w.crc.Write(p[:n])
		if w.sha != nil {
			_, _ = w.sha.Write(p[:n])
		}
		w.size += int64(n)
	}
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}

// Seal closes the payload section. | Seal 关闭负载段。
func (w *fileSnapshotImage) Seal() error {
	if w.sealed {
		return nil
	}
	if w.done {
		return errs.Detail(ErrStorage, "snapshot image already finalized | 快照镜像已定稿")
	}
	w.sealed = true
	if w.seal != nil {
		if err := w.seal.Close(uint64(w.size)); err != nil {
			return errs.Wrap(err, ErrStorage)
		}
	}
	if w.tmp == nil {
		return nil
	}
	err := w.tmp.Close()
	w.tmp = nil
	if err != nil {
		return errs.Wrap(err, ErrStorage)
	}
	return nil
}

// Finalize writes the header, fsyncs the image, and atomically renames it. |
// Finalize 写入头部、fsync 镜像并原子重命名。
func (w *fileSnapshotImage) Finalize() error {
	if w.done {
		return nil
	}
	if err := w.Seal(); err != nil {
		w.Abort()
		return err
	}
	f, err := os.OpenFile(w.tmpName, os.O_RDWR, 0o600)
	if err != nil {
		w.Abort()
		return errs.Wrap(err, ErrStorage)
	}
	conf := w.conf
	if conf == nil {
		conf = appendConfState(nil, w.snap.ConfState)
	}
	var sum []byte
	if w.sha != nil {
		sum = w.sha.Sum(nil)
	}
	// The image identity is fixed at capture time. Use the values recorded with
	// the encryption prefix so header, file name and AAD can never diverge. |
	// 镜像身份在捕获时固定。使用加密前缀记录的值，确保头部、文件名与 AAD 不会分叉。
	index, term := w.snap.Index, w.snap.Term
	if w.enc != nil {
		index, term = w.enc.index, w.enc.term
	}
	var header []byte
	if w.enc != nil {
		w.enc.dataLen = w.size
		w.enc.headerLen = int64(w.header)
		w.enc.cipher = w.storage.cipher
		header = encodeEncryptedSnapshotHeader(nil, conf, index, term,
			uint64(w.size), w.crc.Sum32(), sum, w.useSHA, w.enc.keyID, w.enc.suite, w.enc.salt, w.enc.chunkSize, w.enc.kcv)
	} else {
		header = encodeSnapshotFileHeader(nil, conf, index, term,
			uint64(w.size), w.crc.Sum32(), sum, w.useSHA)
	}
	if len(header) != w.header {
		_ = f.Close()
		w.Abort()
		return errs.Detail(ErrStorage, "snapshot header size %d, want %d", len(header), w.header)
	}
	if _, err := f.WriteAt(header, 0); err != nil {
		_ = f.Close()
		w.Abort()
		return errs.Wrap(err, ErrStorage)
	}
	if !w.storage.noSync {
		if err := syncFile(f); err != nil {
			_ = f.Close()
			w.Abort()
			return errs.Wrap(err, ErrStorage)
		}
	}
	if err := f.Close(); err != nil {
		w.Abort()
		return errs.Wrap(err, ErrStorage)
	}
	final := w.storage.snapshotPath(index, term)
	if err := os.Rename(w.tmpName, final); err != nil {
		w.Abort()
		return errs.Wrap(err, ErrStorage)
	}
	if !w.storage.noSync {
		if err := syncDir(w.storage.snapDir); err != nil {
			_ = os.Remove(final)
			return errs.Wrap(err, ErrStorage)
		}
	}
	w.snap.Index = index
	w.snap.Term = term
	w.snap.ConfState = w.confState
	w.snap.file = final
	w.snap.dataSize = w.size
	w.snap.dataOffset = int64(w.header)
	w.snap.crypto = w.enc
	w.snap.Data = nil
	w.done = true
	w.tmpName = ""
	return nil
}

// TempName returns the current temporary path. | TempName 返回当前临时路径。
func (w *fileSnapshotImage) TempName() string { return w.tmpName }

// StageSnapshotImage starts an inbound chunked snapshot as a complete encrypted
// image. Each chunk is sealed immediately, so the stage file never holds
// plaintext; Commit fsyncs and renames the image and registers it with the
// storage so the following snapshot marker does not rewrite it. |
// StageSnapshotImage 把入站分块快照直接写为完整的加密镜像。每个分块立即封装，暂存
// 文件从不保存明文；Commit 会 fsync 并重命名镜像，并在存储中登记，使随后的快照标记
// 不再重写镜像。
func (s *FileStorage) StageSnapshotImage(snap *Snapshot) (SnapshotImageStage, error) {
	if snap == nil {
		return nil, errs.Detail(ErrInvalidConfig, "nil snapshot | 快照为空")
	}
	image, err := s.NewSnapshotImage(snap, snap.ConfState)
	if err != nil {
		return nil, err
	}
	return &imageSnapshotStage{storage: s, img: image, snap: snap}, nil
}

// SnapshotImagesEncrypted reports whether new snapshot images are encrypted. |
// SnapshotImagesEncrypted 报告新快照镜像是否加密。
func (s *FileStorage) SnapshotImagesEncrypted() bool {
	return s != nil && s.cipher.encrypts(EncryptSnapshots)
}

// imageSnapshotStage adapts a streaming image writer to SnapshotStage. | imageSnapshotStage
// 把流式镜像写入器适配为 SnapshotStage。
type imageSnapshotStage struct {
	storage   *FileStorage
	img       snapshotImage
	snap      *Snapshot
	committed bool
}

// Write appends one plaintext chunk; the image writer seals it immediately. |
// Write 追加一个明文分块；镜像写入器会立即封装。
func (s *imageSnapshotStage) Write(p []byte) (int, error) {
	return s.img.Write(p)
}

// Name returns the temporary stage path for crash cleanup. | Name 返回用于崩溃清理的
// 临时暂存路径。
func (s *imageSnapshotStage) Name() string {
	return s.img.TempName()
}

// Close aborts an uncommitted stage. | Close 中止未提交的暂存。
func (s *imageSnapshotStage) Close() error {
	s.Abort()
	return nil
}

// Abort discards the temporary or uncommitted image. | Abort 丢弃临时或未提交的镜像。
func (s *imageSnapshotStage) Abort() {
	if s.committed {
		return
	}
	s.img.Abort()
}

// Commit finalizes the encrypted image and registers it for the marker write.
// It performs the header write, fsync, rename and directory sync, so it may
// block for a long time; the consensus layer must call it from a worker
// goroutine rather than the Raft event loop and deliver the returned snapshot
// through its asynchronous persistence channel. It is safe to call off the
// event loop and idempotent after the first success. | Commit 定稿加密镜像并将其登记
// 给标记写入。它会执行头部写入、fsync、重命名与目录同步，可能长时间阻塞；共识层必须从
// 工作协程而非 Raft 事件循环调用，并通过异步持久化通道交付返回的快照。可在事件循环外
// 安全调用，首次成功后幂等。
func (s *imageSnapshotStage) Commit() (*Snapshot, error) {
	if s.committed {
		return s.snap, nil
	}
	if err := s.img.Finalize(); err != nil {
		s.img.Abort()
		return nil, err
	}
	s.storage.registerStagedImage(s.snap.file)
	s.committed = true
	return s.snap, nil
}

// Abort removes any temporary or uncommitted final image. | Abort 删除临时或尚未提交
// 的最终镜像。
func (w *fileSnapshotImage) Abort() {
	if w.seal != nil {
		w.seal.wipeBuf()
	}
	if w.tmp != nil {
		_ = w.tmp.Close()
		w.tmp = nil
	}
	if w.tmpName != "" {
		_ = os.Remove(w.tmpName)
		w.tmpName = ""
	}
	if w.snap != nil && w.snap.file != "" {
		_ = os.Remove(w.snap.file)
		w.snap.file = ""
	}
	w.done = true
}
