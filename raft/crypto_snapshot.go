package raft

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"os"
	"sync"

	"github.com/shibingli/ydx/errs"
)

const (
	// snapshotVersionEncryptedLegacy adds AEAD-encrypted, independently
	// authenticated chunks without a key check value or header digest. It remains
	// readable. | snapshotVersionEncryptedLegacy 增加逐块独立认证的 AEAD 加密，但没有
	// 密钥校验值或头部摘要；该格式仍可读取。
	snapshotVersionEncryptedLegacy = byte(3)
	// snapshotVersionEncrypted adds a key check value and a header digest to the
	// legacy encrypted layout. | snapshotVersionEncrypted 在旧加密布局上增加密钥校验值
	// 与头部摘要。
	snapshotVersionEncrypted = byte(5)
	// encryptedSnapshotBaseHeader is the legacy version 3 header without the
	// configuration bytes: magic, version, index, term, conf length, data length,
	// CRC, flags, key ID, suite, salt, chunk size and SHA-256. |
	// encryptedSnapshotBaseHeader 是不含配置字节的旧版本 3 头部：魔数、版本、索引、
	// 任期、配置长度、数据长度、CRC、标志、密钥 ID、套件、salt、分块大小与 SHA-256。
	encryptedSnapshotBaseHeader = 99
	// snapshotKCVSize is the key check value length in new encrypted headers. |
	// snapshotKCVSize 是新加密头部中密钥校验值的长度。
	snapshotKCVSize = 4
	// snapshotHeaderDigestSize is the header digest length in new plaintext and
	// encrypted headers. | snapshotHeaderDigestSize 是新明文与加密头部中头部摘要的
	// 长度。
	snapshotHeaderDigestSize = 32
	// encryptedSnapshotHeaderBase is the version 5 header without configuration
	// bytes: the legacy fields plus the key check value and header digest. |
	// encryptedSnapshotHeaderBase 是不含配置字节的版本 5 头部：旧字段再加密钥校验值
	// 与头部摘要。
	encryptedSnapshotHeaderBase = encryptedSnapshotBaseHeader + snapshotKCVSize + snapshotHeaderDigestSize
	// snapshotChunkHeaderSize is the plaintext and ciphertext length prefix. |
	// snapshotChunkHeaderSize 是明文与密文长度前缀的长度。
	snapshotChunkHeaderSize = 8
)

// snapshotCrypto describes the encrypted layout of one file-backed snapshot. It
// is immutable after creation except for the lazily derived AEAD. |
// snapshotCrypto 描述一个文件快照的加密布局；除惰性派生的 AEAD 外，创建后不可变。
type snapshotCrypto struct {
	cipher     *dataCipher
	aead       cipher.AEAD
	err        error
	prefixHash [sha256.Size]byte
	index      uint64
	term       uint64
	dataLen    int64
	headerLen  int64
	chunkSize  int
	keyID      uint32
	kcv        [snapshotKCVSize]byte
	suite      EncryptionSuite
	salt       [streamSaltSize]byte
	hasKCV     bool
	once       sync.Once
}

// chunkAEAD derives and caches the per-file AEAD. When the header carries a key
// check value, a key that does not match it is reported as ErrInvalidKey before
// any ciphertext is opened. | chunkAEAD 派生并缓存每个文件专用的 AEAD。头部带密钥
// 校验值时，不匹配的密钥会在打开任何密文前报告 ErrInvalidKey。
func (c *snapshotCrypto) chunkAEAD() (cipher.AEAD, error) {
	c.once.Do(func() {
		if c.cipher == nil {
			c.err = errs.Detail(ErrInvalidConfig, "encrypted snapshot requires encryption keys | 加密快照需要加密密钥")
			return
		}
		key, ok := c.cipher.ring.keys[c.keyID]
		if !ok {
			c.err = errs.Detail(ErrKeyNotFound,
				"snapshot key ID %[1]d is not in the ring | 快照密钥 ID %[1]d 不在密钥环中", c.keyID)
			return
		}
		if key.suite != c.suite {
			c.err = errs.Detail(ErrCorrupt,
				"snapshot key %d suite %s does not match header suite %s | 快照密钥 %d 套件 %s 与头部套件 %s 不匹配",
				c.keyID, key.suite, c.suite, c.keyID, key.suite, c.suite)
			return
		}
		if c.hasKCV {
			want := key.kcv()
			if !bytes.Equal(c.kcv[:], want[:]) {
				c.err = errs.Detail(ErrInvalidKey,
					"snapshot key %d check value mismatch | 快照密钥 %d 校验值不匹配", c.keyID, c.keyID)
				return
			}
		}
		c.aead, c.err = key.deriveAEAD(c.salt[:], infoSnapshot)
	})
	return c.aead, c.err
}

// headerDigest returns the digest of the header bytes bound into every chunk
// AAD. It covers the magic, version, index, term, key ID, suite, flags, salt,
// chunk size, key check value and configuration, so tampering with any of them
// fails authentication without copying a potentially large configuration per
// chunk. | headerDigest 返回绑定进每个分块 AAD 的头部摘要，覆盖魔数、版本、索引、
// 任期、密钥 ID、套件、标志、salt、分块大小、密钥校验值与配置；篡改其中任何一项都会
// 认证失败，且无需为每个分块复制可能很大的配置。
func (c *snapshotCrypto) headerDigest() []byte {
	return c.prefixHash[:]
}

// snapshotPrefix builds the authenticated snapshot header prefix. The key check
// value participates only in the version 5 layout. | snapshotPrefix 构建参与认证的
// 快照头部前缀；密钥校验值仅参与版本 5 布局。
func snapshotPrefix(version byte, index, term uint64, keyID uint32, suite EncryptionSuite,
	flags byte, salt [streamSaltSize]byte, chunkSize int, kcv [snapshotKCVSize]byte,
	withKCV bool, conf []byte) []byte {
	prefix := make([]byte, 0, 55+len(conf))
	prefix = append(prefix, snapshotMagic...)
	prefix = append(prefix, version)
	prefix = binary.LittleEndian.AppendUint64(prefix, index)
	prefix = binary.LittleEndian.AppendUint64(prefix, term)
	prefix = binary.LittleEndian.AppendUint32(prefix, keyID)
	prefix = append(prefix, byte(suite), flags)
	prefix = append(prefix, salt[:]...)
	prefix = binary.LittleEndian.AppendUint32(prefix, uint32(chunkSize))
	if withKCV {
		prefix = append(prefix, kcv[:]...)
	}
	prefix = binary.LittleEndian.AppendUint32(prefix, uint32(len(conf)))
	return append(prefix, conf...)
}

// snapshotPrefixHash returns the SHA-256 of the authenticated header prefix. |
// snapshotPrefixHash 返回参与认证的头部前缀的 SHA-256。
func snapshotPrefixHash(version byte, index, term uint64, keyID uint32, suite EncryptionSuite,
	flags byte, salt [streamSaltSize]byte, chunkSize int, kcv [snapshotKCVSize]byte,
	withKCV bool, conf []byte) [sha256.Size]byte {
	return sha256.Sum256(snapshotPrefix(version, index, term, keyID, suite, flags, salt, chunkSize, kcv, withKCV, conf))
}

// snapshotChecksumFlag maps the checksum selection onto the header flags byte.
// | snapshotChecksumFlag 把校验选择映射为头部标志字节。
func snapshotChecksumFlag(useSHA bool) byte {
	if useSHA {
		return snapshotFlagSHA256
	}
	return 0
}

// encryptedSnapshotHeaderSize returns the version 5 header length. |
// encryptedSnapshotHeaderSize 返回版本 5 头部长度。
func encryptedSnapshotHeaderSize(confLen int) int {
	return encryptedSnapshotHeaderBase + confLen
}

// encryptedSnapshotLegacyHeaderSize returns the version 3 header length. |
// encryptedSnapshotLegacyHeaderSize 返回版本 3 头部长度。
func encryptedSnapshotLegacyHeaderSize(confLen int) int {
	return encryptedSnapshotBaseHeader + confLen
}

// encodeEncryptedSnapshotHeader serializes a version 5 header. The SHA-256 field
// is zeroed when useSHA is false; the trailing digest covers every preceding
// header byte, including the key check value and the payload checksums. |
// encodeEncryptedSnapshotHeader 序列化版本 5 头部；useSHA 为假时 SHA-256 字段置零，
// 尾部摘要覆盖此前所有头部字节，包括密钥校验值与负载校验和。
func encodeEncryptedSnapshotHeader(dst []byte, conf []byte, index, term, dataLen uint64, crc uint32,
	sum []byte, useSHA bool, keyID uint32, suite EncryptionSuite, salt [streamSaltSize]byte,
	chunkSize int, kcv [snapshotKCVSize]byte) []byte {
	flags := snapshotChecksumFlag(useSHA)
	start := len(dst)
	dst = append(dst, snapshotMagic...)
	dst = append(dst, snapshotVersionEncrypted)
	dst = binary.LittleEndian.AppendUint64(dst, index)
	dst = binary.LittleEndian.AppendUint64(dst, term)
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(conf)))
	dst = append(dst, conf...)
	dst = binary.LittleEndian.AppendUint64(dst, dataLen)
	dst = binary.LittleEndian.AppendUint32(dst, crc)
	dst = append(dst, flags)
	dst = binary.LittleEndian.AppendUint32(dst, keyID)
	dst = append(dst, byte(suite))
	dst = append(dst, salt[:]...)
	dst = binary.LittleEndian.AppendUint32(dst, uint32(chunkSize))
	if useSHA {
		dst = append(dst, sum...)
	} else {
		dst = append(dst, make([]byte, 32)...)
	}
	dst = append(dst, kcv[:]...)
	digest := sha256.Sum256(dst[start:])
	return append(dst, digest[:]...)
}

// snapshotSealWriter buffers plaintext into fixed-size chunks and seals each one
// into the snapshot file. Plaintext buffers are wiped as soon as a chunk is
// sealed and on close, so a completed or aborted image leaves no reusable
// plaintext in the writer. | snapshotSealWriter 把明文缓存为固定大小分块并逐块封装
// 写入快照文件。分块封装完成及关闭时会清零明文缓冲，已完成或中止的镜像不会在写入器
// 中留下可复用的明文。
type snapshotSealWriter struct {
	w         io.Writer
	aead      cipher.AEAD
	err       error
	buf       []byte
	prefix    []byte
	chunkSize int
	index     uint32
	salt      [streamSaltSize]byte
	closed    bool
}

// newSnapshotSealWriter creates a chunk writer for one snapshot file. |
// newSnapshotSealWriter 为一个快照文件创建分块写入器。
func newSnapshotSealWriter(w io.Writer, meta *snapshotCrypto) (*snapshotSealWriter, error) {
	aead, err := meta.chunkAEAD()
	if err != nil {
		return nil, err
	}
	return &snapshotSealWriter{
		w:         w,
		aead:      aead,
		prefix:    meta.headerDigest(),
		salt:      meta.salt,
		chunkSize: meta.chunkSize,
	}, nil
}

// Write buffers plaintext until one chunk is full. | Write 缓存明文直到一个分块
// 填满。
func (w *snapshotSealWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if w.closed {
		return 0, errs.Detail(ErrStorage, "snapshot image is closed | 快照镜像已关闭")
	}
	written := 0
	for len(p) > 0 {
		if len(w.buf) == w.chunkSize {
			if err := w.writeChunk(w.buf, false, 0); err != nil {
				w.err = err
				w.wipeBuf()
				return written, err
			}
			w.wipeBuf()
		}
		n := w.chunkSize - len(w.buf)
		if n > len(p) {
			n = len(p)
		}
		w.buf = append(w.buf, p[:n]...)
		p = p[n:]
		written += n
	}
	return written, nil
}

// Close flushes the final data chunk and writes the authenticated end marker
// carrying the plaintext length. | Close 刷新最后一个数据分块，并写出携带明文长度的
// 认证结束标记。
func (w *snapshotSealWriter) Close(dataLen uint64) error {
	if w.closed {
		return w.err
	}
	w.closed = true
	defer w.wipeBuf()
	if w.err != nil {
		return w.err
	}
	if len(w.buf) > 0 {
		if err := w.writeChunk(w.buf, false, 0); err != nil {
			w.err = err
			return err
		}
		w.wipeBuf()
	}
	if err := w.writeChunk(nil, true, dataLen); err != nil {
		w.err = err
		return err
	}
	return nil
}

// wipeBuf zeroes buffered plaintext and restarts the buffer at its capacity. |
// wipeBuf 清零缓存的明文并把缓冲重置到原容量。
func (w *snapshotSealWriter) wipeBuf() {
	zero(w.buf)
	w.buf = w.buf[:0]
}

// writeChunk seals and writes one chunk. | writeChunk 封装并写出一个分块。
func (w *snapshotSealWriter) writeChunk(plain []byte, final bool, dataLen uint64) error {
	if w.index == math.MaxUint32 {
		return errs.Detail(ErrTooLarge, "snapshot chunk index overflow | 快照分块序号溢出")
	}
	nonce := streamNonce(w.salt, w.index)
	aad := snapshotChunkAAD(nil, w.prefix, w.index, len(plain), final, dataLen)
	record := make([]byte, snapshotChunkHeaderSize, snapshotChunkHeaderSize+len(plain)+encryptionTagSize)
	binary.LittleEndian.PutUint32(record[0:4], uint32(len(plain)))
	binary.LittleEndian.PutUint32(record[4:8], uint32(len(plain)+encryptionTagSize))
	record = w.aead.Seal(record, nonce[:], plain, aad)
	if err := writeFull(w.w, record); err != nil {
		return err
	}
	w.index++
	return nil
}

// snapshotChunkAAD binds the header digest, chunk index, length, final flag and,
// for the end marker, the plaintext length. | snapshotChunkAAD 绑定头部摘要、
// 分块序号、长度与结束标志；结束标记还会绑定明文总长度。
func snapshotChunkAAD(dst, prefix []byte, index uint32, plainLen int, final bool, dataLen uint64) []byte {
	dst = append(dst, prefix...)
	dst = binary.LittleEndian.AppendUint32(dst, index)
	dst = binary.LittleEndian.AppendUint32(dst, uint32(plainLen))
	if final {
		dst = append(dst, 1)
		return binary.LittleEndian.AppendUint64(dst, dataLen)
	}
	return append(dst, 0)
}

// validateEncryptedSnapshotSize verifies the record count and total ciphertext
// length implied by the header before allocating or reading any chunk. |
// validateEncryptedSnapshotSize 在分配或读取任何分块前校验头部隐含的记录数与密文总长。
func validateEncryptedSnapshotSize(size int64, meta *snapshotCrypto) error {
	dataLen := meta.dataLen
	if dataLen < 0 || uint64(dataLen) > uint64(size) {
		return errs.Detail(ErrCorrupt, "snapshot data length %d | 快照数据长度 %d 非法", dataLen, dataLen)
	}
	if uint64(dataLen) > uint64(math.MaxInt) {
		return errs.Detail(ErrCorrupt, "snapshot data length %d | 快照数据长度 %d 溢出", dataLen, dataLen)
	}
	chunks := uint64(0)
	if dataLen > 0 {
		chunks = (uint64(dataLen) + uint64(meta.chunkSize) - 1) / uint64(meta.chunkSize)
	}
	if chunks > math.MaxUint32 {
		return errs.Detail(ErrCorrupt, "snapshot chunk count %d | 快照分块数量 %d 溢出", chunks, chunks)
	}
	expected := uint64(meta.headerLen) + uint64(dataLen) +
		chunks*uint64(snapshotChunkHeaderSize+encryptionTagSize) +
		uint64(snapshotChunkHeaderSize+encryptionTagSize)
	if uint64(size) != expected {
		return errs.Detail(ErrCorrupt,
			"encrypted snapshot size %d, want %d | 加密快照长度 %d，期望 %d", size, expected, size, expected)
	}
	return nil
}

// snapshotChunkReader decrypts and authenticates a version 3/5 payload chunk by
// chunk. It returns io.EOF only after the authenticated end marker. Plaintext is
// wiped as it is consumed and on close. | snapshotChunkReader 逐块解密并认证版本 3/5
// 负载，只有通过认证的结束标记之后才返回 io.EOF。明文在消费与关闭时被清零。
type snapshotChunkReader struct {
	r         io.Reader
	meta      *snapshotCrypto
	aead      cipher.AEAD
	buf       []byte
	remaining int64
	index     uint32
	done      bool
	err       error
}

// newSnapshotChunkReader creates a decrypting reader for a payload that starts
// at the first chunk record. | newSnapshotChunkReader 为一个从首个分块记录开始的
// 负载创建解密读取器。
func newSnapshotChunkReader(r io.Reader, meta *snapshotCrypto) (*snapshotChunkReader, error) {
	aead, err := meta.chunkAEAD()
	if err != nil {
		return nil, err
	}
	return &snapshotChunkReader{r: r, meta: meta, aead: aead, remaining: meta.dataLen}, nil
}

// Read returns decrypted plaintext. | Read 返回解密后的明文。
func (r *snapshotChunkReader) Read(p []byte) (int, error) {
	if len(p) == 0 && !r.done {
		return 0, nil
	}
	for len(r.buf) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			return 0, io.EOF
		}
		if err := r.nextChunk(); err != nil {
			r.err = err
			return 0, err
		}
	}
	n := copy(p, r.buf)
	zero(r.buf[:n])
	if n == len(r.buf) {
		r.buf = r.buf[:0]
	} else {
		r.buf = r.buf[n:]
	}
	return n, nil
}

// nextChunk reads one data chunk or verifies the final marker. | nextChunk 读取一个
// 数据分块或校验结束标记。
func (r *snapshotChunkReader) nextChunk() error {
	if r.index == math.MaxUint32 {
		return errs.Detail(ErrTooLarge, "snapshot chunk index overflow | 快照分块序号溢出")
	}
	if r.remaining == 0 {
		if _, err := readSnapshotChunk(r.r, r.meta, r.aead, r.index, 0, true,
			uint64(r.meta.dataLen)); err != nil {
			return err
		}
		r.done = true
		return io.EOF
	}
	plainLen := r.meta.chunkSize
	if int64(plainLen) > r.remaining {
		plainLen = int(r.remaining)
	}
	plain, err := readSnapshotChunk(r.r, r.meta, r.aead, r.index, plainLen, false, 0)
	if err != nil {
		return err
	}
	r.buf = plain
	r.remaining -= int64(plainLen)
	r.index++
	return nil
}

// Close wipes any buffered plaintext. | Close 清零仍缓存的明文。
func (r *snapshotChunkReader) Close() error {
	zero(r.buf)
	r.buf = nil
	return nil
}

// readSnapshotChunk reads and authenticates one chunk record. | readSnapshotChunk
// 读取并认证一条分块记录。
func readSnapshotChunk(f io.Reader, meta *snapshotCrypto, aead cipher.AEAD,
	index uint32, wantPlain int, final bool, dataLen uint64) ([]byte, error) {
	var header [snapshotChunkHeaderSize]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return nil, errs.WrapDetail(err, ErrCorrupt, "short snapshot chunk | 快照分块过短")
	}
	plainLen := binary.LittleEndian.Uint32(header[0:4])
	cipherLen := binary.LittleEndian.Uint32(header[4:8])
	if int(plainLen) != wantPlain || cipherLen != plainLen+encryptionTagSize {
		return nil, errs.Detail(ErrCorrupt,
			"snapshot chunk lengths %d/%d, want %d | 快照分块长度 %d/%d，期望 %d",
			plainLen, cipherLen, wantPlain, plainLen, cipherLen, wantPlain)
	}
	sealed := make([]byte, cipherLen)
	if _, err := io.ReadFull(f, sealed); err != nil {
		zero(sealed)
		return nil, errs.WrapDetail(err, ErrCorrupt, "short snapshot chunk | 快照分块过短")
	}
	nonce := streamNonce(meta.salt, index)
	aad := snapshotChunkAAD(nil, meta.headerDigest(), index, wantPlain, final, dataLen)
	plain, err := aead.Open(nil, nonce[:], sealed, aad)
	zero(sealed)
	if err != nil {
		return nil, errs.WrapDetail(err, ErrCorrupt, "snapshot chunk authentication failed | 快照分块认证失败")
	}
	return plain, nil
}

// readSnapshotPayloadWhole decrypts a complete payload for a caller that needs
// an in-memory image. | readSnapshotPayloadWhole 为需要内存镜像的调用方解密完整负载。
func readSnapshotPayloadWhole(f io.Reader, meta *snapshotCrypto) ([]byte, error) {
	reader, err := newSnapshotChunkReader(f, meta)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	payload := make([]byte, int(meta.dataLen))
	if _, err := io.ReadFull(reader, payload); err != nil {
		zero(payload)
		return nil, errs.WrapDetail(err, ErrCorrupt, "short snapshot payload | 快照负载过短")
	}
	if n, err := reader.Read(make([]byte, 1)); n != 0 || (err != nil && err != io.EOF) {
		zero(payload)
		return nil, errs.Detail(ErrCorrupt, "snapshot payload has trailing data | 快照负载存在多余数据")
	}
	return payload, nil
}

// verifyEncryptedSnapshotPayload authenticates and decrypts every chunk without
// retaining the plaintext, returning the CRC32C and optional SHA-256 of the
// payload. | verifyEncryptedSnapshotPayload 逐块认证并解密但不保留明文，返回负载的
// CRC32C 与可选 SHA-256。
func verifyEncryptedSnapshotPayload(f io.Reader, size int64, meta *snapshotCrypto, useSHA bool) (uint32, []byte, error) {
	if err := validateEncryptedSnapshotSize(size, meta); err != nil {
		return 0, nil, err
	}
	reader, err := newSnapshotChunkReader(f, meta)
	if err != nil {
		return 0, nil, err
	}
	defer reader.Close()
	crc := crc32.New(castagnoli)
	sink := io.Writer(crc)
	var sum hash.Hash
	if useSHA {
		sum = sha256.New()
		sink = io.MultiWriter(crc, sum)
	}
	if _, err := io.Copy(sink, reader); err != nil {
		return 0, nil, errs.WrapDetail(err, ErrCorrupt, "short snapshot payload | 快照负载过短")
	}
	if sum != nil {
		return crc.Sum32(), sum.Sum(nil), nil
	}
	return crc.Sum32(), nil, nil
}

// readSnapshotRange decrypts a plaintext range from a version 3/5 image for
// chunked transport without scanning the whole file. | readSnapshotRange 为分块传输
// 解密版本 3/5 镜像中的一段明文，无需扫描整个文件。
func readSnapshotRange(snap *Snapshot, offset, size uint64) ([]byte, error) {
	meta := snap.crypto
	if meta == nil {
		return nil, errs.Detail(ErrCorrupt, "nil snapshot crypto metadata | 快照加密元数据为空")
	}
	total := uint64(meta.dataLen)
	if offset > total || size > total-offset {
		return nil, errs.Detail(ErrCorrupt, "snapshot range beyond payload | 快照范围越界")
	}
	out := make([]byte, int(size))
	if size == 0 {
		return out, nil
	}
	aead, err := meta.chunkAEAD()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(snap.file)
	if err != nil {
		return nil, errs.Wrap(err, ErrStorage)
	}
	defer f.Close()
	chunkSize := uint64(meta.chunkSize)
	first := offset / chunkSize
	last := (offset + size - 1) / chunkSize
	if last > math.MaxUint32 {
		return nil, errs.Detail(ErrCorrupt, "snapshot chunk index %d | 快照分块序号 %d 溢出", last, last)
	}
	for index := first; index <= last; index++ {
		chunkStart := index * chunkSize
		plainLen := chunkSize
		if remaining := total - chunkStart; remaining < plainLen {
			plainLen = remaining
		}
		fileOffset := uint64(meta.headerLen) + index*uint64(snapshotChunkHeaderSize+encryptionTagSize) + chunkStart
		var header [snapshotChunkHeaderSize]byte
		if _, err := f.ReadAt(header[:], int64(fileOffset)); err != nil {
			return nil, errs.WrapDetail(err, ErrCorrupt, "short snapshot chunk | 快照分块过短")
		}
		gotPlain := binary.LittleEndian.Uint32(header[0:4])
		gotCipher := binary.LittleEndian.Uint32(header[4:8])
		if uint64(gotPlain) != plainLen || uint64(gotCipher) != plainLen+encryptionTagSize {
			return nil, errs.Detail(ErrCorrupt,
				"snapshot chunk lengths %d/%d | 快照分块长度 %d/%d", gotPlain, gotCipher, gotPlain, gotCipher)
		}
		sealed := make([]byte, gotCipher)
		if _, err := f.ReadAt(sealed, int64(fileOffset)+snapshotChunkHeaderSize); err != nil {
			zero(sealed)
			return nil, errs.WrapDetail(err, ErrCorrupt, "short snapshot chunk | 快照分块过短")
		}
		nonce := streamNonce(meta.salt, uint32(index))
		aad := snapshotChunkAAD(nil, meta.headerDigest(), uint32(index), int(plainLen), false, 0)
		plain, err := aead.Open(nil, nonce[:], sealed, aad)
		zero(sealed)
		if err != nil {
			return nil, errs.WrapDetail(err, ErrCorrupt, "snapshot chunk authentication failed | 快照分块认证失败")
		}
		start := offset
		if chunkStart > start {
			start = chunkStart
		}
		end := offset + size
		if chunkEnd := chunkStart + plainLen; chunkEnd < end {
			end = chunkEnd
		}
		copy(out[start-offset:end-offset], plain[start-chunkStart:end-chunkStart])
		zero(plain)
	}
	return out, nil
}

// snapshotSalt fills a fresh per-file salt. | snapshotSalt 生成新的每文件 salt。
func snapshotSalt() ([streamSaltSize]byte, error) {
	var salt [streamSaltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return salt, errs.Wrap(err, ErrRandom)
	}
	return salt, nil
}
