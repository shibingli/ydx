package legacy

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shibingli/ydx/wal"
)

// testEntry is one entry in a synthetic legacy batch. |
// testEntry 是合成旧批次中的一条日志项。
type testEntry struct {
	data  []byte
	index uint64
	term  uint64
	typ   byte
}

// testBatch is a synthetic legacy batch. | testBatch 是合成旧批次。
type testBatch struct {
	hs          *legacyHardState
	entries     []testEntry
	truncate    uint64
	snapIndex   uint64
	snapTerm    uint64
	hasSnapshot bool
	snapReset   bool
}

// encode serializes the batch exactly like raft/v0.1.9 encodeWALBatch. |
// encode 按 raft/v0.1.9 encodeWALBatch 的方式序列化批次。
func (b testBatch) encode() []byte {
	flags := byte(0)
	if b.hs != nil {
		flags |= legacyFlagState
	}
	if b.truncate > 0 {
		flags |= legacyFlagTruncate
	}
	if len(b.entries) > 0 {
		flags |= legacyFlagEntry
	}
	if b.hasSnapshot {
		flags |= legacyFlagSnapshot
		if b.snapReset {
			flags |= legacyFlagSnapReset
		}
	}
	out := []byte{flags}
	if b.hs != nil {
		out = binary.AppendUvarint(out, b.hs.term)
		out = binary.AppendUvarint(out, b.hs.vote)
		out = binary.AppendUvarint(out, b.hs.commit)
	}
	if b.truncate > 0 {
		out = binary.AppendUvarint(out, b.truncate)
	}
	if b.hasSnapshot {
		out = binary.AppendUvarint(out, b.snapIndex)
		out = binary.AppendUvarint(out, b.snapTerm)
	}
	if len(b.entries) > 0 {
		out = binary.AppendUvarint(out, uint64(len(b.entries)))
		var prev uint64
		for i := range b.entries {
			e := b.entries[i]
			if i == 0 {
				out = binary.AppendUvarint(out, e.index)
			} else {
				out = binary.AppendUvarint(out, e.index-prev)
			}
			out = binary.AppendUvarint(out, e.term)
			out = append(out, e.typ)
			out = binary.AppendUvarint(out, uint64(len(e.data)))
			out = append(out, e.data...)
			prev = e.index
		}
	}
	return out
}

// encodeWithDataLen declares an entry data length without writing the bytes. |
// encodeWithDataLen 声明日志项数据长度但不写入字节。
func (b testBatch) encodeWithDataLen(n uint64) []byte {
	e := b.entries[0]
	out := []byte{legacyFlagEntry}
	out = binary.AppendUvarint(out, 1)
	out = binary.AppendUvarint(out, e.index)
	out = binary.AppendUvarint(out, e.term)
	out = append(out, e.typ)
	return binary.AppendUvarint(out, n)
}

// encodeWithCount declares an entry count without writing entries. |
// encodeWithCount 声明日志项数量但不写入日志项。
func (b testBatch) encodeWithCount(n uint64) []byte {
	out := []byte{legacyFlagEntry}
	return binary.AppendUvarint(out, n)
}

// mustDecode encodes and decodes the synthetic batch. | mustDecode 编码并解码合成批次。
func (b testBatch) mustDecode(t *testing.T) legacyBatch {
	t.Helper()
	batch, err := decodeLegacyBatch(b.encode())
	if err != nil {
		t.Fatalf("decode synthetic batch: %v", err)
	}
	return batch
}

// testRecord wraps one batch in a legacy record. | testRecord 把批次包装为一条旧记录。
func testRecord(batch []byte, typ byte) []byte {
	payload := append([]byte{typ}, batch...)
	var header [8]byte
	binary.LittleEndian.PutUint32(header[0:4], uint32(len(payload)))
	binary.LittleEndian.PutUint32(header[4:8], legacyChecksum(payload))
	return append(header[:], payload...)
}

// legacyChecksum computes the container CRC32C. | legacyChecksum 计算容器 CRC32C。
func legacyChecksum(payload []byte) uint32 {
	return crc32.Checksum(payload, legacyCastagnoli)
}

// writeSegment writes a canonical legacy segment. | writeSegment 写入规范旧分段。
func writeSegment(t *testing.T, dir string, seq uint64, records ...[]byte) string {
	t.Helper()
	data := []byte(legacyMagic)
	for _, record := range records {
		data = append(data, record...)
	}
	return writeRawSegment(t, dir, seq, data)
}

// writeRawSegment writes raw bytes under a canonical segment name. |
// writeRawSegment 以规范分段名写入原始字节。
func writeRawSegment(t *testing.T, dir string, seq uint64, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, leftPadUint(seq, 20)+".wal")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write segment: %v", err)
	}
	return path
}

// appendFile appends bytes to path. | appendFile 向 path 追加字节。
func appendFile(t *testing.T, path string, extra []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	if _, err := f.Write(extra); err != nil {
		_ = f.Close()
		t.Fatalf("append: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close append: %v", err)
	}
}

// readMigrated reads every committed record from a current WAL. |
// readMigrated 从当前 WAL 读取每条已提交记录。
func readMigrated(t *testing.T, dir string) [][]byte {
	t.Helper()
	w, err := wal.Open(dir,
		wal.WithReadOnly(true),
		wal.WithNoLock(true),
		wal.WithMaxRecordBytes(legacyMaxRecord+4096),
	)
	if err != nil {
		t.Fatalf("open migrated WAL: %v", err)
	}
	defer w.Close()
	r, err := w.NewReader()
	if err != nil {
		t.Fatalf("reader: %v", err)
	}
	defer r.Close()
	var out [][]byte
	for {
		rec, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read record %d: %v", len(out)+1, err)
		}
		out = append(out, append([]byte(nil), rec.Data...))
	}
	return out
}

// fingerprint hashes every regular file in dir. | fingerprint 对 dir 中每个普通
// 文件做哈希。
func fingerprint(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("fingerprint read: %v", err)
	}
	h := sha256.New()
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatalf("fingerprint file: %v", err)
		}
		_, _ = h.Write([]byte(entry.Name()))
		_, _ = h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// assertAbsent fails when path exists. | assertAbsent 在 path 存在时失败。
func assertAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%q exists, err=%v", path, err)
	}
}

// assertNoStaging fails when a staging sibling remains. |
// assertNoStaging 在残留暂存兄弟目录时失败。
func assertNoStaging(t *testing.T, dst string) {
	t.Helper()
	parent := filepath.Dir(dst)
	prefix := filepath.Base(dst) + ".migrate-"
	entries, err := os.ReadDir(parent)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read parent: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			t.Fatalf("staging directory %q remains", entry.Name())
		}
	}
}
