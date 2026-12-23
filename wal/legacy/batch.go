package legacy

import (
	"crypto/sha256"
	"encoding/binary"
	"hash/crc32"

	"github.com/shibingli/ydx/errs"
)

// Legacy container and batch limits copied from the raft/v0.1.9 writer. They are
// part of the frozen input format and must not follow ydx/wal defaults. |
// 以下容器与批次上限来自 raft/v0.1.9 写入方，属于冻结的输入格式，不得跟随
// ydx/wal 的默认值变化。
const (
	legacyMagic        = "YDRWAL01"
	legacyRecordBatch  = byte(1)
	legacyMaxRecord    = 256 << 20
	legacyMaxEntryData = 64 << 20
	legacyMaxEntries   = 1 << 20
	legacyMinEntryWire = 4

	legacyFlagState     = 1 << 0
	legacyFlagTruncate  = 1 << 1
	legacyFlagEntry     = 1 << 2
	legacyFlagSnapshot  = 1 << 3
	legacyFlagSnapReset = 1 << 4
	legacyKnownFlags    = legacyFlagState | legacyFlagTruncate | legacyFlagEntry |
		legacyFlagSnapshot | legacyFlagSnapReset
)

var legacyCastagnoli = crc32.MakeTable(crc32.Castagnoli)

// legacyHardState is the decoded HardState field of one batch. |
// legacyHardState 是一个批次解码后的 HardState 字段。
type legacyHardState struct {
	term   uint64
	vote   uint64
	commit uint64
}

// legacyEntry is the validated view of one log entry. Payload bytes are hashed
// instead of retained because migration copies the original batch bytes and
// only needs the hash to compare replay state. | legacyEntry 是一条日志项的校验
// 视图。负载只保留哈希而不保留字节，因为迁移直接搬运原始批次字节，比较重放状态
// 只需要哈希。
type legacyEntry struct {
	dataHash [sha256.Size]byte
	index    uint64
	term     uint64
	dataLen  int
	typ      uint8
}

// legacyBatch is the decoded payload of one legacy WAL record. |
// legacyBatch 是一条旧 WAL 记录的解码载荷。
type legacyBatch struct {
	hs          *legacyHardState
	entries     []legacyEntry
	truncate    uint64
	snapIndex   uint64
	snapTerm    uint64
	hasSnapshot bool
	snapReset   bool
}

// legacyBatchDecoder reads the legacy batch encoding with strict bounds. |
// legacyBatchDecoder 在严格边界下读取旧批次编码。
type legacyBatchDecoder struct {
	err error
	src []byte
	pos int
}

// decodeLegacyBatch parses one legacy batch payload (the bytes after the record
// type byte). It accepts duplicate entry indexes with a zero delta exactly like
// the legacy decoder, but rejects unknown flags, unknown entry types, trailing
// bytes and every declared length above the legacy limits. |
// decodeLegacyBatch 解析一条旧批次载荷（记录类型字节之后的字节）。与旧解码器一致，
// 它接受增量 0 的重复日志项索引，但拒绝未知 flags、未知日志项类型、尾随字节以及
// 超过旧上限的任何声明长度。
func decodeLegacyBatch(src []byte) (legacyBatch, error) {
	d := legacyBatchDecoder{src: src}
	flags := d.byte()
	if d.err != nil {
		return legacyBatch{}, d.err
	}
	if flags == 0 || flags&^legacyKnownFlags != 0 {
		return legacyBatch{}, errs.Detail(ErrCorrupt, "batch flags 0x%02x", flags)
	}
	var out legacyBatch
	if flags&legacyFlagState != 0 {
		out.hs = &legacyHardState{
			term:   d.uvarint(),
			vote:   d.uvarint(),
			commit: d.uvarint(),
		}
	}
	if flags&legacyFlagTruncate != 0 {
		out.truncate = d.uvarint()
	}
	if flags&legacyFlagSnapshot != 0 {
		out.hasSnapshot = true
		out.snapReset = flags&legacyFlagSnapReset != 0
		out.snapIndex = d.uvarint()
		out.snapTerm = d.uvarint()
	}
	if flags&legacyFlagEntry != 0 {
		out.entries = d.entries()
	}
	if d.err != nil {
		return legacyBatch{}, d.err
	}
	if d.pos != len(d.src) {
		return legacyBatch{}, errs.Detail(ErrCorrupt, "batch has %d trailing bytes", len(d.src)-d.pos)
	}
	return out, nil
}

// byte reads one byte. | byte 读取一个字节。
func (d *legacyBatchDecoder) byte() byte {
	if d.err != nil {
		return 0
	}
	if d.pos >= len(d.src) {
		d.fail(errs.Detail(ErrCorrupt, "truncated byte at %d", d.pos))
		return 0
	}
	b := d.src[d.pos]
	d.pos++
	return b
}

// uvarint reads one unsigned varint. | uvarint 读取一个无符号 varint。
func (d *legacyBatchDecoder) uvarint() uint64 {
	if d.err != nil {
		return 0
	}
	v, n := binary.Uvarint(d.src[d.pos:])
	if n <= 0 {
		d.fail(errs.Detail(ErrCorrupt, "bad varint at %d", d.pos))
		return 0
	}
	d.pos += n
	return v
}

// take returns the next n bytes without copying. | take 不复制地返回接下来的 n 个字节。
func (d *legacyBatchDecoder) take(n int) []byte {
	if d.err != nil {
		return nil
	}
	if n < 0 || n > len(d.src)-d.pos {
		d.fail(errs.Detail(ErrCorrupt, "length %d past end at %d", n, d.pos))
		return nil
	}
	b := d.src[d.pos : d.pos+n]
	d.pos += n
	return b
}

// bytes reads a length-prefixed field with a maximum. | bytes 读取带长度前缀且受上限
// 约束的字段。
func (d *legacyBatchDecoder) bytes(max int) []byte {
	n := d.uvarint()
	if d.err != nil {
		return nil
	}
	if n > uint64(max) {
		d.fail(errs.Detail(ErrTooLarge, "field %d bytes", n))
		return nil
	}
	return d.take(int(n))
}

// entries reads and validates the contiguous entry list. |
// entries 读取并校验连续的日志项列表。
func (d *legacyBatchDecoder) entries() []legacyEntry {
	count := d.uvarint()
	if d.err != nil {
		return nil
	}
	if count > legacyMaxEntries {
		d.fail(errs.Detail(ErrTooLarge, "entries %d", count))
		return nil
	}
	// Every entry needs at least index, term, type and data length. |
	// 每条日志项至少需要索引、任期、类型与数据长度四个字节。
	if count > uint64(len(d.src)-d.pos)/legacyMinEntryWire {
		d.fail(errs.Detail(ErrTooLarge, "entries %d for %d bytes", count, len(d.src)-d.pos))
		return nil
	}
	entries := make([]legacyEntry, 0, int(count))
	total := 0
	var prev uint64
	for i := uint64(0); i < count; i++ {
		var index uint64
		if i == 0 {
			index = d.uvarint()
		} else {
			delta := d.uvarint()
			if d.err != nil {
				return nil
			}
			if delta != 1 && delta != 0 {
				d.fail(errs.Detail(ErrCorrupt, "entry delta %d at %d", delta, i))
				return nil
			}
			index = prev + delta
		}
		term := d.uvarint()
		typ := d.byte()
		n := d.uvarint()
		if d.err != nil {
			return nil
		}
		if n > uint64(legacyMaxEntryData-total) {
			d.fail(errs.Detail(ErrTooLarge, "entry data %d over %d", n, legacyMaxEntryData-total))
			return nil
		}
		data := d.take(int(n))
		if d.err != nil {
			return nil
		}
		if term == 0 || index == 0 || typ > 3 {
			d.fail(errs.Detail(ErrCorrupt, "entry index=%d term=%d type=%d", index, term, typ))
			return nil
		}
		total += len(data)
		entries = append(entries, legacyEntry{
			dataHash: sha256.Sum256(data),
			index:    index,
			term:     term,
			dataLen:  len(data),
			typ:      typ,
		})
		prev = index
	}
	return entries
}

// fail records the first decoding error. | fail 记录第一个解码错误。
func (d *legacyBatchDecoder) fail(err error) {
	if d.err == nil {
		d.err = err
	}
}
