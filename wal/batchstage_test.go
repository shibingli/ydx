package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// stageTestClock is the fixed commit time shared by both staging fixtures. |
// stageTestClock 是两个暂存测试固件共享的固定提交时间。
func stageTestClock() time.Time { return time.Unix(0, 1_700_000_000_000_000_000) }

// forceStagePath pins the staging decision and commit clock so both paths
// produce identical control-record timestamps. | forceStagePath 固定暂存决策与
// 提交时钟，使两条路径产生完全一致的控制记录时间戳。
func forceStagePath(t *testing.T, staged bool) func() {
	t.Helper()
	oldMin, oldMax := batchStageMinRecords, batchStageMaxBytes
	oldClock := commitClock
	commitClock = stageTestClock
	if staged {
		batchStageMinRecords = 1
		batchStageMaxBytes = 64 << 20
	} else {
		batchStageMinRecords = 1 << 30
		batchStageMaxBytes = oldMax
	}
	return func() {
		batchStageMinRecords, batchStageMaxBytes = oldMin, oldMax
		commitClock = oldClock
	}
}

// stageBatch is one fixture commit: plain records, a transaction, or both. |
// stageBatch 是一次测试提交：普通记录、事务，或两者兼有。
type stageBatch struct {
	recs      []Record
	txnRecs   []Record
	writeKeys [][]byte
}

// stageFixture describes one deterministic write stream. | stageFixture 描述一个
// 确定性的写入流。
type stageFixture struct {
	batches      []stageBatch
	ring         *KeyRing
	serializable bool
	compress     bool
	dedup        bool
}

// stageRun captures the observable result of one fixture run. | stageRun 捕获一次
// 固件运行的可观察结果。
type stageRun struct {
	tail    []byte
	stats   Stats
	records []Record
	lastLSN uint64
}

// stageOptions builds the fixture's Open options. | stageOptions 构建固件的 Open 选项。
func stageOptions(f stageFixture) []Option {
	opts := []Option{WithSyncPolicy(SyncNever())}
	if f.ring != nil {
		opts = append(opts, WithEncryption(f.ring))
	}
	if f.compress {
		opts = append(opts, WithCompression(Compression{
			Codecs: []Codec{FlateCodec(1)}, Active: codecFlate, MinBytes: 1,
		}))
	}
	if f.dedup {
		opts = append(opts, WithContentDedup(DedupOptions{MinBytes: 1, MaxEntries: 1024}))
	}
	if f.serializable {
		opts = append(opts, WithSerializableDurability(true))
	}
	return opts
}

// buildStageTxnRequest buffers a transaction and returns its direct request. |
// buildStageTxnRequest 缓冲一个事务并返回其直写请求。
func buildStageTxnRequest(t *testing.T, w *WAL, b stageBatch) *appendRequest {
	t.Helper()
	ctx := context.Background()
	var beginOpts []TxnOption
	if len(b.writeKeys) > 0 {
		beginOpts = append(beginOpts, WithTxnIsolation(IsolationSerializable))
	}
	tx, err := w.Begin(ctx, beginOpts...)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	for _, rec := range b.txnRecs {
		if err := tx.Append(ctx, rec); err != nil {
			t.Fatalf("txn append: %v", err)
		}
	}
	for _, key := range b.writeKeys {
		if err := tx.WriteKey(key); err != nil {
			t.Fatalf("write key: %v", err)
		}
	}
	tx.state = txnCommitting
	req := w.acquireRequest(kindTxnCommit)
	req.txn = tx
	req.direct = true
	return req
}

// runStageFixture writes one fixture through the forced path and returns its
// tail bytes, counters, and last LSN. | runStageFixture 通过强制路径写入一个固件，
// 返回其分段尾部字节、计数器与最后 LSN。
func runStageFixture(t *testing.T, f stageFixture, staged bool) (string, stageRun) {
	t.Helper()
	restore := forceStagePath(t, staged)
	defer restore()
	dir := t.TempDir()
	w, err := Open(dir, stageOptions(f)...)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for _, b := range f.batches {
		reqs := make([]*appendRequest, 0, 2)
		if len(b.recs) > 0 {
			reqs = append(reqs, directRequest(w, b.recs...))
		}
		if len(b.txnRecs) > 0 || len(b.writeKeys) > 0 {
			reqs = append(reqs, buildStageTxnRequest(t, w, b))
		}
		w.commitMu.Lock()
		w.commitBatch(reqs)
		w.commitMu.Unlock()
		for _, req := range reqs {
			if req.directRes.err != nil {
				t.Fatalf("commit: %v", req.directRes.err)
			}
			if req.txn != nil {
				req.txn.state = txnCommitted
				w.counters.openTxns.Add(-1)
			}
		}
	}
	lastLSN := w.LastLSN()
	// Verify reads a synced prefix; SyncNever fixtures must publish it first. |
	// Verify 只读已同步前缀；SyncNever 固件必须先发布该前缀。
	if err := w.Sync(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	stats := stageStableStats(w.Stats())
	ctx := context.Background()
	if err := w.Verify(ctx); err != nil {
		t.Fatalf("verify: %v", err)
	}
	records := make([]Record, 0, lastLSN)
	for lsn := uint64(1); lsn <= lastLSN; lsn++ {
		rec, err := w.Read(lsn)
		if err != nil {
			t.Fatalf("read %d: %v", lsn, err)
		}
		records = append(records, rec)
	}
	data, err := os.ReadFile(w.active.path)
	if err != nil {
		t.Fatalf("read segment: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if f.ring == nil {
		// Plaintext fixtures are reopenable; a shared WAL ID rewrite keeps
		// encrypted fixtures single-process only. | 明文固件可以重开；加密固件改写
		// 了 WAL 标识，只在进程内校验。
		rw, err := Open(dir, stageOptions(f)...)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		if err := rw.Verify(ctx); err != nil {
			t.Fatalf("reopen verify: %v", err)
		}
		if got := rw.LastLSN(); got != lastLSN {
			t.Fatalf("reopen LastLSN = %d, want %d", got, lastLSN)
		}
		if err := rw.Close(); err != nil {
			t.Fatalf("reopen close: %v", err)
		}
	}
	if len(data) < int(segmentHeaderSize) {
		t.Fatalf("segment has %d bytes", len(data))
	}
	return dir, stageRun{tail: data[segmentHeaderSize:], stats: stats, records: records, lastLSN: lastLSN}
}

// stampRecords assigns deterministic, increasing timestamps. | stampRecords 分配
// 确定性递增时间戳。
func stampRecords(recs []Record, base int64) []Record {
	out := make([]Record, len(recs))
	for i, rec := range recs {
		rec.Timestamp = base + int64(i)
		out[i] = rec
	}
	return out
}

// stagePlainRecords builds a mixed plaintext record set that exceeds the
// staging record threshold and crosses the CRC-combination threshold. |
// stagePlainRecords 构建一个混合明文记录集，超过暂存记录阈值并跨越 CRC 合并阈值。
func stagePlainRecords() []Record {
	large := bytes.Repeat([]byte("L"), defaultCRCCombineBytes+17)
	recs := []Record{
		{Key: nil, Data: nil},
		{Key: []byte("k"), Data: nil},
		{Key: nil, Data: []byte("data-only")},
		{Key: []byte("key"), Data: []byte("value")},
		{Key: bytes.Repeat([]byte("K"), 64), Data: bytes.Repeat([]byte("D"), 300)},
		{Key: []byte("large"), Data: large},
		{Key: []byte("empty-after-large"), Data: []byte{}},
		{Key: []byte{}, Data: []byte("one")},
	}
	return recs
}

// stageFindDiff reports the first differing byte. | stageFindDiff 报告首个不同字节。
func stageFindDiff(a, b []byte) (int, bool) {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i, true
		}
	}
	return n, len(a) != len(b)
}

// stageStableStats keeps only counters that every fixture must reproduce
// identically; background checkpoint and cache counters are observed later. |
// stageStableStats 只保留每个固件都必须一致复现的计数器；后台检查点与缓存计数器
// 的观测时机不同。
func stageStableStats(s Stats) Stats {
	return Stats{
		FirstLSN: s.FirstLSN, LastLSN: s.LastLSN, CommitSeq: s.CommitSeq,
		Records: s.Records, Bytes: s.Bytes,
		GroupBatches: s.GroupBatches, GroupRecords: s.GroupRecords,
		CompressedRecords: s.CompressedRecords, CompressedBytesIn: s.CompressedBytesIn,
		CompressedBytesOut: s.CompressedBytesOut,
		DedupRefs:          s.DedupRefs, DedupSavedBytes: s.DedupSavedBytes,
	}
}

// stageRecordsEqual compares the caller-visible record stream. | stageRecordsEqual
// 比较调用方可见的记录流。
func stageRecordsEqual(a, b []Record) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Timestamp != b[i].Timestamp || a[i].Flags != b[i].Flags ||
			!bytes.Equal(a[i].Key, b[i].Key) || !bytes.Equal(a[i].Data, b[i].Data) {
			return false
		}
	}
	return true
}

// TestStagedBatchBytesMatchDirect verifies staged batches produce byte-identical
// segment tails, counters, and LSNs to the direct path across plaintext,
// compression, dedup, transaction, serializable control, and encryption
// combinations. | TestStagedBatchBytesMatchDirect 验证暂存批次在明文、压缩、去重、
// 事务、可串行化控制与加密组合下，与直写路径产生逐字节一致的分段尾部、计数器与 LSN。
func TestStagedBatchBytesMatchDirect(t *testing.T) {
	ring, err := NewKeyRing(7, Key{ID: 7, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x42}, 32)})
	if err != nil {
		t.Fatalf("ring: %v", err)
	}
	compressible := bytes.Repeat([]byte("compressible-"), 64)
	incompressible := make([]byte, 512)
	for i := range incompressible {
		incompressible[i] = byte(i*37 + 11)
	}
	dupData := bytes.Repeat([]byte("dedup-target-"), 16)
	fixtures := map[string]stageFixture{
		"plain": {batches: []stageBatch{
			{recs: stampRecords(stagePlainRecords(), 1000)},
			{recs: stampRecords([]Record{{Key: []byte("second"), Data: []byte("batch")}}, 2000)},
		}},
		"compress": {compress: true, batches: []stageBatch{
			{recs: stampRecords([]Record{
				{Key: []byte("a"), Data: compressible},
				{Key: []byte("b"), Data: incompressible},
				{Key: []byte("c"), Data: []byte("tiny")},
				{Key: nil, Data: compressible},
				{Key: []byte("d"), Data: nil},
			}, 3000)},
		}},
		"dedup": {dedup: true, batches: []stageBatch{
			{recs: stampRecords([]Record{{Key: []byte("target"), Data: dupData}}, 4000)},
			{recs: stampRecords([]Record{
				{Key: []byte("target"), Data: dupData},
				{Key: []byte("target"), Data: dupData},
				{Key: []byte("other"), Data: bytes.Repeat([]byte("x"), 200)},
			}, 4100)},
		}},
		"txn-and-serializable": {serializable: true, batches: []stageBatch{
			{recs: stampRecords([]Record{{Key: []byte("pre"), Data: []byte("ready")}}, 5000)},
			{
				txnRecs:   stampRecords([]Record{{Key: []byte("t1"), Data: []byte("v1")}, {Key: []byte("t2"), Data: bytes.Repeat([]byte("t"), 80)}}, 5100),
				writeKeys: [][]byte{[]byte("t1"), []byte("t2")},
			},
			{txnRecs: stampRecords([]Record{{Key: []byte("t3"), Data: nil}}, 5200)},
		}},
		"encrypted": {ring: ring, batches: []stageBatch{
			{recs: stampRecords(stagePlainRecords(), 6000)},
			{
				txnRecs:   stampRecords([]Record{{Key: []byte("t1"), Data: []byte("v1")}}, 6100),
				writeKeys: [][]byte{[]byte("t1")},
			},
		}},
		"encrypted-compress-dedup": {ring: ring, compress: true, dedup: true, serializable: true, batches: []stageBatch{
			{recs: stampRecords([]Record{{Key: []byte("target"), Data: dupData}, {Key: []byte("z"), Data: compressible}}, 7000)},
			{recs: stampRecords([]Record{
				{Key: []byte("target"), Data: dupData},
				{Key: []byte("z"), Data: incompressible},
				{Key: []byte("z2"), Data: compressible},
			}, 7100)},
			{txnRecs: stampRecords([]Record{{Key: []byte("t"), Data: compressible}}, 7200), writeKeys: [][]byte{[]byte("t")}},
		}},
	}
	for name, f := range fixtures {
		t.Run(name, func(t *testing.T) {
			_, staged := runStageFixture(t, f, true)
			_, direct := runStageFixture(t, f, false)
			if f.ring == nil {
				if idx, diff := stageFindDiff(staged.tail, direct.tail); diff {
					t.Fatalf("segment tails differ at +%d (staged %d bytes, direct %d bytes)", idx, len(staged.tail), len(direct.tail))
				}
			} else {
				// Nonces are random per run, so encrypted ciphertext itself is
				// not comparable; every length, header, and decrypted payload
				// still must match. | 每次运行的 nonce 随机，密文本身不可比较；
				// 但所有长度、头部与解密后的负载仍必须一致。
				if len(staged.tail) != len(direct.tail) {
					t.Fatalf("encrypted segment lengths staged %d, direct %d", len(staged.tail), len(direct.tail))
				}
				if !stageRecordsEqual(staged.records, direct.records) {
					t.Fatalf("decrypted record streams differ")
				}
			}
			if staged.lastLSN != direct.lastLSN {
				t.Fatalf("LastLSN staged %d, direct %d", staged.lastLSN, direct.lastLSN)
			}
			if staged.stats != direct.stats {
				t.Fatalf("stats differ:\nstaged %+v\ndirect %+v", staged.stats, direct.stats)
			}
		})
	}
}

// stageRecordStarts returns absolute record offsets in a plaintext segment. |
// stageRecordStarts 返回明文分段中各记录的绝对偏移。
func stageRecordStarts(t *testing.T, data []byte) []int {
	t.Helper()
	var starts []int
	for off := int(segmentHeaderSize); off+recordHeaderSize <= len(data); {
		size := int(binary.LittleEndian.Uint32(data[off+recOffSize:]))
		if size < recordHeaderSize || off+size > len(data) {
			t.Fatalf("bad record size %d at %d", size, off)
		}
		starts = append(starts, off)
		off += size
	}
	return starts
}

// copyStageDir copies every regular file in src to dst. | copyStageDir 把 src 中的
// 每个普通文件复制到 dst。
func copyStageDir(t *testing.T, src, dst string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		in, err := os.Open(filepath.Join(src, entry.Name()))
		if err != nil {
			t.Fatalf("open %s: %v", entry.Name(), err)
		}
		out, err := os.OpenFile(filepath.Join(dst, entry.Name()), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			in.Close()
			t.Fatalf("create %s: %v", entry.Name(), err)
		}
		if _, err := io.Copy(out, in); err != nil {
			in.Close()
			out.Close()
			t.Fatalf("copy %s: %v", entry.Name(), err)
		}
		in.Close()
		if err := out.Close(); err != nil {
			t.Fatalf("close %s: %v", entry.Name(), err)
		}
	}
}

// TestStagedCorruptionDetected flips bytes in a staged plaintext segment and
// requires Open or Verify to report corruption. | TestStagedCorruptionDetected
// 翻转暂存明文分段中的字节，要求 Open 或 Verify 报告损坏。
func TestStagedCorruptionDetected(t *testing.T) {
	f := stageFixture{batches: []stageBatch{
		{recs: stampRecords([]Record{
			{Key: []byte("alpha"), Data: bytes.Repeat([]byte("a"), 40)},
			{Key: []byte("beta"), Data: bytes.Repeat([]byte("b"), 90)},
		}, 8000)},
	}}
	dir, run := runStageFixture(t, f, true)
	data, err := os.ReadFile(filepath.Join(dir, "00000000000000000001.wal"))
	if err != nil {
		t.Fatalf("read template: %v", err)
	}
	starts := stageRecordStarts(t, data)
	if len(starts) != 3 {
		t.Fatalf("records = %d, want two users plus marker", len(starts))
	}
	first, marker := starts[0], starts[len(starts)-1]
	firstSize := int(binary.LittleEndian.Uint32(data[first+recOffSize:]))
	markerSize := int(binary.LittleEndian.Uint32(data[marker+recOffSize:]))
	positions := map[string]int{
		"record-crc":        first + recOffCRC,
		"record-size":       first + recOffSize,
		"record-lsn":        first + recOffLSN,
		"record-keylen":     first + recOffKeyLen,
		"record-flags":      first + recOffFlags,
		"payload-first":     first + recordHeaderSize,
		"payload-last":      first + firstSize - 1,
		"marker-crc":        marker + recOffCRC,
		"marker-payload":    marker + markerSize - 1,
		"second-record-crc": starts[1] + recOffCRC,
	}
	if len(run.tail) != len(data)-int(segmentHeaderSize) {
		t.Fatalf("tail length mismatch")
	}
	for name, pos := range positions {
		t.Run(name, func(t *testing.T) {
			corrupt := t.TempDir()
			copyStageDir(t, dir, corrupt)
			raw, err := os.ReadFile(filepath.Join(corrupt, "00000000000000000001.wal"))
			if err != nil {
				t.Fatalf("read copy: %v", err)
			}
			raw[pos] ^= 0xff
			if err := os.WriteFile(filepath.Join(corrupt, "00000000000000000001.wal"), raw, 0o600); err != nil {
				t.Fatalf("write copy: %v", err)
			}
			w, err := Open(corrupt, WithAutoRepair(false))
			if err != nil {
				return
			}
			defer w.Close()
			if err := w.Verify(context.Background()); err == nil {
				t.Fatalf("byte %d corruption not detected", pos)
			}
		})
	}
}

// TestStagedEncryptedCorruptionDetected flips ciphertext bytes and requires
// authentication failure. | TestStagedEncryptedCorruptionDetected 翻转密文字节，
// 要求认证失败。
func TestStagedEncryptedCorruptionDetected(t *testing.T) {
	ring, err := NewKeyRing(7, Key{ID: 7, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x42}, 32)})
	if err != nil {
		t.Fatalf("ring: %v", err)
	}
	f := stageFixture{ring: ring, batches: []stageBatch{
		{recs: stampRecords([]Record{{Key: []byte("secret"), Data: bytes.Repeat([]byte("s"), 128)}}, 9000)},
	}}
	dir, _ := runStageFixture(t, f, true)
	path := filepath.Join(dir, "00000000000000000001.wal")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read template: %v", err)
	}
	starts := stageRecordStarts(t, data)
	if len(starts) < 2 {
		t.Fatalf("records = %d", len(starts))
	}
	first := starts[0]
	pos := first + recordHeaderSizeEncrypted + 7
	corrupt := t.TempDir()
	copyStageDir(t, dir, corrupt)
	raw, err := os.ReadFile(filepath.Join(corrupt, "00000000000000000001.wal"))
	if err != nil {
		t.Fatalf("read copy: %v", err)
	}
	raw[pos] ^= 0xff
	if err := os.WriteFile(filepath.Join(corrupt, "00000000000000000001.wal"), raw, 0o600); err != nil {
		t.Fatalf("write copy: %v", err)
	}
	w, err := Open(corrupt, WithAutoRepair(false), WithEncryption(ring))
	if err != nil {
		return
	}
	defer w.Close()
	if _, err := w.Read(1); err == nil {
		t.Fatalf("ciphertext corruption not detected")
	}
}

// TestFlateCodecPooledRoundTrip exercises concurrent pooled compression and
// decompression to catch reader reuse bugs. | TestFlateCodecPooledRoundTrip
// 并发执行池化压缩与解压，以发现读取器复用缺陷。
func TestFlateCodecPooledRoundTrip(t *testing.T) {
	codec := FlateCodec(1)
	inputs := [][]byte{
		bytes.Repeat([]byte("alpha"), 100),
		bytes.Repeat([]byte{0}, 1),
		bytes.Repeat([]byte("a-very-compressible-value-"), 300),
	}
	done := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func(i int) {
			for round := 0; round < 50; round++ {
				src := inputs[(i+round)%len(inputs)]
				compressed, err := codec.Compress(nil, src)
				if err != nil {
					done <- err
					return
				}
				dst := make([]byte, 0, len(src))
				out, err := codec.Decompress(dst, compressed)
				if err != nil {
					done <- err
					return
				}
				if !bytes.Equal(out, src) {
					done <- errors.New("round-trip mismatch")
					return
				}
			}
			done <- nil
		}(i)
	}
	for i := 0; i < 8; i++ {
		if err := <-done; err != nil {
			t.Fatalf("codec: %v", err)
		}
	}
}
