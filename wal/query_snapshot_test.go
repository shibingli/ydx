package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"testing"
)

// countReadsEngine wraps an IOEngine and counts positional data reads. |
// countReadsEngine 包装 IOEngine 并统计位置读次数。
type countReadsEngine struct {
	IOEngine
	reads atomic.Int64
}

// ReadAt counts one positional read. | ReadAt 统计一次位置读。
func (e *countReadsEngine) ReadAt(f *os.File, dst []byte, off int64) (int, error) {
	e.reads.Add(1)
	return e.IOEngine.ReadAt(f, dst, off)
}

// TestQueryCanceledContextReleasesLease verifies that a canceled Query aborts a
// sidecar load/index rebuild promptly and releases its read lease. |
// 验证取消的 Query 会立即中止侧车加载/索引重建并释放读租约。
func TestQueryCanceledContextReleasesLease(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithKeyIndex(true))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for i := 0; i < 4; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte("k"), Data: []byte{byte('0' + i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	// Force a rebuild path: the sealed segment's sidecar is gone. | 强制重建：
	// 删除封段侧车。
	if err := os.Remove(sidecarPath(dir, 1)); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := w.Query(canceled, Query{Key: []byte("k")}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Query err = %v, want context.Canceled", err)
	}
	w.readMu.Lock()
	leases := w.readLeases
	w.readMu.Unlock()
	if leases != 0 {
		t.Fatalf("read leases = %d after canceled Query, want 0", leases)
	}
	count, err := w.Query(ctx, Query{Key: []byte("k")}, nil)
	if err != nil || count != 4 {
		t.Fatalf("Query after cancellation = %d/%v, want 4", count, err)
	}
	r, err := w.NewReader(pinRange())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.NextContext(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Next err = %v, want context.Canceled", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	w.readMu.Lock()
	leases = w.readLeases
	w.readMu.Unlock()
	if leases != 0 {
		t.Fatalf("read leases = %d after Reader.Close, want 0", leases)
	}
}

// TestMissingSidecarIsNegativelyCached verifies that a sealed segment without a
// usable sidecar performs the failed load once per index generation while
// preserving correct reads. | 验证无可信侧车的封段在每个索引代次内只做一次失败
// 加载，同时保持读取正确。
func TestMissingSidecarIsNegativelyCached(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithKeyIndex(true))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for i := 0; i < 3; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte("k"), Data: []byte{byte('0' + i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(sidecarPath(dir, 1)); err != nil {
		t.Fatal(err)
	}
	seg := w.segBySeq[1]
	if seg == nil {
		t.Fatal("segment 1 missing")
	}
	w.ensureSparse(ctx, seg)
	seg.metaMu.RLock()
	miss, loaded := seg.missSidecar, seg.sparseLoaded
	seg.metaMu.RUnlock()
	if !miss || loaded {
		t.Fatalf("after failed sidecar load: miss=%v loaded=%v", miss, loaded)
	}
	// A second call must not clear the negative cache or install an index. |
	// 第二次调用不得清除负缓存或装入索引。
	w.ensureSparse(ctx, seg)
	seg.metaMu.RLock()
	miss2, loaded2 := seg.missSidecar, seg.sparseLoaded
	seg.metaMu.RUnlock()
	if !miss2 || loaded2 {
		t.Fatalf("negative cache changed: miss=%v loaded=%v", miss2, loaded2)
	}
	if _, err := w.Read(1); err != nil {
		t.Fatalf("Read after missing sidecar: %v", err)
	}
	count, err := w.Query(ctx, Query{Key: []byte("k")}, nil)
	if err != nil || count != 3 {
		t.Fatalf("Query = %d/%v, want 3", count, err)
	}
	seg.metaMu.RLock()
	miss3 := seg.missSidecar
	seg.metaMu.RUnlock()
	if miss3 {
		t.Fatal("sidecar rebuild did not clear the negative cache")
	}
}

// TestReaderReusesBufferAcrossSegments verifies the sequential reader keeps one
// bufio.Reader across segment advances and still returns every record. |
// 验证顺序读取器在跨分段时复用同一个 bufio.Reader，并仍返回全部记录。
func TestReaderReusesBufferAcrossSegments(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithSegmentMaxBytes(300), WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	const n = 8
	for i := 0; i < n; i++ {
		if _, err := w.Append(ctx, Record{Data: bytes.Repeat([]byte{byte('a' + i)}, 100)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir, WithSegmentMaxBytes(300))
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	r, err := w2.NewReader()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	count := 0
	var br = r.br
	for {
		_, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		if count == 0 {
			br = r.br
			if br == nil {
				t.Fatal("bufio.Reader not allocated")
			}
		} else if r.br != br {
			t.Fatalf("bufio.Reader reallocated at record %d", count+1)
		}
		count++
	}
	if count != n {
		t.Fatalf("records = %d, want %d", count, n)
	}
}

// TestPinnedReaderSurvivesTruncate verifies that a Reader pins a coherent
// segment snapshot: a concurrent Truncate must not omit records present when
// the reader (or Query) started. | 验证 Reader 固定一致的段快照：并发 Truncate
// 不得跳过读取器（或 Query）启动时仍存在的记录。
func TestPinnedReaderSurvivesTruncate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for i := 0; i < 6; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte("k"), Data: []byte{byte('0' + i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	r, err := w.NewReader(From(1), To(6), pinRange())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rec, err := r.Next()
	if err != nil || rec.LSN != 1 {
		t.Fatalf("first Next = %d/%v", rec.LSN, err)
	}
	if _, err := w.Truncate(7); err != nil {
		t.Fatalf("Truncate: %v", err)
	}
	if got := w.FirstLSN(); got != 7 {
		t.Fatalf("FirstLSN = %d, want 7", got)
	}
	for want := uint64(2); want <= 6; want++ {
		rec, err := r.Next()
		if err != nil {
			t.Fatalf("Next %d after Truncate: %v", want, err)
		}
		if rec.LSN != want {
			t.Fatalf("Next LSN = %d, want %d", rec.LSN, want)
		}
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("final Next err = %v, want EOF", err)
	}

	// The exact-key Query path must also stay snapshot-stable. | 精确 Key 查询
	// 路径同样必须保持快照稳定。
	dir2 := t.TempDir()
	w2, err := Open(dir2, WithKeyIndex(true))
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	for i := 0; i < 6; i++ {
		if _, err := w2.Append(ctx, Record{Key: []byte("k"), Data: []byte{byte('0' + i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w2.Rotate(); err != nil {
		t.Fatal(err)
	}
	truncated := false
	count, err := w2.Query(ctx, Query{Key: []byte("k")}, func(Record) error {
		if !truncated {
			truncated = true
			if _, err := w2.Truncate(7); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Query with concurrent Truncate: %v", err)
	}
	if count != 6 {
		t.Fatalf("key records = %d, want 6", count)
	}
}

// TestKeyIndexDenseOffsetsPersistAndHitExactly verifies the dense offset table
// round-trips through the sidecar and that an exact-key hit uses one positional
// read instead of rescanning from the sparse point. | 验证稠密偏移表在侧车中
// 往返，并且精确 Key 命中只需一次位置读，而不是从稀疏点重扫。
func TestKeyIndexDenseOffsetsPersistAndHitExactly(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithKeyIndex(true), WithSegmentMaxBytes(1<<30))
	if err != nil {
		t.Fatal(err)
	}
	const n = 50
	for i := 0; i < n; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte(fmt.Sprintf("k%02d", i)), Data: []byte("v")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sc, err := loadSidecar(sidecarPath(dir, 1))
	if err != nil {
		t.Fatal(err)
	}
	if len(sc.offsets) != n || int(sc.recordCount) != n {
		t.Fatalf("dense offsets = %d, recordCount = %d, want %d", len(sc.offsets), sc.recordCount, n)
	}
	engine := &countReadsEngine{IOEngine: defaultIOEngine(&options{maxWritevParts: 64})}
	w2, err := Open(dir, WithKeyIndex(true), WithIOEngine(engine))
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	engine.reads.Store(0)
	count, err := w2.Query(ctx, Query{Key: []byte(fmt.Sprintf("k%02d", n-1))}, nil)
	if err != nil || count != 1 {
		t.Fatalf("Query = %d/%v, want 1", count, err)
	}
	if reads := engine.reads.Load(); reads > 2 {
		t.Fatalf("exact-key hit used %d positional reads, want at most 2", reads)
	}
}

// cancelOnReadEngine cancels a context on its first positional read. |
// cancelOnReadEngine 在第一次位置读时取消上下文。
type cancelOnReadEngine struct {
	IOEngine
	cancel atomic.Pointer[context.CancelFunc]
	once   atomic.Bool
}

// ReadAt cancels once and delegates. | ReadAt 取消一次后委托。
func (e *cancelOnReadEngine) ReadAt(f *os.File, dst []byte, off int64) (int, error) {
	if e.once.CompareAndSwap(false, true) {
		if p := e.cancel.Load(); p != nil {
			(*p)()
		}
	}
	return e.IOEngine.ReadAt(f, dst, off)
}

// TestQueryCancellationInterruptsIndexRebuild cancels the query context on the
// first read of a full index rebuild, proving the rebuild aborts per record and
// releases its lease. | 在完整索引重建的第一次读取时取消查询上下文，证明重建按
// 记录中止并释放租约。
func TestQueryCancellationInterruptsIndexRebuild(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	engine := &cancelOnReadEngine{IOEngine: defaultIOEngine(&options{maxWritevParts: 64})}
	w, err := Open(dir, WithKeyIndex(true), WithIOEngine(engine))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for i := 0; i < 32; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte("k"), Data: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(sidecarPath(dir, 1)); err != nil {
		t.Fatal(err)
	}
	qctx, cancel := context.WithCancel(ctx)
	engine.cancel.Store(&cancel)
	if _, err := w.Query(qctx, Query{Key: []byte("k")}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled rebuild err = %v, want context.Canceled", err)
	}
	engine.cancel.Store(nil)
	w.readMu.Lock()
	leases := w.readLeases
	w.readMu.Unlock()
	if leases != 0 {
		t.Fatalf("read leases = %d after canceled rebuild, want 0", leases)
	}
	// The WAL remains usable after the canceled rebuild. | 取消重建后 WAL 仍可用。
	count, err := w.Query(ctx, Query{Key: []byte("k")}, nil)
	if err != nil || count != 32 {
		t.Fatalf("Query after canceled rebuild = %d/%v, want 32", count, err)
	}
}

// TestKeyHitsWindowIsBounded verifies one window never copies a whole LSN list.
// | 验证单个窗口不会复制整个 LSN 列表。
func TestKeyHitsWindowIsBounded(t *testing.T) {
	lsns := make([]uint64, keyHitWindow*2)
	offsets := make([]uint64, len(lsns))
	for i := range lsns {
		lsns[i] = uint64(i + 1)
		offsets[i] = uint64(segmentHeaderSize) + uint64(i)*16
	}
	seg := &segment{
		baseLSN: 1, lastLSN: uint64(len(lsns)), recordCount: uint64(len(lsns)),
		keyIndex: map[string][]uint64{"k": lsns}, keyIndexLoaded: true,
		keyIndexComplete: true, offsets: offsets, denseLoaded: true,
	}
	w := &WAL{}
	hits, ok := w.keyHitsWindow(seg, "k", 1, uint64(len(lsns)))
	if !ok {
		t.Fatal("complete index reported incomplete")
	}
	if len(hits) != keyHitWindow {
		t.Fatalf("window = %d hits, want %d", len(hits), keyHitWindow)
	}
	if hits[0].lsn != 1 || hits[0].offset != int64(segmentHeaderSize) {
		t.Fatalf("first hit = %+v", hits[0])
	}
	second, ok := w.keyHitsWindow(seg, "k", hits[len(hits)-1].lsn+1, uint64(len(lsns)))
	if !ok || len(second) != keyHitWindow {
		t.Fatalf("second window = %d/%v, want %d", len(second), ok, keyHitWindow)
	}
	if second[0].lsn != hits[len(hits)-1].lsn+1 {
		t.Fatalf("second window starts at %d, want %d", second[0].lsn, hits[len(hits)-1].lsn+1)
	}
}

// TestKeyIndexEvictionMidQueryDoesNotDuplicate verifies that an index-cache
// eviction between bounded key-hit windows resumes after the last processed LSN
// instead of restarting from the query start and re-delivering records. |
// 验证有界 Key 命中窗口之间发生索引淘汰时，从最后处理的 LSN 之后继续，而不是从查询
// 起点重启并重复投递记录。
func TestKeyIndexEvictionMidQueryDoesNotDuplicate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithKeyIndex(true), WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	const n = keyHitWindow + 512
	for i := 0; i < n; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte("k"), Data: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	seg := w.segBySeq[1]
	if seg == nil {
		t.Fatal("segment 1 missing")
	}
	evicted := false
	duplicate := false
	ordered := make([]uint64, 0, n)
	count, err := w.Query(ctx, Query{Key: []byte("k")}, func(rec Record) error {
		if len(ordered) > 0 && rec.LSN <= ordered[len(ordered)-1] {
			duplicate = true
		}
		ordered = append(ordered, rec.LSN)
		if !evicted {
			evicted = true
			w.idxcache.evict(seg.seq)
			seg.metaMu.Lock()
			seg.keyIndex = nil
			seg.keyIndexLoaded = false
			seg.keyIndexComplete = false
			seg.indexGen++
			seg.metaMu.Unlock()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if !evicted {
		t.Fatal("callback was never invoked")
	}
	if duplicate {
		t.Fatalf("duplicate or out-of-order LSN delivered (count %d, first %v)", count, ordered[:4])
	}
	if count != n || len(ordered) != n {
		t.Fatalf("count = %d, delivered = %d, want %d", count, len(ordered), n)
	}
	for i, lsn := range ordered {
		if lsn != uint64(i+1) {
			t.Fatalf("delivered[%d] = %d, want %d", i, lsn, i+1)
		}
	}
}

// TestSidecarV1WithoutDenseOffsetsStillLoads verifies new readers accept v1
// sidecars that predate dense offsets and the data-synced flag. |
// 验证新读取方仍接受没有稠密偏移与已同步标志的 v1 侧车。
func TestSidecarV1WithoutDenseOffsetsStillLoads(t *testing.T) {
	var id [16]byte
	id[0] = 1
	sc := &sidecar{
		seq: 1, baseLSN: 5, lastLSN: 6, recordCount: 2, segmentBytes: 200,
		walID: id, segmentCRC: 7, hasKeyIndex: true, keyIndexComplete: true,
		keyIndex: map[string][]uint64{"a": {5}, "b": {6}},
		sparse:   []sparseEntry{{lsn: 5, offset: 64, timestamp: 1}},
	}
	data := encodeSidecar(sc)
	// Rewrite the header version to 1 and recompute the trailer CRC. | 把头部
	// 版本改为 1 并重算尾部 CRC。
	binary.LittleEndian.PutUint16(data[idxOffVersion:], sidecarVersionV1)
	binary.LittleEndian.PutUint32(data[len(data)-sidecarTrailer:], checksum(data[:len(data)-sidecarTrailer]))
	got, err := decodeSidecar(data)
	if err != nil {
		t.Fatalf("decode v1 sidecar: %v", err)
	}
	if len(got.offsets) != 0 || got.dataSynced {
		t.Fatalf("v1 sidecar exposed v2 fields: offsets=%d synced=%v", len(got.offsets), got.dataSynced)
	}
	if got.keyIndex["b"][0] != 6 {
		t.Fatalf("v1 key index lost: %+v", got.keyIndex)
	}
}

// TestManifestDataSyncedFlagRoundTrip verifies the MANIFEST flag byte carrying
// seal synchronization evidence survives encode/decode. | 验证携带封印同步证据的
// MANIFEST 标志字节可正确往返。
func TestManifestDataSyncedFlagRoundTrip(t *testing.T) {
	var id [16]byte
	id[0] = 2
	rec := manifestRecord{
		kind: manifestKindSegment, flags: manifestFlagDataSynced, seq: 3,
		baseLSN: 10, lastLSN: 20, segmentBytes: 4096, recordCount: 11, walID: id,
	}
	var buf [manifestHeaderSize]byte
	encodeManifestRecord(buf[:], rec)
	got, err := decodeManifestRecord(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if got.flags&manifestFlagDataSynced == 0 {
		t.Fatal("manifest data-synced flag lost")
	}
}
