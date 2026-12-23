package wal

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
)

// forceDirectEncodePath pins the commit clock and forces the direct (non-staged)
// path so the parallel pipeline can be exercised and both runs share control
// timestamps. | forceDirectEncodePath 固定提交时钟并强制直写（非暂存）路径，
// 使并行流程可被覆盖且两次运行共享控制记录时间戳。
func forceDirectEncodePath(t *testing.T) func() {
	t.Helper()
	oldMin, oldMax := batchStageMinRecords, batchStageMaxBytes
	oldClock := commitClock
	commitClock = stageTestClock
	batchStageMinRecords = 1 << 30
	batchStageMaxBytes = oldMax
	return func() {
		batchStageMinRecords, batchStageMaxBytes = oldMin, oldMax
		commitClock = oldClock
	}
}

// forceStagedEncodePath pins the commit clock and forces the contiguous staged
// path for every batch. | forceStagedEncodePath 固定提交时钟并强制每个批次走
// 连续暂存路径。
func forceStagedEncodePath(t *testing.T) func() {
	t.Helper()
	oldMin, oldMax := batchStageMinRecords, batchStageMaxBytes
	oldClock := commitClock
	commitClock = stageTestClock
	batchStageMinRecords = 1
	batchStageMaxBytes = 64 << 20
	return func() {
		batchStageMinRecords, batchStageMaxBytes = oldMin, oldMax
		commitClock = oldClock
	}
}

// forceParallelThresholds pins the parallel activation decision. Disabled uses
// limits no test batch can reach. | forceParallelThresholds 固定并行激活决策；
// 关闭时使用任何测试批次都无法达到的下限。
func forceParallelThresholds(t *testing.T, enabled bool) func() {
	t.Helper()
	oldRecords, oldBytes := parallelEncodeMinRecords, parallelEncodeMinBytes
	if enabled {
		parallelEncodeMinRecords, parallelEncodeMinBytes = 1, 1
	} else {
		parallelEncodeMinRecords, parallelEncodeMinBytes = 1<<30, 1<<30
	}
	return func() {
		parallelEncodeMinRecords, parallelEncodeMinBytes = oldRecords, oldBytes
	}
}

// commitStageBatches replays one fixture's batches through commitBatch and
// returns the active segment tail. | commitStageBatches 通过 commitBatch 重放
// 固件的批次并返回活动段尾部。
func commitStageBatches(t *testing.T, f stageFixture, dir string, parallel, staged bool) ([]byte, stageRun) {
	t.Helper()
	restoreThresholds := forceParallelThresholds(t, parallel)
	defer restoreThresholds()
	restorePath := func() {}
	if staged {
		restorePath = forceStagedEncodePath(t)
	} else {
		restorePath = forceDirectEncodePath(t)
	}
	defer restorePath()
	w, err := Open(dir, stageOptions(f)...)
	if err != nil {
		t.Fatalf("open %s: %v", dir, err)
	}
	if f.ring != nil {
		// Deterministic nonce material makes ciphertext bytes comparable across
		// the serial and parallel runs of one cloned WAL template. | 确定性
		// nonce 材料使同一克隆模板的串行与并行运行密文可逐字节比较。
		w.nonce.salt = [8]byte{9, 8, 7, 6, 5, 4, 3, 2}
		w.nonce.counter = 0
		w.nonce.ready = true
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
		encodeExpected := f.compress || f.ring != nil || f.dedup
		if parallel && encodeExpected && !w.writeCtx.par.obsActive.Load() {
			t.Fatalf("parallel pipeline did not activate for %d-record batch", len(b.recs)+len(b.txnRecs))
		}
		if parallel && f.ring != nil && !w.writeCtx.par.obsSealed.Load() {
			t.Fatalf("deferred seal phase did not run for %d-record encrypted batch", len(b.recs)+len(b.txnRecs))
		}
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
	if len(data) < int(segmentHeaderSize) {
		t.Fatalf("segment has %d bytes", len(data))
	}
	return data[segmentHeaderSize:], stageRun{tail: data[segmentHeaderSize:], stats: stats, records: records, lastLSN: lastLSN}
}

// parallelPairFixtures builds the mixed batch suite: plaintext, compression,
// dedup references, transactions with serializable controls, encryption, and a
// combined workload. | parallelPairFixtures 构建混合批套件：明文、压缩、去重
// 引用、带可串行化控制的事务、加密以及组合负载。
func parallelPairFixtures(t *testing.T) map[string]stageFixture {
	t.Helper()
	ring, err := NewKeyRing(7, Key{ID: 7, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x5a}, 32)})
	if err != nil {
		t.Fatalf("ring: %v", err)
	}
	compressible := bytes.Repeat([]byte("compressible-payload-"), 256)
	incompressible := make([]byte, 2048)
	for i := range incompressible {
		incompressible[i] = byte(i*37 + 11)
	}
	dupData := bytes.Repeat([]byte("dedup-target-"), 64)
	large := bytes.Repeat([]byte("L"), defaultCRCCombineBytes+17)
	many := func(data []byte, n int, base int64) []Record {
		recs := make([]Record, n)
		for i := range recs {
			recs[i] = Record{Key: []byte{byte('a' + i%26)}, Data: data, Timestamp: base + int64(i)}
		}
		return recs
	}
	return map[string]stageFixture{
		"plain": {batches: []stageBatch{
			{recs: stampRecords(stagePlainRecords(), 1000)},
			{recs: stampRecords(append(many([]byte("small"), 40, 0), Record{Key: []byte("large"), Data: large}), 2000)},
		}},
		"compress": {compress: true, batches: []stageBatch{
			{recs: stampRecords(append(many(compressible, 40, 0), many(incompressible, 12, 0)...), 3000)},
			{recs: stampRecords([]Record{
				{Key: []byte("empty"), Data: nil},
				{Key: nil, Data: compressible},
			}, 3100)},
		}},
		"dedup": {dedup: true, batches: []stageBatch{
			{recs: stampRecords([]Record{{Key: []byte("target"), Data: dupData}}, 4000)},
			{recs: stampRecords(append(many(dupData, 36, 0), Record{Key: []byte("target"), Data: dupData}), 4100)},
		}},
		"txn": {serializable: true, batches: []stageBatch{
			{recs: stampRecords(many([]byte("pre"), 36, 0), 5000)},
			{
				txnRecs:   stampRecords([]Record{{Key: []byte("t1"), Data: compressible}, {Key: []byte("t2"), Data: incompressible}}, 5100),
				writeKeys: [][]byte{[]byte("t1"), []byte("t2")},
			},
			{txnRecs: stampRecords([]Record{{Key: []byte("t3"), Data: nil}}, 5200)},
		}},
		"encrypted": {ring: ring, batches: []stageBatch{
			{recs: stampRecords(stagePlainRecords(), 6000)},
			{recs: stampRecords(many(incompressible, 40, 0), 6100)},
		}},
		"encrypted-compress-dedup-txn": {ring: ring, compress: true, dedup: true, serializable: true, batches: []stageBatch{
			{recs: stampRecords(append(many(dupData, 33, 0), Record{Key: []byte("z"), Data: compressible}), 7000)},
			{recs: stampRecords(append(many(compressible, 33, 0), Record{Key: []byte("target"), Data: dupData}), 7100)},
			{txnRecs: stampRecords([]Record{{Key: []byte("t"), Data: compressible}}, 7200), writeKeys: [][]byte{[]byte("t")}},
		}},
	}
}

// TestParallelEncodeBytesMatchSerial verifies the parallel pipeline reproduces
// the serial segment bytes, counters, caller-visible records, and LSNs for
// plaintext, compression, dedup, transactions, encryption, and combined
// workloads. Encrypted runs use one cloned template and deterministic nonces,
// so even ciphertext and CRC bytes must match. | TestParallelEncodeBytesMatchSerial
// 验证并行流程在明文、压缩、去重、事务、加密与组合负载下复现串行分段字节、
// 计数器、调用方可见记录与 LSN。加密运行使用同一克隆模板与确定性 nonce，因此
// 密文与 CRC 字节也必须一致。
func TestParallelEncodeBytesMatchSerial(t *testing.T) {
	template := t.TempDir()
	tw, err := Open(template)
	if err != nil {
		t.Fatalf("open template: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close template: %v", err)
	}
	for _, staged := range []bool{false, true} {
		pathName := "direct"
		if staged {
			pathName = "staged"
		}
		for name, f := range parallelPairFixtures(t) {
			t.Run(pathName+"/"+name, func(t *testing.T) {
				dirs := [2]string{t.TempDir(), t.TempDir()}
				for _, dir := range dirs {
					copyStageDir(t, template, dir)
				}
				serialTail, serial := commitStageBatches(t, f, dirs[0], false, staged)
				parallelTail, parallel := commitStageBatches(t, f, dirs[1], true, staged)
				if idx, diff := stageFindDiff(serialTail, parallelTail); diff {
					t.Fatalf("segment tails differ at +%d (serial %d bytes, parallel %d bytes)",
						idx, len(serialTail), len(parallelTail))
				}
				if serial.lastLSN != parallel.lastLSN {
					t.Fatalf("LastLSN serial %d, parallel %d", serial.lastLSN, parallel.lastLSN)
				}
				if serial.stats != parallel.stats {
					t.Fatalf("stats differ:\nserial %+v\nparallel %+v", serial.stats, parallel.stats)
				}
				if !stageRecordsEqual(serial.records, parallel.records) {
					t.Fatalf("record streams differ")
				}
			})
		}
	}
}

// TestParallelEncodeEncryptedTxnBeforeData verifies a transaction commit
// placed before a plain data request in the same batch: its control record is
// sealed inline in the middle of the staged stream while user records after it
// are sealed in the deferred phase. Serial and parallel tails must match
// exactly on both paths. | TestParallelEncodeEncryptedTxnBeforeData 验证同一
// 批次中位于普通数据请求之前的事务提交：其控制记录在暂存流中间就地封装，而其后的
// 用户记录在推迟阶段封装。两条路径的串行与并行尾部必须逐字节一致。
func TestParallelEncodeEncryptedTxnBeforeData(t *testing.T) {
	template := t.TempDir()
	tw, err := Open(template)
	if err != nil {
		t.Fatalf("open template: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close template: %v", err)
	}
	ring, err := NewKeyRing(11, Key{ID: 11, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x6b}, 32)})
	if err != nil {
		t.Fatalf("ring: %v", err)
	}
	run := func(parallel, staged bool) []byte {
		restoreThresholds := forceParallelThresholds(t, parallel)
		defer restoreThresholds()
		restorePath := func() {}
		if staged {
			restorePath = forceStagedEncodePath(t)
		} else {
			restorePath = forceDirectEncodePath(t)
		}
		defer restorePath()
		dir := t.TempDir()
		copyStageDir(t, template, dir)
		w, err := Open(dir, WithEncryption(ring), WithSyncPolicy(SyncNever()))
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		w.nonce.salt = [8]byte{1, 3, 5, 7, 9, 11, 13, 15}
		w.nonce.counter = 0
		w.nonce.ready = true
		txnBatch := stageBatch{
			txnRecs: stampRecords([]Record{
				{Key: []byte("t1"), Data: bytes.Repeat([]byte("a"), 2048)},
				{Key: []byte("t2"), Data: bytes.Repeat([]byte("b"), 2048)},
			}, 9000),
			writeKeys: [][]byte{[]byte("t1")},
		}
		txnReq := buildStageTxnRequest(t, w, txnBatch)
		dataRecs := make([]Record, 40)
		for i := range dataRecs {
			dataRecs[i] = Record{Key: []byte("d"), Data: bytes.Repeat([]byte("c"), 2048), Timestamp: 9100 + int64(i)}
		}
		dataReq := directRequest(w, dataRecs...)
		w.commitMu.Lock()
		w.commitBatch([]*appendRequest{txnReq, dataReq})
		w.commitMu.Unlock()
		if txnReq.directRes.err != nil || dataReq.directRes.err != nil {
			t.Fatalf("commit: %v / %v", txnReq.directRes.err, dataReq.directRes.err)
		}
		txnReq.txn.state = txnCommitted
		w.counters.openTxns.Add(-1)
		w.releaseRequest(txnReq)
		w.releaseRequest(dataReq)
		if parallel && !w.writeCtx.par.obsSealed.Load() {
			t.Fatal("deferred seal phase did not run for the encrypted txn batch")
		}
		if err := w.Sync(); err != nil {
			t.Fatalf("sync: %v", err)
		}
		data, err := os.ReadFile(w.active.path)
		if err != nil {
			t.Fatalf("read segment: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		return data[segmentHeaderSize:]
	}
	for _, staged := range []bool{false, true} {
		pathName := "direct"
		if staged {
			pathName = "staged"
		}
		serialTail := run(false, staged)
		parallelTail := run(true, staged)
		if idx, diff := stageFindDiff(serialTail, parallelTail); diff {
			t.Fatalf("%s: serial and parallel tails differ at +%d (serial %d bytes, parallel %d bytes)",
				pathName, idx, len(serialTail), len(parallelTail))
		}
	}
}

// TestParallelEncodeThresholds verifies the record and byte lower bounds: a
// batch below either one stays on the serial path, and reaching both activates
// the pipeline. | TestParallelEncodeThresholds 验证记录数与字节数下限：任一未
// 达到的批次保持串行路径，两者都达到时启用并行流程。
func TestParallelEncodeThresholds(t *testing.T) {
	oldRecords, oldBytes := parallelEncodeMinRecords, parallelEncodeMinBytes
	parallelEncodeMinRecords, parallelEncodeMinBytes = 4, 1024
	defer func() {
		parallelEncodeMinRecords, parallelEncodeMinBytes = oldRecords, oldBytes
	}()
	for _, staged := range []bool{false, true} {
		pathName := "direct"
		if staged {
			pathName = "staged"
		}
		t.Run(pathName, func(t *testing.T) {
			restorePath := func() {}
			if staged {
				restorePath = forceStagedEncodePath(t)
			} else {
				restorePath = forceDirectEncodePath(t)
			}
			defer restorePath()
			dir := t.TempDir()
			w, err := Open(dir, WithCompression(Compression{
				Codecs: []Codec{FlateCodec(1)}, Active: codecFlate, MinBytes: 1,
			}), WithSyncPolicy(SyncNever()))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer w.Close()
			ctx := context.Background()
			payload := bytes.Repeat([]byte("threshold-payload-"), 64)
			cases := []struct {
				name    string
				records int
				data    []byte
				want    bool
			}{
				{"below-records", 3, payload, false},
				{"below-bytes", 4, []byte("tiny"), false},
				{"at-both", 4, payload, true},
			}
			for _, tc := range cases {
				batch := make([]Record, tc.records)
				for i := range batch {
					batch[i] = Record{Key: []byte("k"), Data: tc.data}
				}
				if _, err := w.AppendBatch(ctx, batch); err != nil {
					t.Fatalf("%s: append: %v", tc.name, err)
				}
				if got := w.writeCtx.par.obsActive.Load(); got != tc.want {
					t.Fatalf("%s: parallel active = %v, want %v", tc.name, got, tc.want)
				}
			}
			if got := w.Stats().CompressedRecords; got == 0 {
				t.Fatal("parallel batch did not compress any record")
			}
			// A later small batch must drop back to the serial path after a
			// parallel one, and the WAL must remain readable. | 并行走过之后再来的
			// 小批次必须回到串行路径，且 WAL 保持可读。
			if _, err := w.AppendBatch(ctx, []Record{{Key: []byte("tail"), Data: []byte("v")}}); err != nil {
				t.Fatalf("tail append: %v", err)
			}
			if w.writeCtx.par.obsActive.Load() {
				t.Fatal("small trailing batch activated the parallel pipeline")
			}
			if err := w.Sync(); err != nil {
				t.Fatalf("sync: %v", err)
			}
			if err := w.Verify(ctx); err != nil {
				t.Fatalf("verify: %v", err)
			}
		})
	}
}

// TestParallelEncodeCodecFailureIsolation verifies a failing or panicking codec
// discovered by the parallel prepass fails only its own request: the surviving
// requests keep contiguous LSNs, no half batch is written, and the WAL is not
// poisoned. The tail bytes must equal a serial run of the same scenario. |
// TestParallelEncodeCodecFailureIsolation 验证并行预计算阶段发现的 codec 错误或
// panic 只让所属请求失败：存活请求保持 LSN 连续，不写入半批，WAL 不会被 poison，
// 且尾部字节与同一场景的串行运行一致。
func TestParallelEncodeCodecFailureIsolation(t *testing.T) {
	template := t.TempDir()
	tw, err := Open(template)
	if err != nil {
		t.Fatalf("open template: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close template: %v", err)
	}
	runScenario := func(parallel, staged bool) ([]byte, map[string][]byte) {
		restore := forceParallelThresholds(t, parallel)
		defer restore()
		restorePath := func() {}
		if staged {
			restorePath = forceStagedEncodePath(t)
		} else {
			restorePath = forceDirectEncodePath(t)
		}
		defer restorePath()
		dir := t.TempDir()
		copyStageDir(t, template, dir)
		w, err := Open(dir,
			WithCompression(Compression{Codecs: []Codec{selectiveCodec{}}, Active: codecUserLo, MinBytes: 1}),
			WithSyncPolicy(SyncNever()))
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		ctx := context.Background()
		filler := bytes.Repeat([]byte("ok-first"), 600)
		badData := append([]byte("fail-me"), bytes.Repeat([]byte("x"), 4096)...)
		first := directRequest(w, Record{Key: []byte("g1"), Data: filler}, Record{Key: []byte("g2"), Data: filler})
		bad := directRequest(w, Record{Key: []byte("b1"), Data: filler}, Record{Key: []byte("b2"), Data: badData})
		good := directRequest(w, Record{Key: []byte("g3"), Data: filler}, Record{Key: []byte("g4"), Data: filler})
		w.commitMu.Lock()
		w.commitBatch([]*appendRequest{first, bad, good})
		w.commitMu.Unlock()
		if !errors.Is(bad.directRes.err, ErrCodecFailure) {
			t.Fatalf("bad request err = %v, want ErrCodecFailure", bad.directRes.err)
		}
		if first.directRes.err != nil || good.directRes.err != nil {
			t.Fatalf("survivors failed: %v / %v", first.directRes.err, good.directRes.err)
		}
		if good.directRes.firstLSN != 3 || good.directRes.lsn != 4 {
			t.Fatalf("surviving LSNs = %d..%d, want 3..4", good.directRes.firstLSN, good.directRes.lsn)
		}
		w.releaseRequest(first)
		w.releaseRequest(bad)
		w.releaseRequest(good)
		// A panicking codec record in a later request is isolated the same way,
		// and the batch spans several workers. | 后续请求中的 panic codec 记录同样
		// 被隔离，且该批次跨多个 worker。
		panicData := append([]byte("panic-me"), bytes.Repeat([]byte("y"), 4096)...)
		panicRecs := make([]Record, 12)
		for i := range panicRecs {
			panicRecs[i] = Record{Key: []byte{byte('p')}, Data: filler}
		}
		panicRecs[10] = Record{Key: []byte("boom"), Data: panicData}
		panicReq := directRequest(w, panicRecs...)
		w.commitMu.Lock()
		w.commitBatch([]*appendRequest{panicReq})
		w.commitMu.Unlock()
		if !errors.Is(panicReq.directRes.err, ErrCodecFailure) {
			t.Fatalf("panic request err = %v, want ErrCodecFailure", panicReq.directRes.err)
		}
		w.releaseRequest(panicReq)
		if w.Stats().Poisoned {
			t.Fatal("codec failure poisoned the WAL")
		}
		if err := w.Sync(); err != nil {
			t.Fatalf("sync: %v", err)
		}
		ctxReads := map[string][]byte{}
		for _, key := range []string{"g1", "g2", "g3", "g4"} {
			found := false
			for lsn := uint64(1); lsn <= w.LastLSN(); lsn++ {
				rec, err := w.Read(lsn)
				if err != nil {
					t.Fatalf("read %d: %v", lsn, err)
				}
				if string(rec.Key) == key {
					ctxReads[key] = append([]byte(nil), rec.Data...)
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("surviving key %q not found", key)
			}
		}
		if _, lsnerr := w.Append(ctx, Record{Key: []byte("after"), Data: []byte("ok")}); lsnerr != nil {
			t.Fatalf("append after failures: %v", lsnerr)
		}
		if err := w.Sync(); err != nil {
			t.Fatalf("sync after append: %v", err)
		}
		data, err := os.ReadFile(w.active.path)
		if err != nil {
			t.Fatalf("read segment: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		return data[segmentHeaderSize:], ctxReads
	}
	for _, staged := range []bool{false, true} {
		pathName := "direct"
		if staged {
			pathName = "staged"
		}
		serialTail, serialReads := runScenario(false, staged)
		parallelTail, parallelReads := runScenario(true, staged)
		if len(serialReads) != len(parallelReads) {
			t.Fatalf("%s: surviving record count serial %d, parallel %d", pathName, len(serialReads), len(parallelReads))
		}
		for key, data := range serialReads {
			if !bytes.Equal(data, parallelReads[key]) {
				t.Fatalf("%s: surviving record %q differs between serial and parallel runs", pathName, key)
			}
		}
		if idx, diff := stageFindDiff(serialTail, parallelTail); diff {
			t.Fatalf("%s: serial and parallel tails differ at +%d (serial %d bytes, parallel %d bytes)",
				pathName, idx, len(serialTail), len(parallelTail))
		}
	}
}

// TestParallelEncodeNonceFailurePoisons verifies an encryption failure while
// allocating a nonce still poisons the WAL and writes nothing from the batch;
// the deferred seal phase must not mask it. | TestParallelEncodeNonceFailurePoisons
// 验证分配 nonce 时的加密失败仍会 poison WAL 且批次不写入任何字节；推迟的封装
// 阶段不得掩盖该错误。
func TestParallelEncodeNonceFailurePoisons(t *testing.T) {
	restorePath := forceDirectEncodePath(t)
	defer restorePath()
	restore := forceParallelThresholds(t, true)
	defer restore()
	ring, err := NewKeyRing(3, Key{ID: 3, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x33}, 32)})
	if err != nil {
		t.Fatalf("ring: %v", err)
	}
	dir := t.TempDir()
	w, err := Open(dir, WithEncryption(ring), WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Create the active segment and flush a baseline before injecting the
	// failure; Open alone does not allocate a segment file. | 注入故障前先创建
	// 活动段并刷新基线；单独 Open 不会分配段文件。
	if _, err := w.Append(context.Background(), Record{Key: []byte("seed"), Data: []byte("value")}); err != nil {
		t.Fatalf("seed append: %v", err)
	}
	if err := w.Sync(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	before, err := os.ReadFile(w.active.path)
	if err != nil {
		t.Fatalf("read segment: %v", err)
	}
	oldRand := cryptoRandRead
	cryptoRandRead = func([]byte) (int, error) { return 0, errors.New("entropy source unavailable") }
	w.nonce.ready = false
	batch := make([]Record, 40)
	for i := range batch {
		batch[i] = Record{Key: []byte("k"), Data: bytes.Repeat([]byte("v"), 128)}
	}
	_, appendErr := w.AppendBatch(context.Background(), batch)
	cryptoRandRead = oldRand
	w.nonce.ready = true
	if !errors.Is(appendErr, ErrRandomSource) {
		t.Fatalf("AppendBatch err = %v, want ErrRandomSource", appendErr)
	}
	if !w.Stats().Poisoned {
		t.Fatal("nonce failure did not poison the WAL")
	}
	after, err := os.ReadFile(w.active.path)
	if err != nil {
		t.Fatalf("read segment after failure: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("segment changed after a failed batch: %d -> %d bytes", len(before), len(after))
	}
	if err := w.Close(); err != nil && !errors.Is(err, ErrRandomSource) {
		t.Fatalf("close: %v", err)
	}
}

// TestParallelEncodeArenaBounds verifies a large parallel compression batch
// allocates its output regions within the batch arena budget, keeps the
// retained parallel arena under the configured keep bound, and produces
// readable, verifiable records. | TestParallelEncodeArenaBounds 验证大型并行
// 压缩批次在批次复用预算内分配输出区域、保留的并行区不超过配置上限，且记录
// 可读、可通过校验。
func TestParallelEncodeArenaBounds(t *testing.T) {
	restorePath := forceDirectEncodePath(t)
	defer restorePath()
	restore := forceParallelThresholds(t, true)
	defer restore()
	dir := t.TempDir()
	w, err := Open(dir, WithCompression(Compression{
		Codecs: []Codec{FlateCodec(1)}, Active: codecFlate, MinBytes: 1,
	}), WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer w.Close()
	ctx := context.Background()
	payload := bytes.Repeat([]byte("arena-bound-payload-"), 800)
	batch := make([]Record, 128)
	for i := range batch {
		batch[i] = Record{Key: []byte("key"), Data: payload}
	}
	if _, err := w.AppendBatch(ctx, batch); err != nil {
		t.Fatalf("large append: %v", err)
	}
	if !w.writeCtx.par.obsActive.Load() {
		t.Fatal("parallel pipeline did not activate for the large batch")
	}
	if got, limit := int(w.writeCtx.par.obsArena.Load()), int(w.writeCtx.par.obsKeep.Load()); got == 0 || got > limit {
		t.Fatalf("retained parallel arena = %d bytes, want 1..%d", got, limit)
	}
	if got := w.Stats().CompressedRecords; got == 0 {
		t.Fatal("large parallel batch did not compress any record")
	}
	if _, err := w.AppendBatch(ctx, []Record{{Key: []byte("small"), Data: []byte("tail")}}); err != nil {
		t.Fatalf("small append after large batch: %v", err)
	}
	if err := w.Sync(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if err := w.Verify(ctx); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got := w.LastLSN(); got != uint64(len(batch)+1) {
		t.Fatalf("LastLSN = %d, want %d", got, len(batch)+1)
	}
}
