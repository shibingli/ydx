package wal

import "github.com/shibingli/ydx/errs"

// checkpointJob is an immutable synced-prefix watermark. The sparse and
// dense-offset index copy is made lazily on the checkpoint goroutine, under the
// segment lock, so the writer never pays for it. The Key index is deliberately
// not part of a checkpoint: copying the writer's whole map stalled commit
// batches for 10-20ms on segments with many unique keys, and the resulting
// sidecar was frequently larger than the segment itself. | checkpointJob 是不可
// 变的已同步前缀水位；稀疏与稠密偏移索引由检查点协程在分段锁下惰性复制，写入方
// 无需承担该成本。Key 索引刻意不属于检查点：复制写入方的整个映射会让唯一键很多的
// 分段提交批次停顿 10–20ms，且生成的侧车常比分段本身还大。
type checkpointJob struct {
	seg          *segment
	segmentBytes int64
	lastLSN      uint64
	recordCount  uint64
	minTime      int64
	maxTime      int64
	commitSeq    uint64
	segmentCRC   uint32
	walID        [16]byte
}

// checkpointLoop writes checkpoint sidecars and MANIFEST kind=3 records. | checkpointLoop
// 写检查点侧车与 MANIFEST kind=3 记录。
func (w *WAL) checkpointLoop() {
	defer w.checkpointWG.Done()
	for {
		select {
		case <-w.checkpointStop:
			return
		case <-w.checkpointNotify:
		}
		w.checkpointMu.Lock()
		job := w.checkpointPending
		w.checkpointPending = nil
		w.checkpointMu.Unlock()
		if job == nil {
			continue
		}
		if err := w.writeCheckpoint(job); err != nil {
			w.counters.checkpointErr.Add(1)
			if w.manifest != nil && w.manifest.poisonErr() != nil {
				// An fsync failure leaves the MANIFEST state unknown; stop all
				// further appends. | MANIFEST 同步失败后状态未知，停止追加。
				w.setPoison(err)
			}
			w.reportAsync(err)
		}
	}
}

// writeCheckpoint writes one checkpoint while excluding the sealer. The sidecar
// is advisory: it carries the sparse and dense-offset index only, omits the Key
// index, and is written without an fsync. A crash can therefore leave it
// missing, stale or torn; recovery validates its CRC and treats it as a prefix
// only after rescanning that prefix, while a sealed query without a Key index
// rebuilds one on demand. | writeCheckpoint 在排除封段者的前提下写入一个检查点。
// 侧车是建议性的：只携带稀疏与稠密偏移索引、省略 Key 索引，且写入不做 fsync。
// 因此崩溃可能留下缺失、陈旧或撕裂的侧车；恢复会校验其 CRC，并在重扫前缀后才把它
// 当作前缀证据，而缺少 Key 索引的封段查询会按需重建。
func (w *WAL) writeCheckpoint(job *checkpointJob) error {
	seg := job.seg
	seg.checkpointMu.Lock()
	defer seg.checkpointMu.Unlock()
	if seg.currentState() != segmentActive {
		return nil
	}
	sparse, offsets := w.snapshotCheckpointIndex(seg, job)
	s := &sidecar{
		seq:          seg.seq,
		baseLSN:      seg.baseLSN,
		lastLSN:      job.lastLSN,
		recordCount:  job.recordCount,
		segmentBytes: uint64(job.segmentBytes),
		minTime:      job.minTime,
		maxTime:      job.maxTime,
		segmentCRC:   job.segmentCRC,
		walID:        job.walID,
		commitSeq:    job.commitSeq,
		checkpoint:   true,
		hasKeyIndex:  false,
		sparse:       sparse,
		offsets:      offsets,
		dataSynced:   true,
	}
	var data []byte
	var err error
	if w.metaMAC != nil && w.metaMAC.enabled {
		data, err = encodeSidecarMAC(s, w.metaMAC, w.activeKeyID)
		if err != nil {
			return err
		}
	} else {
		data = encodeSidecar(s)
	}
	if err := writeFileAtomicNoSync(seg.idxPath, data, w.opts.fileMode); err != nil {
		return err
	}
	seg.metaMu.Lock()
	seg.missSidecar = false
	seg.metaMu.Unlock()
	if !w.manifest.enabled {
		return nil
	}
	return w.manifest.append(manifestRecord{
		kind: manifestKindCheckpoint, flags: manifestFlagDataSynced, seq: seg.seq, baseLSN: seg.baseLSN,
		lastLSN: job.lastLSN, segmentBytes: uint64(job.segmentBytes),
		recordCount: job.recordCount, minTime: job.minTime, maxTime: job.maxTime,
		segmentCRC: job.segmentCRC, idxCRC: checksum(data), walID: job.walID,
		createdNano: seg.createdNano, commitSeq: job.commitSeq,
	})
}

// snapshotCheckpointIndex copies the sparse and dense-offset indexes that cover
// the synced watermark. It runs on the checkpoint goroutine while checkpointMu
// excludes the sealer; only metaMu is taken against the writer. The Key index is
// intentionally not copied: readers that need it rebuild it from the segment
// (ensureKeyIndex), so a checkpoint can never make a sealed query silently
// return a partial result. | snapshotCheckpointIndex 复制覆盖已同步水位的稀疏与
// 稠密偏移索引。它在检查点协程运行，checkpointMu 已排除封段者；只与写入方竞争
// metaMu。这里刻意不复制 Key 索引：需要它的读取方会从分段重建（ensureKeyIndex），
// 因此检查点绝不可能让封段查询静默返回部分结果。
func (w *WAL) snapshotCheckpointIndex(seg *segment, job *checkpointJob) (sparse []sparseEntry, offsets []uint64) {
	seg.metaMu.RLock()
	defer seg.metaMu.RUnlock()
	if seg.sparseComplete || (len(seg.sparse) > 0 && seg.sparse[0].lsn == seg.baseLSN) {
		for _, sp := range seg.sparse {
			if sp.offset < job.segmentBytes {
				sparse = append(sparse, sp)
			}
		}
	}
	if int(job.recordCount) <= len(seg.offsets) {
		offsets = append([]uint64(nil), seg.offsets[:job.recordCount]...)
	}
	return sparse, offsets
}

// checkpointError annotates a checkpoint failure. | checkpointError 注解检查点失败。
func checkpointError(err error) error {
	if err == nil {
		return nil
	}
	return errs.Wrap(err, ErrStorage)
}
