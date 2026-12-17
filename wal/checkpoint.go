package wal

import "github.com/shibingli/ydx/errs"

// checkpointJob is an immutable synced-prefix watermark. The sparse, Key, and
// dense-offset index copy is made lazily on the checkpoint goroutine, under the
// segment lock, so the writer never pays for it. | checkpointJob 是不可变的
// 已同步前缀水位；稀疏、Key 与稠密偏移索引由检查点协程在分段锁下惰性复制，写入方
// 无需承担该成本。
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

// writeCheckpoint writes one checkpoint while excluding the sealer. | writeCheckpoint
// 在排除封段者的前提下写入一个检查点。
func (w *WAL) writeCheckpoint(job *checkpointJob) error {
	seg := job.seg
	seg.checkpointMu.Lock()
	defer seg.checkpointMu.Unlock()
	if seg.currentState() != segmentActive {
		return nil
	}
	sparse, keyIndex, offsets, hasKeyIndex := w.snapshotCheckpointIndex(seg, job)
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
		hasKeyIndex:  hasKeyIndex,
		sparse:       sparse,
		keyIndex:     keyIndex,
		offsets:      offsets,
		dataSynced:   true,
	}
	data := encodeSidecar(s)
	if err := writeFileAtomic(seg.idxPath, data, w.opts.fileMode); err != nil {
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

// snapshotCheckpointIndex copies the indexes that cover the synced watermark.
// It runs on the checkpoint goroutine while checkpointMu excludes the sealer;
// only metaMu is taken against the writer. | snapshotCheckpointIndex 复制覆盖
// 已同步水位的索引。它在检查点协程运行，checkpointMu 已排除封段者；只与写入方向
// metaMu 竞争。
func (w *WAL) snapshotCheckpointIndex(seg *segment, job *checkpointJob) (sparse []sparseEntry, keyIndex map[string][]uint64, offsets []uint64, hasKeyIndex bool) {
	seg.metaMu.RLock()
	defer seg.metaMu.RUnlock()
	if seg.sparseComplete || (len(seg.sparse) > 0 && seg.sparse[0].lsn == seg.baseLSN) {
		for _, sp := range seg.sparse {
			if sp.offset < job.segmentBytes {
				sparse = append(sparse, sp)
			}
		}
	}
	hasKeyIndex = w.opts.keyIndex && seg.keyIndexComplete && !seg.keyIndexOverflow
	if hasKeyIndex && seg.keyIndex != nil {
		keyIndex = make(map[string][]uint64, len(seg.keyIndex))
		for k, lsns := range seg.keyIndex {
			for _, lsn := range lsns {
				if lsn <= job.lastLSN {
					keyIndex[k] = append(keyIndex[k], lsn)
				}
			}
			if len(keyIndex[k]) == 0 {
				delete(keyIndex, k)
			}
		}
	}
	if int(job.recordCount) <= len(seg.offsets) {
		offsets = append([]uint64(nil), seg.offsets[:job.recordCount]...)
	}
	return sparse, keyIndex, offsets, hasKeyIndex
}

// checkpointError annotates a checkpoint failure. | checkpointError 注解检查点失败。
func checkpointError(err error) error {
	if err == nil {
		return nil
	}
	return errs.Wrap(err, ErrStorage)
}
