package wal

import (
	"sync"

	"github.com/shibingli/ydx/errs"
)

// sealJob is one rotated segment waiting for its seal metadata. The job keeps
// the segment's in-memory index alive until the sidecar is encoded, which is why
// the queue is bounded by both count and bytes. |
// sealJob 是一个等待封段元数据的已轮转分段。任务在侧车编码完成前保留分段的内存索引，
// 因此队列按数量与字节双重有界。
type sealJob struct {
	seg    *segment
	synced bool
	bytes  int64
}

// sealQueue is the bounded hand-off between the single writer and the sealer.
//
// Ordering contract: a job is enqueued only after the rotation's META write is
// durable, so the sealer can never publish a sealed MANIFEST record whose
// replacement sequence was not persisted. The sealer writes the attestation
// before the sidecar and the MANIFEST record, matching the synchronous order.
//
// Failure contract: the first job error poisons the WAL through the existing
// poison/ErrorHandler path. Remaining jobs are abandoned rather than retried
// against a failing disk; their segments have durable bytes and no sealed
// metadata, which recovery resolves by rescanning. |
// sealQueue 是单写协程与 sealer 之间的有界交接。
//
// 顺序契约：任务仅在轮转的 META 写入持久后才入队，因此 sealer 绝不会发布“替代序号
// 未持久”的封段 MANIFEST 记录。sealer 依次写认证、侧车与 MANIFEST 记录，与同步顺序
// 一致。
//
// 失败契约：首个任务错误经既有 poison/ErrorHandler 路径 poison WAL。其余任务在故障
// 磁盘上不再重试而是放弃；这些分段拥有持久字节但没有封段元数据，恢复会通过重扫解决。
type sealQueue struct {
	cond *sync.Cond

	jobs []*sealJob
	err  error

	// bytes is the total logical size of every pending job, including the one
	// currently sealing. | bytes 是全部待办任务（含正在封段者）的逻辑字节总和。
	bytes    int64
	pending  int
	maxJobs  int
	maxBytes int64

	mu          sync.Mutex
	enabled     bool
	stopped     bool
	loopStarted bool
}

// newSealQueue builds an idle queue. The loop starts with the other workers. |
// newSealQueue 构建空闲队列；循环随其它 worker 一起启动。
func newSealQueue(enabled bool, maxJobs int, maxBytes int64) *sealQueue {
	q := &sealQueue{
		enabled:  enabled,
		maxJobs:  maxJobs,
		maxBytes: maxBytes,
	}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// hasCapacity reports whether a segment of size bytes may be queued now. The
// first pending job is always accepted so seal metadata is never dropped solely
// because one segment exceeds the byte budget. |
// hasCapacity 报告大小为 size 的分段当前能否入队。首个待办任务总被接受，避免因单个
// 分段超过字节预算而丢弃封段元数据。
func (q *sealQueue) hasCapacity(size int64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.canAcceptLocked(size)
}

// canAcceptLocked implements the capacity policy. | canAcceptLocked 实现容量策略。
func (q *sealQueue) canAcceptLocked(size int64) bool {
	if !q.enabled || q.stopped || q.err != nil {
		return false
	}
	if q.pending == 0 {
		return true
	}
	if q.pending >= q.maxJobs {
		return false
	}
	return q.bytes+size <= q.maxBytes
}

// enqueue accepts a job if capacity remains. The writer is the only producer,
// so a segment that passed hasCapacity is queued unless the sealer failed in
// between; the caller then seals inline. |
// enqueue 在仍有容量时接受任务。写入方是唯一生产者，因此通过 hasCapacity 的分段除非
// 期间 sealer 失败都会入队；调用方随后改为同步封段。
func (q *sealQueue) enqueue(job *sealJob) bool {
	if job == nil || job.seg == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.canAcceptLocked(job.bytes) {
		return false
	}
	q.jobs = append(q.jobs, job)
	q.bytes += job.bytes
	q.pending++
	q.cond.Signal()
	return true
}

// wait blocks until every queued and in-flight job finished, then returns the
// first error. It is the barrier used by Sync, Close, Truncate, SetActiveKey,
// explicit Rotate, backup capture, and cleanup. |
// wait 阻塞到全部排队与在途任务完成，然后返回首个错误。它是 Sync、Close、Truncate、
// SetActiveKey、显式 Rotate、备份捕获与清理使用的屏障。
func (q *sealQueue) wait() error {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.pending > 0 && q.err == nil {
		q.cond.Wait()
	}
	return q.err
}

// firstError returns the recorded failure without waiting. | firstError 不等待地
// 返回已记录故障。
func (q *sealQueue) firstError() error {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.err
}

// start launches the single sealer goroutine once. The caller adds to the WAL
// seal WaitGroup. | start 只启动一次单 sealer 协程；调用方负责 WAL 的封段等待组。
func (q *sealQueue) start(w *WAL) {
	if q == nil {
		return
	}
	q.mu.Lock()
	if q.loopStarted {
		q.mu.Unlock()
		return
	}
	q.loopStarted = true
	q.mu.Unlock()
	go w.sealLoop()
}

// stop makes the loop exit after draining. Close calls it after the writer has
// already drained the queue; a stop with work remaining still seals it. |
// stop 让循环排空后退出。Close 在写入方已排空队列后调用；仍有工作时 stop 会继续封段。
func (q *sealQueue) stop() {
	if q == nil {
		return
	}
	q.mu.Lock()
	q.stopped = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

// sealLoop is the background sealer. It owns the expensive seal metadata I/O:
// encoding the full sidecar, writing the attestation, and appending the sealed
// MANIFEST record. |
// sealLoop 是后台 sealer，承担昂贵的封段元数据 I/O：编码完整侧车、写认证并追加封段
// MANIFEST 记录。
func (w *WAL) sealLoop() {
	q := w.sealer
	defer w.sealWG.Done()
	for {
		q.mu.Lock()
		for len(q.jobs) == 0 && !q.stopped {
			q.cond.Wait()
		}
		if len(q.jobs) == 0 {
			q.mu.Unlock()
			return
		}
		job := q.jobs[0]
		q.jobs = q.jobs[1:]
		q.mu.Unlock()

		err := w.runSealJob(job)

		q.mu.Lock()
		q.bytes -= job.bytes
		q.pending--
		if err != nil {
			if q.err == nil {
				q.err = err
			}
			// Abandon the rest: the WAL is poisoned and every abandoned segment
			// keeps durable bytes without sealed metadata, which recovery handles
			// by rescanning. Retrying against a failing disk would only delay
			// Close. | 放弃其余任务：WAL 已 poison，被放弃的分段保留持久字节但没有
			// 封段元数据，恢复会重扫解决；在故障磁盘上重试只会拖延 Close。
			q.jobs = nil
			q.bytes = 0
			q.pending = 0
			q.cond.Broadcast()
			q.mu.Unlock()
			w.setPoison(err)
			w.setWriterErr(err)
			w.reportAsync(err)
			return
		}
		q.cond.Broadcast()
		q.mu.Unlock()
	}
}

// runSealJob performs one interactive seal. The attestation is written before
// the sidecar and the MANIFEST record, and only for seals whose data was
// synchronized. The segment is published as sealed only after its record is
// durable, so a concurrent query cannot upgrade the sidecar behind a stale
// MANIFEST idxCRC. Backup queues the segment after its sealed metadata exists so
// a worker can never upload a half-sealed segment. |
// runSealJob 执行一次完整封段。认证先于侧车与 MANIFEST 记录，且仅在数据已同步的
// 封印中写出。分段只在其记录持久后才发布为已封，避免并发查询在陈旧 MANIFEST
// idxCRC 背后升级侧车。备份在封段元数据存在后才入队，使 worker 绝不会上传半封段。
func (w *WAL) runSealJob(job *sealJob) error {
	seg := job.seg
	if seg == nil {
		return nil
	}
	if w.opts.sealHook != nil {
		if err := w.opts.sealHook(seg); err != nil {
			return err
		}
	}
	rec, sealed, err := w.finishSeal(seg, job.synced, true, true)
	if err != nil {
		return errs.WrapDetail(err, ErrStorage, "background seal segment %[1]d | 后台封段 %[1]d 失败", seg.seq)
	}
	if !sealed {
		return nil
	}
	if w.manifest.enabled {
		if err := w.manifest.append(rec); err != nil {
			return wrapStorage("append sealed manifest record", err)
		}
	}
	w.publishSealed(seg)
	w.enqueueBackup(seg)
	w.triggerRetention()
	return nil
}
