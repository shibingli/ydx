package wal

import (
	"crypto/cipher"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shibingli/ydx/errs"
)

// parallelEncodeMinRecords and parallelEncodeMinBytes select when one batch is
// encoded with the bounded parallel pipeline. A batch must reach both limits;
// smaller batches stay on the serial fast path so a single append never pays
// task dispatch. They are variables so tests can pin the decision; production
// only reads them, and both are read once per batch by the writer goroutine. |
// parallelEncodeMinRecords 与 parallelEncodeMinBytes 选择批次是否走有界并行
// 编码流程。批次必须同时达到两个下限；更小的批次保持串行快路径，使单条追加
// 不必付出任务派发开销。声明为变量便于测试固定决策；生产只读，且由写协程每批
// 读取一次。
var (
	parallelEncodeMinRecords = 32
	parallelEncodeMinBytes   = 256 << 10
)

// Parallel chunking bounds. The worker count is derived from the record count
// and byte volume, so a 128 KiB batch of small records does not spawn one
// goroutine per GOMAXPROCS when four are enough to balance the work. |
// 并行分块下限。worker 数量由记录数与字节量共同决定，使 128 KiB 的小记录批次
// 不会为每个 GOMAXPROCS 启动协程——四个就足以均衡负载。
const (
	parChunkMinRecords = 8
	parChunkMinBytes   = 32 << 10
	// parScratchKeep and parWorksKeep bound retained parallel state between
	// batches, mirroring the arena retention limits. | parScratchKeep 与
	// parWorksKeep 限制批次之间保留的并行状态，与复用区保留上限一致。
	parScratchKeep = 64 << 10
	parWorksKeep   = 1 << 14
	// parIdleTimeout bounds the lifetime of an idle worker goroutine: a worker
	// exits after this long without a job, so the pool never outlives the
	// batches that need it. parQueueCap bounds the dispatch channel; the chunk
	// count never exceeds GOMAXPROCS. | parIdleTimeout 限定空闲 worker 协程的
	// 存活时间：worker 空闲超过该时长即退出，因此池不会超出需要它的批次寿命。
	// parQueueCap 限定派发通道；分块数不会超过 GOMAXPROCS。
	parIdleTimeout = 500 * time.Millisecond
	parQueueCap    = 256
)

// Parallel job kinds dispatched to the bounded worker pool. | 派发到有界 worker
// 池的并行任务种类。
const (
	parJobDigest uint8 = iota
	parJobCompress
	parJobSealDirect
	parJobSealStaged
)

// parJob is one contiguous work range handed to a worker. It carries only a
// pointer and integers, so dispatching a batch allocates nothing after the
// slice and channels have been created. | parJob 是交给 worker 的一段连续工作。
// 它只携带一个指针与整数，因此批次派发在切片与通道创建后不再分配。
type parJob struct {
	p     *batchParallel
	lo    int
	hi    int
	chunk int
	kind  uint8
}

// parExecutor is one WAL's bounded worker pool. Workers are created on demand,
// at most GOMAXPROCS at a time, and exit after parIdleTimeout without work. |
// parExecutor 是单个 WAL 的有界 worker 池。worker 按需创建，同时最多
// GOMAXPROCS 个，并在空闲超过 parIdleTimeout 后退出。
type parExecutor struct {
	jobs chan *parJob
	mu   sync.Mutex
	wg   sync.WaitGroup
	live int
}

// newParExecutor builds an empty pool; workers start on the first dispatch. |
// newParExecutor 构建空池；worker 在首次派发时启动。
func newParExecutor() *parExecutor {
	return &parExecutor{jobs: make(chan *parJob, parQueueCap)}
}

// run dispatches jobs to at most workers goroutines and waits for completion.
// The submitting WAL writer is the only caller, so one WaitGroup is sufficient.
// The mutex prevents a worker from leaving the idle timeout path while new jobs
// are being enqueued. | run 把任务派发给至多 workers 个协程并等待完成。提交方
// 只有该 WAL 的写协程，因此一个 WaitGroup 足够。互斥锁阻止 worker 在新任务入队
// 时从空闲超时路径退出。
func (e *parExecutor) run(jobs []parJob, workers int) {
	e.mu.Lock()
	for e.live < workers {
		e.live++
		go e.worker()
	}
	e.wg.Add(len(jobs))
	for i := range jobs {
		e.jobs <- &jobs[i]
	}
	e.mu.Unlock()
	e.wg.Wait()
}

// worker executes queued ranges until it has been idle for parIdleTimeout. |
// worker 执行队列中的区间，直到空闲达到 parIdleTimeout。
func (e *parExecutor) worker() {
	timer := time.NewTimer(parIdleTimeout)
	defer timer.Stop()
	for {
		select {
		case job := <-e.jobs:
			parRunJob(job)
			e.wg.Done()
			resetParTimer(timer)
		case <-timer.C:
			e.mu.Lock()
			select {
			case job := <-e.jobs:
				e.mu.Unlock()
				parRunJob(job)
				e.wg.Done()
				resetParTimer(timer)
				continue
			default:
				e.live--
				e.mu.Unlock()
				return
			}
		}
	}
}

// resetParTimer restarts an idle timer, draining a pending fire first. |
// resetParTimer 重启空闲计时器，先排空已触发的信号。
func resetParTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(parIdleTimeout)
}

// parWork is one user record's precomputed parallel encoding input. The record
// is identified by plan order; the main encoding loop looks it up through the
// plan's base index so an isolated request never desynchronizes the cursor. |
// parWork 是一条用户记录的并行预编码输入。记录以计划顺序标识；主编码循环通过
// 计划的基准下标查找，因此被隔离的请求不会让游标错位。
type parWork struct {
	key          []byte
	data         []byte
	out          []byte
	digest       [32]byte
	err          error
	region       []byte
	refOffset    uint64
	keyLen       int
	dataLen      int
	codec        byte
	compressed   bool
	hasDigest    bool
	isRef        bool
	txn          bool
	dedupCand    bool
	compressCand bool
}

// parSealTask is one encrypted record whose AEAD seal is deferred until every
// offset, header, and nonce in the batch is final. plain is the materialized
// payload (compressed bytes or a dedup reference); when nil the worker rebuilds
// key||data in its own scratch buffer. | parSealTask 是一条推迟到批次内所有
// 偏移、头部与 nonce 都已确定后再做 AEAD 封装的加密记录。plain 是已物化负载
// （压缩字节或去重引用）；为 nil 时 worker 在自己的暂存缓冲中重建 key||data。
type parSealTask struct {
	p     *preparedRecord
	plain []byte
	key   []byte
	data  []byte
}

// parStagedTask is one encrypted user record inside the contiguous staged
// stream. The seal happens in place and the record CRC runs afterwards, so the
// segment checksum still scans the final bytes once at marker time. |
// parStagedTask 是连续暂存流中的一条加密用户记录。封装就地完成，随后计算记录
// CRC，因此分段校验仍在提交标记处对最终字节做一次扫描。
type parStagedTask struct {
	record    []byte
	off       int64
	headerLen int
	plainLen  int
	nonce     [nonceSize]byte
}

// batchParallel is the per-batch parallel encoding state. It lives in
// batchWriteCtx so the single writer goroutine reuses its slices across
// batches. | batchParallel 是每批的并行编码状态。它驻留在 batchWriteCtx 中，
// 使单写协程在批次间复用其切片。
type batchParallel struct {
	works       []parWork
	planBase    []int32
	tasks       []parSealTask
	stagedTasks []parStagedTask
	arena       []byte
	scratch     [][]byte
	aad         [][]byte
	jobs        []parJob
	exec        *parExecutor
	walID       [16]byte
	aead        cipher.AEAD
	codec       Codec
	hashAlg     HashAlgorithm
	activeSeq   uint64
	crcMin      int
	workers     int
	active      bool
	// Atomic mirrors let in-package tests observe the last batch's decisions
	// after commitBatch returns without racing the writer goroutine's release. |
	// 原子镜像让包内测试在 commitBatch 返回后观察上一批决策，而不与写协程的
	// release 竞争。
	obsActive atomic.Bool
	obsSealed atomic.Bool
	obsArena  atomic.Int64
	obsKeep   atomic.Int64
}

// reset clears one batch's references while retaining slice capacity. |
// reset 清除单批引用并保留切片容量。
func (p *batchParallel) reset() {
	clear(p.works[:len(p.works)])
	p.works = p.works[:0]
	clear(p.planBase[:len(p.planBase)])
	p.planBase = p.planBase[:0]
	clear(p.tasks[:len(p.tasks)])
	p.tasks = p.tasks[:0]
	clear(p.stagedTasks[:len(p.stagedTasks)])
	p.stagedTasks = p.stagedTasks[:0]
	p.arena = p.arena[:0]
	p.codec = nil
	p.aead = nil
	p.activeSeq = 0
	p.workers = 0
	p.active = false
	p.obsActive.Store(false)
	p.obsSealed.Store(false)
}

// release drops caller references and zeroes plaintext-derived buffers. It
// keeps active until the next batch reset so tests can observe the decision. |
// release 丢弃调用方引用并清零明文派生缓冲。active 保留到下一批 reset，便于
// 测试观察决策。
func (p *batchParallel) release(encrypted bool, keep int) {
	if encrypted {
		zero(p.arena)
		for _, s := range p.scratch {
			if len(s) > 0 {
				zero(s)
			}
		}
	}
	clear(p.works[:len(p.works)])
	p.works = p.works[:0]
	if cap(p.works) > parWorksKeep {
		p.works = nil
	}
	clear(p.planBase[:len(p.planBase)])
	p.planBase = p.planBase[:0]
	if cap(p.planBase) > parWorksKeep {
		p.planBase = nil
	}
	clear(p.tasks[:len(p.tasks)])
	p.tasks = p.tasks[:0]
	if cap(p.tasks) > parWorksKeep {
		p.tasks = nil
	}
	clear(p.stagedTasks[:len(p.stagedTasks)])
	p.stagedTasks = p.stagedTasks[:0]
	if cap(p.stagedTasks) > parWorksKeep {
		p.stagedTasks = nil
	}
	p.arena = p.arena[:0]
	if cap(p.arena) > keep {
		p.arena = nil
	}
	for i := range p.scratch {
		if cap(p.scratch[i]) > parScratchKeep {
			p.scratch[i] = nil
		}
	}
	p.codec = nil
	p.aead = nil
	p.activeSeq = 0
	p.workers = 0
}

// ensureChunk grows the per-chunk scratch and AAD slots. A chunk is processed
// by exactly one worker, so a chunk slot never needs a lock. | ensureChunk 扩展
// 每分块暂存与 AAD 槽位。一个分块只由一个 worker 处理，因此分块槽位无需加锁。
func (p *batchParallel) ensureChunk(chunks int) {
	for len(p.scratch) < chunks {
		p.scratch = append(p.scratch, nil)
	}
	for len(p.aad) < chunks {
		p.aad = append(p.aad, make([]byte, 32+recordHeaderSizeEncrypted))
	}
}

// parWork returns the precomputed work item for the record the main encoding
// loop is about to prepare, or nil on the serial path. | parWork 返回主编码
// 循环即将准备的记录对应的预编码项；串行路径返回 nil。
func (c *batchWriteCtx) parWork() *parWork {
	if c.par == nil || !c.par.active || c.parIdx < 0 || int(c.parIdx) >= len(c.par.works) {
		return nil
	}
	return &c.par.works[c.parIdx]
}

// parBase returns the flat work index of one plan's first user record, or -1 on
// the serial path and for plans without precomputed work. | parBase 返回一个
// 计划的头一条用户记录的扁平工作下标；串行路径与无预计算工作的计划返回 -1。
func (c *batchWriteCtx) parBase(plan int) int32 {
	if c.par == nil || !c.par.active || plan < 0 || plan >= len(c.par.planBase) {
		return -1
	}
	base := c.par.planBase[plan]
	if base < 0 {
		return -1
	}
	return base
}

// planSkipped mirrors the encoding loop's skip set. Every condition is final
// before LSN allocation, so the precomputed plan bases stay stable. |
// planSkipped 与编码循环的跳过条件一致。所有条件在分配 LSN 前已确定，因此预
// 计算的计划基准保持稳定。
func planSkipped(plan *reqPlan) bool {
	return plan.err != nil || plan.immediate != nil || plan.pendingDup || plan.pendingConflict
}

// parallelWorkerCount bounds the worker count by GOMAXPROCS, record count, and
// byte volume. | parallelWorkerCount 用 GOMAXPROCS、记录数与字节量约束 worker
// 数量。
func parallelWorkerCount(items, bytes int) int {
	if items <= 1 {
		return 1
	}
	n := runtime.GOMAXPROCS(0)
	if max := items / parChunkMinRecords; n > max {
		n = max
	}
	if max := bytes / parChunkMinBytes; n > max {
		n = max
	}
	if n < 1 {
		n = 1
	}
	if n > items {
		n = items
	}
	return n
}

// runJobs splits [0,total) into at most chunks contiguous ranges and executes
// them on the WAL's bounded pool. A single range runs inline, so the smallest
// batches never touch the executor. | runJobs 把 [0,total) 拆成不超过 chunks 个
// 连续区间并在该 WAL 的有界池上执行。只有一个区间时原地执行，最小批次不会接触
// 执行器。
func (p *batchParallel) runJobs(kind uint8, total, chunks int) {
	if total <= 0 {
		return
	}
	if chunks < 1 {
		chunks = 1
	}
	if chunks > total {
		chunks = total
	}
	if chunks > parQueueCap {
		chunks = parQueueCap
	}
	size := (total + chunks - 1) / chunks
	if cap(p.jobs) < chunks {
		p.jobs = make([]parJob, chunks)
	} else {
		p.jobs = p.jobs[:chunks]
	}
	n := 0
	for k := 0; k < chunks; k++ {
		lo := k * size
		if lo >= total {
			break
		}
		hi := lo + size
		if hi > total {
			hi = total
		}
		p.jobs[n] = parJob{p: p, lo: lo, hi: hi, chunk: k, kind: kind}
		n++
	}
	jobs := p.jobs[:n]
	if n == 1 {
		parRunJob(&jobs[0])
		return
	}
	if p.exec == nil {
		p.exec = newParExecutor()
	}
	p.exec.run(jobs, n)
}

// parRunJob executes one dispatched range. Every branch writes disjoint record,
// task, or chunk slots, so workers share the batch state without locks. |
// parRunJob 执行一个已派发的区间。每个分支只写互不重叠的记录、任务或分块槽位，
// 因此 worker 无需加锁即可共享批次状态。
func parRunJob(job *parJob) {
	p := job.p
	switch job.kind {
	case parJobDigest:
		for i := job.lo; i < job.hi; i++ {
			wk := &p.works[i]
			if !wk.dedupCand {
				continue
			}
			wk.digest = digestKeyData(p.hashAlg, wk.key, wk.data)
			wk.hasDigest = true
		}
	case parJobCompress:
		codec := p.codec
		buf := p.scratch[job.chunk]
		for i := job.lo; i < job.hi; i++ {
			wk := &p.works[i]
			if len(wk.region) == 0 {
				continue
			}
			buf = loadParWork(buf, wk.keyLen+wk.dataLen)
			src := buf[:wk.keyLen+wk.dataLen]
			copy(src, wk.key)
			copy(src[wk.keyLen:], wk.data)
			out, err := safeCompress(codec, wk.region[:0], src)
			if err != nil {
				wk.err = errs.Wrap(err, ErrCodecFailure)
				continue
			}
			if len(out) < len(src) {
				wk.compressed = true
				wk.codec = codec.ID()
				wk.out = out
			}
		}
		p.scratch[job.chunk] = buf
	case parJobSealDirect:
		buf := p.scratch[job.chunk]
		aad := p.aad[job.chunk]
		for i := job.lo; i < job.hi; i++ {
			t := &p.tasks[i]
			plain := t.plain
			if plain == nil {
				need := len(t.key) + len(t.data)
				buf = loadParWork(buf, need)
				plain = buf[:need]
				copy(plain, t.key)
				copy(plain[len(t.key):], t.data)
			}
			aad = buildAAD(aad[:0], p.walID, p.activeSeq, t.p.offset, t.p.header[recOffSize:t.p.headerLen])
			out := p.aead.Seal(t.p.payload[:0], t.p.nonce[:], plain, aad)
			t.p.payload = out
			t.p.fillRecordCRC(p.crcMin)
		}
		p.scratch[job.chunk] = buf
		p.aad[job.chunk] = aad
	case parJobSealStaged:
		aad := p.aad[job.chunk]
		for i := job.lo; i < job.hi; i++ {
			t := &p.stagedTasks[i]
			header := t.record[:t.headerLen]
			payload := t.record[t.headerLen : t.headerLen+t.plainLen]
			aad = buildAAD(aad[:0], p.walID, p.activeSeq, t.off, header[recOffSize:t.headerLen])
			p.aead.Seal(payload[:0], t.nonce[:], payload, aad)
			binaryPutU32(t.record[recOffCRC:], checksum(t.record[recOffSize:]))
		}
		p.aad[job.chunk] = aad
	}
}

// loadParWork grows a chunk scratch buffer to need bytes without shrinking it,
// so its high-water mark can be zeroed at release. | loadParWork 把分块暂存
// 缓冲增长到 need 字节且不回缩，使 release 能按其高水位清零。
func loadParWork(buf []byte, need int) []byte {
	if cap(buf) < need {
		return make([]byte, need)
	}
	if len(buf) < need {
		return buf[:need]
	}
	return buf
}

// prepareParallelEncode plans and precomputes one batch's parallel work. It
// runs before any LSN is allocated: refs are resolved against the unchanged
// dedup table, compression results are byte-identical to safeCompress, and a
// codec failure is stored on its work item so the main loop isolates exactly
// the request the serial path would have isolated. | prepareParallelEncode 规划
// 并预计算单批并行工作。它在分配任何 LSN 之前运行：去重引用针对未变的去重表
// 解析，压缩结果与 safeCompress 逐字节一致，codec 失败记录在对应工作项上，使
// 主循环隔离的请求与串行路径完全相同。
func (w *WAL) prepareParallelEncode(ctx *batchWriteCtx, active *segment, plans []*reqPlan) {
	if ctx.par == nil {
		ctx.par = new(batchParallel)
	}
	p := ctx.par
	p.reset()
	ctx.parIdx = -1
	ctx.parSeal = false
	compressionOn := w.opts.compression.enabled()
	dedupOn := w.opts.dedupEnabled
	if !compressionOn && !w.encrypted && !dedupOn {
		return
	}
	var codecImpl Codec
	if compressionOn {
		if c, err := w.opts.compression.lookup(w.opts.compression.Active); err == nil {
			codecImpl = c
		}
	}
	records, totalBytes := 0, 0
	for _, plan := range plans {
		if planSkipped(plan) {
			continue
		}
		switch plan.req.kind {
		case kindData:
			for i := range plan.req.recs {
				records++
				totalBytes += len(plan.req.recs[i].Key) + len(plan.req.recs[i].Data)
			}
		case kindTxnCommit:
			tx := plan.req.txn
			if tx == nil {
				continue
			}
			for i := range tx.records {
				records++
				totalBytes += len(tx.records[i].rec.Key) + len(tx.records[i].rec.Data)
			}
		}
	}
	minRecords := parallelEncodeMinRecords
	if minRecords < 1 {
		minRecords = 1
	}
	minBytes := parallelEncodeMinBytes
	if minBytes < 1 {
		minBytes = 1
	}
	if records < minRecords || totalBytes < minBytes || records == 0 {
		return
	}
	needWorks := dedupOn || codecImpl != nil
	if !needWorks && !w.encrypted {
		return
	}
	if cap(p.planBase) < len(plans) {
		p.planBase = make([]int32, len(plans))
	} else {
		p.planBase = p.planBase[:len(plans)]
	}
	for i := range p.planBase {
		p.planBase[i] = -1
	}
	if needWorks {
		if cap(p.works) < records {
			p.works = make([]parWork, 0, records)
		}
		p.works = p.works[:0]
		for pi, plan := range plans {
			if planSkipped(plan) {
				continue
			}
			p.planBase[pi] = int32(len(p.works))
			switch plan.req.kind {
			case kindData:
				for i := range plan.req.recs {
					w.appendParWork(&p.works, plan.req.recs[i], false)
				}
			case kindTxnCommit:
				tx := plan.req.txn
				if tx == nil {
					continue
				}
				for i := range tx.records {
					w.appendParWork(&p.works, tx.records[i].rec, true)
				}
			}
		}
	} else {
		for i := range p.planBase {
			p.planBase[i] = 0
		}
	}
	p.codec = codecImpl
	p.active = true
	// Digest every dedup candidate in parallel, then resolve references on the
	// writer goroutine. Lookups read a table that the writer only mutates after
	// a successful write, so resolving after the parallel phase is equivalent
	// to resolving per record. | 并行计算全部去重候选的摘要，再在写协程解析
	// 引用。查表读到的表只在写入成功后由写协程修改，因此并行阶段之后解析与逐条
	// 解析等价。
	digestItems, digestBytes := 0, 0
	for i := range p.works {
		if p.works[i].dedupCand {
			digestItems++
			digestBytes += p.works[i].keyLen + p.works[i].dataLen
		}
	}
	if digestItems > 0 {
		chunks := parallelWorkerCount(digestItems, digestBytes)
		p.hashAlg = w.hashAlg
		p.ensureChunk(chunks)
		p.runJobs(parJobDigest, len(p.works), chunks)
	}
	for i := range p.works {
		wk := &p.works[i]
		if !wk.hasDigest || wk.txn {
			continue
		}
		if target, ok := w.dedup.lookup(wk.digest); ok && target.offset < uint64(active.size) &&
			target.keyLen == uint32(wk.keyLen) && target.dataLen == uint32(wk.dataLen) {
			wk.isRef = true
			wk.refOffset = target.offset
		}
	}
	// Compress every non-reference candidate in parallel into its own region of
	// the batch-private parallel arena; a ref never reaches this phase, so no
	// speculative compression is wasted on duplicate-heavy batches. |
	// 并行压缩每个非引用候选到批次私有并行区中各自的区域；引用不会进入本阶段，
	// 因此重复较多的批次不会浪费压缩工作。
	compItems, compBytes := 0, 0
	for i := range p.works {
		wk := &p.works[i]
		if !wk.compressCand || wk.isRef {
			continue
		}
		compItems++
		compBytes += wk.keyLen + wk.dataLen
	}
	if compItems > 0 && codecImpl != nil {
		if cap(p.arena) < compBytes {
			p.arena = make([]byte, compBytes)
		} else {
			p.arena = p.arena[:compBytes]
		}
		off := 0
		for i := range p.works {
			wk := &p.works[i]
			if !wk.compressCand || wk.isRef {
				continue
			}
			n := wk.keyLen + wk.dataLen
			wk.region = p.arena[off : off+n]
			off += n
		}
		chunks := parallelWorkerCount(compItems, compBytes)
		p.ensureChunk(chunks)
		p.runJobs(parJobCompress, len(p.works), chunks)
	}
	ctx.par.obsActive.Store(true)
	ctx.par.obsArena.Store(int64(cap(p.arena)))
	ctx.par.obsKeep.Store(int64(ctx.arenaKeep))
	ctx.parSeal = w.encrypted
	if ctx.parSeal {
		capacity := records + len(plans)
		if cap(p.tasks) < capacity {
			p.tasks = make([]parSealTask, 0, capacity)
		}
		if cap(p.stagedTasks) < records {
			p.stagedTasks = make([]parStagedTask, 0, records)
		}
	}
}

// appendParWork records one user record's compression and dedup eligibility. |
// appendParWork 记录一条用户记录的压缩与去重资格。
func (w *WAL) appendParWork(works *[]parWork, rec Record, txn bool) {
	wk := parWork{
		key: rec.Key, data: rec.Data,
		keyLen: len(rec.Key), dataLen: len(rec.Data), txn: txn,
	}
	if w.opts.dedupEnabled && len(rec.Data) >= w.opts.dedup.MinBytes && len(rec.Data) > dedupRefBlockSize {
		wk.dedupCand = true
	}
	if w.opts.compression.enabled() && w.compressEligible(len(rec.Key), len(rec.Data)) {
		wk.compressCand = true
	}
	*works = append(*works, wk)
}

// sealParallelTasks completes every deferred AEAD seal and the record CRC that
// depends on the final ciphertext. Work is split into disjoint task ranges on
// the WAL's bounded pool. | sealParallelTasks 完成全部推迟的 AEAD 封装以及依赖
// 最终密文的记录 CRC。工作在 WAL 的有界池上按互不重叠的任务区间拆分。
func (w *WAL) sealParallelTasks(ctx *batchWriteCtx, active *segment) {
	p := ctx.par
	tasks := p.tasks
	if len(tasks) == 0 {
		return
	}
	p.obsSealed.Store(true)
	totalBytes := 0
	for i := range tasks {
		t := &tasks[i]
		if t.plain != nil {
			totalBytes += len(t.plain)
		} else {
			totalBytes += len(t.key) + len(t.data)
		}
	}
	chunks := parallelWorkerCount(len(tasks), totalBytes)
	p.aead = ctx.bwk.aead
	p.walID = w.walID
	p.activeSeq = active.seq
	p.crcMin = w.crcCombineMin()
	p.ensureChunk(chunks)
	p.runJobs(parJobSealDirect, len(tasks), chunks)
}

// sealStagedTasks seals every deferred staged record in place and fills its
// record CRC. Record ranges are disjoint, so workers need no synchronization
// beyond the phase barrier. | sealStagedTasks 就地封装全部推迟的暂存记录并写入
// 记录 CRC。各记录区间互不重叠，worker 除阶段屏障外无需同步。
func (w *WAL) sealStagedTasks(ctx *batchWriteCtx, active *segment) {
	p := ctx.par
	tasks := p.stagedTasks
	if len(tasks) == 0 {
		return
	}
	p.obsSealed.Store(true)
	totalBytes := 0
	for i := range tasks {
		totalBytes += len(tasks[i].record)
	}
	chunks := parallelWorkerCount(len(tasks), totalBytes)
	p.aead = ctx.bwk.aead
	p.walID = w.walID
	p.activeSeq = active.seq
	p.ensureChunk(chunks)
	p.runJobs(parJobSealStaged, len(tasks), chunks)
}
