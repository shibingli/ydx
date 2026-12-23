package wal

import (
	"sync"
	"time"

	"github.com/shibingli/ydx/errs"
)

// commitClock supplies the batch timestamp. It is time.Now in production;
// tests replace it to make control-record timestamps deterministic for
// byte-level comparisons. | commitClock 提供批次时间戳。生产中是 time.Now；
// 测试替换它，使控制记录时间戳确定，以便逐字节对照。
var commitClock = time.Now

// Batch staging thresholds. They are variables instead of constants so tests
// and short benchmarks can force either path without exposing an Option; the
// production writer only reads them. | 批次暂存阈值。它们声明为变量而非常量，
// 使测试与短基准可以在不新增 Option 的情况下强制走任一路径；生产写入方只读取。
var (
	batchStageMinRecords = 16
	batchStageMaxBytes   = int64(4 << 20)
)

// Batch arena retention and error bounds. An arena is kept between batches only
// while both of its regions stay at or below batchArenaKeep; a peak-sized batch
// drops its arena so the GC can reclaim it instead of pinning the peak. |
// 批次复用区的保留与错误边界。仅当两个区域都不超过 batchArenaKeep 时才在批次间
// 保留；峰值大小的批次直接丢弃，由 GC 回收，而不是长期钉住峰值内存。
const (
	batchArenaKeep = 4 << 20
)

// errBatchArenaExhausted reports that the precomputed staging bound was too
// small. It is an internal consistency guard: the estimation bounds every
// encoded shape, so hitting it means a bug, and the affected request fails
// alone instead of poisoning the WAL. | errBatchArenaExhausted 表示预留的暂存上限
// 不足。它是内部一致性守卫：估算已覆盖每种编码形态，命中它意味着缺陷，因此只让
// 受影响的请求失败，而不是 poison WAL。
var errBatchArenaExhausted = errs.New("batch staging arena exhausted | 批次暂存区耗尽")

// batchArena is a per-batch reusable byte region. out holds encoded payloads or
// the complete staged record stream; plain is a single plaintext scratch buffer
// reused by every record in the batch. | batchArena 是每批复用的字节区域。out
// 保存编码后的负载或完整的暂存记录流；plain 是批次内每条记录复用的单块明文
// 暂存缓冲。
type batchArena struct {
	out   []byte
	plain []byte
}

// batchArenaPool retains batch arenas across commits. The writer is serialized
// per WAL by commitMu, so a pooled arena never needs a lock of its own. |
// batchArenaPool 在提交之间保留批次复用区。每个 WAL 的写入方由 commitMu 串行化，
// 因此池化复用区本身无需加锁。
var batchArenaPool = sync.Pool{New: func() any { return new(batchArena) }}

// acquireBatchArena returns a reusable arena with room for outNeed and
// plainNeed bytes. A zero need keeps any previously retained capacity. |
// acquireBatchArena 返回可复用区域，容量至少覆盖 outNeed 与 plainNeed 字节；需求为
// 零时保留此前缓存的容量。
func acquireBatchArena(outNeed, plainNeed int) *batchArena {
	a, _ := batchArenaPool.Get().(*batchArena)
	if a == nil {
		a = new(batchArena)
	}
	a.out = arenaSlice(a.out, outNeed)
	a.plain = arenaSlice(a.plain, plainNeed)
	return a
}

// arenaSlice resizes a zero-length arena region to the requested capacity. |
// arenaSlice 把零长度复用区调整到请求的容量。
func arenaSlice(buf []byte, need int) []byte {
	if need <= 0 {
		if buf == nil {
			return nil
		}
		return buf[:0]
	}
	if cap(buf) >= need {
		return buf[:0]
	}
	return make([]byte, 0, need)
}

// batchWriteCtx carries the per-batch encoding resources. bwk caches the active
// bound key so a batch does not repeat one map lookup per record; plain holds
// the plaintext scratch prefix and plainUsed tracks the longest use for
// post-write zeroing. | batchWriteCtx 保存每批编码资源。bwk 缓存活动绑定密钥，
// 避免每条记录重复一次 map 查询；plain 是明文暂存前缀，plainUsed 记录最长使用
// 长度，用于写后清零。
type batchWriteCtx struct {
	arena *batchArena
	bwk   *boundKey
	plain []byte
	// par carries the batch's parallel encoding state (work items, deferred
	// seal tasks, compression regions, and per-worker scratch). It is retained
	// across batches by the single writer goroutine. | par 保存批次的并行编码
	// 状态（工作项、推迟的封装任务、压缩区域与逐 worker 暂存），由单写协程在
	// 批次间复用。
	par *batchParallel
	// parIdx is the flat user-record index the encoding loop is preparing, and
	// parSeal reports that encrypted records defer their AEAD seal and CRC until
	// every offset in the batch is final. | parIdx 是编码循环正在准备的扁平用户
	// 记录下标；parSeal 表示加密记录把 AEAD 封装与 CRC 推迟到批次内所有偏移确定
	// 之后。
	parIdx    int32
	plainUsed int
	// arenaKeep is the largest retained capacity for this WAL. It is derived
	// from MaxBatchBytes so a batch just over the 4 MiB default does not discard
	// its arena every iteration. | arenaKeep 是该 WAL 保留的最大容量，由
	// MaxBatchBytes 推导，使略超默认 4 MiB 的批次不会每轮丢弃复用区。
	arenaKeep int
	staged    bool
	parSeal   bool
}

// newBatchWriteCtx estimates the batch's encoded size, selects the staging
// path, and prepares the reusable arena. The estimate is an upper bound for
// every encoding shape, so staged records never need to grow (which would
// invalidate earlier slices). | newBatchWriteCtx 估算批次编码大小、选择暂存路径
// 并准备复用区。估算覆盖所有编码形态的上界，因此暂存记录无需扩容（扩容会使先前
// 切片失效）。
func (w *WAL) newBatchWriteCtx(plans []*reqPlan, totalRecords, totalControls int) (*batchWriteCtx, error) {
	headerLen := int64(recordHeaderSize)
	var tag int64
	if w.encrypted {
		headerLen = recordHeaderSizeEncrypted
		tag = aeadTagSize
	}
	compressionOn := w.opts.compression.enabled()
	compressionMin := int64(w.opts.compression.MinBytes)
	dedupOn := w.opts.dedupEnabled
	dedupMin := w.opts.dedup.MinBytes
	var stageBytes, outBytes int64
	maxPlain, maxCompPlain := 0, 0
	addUser := func(keyLen, dataLen int) {
		n := int64(keyLen) + int64(dataLen)
		stageBytes += headerLen + n + tag
		if n > int64(maxPlain) {
			maxPlain = int(n)
		}
		if w.encrypted {
			// Ciphertext plus, for a compression candidate, the separate trial
			// output region; the direct path compresses into the trial region
			// before sealing into the ciphertext region. A dedup candidate can
			// also need a separate reference block before sealing. | 密文区域，
			// 以及压缩候选记录的独立试压输出区；直写路径先压入试压区，再加密到
			// 密文区。去重候选还可能先构建独立的引用块再加密。
			outBytes += n + tag
			if compressionOn && n >= compressionMin {
				outBytes += n
			}
			if dedupOn && dataLen >= dedupMin && dataLen > dedupRefBlockSize {
				outBytes += int64(keyLen) + dedupRefBlockSize
			}
		} else if compressionOn && n >= compressionMin {
			outBytes += n
		} else if dedupOn && dataLen >= dedupMin && dataLen > dedupRefBlockSize {
			outBytes += int64(keyLen) + dedupRefBlockSize
		}
		if compressionOn && n >= compressionMin && n > int64(maxCompPlain) {
			maxCompPlain = int(n)
		}
	}
	for _, plan := range plans {
		if plan.err != nil || plan.immediate != nil || plan.pendingDup || plan.pendingConflict {
			continue
		}
		switch plan.req.kind {
		case kindData:
			for _, rec := range plan.req.recs {
				addUser(len(rec.Key), len(rec.Data))
			}
		case kindTxnCommit:
			tx := plan.req.txn
			if tx == nil {
				continue
			}
			for i := range tx.records {
				addUser(len(tx.records[i].rec.Key), len(tx.records[i].rec.Data))
			}
			need := int64(txnControlBaseSize + len(w.txnWriteKeys(tx))*txnKeyDigestSize)
			stageBytes += headerLen + need + tag
			if w.encrypted {
				outBytes += need + tag
			}
		}
	}
	if totalControls > 0 {
		stageBytes += headerLen + markerPayloadSize + tag
		if w.encrypted {
			outBytes += markerPayloadSize + tag
		}
	}
	ctx := &w.writeCtx
	keep := int64(batchArenaKeep)
	if want := int64(w.opts.maxBatchBytes) + 256<<10; want > keep {
		keep = want
	}
	par := ctx.par
	*ctx = batchWriteCtx{
		staged:    totalRecords >= batchStageMinRecords && stageBytes <= batchStageMaxBytes,
		arenaKeep: int(keep),
		par:       par,
	}
	if ctx.par == nil {
		ctx.par = new(batchParallel)
	}
	// Retained parallel buffers survive the struct reset; their contents don't.
	// | 保留的并行缓冲跨结构体重置存活，但其内容不保留。
	ctx.par.reset()
	ctx.parIdx = -1
	if w.encrypted {
		bk, err := w.bound.key(w.activeKeyID)
		if err != nil {
			return nil, err
		}
		ctx.bwk = bk
	}
	outNeed := int64(0)
	if ctx.staged {
		outNeed = stageBytes
	} else {
		outNeed = outBytes
	}
	plainNeed := 0
	if w.encrypted && !ctx.staged {
		plainNeed = maxPlain
	}
	if compressionOn && maxCompPlain > plainNeed {
		plainNeed = maxCompPlain
	}
	if need := arenaNeed(outNeed); need > 0 || plainNeed > 0 {
		ctx.arena = acquireBatchArena(need, plainNeed)
		ctx.plain = ctx.arena.plain
	}
	if ctx.staged && ctx.arena == nil {
		// A staged stream must be contiguous; fall back to the direct path if
		// the estimate could not be allocated on this platform. | 暂存流必须
		// 连续；若估算在当前平台无法分配，回退到直写路径。
		ctx.staged = false
	}
	return ctx, nil
}

// arenaNeed converts a byte estimate into an int suitable for allocation,
// reporting zero when the estimate does not fit an int on this platform. |
// arenaNeed 把字节估算转换为可分配的 int；估算在当前平台无法放入 int 时返回零。
func arenaNeed(n int64) int {
	if n <= 0 {
		return 0
	}
	maxInt := int64(^uint(0) >> 1)
	if n > maxInt {
		return 0
	}
	return int(n)
}

// allocOut returns n bytes from the batch arena, or a fresh allocation when the
// arena is disabled (an oversized estimate). | allocOut 从批次复用区返回 n 字节；
// 复用区被关闭（估算过大）时返回新的分配。
func (c *batchWriteCtx) allocOut(n int) ([]byte, bool) {
	if n <= 0 {
		return nil, true
	}
	if c.arena == nil {
		return make([]byte, n), true
	}
	a := c.arena
	if n > cap(a.out)-len(a.out) {
		return nil, false
	}
	start := len(a.out)
	a.out = a.out[:start+n]
	return a.out[start : start+n], true
}

// plainKeyData concatenates Key and Data into the plaintext scratch buffer and
// records the longest use for zeroing. | plainKeyData 把 Key 与 Data 拼接到明文
// 暂存缓冲，并记录最长使用长度以便清零。
func (c *batchWriteCtx) plainKeyData(key, data []byte) []byte {
	plain := c.plain[:0]
	plain = append(plain, key...)
	plain = append(plain, data...)
	if len(plain) > c.plainUsed {
		c.plainUsed = len(plain)
	}
	return plain
}

// stagedLen returns the encoded staged byte count. | stagedLen 返回已暂存编码字节数。
func (c *batchWriteCtx) stagedLen() int {
	if c.arena == nil {
		return 0
	}
	return len(c.arena.out)
}

// stagedBytes returns the staged record stream. | stagedBytes 返回暂存记录流。
func (c *batchWriteCtx) stagedBytes() []byte {
	if c.arena == nil {
		return nil
	}
	return c.arena.out
}

// truncateStaged rolls the staged stream back to a request boundary after a
// codec failure isolated that request. | truncateStaged 在 codec 失败隔离某个请求
// 后把暂存流回滚到该请求的边界。
func (c *batchWriteCtx) truncateStaged(n int) {
	if c.arena == nil || n < 0 || n > len(c.arena.out) {
		return
	}
	c.arena.out = c.arena.out[:n]
}

// release zeroes encrypted plaintext and ciphertext, returns the arena to the
// pool when it is small enough to retain, and drops peak-sized buffers. |
// release 清零加密明文与密文；复用区足够小时归还池，峰值缓冲直接丢弃。
func (c *batchWriteCtx) release(encrypted bool) {
	if c == nil {
		return
	}
	if c.par != nil {
		c.par.release(encrypted, c.arenaKeep)
	}
	if c.arena == nil {
		return
	}
	a := c.arena
	if encrypted {
		zero(a.out)
		if c.plainUsed > 0 && cap(a.plain) >= c.plainUsed {
			zero(a.plain[:c.plainUsed])
		}
	}
	a.out = a.out[:0]
	a.plain = a.plain[:0]
	keep := c.arenaKeep
	if keep < batchArenaKeep {
		keep = batchArenaKeep
	}
	if cap(a.out) > keep {
		a.out = nil
	}
	if cap(a.plain) > keep {
		a.plain = nil
	}
	batchArenaPool.Put(a)
	c.arena = nil
	c.plain = nil
}
