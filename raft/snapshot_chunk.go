package raft

import (
	"io"
	"os"
	"sync/atomic"
	"time"

	"github.com/shibingli/ydx/errs"
)

// incomingSnapshot reassembles one chunked snapshot from a leader. |
// incomingSnapshot 重组来自领导者的一个分块快照。
type incomingSnapshot struct {
	snap     *Snapshot
	from     NodeID
	term     uint64
	total    uint64
	received uint64
	slot     bool
	stage    SnapshotStage
	// image is set when the stage writes the final encrypted image directly. |
	// image 在暂存直接写出最终加密镜像时设置。
	image SnapshotImageStage
	// writeInFlight reports that the staging worker owns the stage and is
	// writing the current chunk. The event loop must not close or replace the
	// stage until the completion arrives. | writeInFlight 表示暂存协程持有 stage
	// 并正在写入当前分块；完成结果到达前事件循环不得关闭或替换 stage。
	writeInFlight bool
	// writeOffset is the offset of the chunk currently being written by the
	// staging worker; a duplicate of it must not be buffered again. | writeOffset
	// 是暂存协程当前写入分块的偏移；其重复副本不得再次缓存。
	writeOffset uint64
	// discardAfterWrite asks the completion handler to drop the transfer instead
	// of acknowledging the waiting chunk. | discardAfterWrite 要求完成处理丢弃该
	// 传输，而不是确认等待中的分块。
	discardAfterWrite bool
	// slotReleased deduplicates host-wide slot release between the event loop
	// and the worker's shutdown path. | slotReleased 在事件循环与协程停机路径之间
	// 去重主机级名额释放。
	slotReleased atomic.Bool
	// pending holds out-of-order chunks within the bounded receive window. For a
	// staged image it owns a private copy of the bytes; for a memory image the
	// bytes are already copied to snap.Data at their offset and only the length
	// is retained. | pending 持有有界接收窗口内的乱序分块。磁盘暂存镜像持有字节的
	// 私有副本；内存镜像的字节已按偏移写入 snap.Data，只保留长度。
	pending      map[uint64]pendingSnapshotChunk
	pendingBytes int
	// lastProgress is when the last chunk was accepted. It drives the inactivity
	// TTL that releases the host slot when a sender disappears. | lastProgress 是
	// 最近接受分块的时间，用于驱动无进展 TTL，在发送方消失时释放主机级名额。
	lastProgress time.Time
	timer        *time.Timer
}

// pendingSnapshotChunk is one buffered out-of-order chunk. | pendingSnapshotChunk
// 是一个缓存的乱序分块。
type pendingSnapshotChunk struct {
	data []byte
	size int
}

// Chunk window and inactivity bounds. The sender keeps at most eight chunks and
// 32 MiB in flight; the receiver buffers at most the same count and byte budget
// of out-of-order data. Both bounds are independent of the image size, so a
// malicious or stalled peer cannot grow memory without limit. | 分块窗口与无进展
// 上限。发送方最多在途 8 个分块和 32 MiB；接收方最多缓存同样数量与字节预算的乱序
// 数据。两个上限均与镜像大小无关，恶意或停滞对端无法无界增长内存。
const (
	snapshotChunkWindowChunks  = 8
	snapshotChunkWindowBytes   = 32 << 20
	snapshotChunkPendingChunks = snapshotChunkWindowChunks
	// snapshotInitialCapacity bounds the payload memory reserved before any
	// chunk arrives. | snapshotInitialCapacity 限制首个分块到达前预留的负载内存。
	snapshotInitialCapacity     = 4 << 20
	snapshotChunkPendingBytes   = snapshotChunkWindowBytes
	snapshotReassemblyIdleTicks = 60
)

// snapshotStageRequest asks the staging worker to write one chunk. data is owned
// by the worker until the completion is queued. | snapshotStageRequest 请求暂存
// 协程写入一个分块。data 在完成结果入队前归协程所有。
type snapshotStageRequest struct {
	inc    *incomingSnapshot
	data   []byte
	offset uint64
	last   bool
}

// snapshotStageResult reports one completed staging write or one inactivity
// expiry. | snapshotStageResult 报告一次完成的暂存写入或一次无进展过期。
type snapshotStageResult struct {
	inc    *incomingSnapshot
	from   NodeID
	term   uint64
	index  uint64
	offset uint64
	n      int
	err    error
	last   bool
	closed bool
	// expire carries a transfer whose inactivity timer fired. | expire 携带无进展
	// 定时器触发的传输。
	expire *incomingSnapshot
}

// snapshotChunkPlan caches the fixed header/configuration overhead and chunk
// limit for one image transfer, plus the per-peer send window. | snapshotChunkPlan
// 缓存一次镜像传输的固定头部/配置开销、分块上限以及每对端的发送窗口。
type snapshotChunkPlan struct {
	windows map[NodeID]*snapshotChunkWindow
	// prefetch holds the per-peer read-ahead readers for the current image. |
	// prefetch 持有当前镜像每对端的预读读取协程。
	prefetch map[NodeID]*snapshotChunkPrefetch
	// roleState/roleTerm record the leadership context the readers were
	// started in. A state or term change resets every peer's progress, so any
	// reader still running belongs to a dead transfer and is reaped. |
	// roleState/roleTerm 记录读取协程启动时的领导上下文。状态或任期变化会重置每个
	// 对端进度，仍在运行的读取协程都属于已死传输，会被回收。
	roleState State
	roleTerm  uint64
	index     uint64
	term      uint64
	limit     int
	valid     bool
}

// snapshotChunkWindow tracks the bounded in-flight window for one peer. | snapshotChunkWindow
// 跟踪一个对端的有界在途窗口。
type snapshotChunkWindow struct {
	inflight map[uint64]uint64
	next     uint64
	bytes    uint64
	window   int
	max      int
	probe    bool
}

// snapshotLoadKey identifies the image a whole-snapshot load is reading. |
// snapshotLoadKey 标识整镜像加载正在读取的镜像。
type snapshotLoadKey struct {
	index uint64
	term  uint64
}

// snapshotLoadRequest asks the bounded loader goroutine to read and verify a
// file-backed image for one peer. | snapshotLoadRequest 请求有界加载协程为一个对端
// 读取并校验文件镜像。
type snapshotLoadRequest struct {
	snap *Snapshot
	key  snapshotLoadKey
	to   NodeID
	term uint64
}

// acquireSnapshotSlot reserves one host-wide chunked-install slot. It returns
// false immediately when every slot is busy; the leader retries later. |
// acquireSnapshotSlot 预留一个主机级分块安装名额。所有名额繁忙时立即返回 false，
// 由领导者稍后重试。
func (n *Node) acquireSnapshotSlot() bool {
	slots := n.cfg.snapshotSlots
	if slots == nil {
		return true
	}
	select {
	case slots <- struct{}{}:
		return true
	default:
		return false
	}
}

// releaseSnapshotSlot returns one host-wide install slot. | releaseSnapshotSlot
// 归还一个主机级安装名额。
func (n *Node) releaseSnapshotSlot() {
	slots := n.cfg.snapshotSlots
	if slots == nil {
		return
	}
	select {
	case <-slots:
	default:
	}
}

// discardIncomingSnapshot drops a partial reassembly and releases its slot. A
// staging write already in flight keeps ownership of the stage; the completion
// handler finishes the cleanup so the event loop never closes a file under the
// writer. | discardIncomingSnapshot 丢弃未完成的重组并释放其名额。已开始的暂存
// 写仍持有 stage；完成处理负责收尾，事件循环绝不会在写入期间关闭文件。
func (n *Node) discardIncomingSnapshot() {
	n.discardIncoming(false)
}

// discardIncoming is discardIncomingSnapshot with an optional force used after
// the staging worker has stopped. | discardIncoming 是带强制选项的
// discardIncomingSnapshot，供暂存协程停止后使用。
func (n *Node) discardIncoming(force bool) {
	inc := n.incomingSnapshot
	if inc == nil {
		return
	}
	if inc.writeInFlight && !force {
		inc.discardAfterWrite = true
		n.stopIncomingSnapshotTimer(inc)
		return
	}
	n.incomingSnapshot = nil
	n.stopIncomingSnapshotTimer(inc)
	if inc.stage != nil {
		_ = inc.stage.Close()
		_ = os.Remove(inc.stage.Name())
		inc.stage = nil
	}
	if inc.image != nil {
		inc.image.Abort()
		inc.image = nil
	}
	inc.pending = nil
	inc.pendingBytes = 0
	n.releaseIncomingSlot(inc)
}

// stopIncomingSnapshotTimer cancels the inactivity timer of a transfer. |
// stopIncomingSnapshotTimer 取消传输的无进展定时器。
func (n *Node) stopIncomingSnapshotTimer(inc *incomingSnapshot) {
	if inc == nil || inc.timer == nil {
		return
	}
	inc.timer.Stop()
	inc.timer = nil
}

// snapshotReassemblyTTL returns the inactivity deadline for a partial
// reassembly. It is derived from the tick interval but bounded so tiny test
// ticks do not expire a healthy slow link and very coarse ticks do not pin a
// host slot for minutes. | snapshotReassemblyTTL 返回部分重组的无进展截止时间。
// 它由 tick 间隔推导但有上下界，避免极小测试 tick 让健康慢链路过期，也避免粗粒度
// tick 长时间占住主机级名额。
func (n *Node) snapshotReassemblyTTL() time.Duration {
	interval := n.tickInterval
	if interval <= 0 {
		interval = n.cfg.TickInterval
	}
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	ttl := time.Duration(snapshotReassemblyIdleTicks) * interval
	if ttl < 5*time.Second {
		ttl = 5 * time.Second
	}
	if ttl > time.Minute {
		ttl = time.Minute
	}
	return ttl
}

// armIncomingSnapshotTimer starts or restarts the inactivity timer of one
// transfer. The callback only enqueues an expiry result; all state changes stay
// on the Raft event loop. | armIncomingSnapshotTimer 启动或重启一个传输的无进展
// 定时器。回调只入队过期结果；所有状态变更仍发生在 Raft 事件循环上。
func (n *Node) armIncomingSnapshotTimer(inc *incomingSnapshot) {
	if inc == nil {
		return
	}
	ttl := n.snapshotReassemblyTTL()
	inc.lastProgress = time.Now()
	if inc.timer == nil {
		inc.timer = time.AfterFunc(ttl, func() {
			n.expireIncomingSnapshot(inc)
		})
		return
	}
	inc.timer.Reset(ttl)
}

// expireIncomingSnapshot queues an inactivity expiry for the event loop. |
// expireIncomingSnapshot 为事件循环入队一次无进展过期。
func (n *Node) expireIncomingSnapshot(inc *incomingSnapshot) {
	result := snapshotFileResult{stage: &snapshotStageResult{expire: inc}}
	select {
	case n.snapshotFileCh <- result:
	case <-n.stopCh:
	}
}

// releaseIncomingSlot returns the host-wide install slot exactly once. Both the
// event loop and the worker's shutdown path may observe the transfer. |
// releaseIncomingSlot 恰好归还一次主机级安装名额。事件循环与协程停机路径都可能
// 观察到该传输。
func (n *Node) releaseIncomingSlot(inc *incomingSnapshot) {
	if inc == nil || !inc.slot {
		return
	}
	if inc.slotReleased.CompareAndSwap(false, true) {
		n.releaseSnapshotSlot()
	}
}

// snapshotSize returns the payload size of a snapshot. | snapshotSize 返回快照负载
// 大小。
func (n *Node) snapshotSize(snap *Snapshot) int64 {
	if snap == nil {
		return 0
	}
	if snap.Data != nil {
		return int64(len(snap.Data))
	}
	return snap.dataSize
}

// snapshotChunkOverheadFor returns the conservative fixed overhead reserved for
// message framing, snapshot metadata and the configuration. The configuration is
// encoded once per transfer by the cache below; tests can substitute a counter. |
// snapshotChunkOverheadFor 返回为消息帧、快照元数据与配置预留的保守固定开销。配置
// 由下面的缓存按传输编码一次；测试可替换为计数器。
func (n *Node) snapshotChunkOverheadFor(conf ConfState) int {
	if n.snapshotChunkOverhead != nil {
		return n.snapshotChunkOverhead(conf)
	}
	overhead := 512 + len(appendConfState(nil, conf))
	for _, p := range conf.Addresses {
		overhead += len(p.Addr)
	}
	return overhead
}

// snapshotChunkLimitFor returns the cached chunk limit for an image, computing
// it (and its configuration overhead) once per transfer identity. |
// snapshotChunkLimitFor 返回镜像的缓存分块上限；每个传输身份只计算一次上限及其配置
// 开销。
func (n *Node) snapshotChunkLimitFor(snap *Snapshot) int {
	if snap == nil {
		return 0
	}
	if n.snapshotChunkPlan.valid &&
		n.snapshotChunkPlan.index == snap.Index && n.snapshotChunkPlan.term == snap.Term {
		return n.snapshotChunkPlan.limit
	}
	limit := n.snapshotChunkLimit(snap)
	// The cached image identity changed: windows and readers describe the old
	// image and must not be reused for the new one. | 缓存镜像身份变化：窗口与读取
	// 协程描述的是旧镜像，不得复用于新镜像。
	n.stopAllSnapshotChunkPrefetches()
	n.snapshotChunkPlan.windows = nil
	n.snapshotChunkPlan.index = snap.Index
	n.snapshotChunkPlan.term = snap.Term
	n.snapshotChunkPlan.limit = limit
	n.snapshotChunkPlan.valid = true
	return limit
}

// snapshotChunkLimit returns the payload bytes that fit one chunk, reduced for
// transports with a hard frame limit. Zero means chunking is unusable. |
// snapshotChunkLimit 返回单个分块可承载的负载字节数；对具有硬帧上限的传输会相应
// 缩小。零表示分块不可用。
func (n *Node) snapshotChunkLimit(snap *Snapshot) int {
	total := n.snapshotSize(snap)
	limit := n.snapshotChunkBytes
	auto := limit <= 0
	if auto {
		limit = n.snapshotAutoChunkBytes
		if limit <= 0 {
			return 0
		}
	}
	frame := 0
	if limiter, ok := n.transport.(interface{ FrameLimit() int64 }); ok {
		frame = int(limiter.FrameLimit())
	}
	// Leave room for the message header, snapshot metadata, configuration and
	// framing. The estimate is deliberately conservative. | 为消息头、快照元数据、
	// 配置与帧格式预留空间；估算有意保守。
	overhead := n.snapshotChunkOverheadFor(snap.ConfState)
	if auto && total <= int64(limit) && !(frame > 0 && total+int64(overhead) > int64(frame)) {
		// The automatic path only splits an image that either exceeds the
		// configured threshold or cannot fit one transport frame. | 自动路径只拆分
		// 超过配置阈值或无法放入单个传输帧的镜像。
		return 0
	}
	if frame <= 0 {
		return limit
	}
	if frame-overhead < limit {
		limit = frame - overhead
	}
	return limit
}

// snapshotChunkData returns size payload bytes at offset from an in-memory or
// file-backed image. | snapshotChunkData 从内存或文件镜像返回 offset 处 size 字节
// 负载。
func (n *Node) snapshotChunkData(snap *Snapshot, offset uint64, size int) ([]byte, error) {
	if snap == nil {
		return nil, errs.Detail(ErrCorrupt, "nil snapshot")
	}
	total := uint64(n.snapshotSize(snap))
	if offset > total || uint64(size) > total-offset {
		return nil, errs.Detail(ErrCorrupt,
			"snapshot chunk offset %d size %d beyond %d | 快照分块越界", offset, size, total)
	}
	if size == 0 {
		return nil, nil
	}
	if snap.Data != nil {
		end := offset + uint64(size)
		return snap.Data[offset:end], nil
	}
	if snap.file == "" {
		return nil, errs.Detail(ErrCorrupt,
			"snapshot %d/%d has no image data | 快照缺少镜像数据", snap.Index, snap.Term)
	}
	if snap.crypto == nil {
		if store, ok := n.storage.(*FileStorage); ok &&
			store.cipher.encrypts(EncryptSnapshots) && !store.cipher.allowPlaintextFiles {
			return nil, errs.Detail(ErrInvalidConfig,
				"plaintext snapshot with snapshot encryption enabled | 启用快照加密时遇到明文快照")
		}
	}
	if snap.crypto != nil {
		return readSnapshotRange(snap, offset, uint64(size))
	}
	f, err := os.Open(snap.file)
	if err != nil {
		return nil, errs.Wrap(err, ErrStorage)
	}
	defer f.Close()
	if _, err := f.Seek(snap.dataOffset+int64(offset), io.SeekStart); err != nil {
		return nil, errs.Wrap(err, ErrStorage)
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, errs.Wrap(err, ErrStorage)
	}
	return buf, nil
}

// startChunkedSnapshot begins a windowed, ack-gated chunk transfer. The window
// starts at one chunk and grows only while acknowledgements prove contiguous
// progress, so an old follower that only supports stop-and-wait still works and
// a healthy one reaches up to eight outstanding chunks. | startChunkedSnapshot
// 开始带窗口的逐块确认传输。窗口从一块开始，只有在确认证明连续进展时才增长，因此仅
// 支持停等的旧跟随者仍可工作，健康跟随者可达到最多 8 个在途分块。
