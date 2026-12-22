package raft

import (
	"io"
	"os"
	"sync/atomic"
	"time"

	"github.com/shibingli/ydx/errs"
	ydlog "github.com/shibingli/ydx/log"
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
	snapshotChunkWindowChunks   = 8
	snapshotChunkWindowBytes    = 32 << 20
	snapshotChunkPendingChunks  = snapshotChunkWindowChunks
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
	index   uint64
	term    uint64
	limit   int
	valid   bool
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
	if plan := n.snapshotChunkPlan; plan.valid && plan.index == snap.Index && plan.term == snap.Term {
		return plan.limit
	}
	limit := n.snapshotChunkLimit(snap)
	n.snapshotChunkPlan = snapshotChunkPlan{index: snap.Index, term: snap.Term, limit: limit, valid: true}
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
func (n *Node) startChunkedSnapshot(to NodeID, snap *Snapshot, total int64) {
	pr := n.progress[to]
	if pr == nil {
		return
	}
	pr.becomesSnapshot(snap.Index)
	pr.snapshotChunked = true
	pr.snapshotInFlight = false
	pr.snapshotOffset = 0
	pr.snapshotSize = uint64(total)
	pr.snapshotErr = nil
	pr.snapshotErrIndex = 0
	pr.lastSnapshotTick = n.tickCount
	pr.snapshotSentAt = n.now()
	limit := n.snapshotChunkLimitFor(snap)
	n.resetSnapshotChunkWindow(to, pr, limit)
	n.logf("info", "raft sending chunked snapshot | raft 发送分块快照",
		ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("peer", uint64(to)),
		ydlog.Uint64("index", snap.Index), ydlog.Int64("bytes", total),
		ydlog.Int("chunk_bytes", limit))
	n.fillSnapshotChunkWindow(to, snap, limit)
}

// snapshotChunkWindowLimit bounds the window count by the in-flight byte
// budget. A 64 MiB chunk still gets one slot so the transfer can progress,
// while small chunks reach the full eight-chunk window. | snapshotChunkWindowLimit
// 按在途字节预算限制窗口数量。64 MiB 分块仍有一个槽位以保证传输推进，小分块可达
// 完整的 8 块窗口。
func snapshotChunkWindowLimit(limit int) int {
	if limit <= 0 {
		return 1
	}
	max := snapshotChunkWindowBytes / limit
	if max < 1 {
		max = 1
	}
	if max > snapshotChunkWindowChunks {
		max = snapshotChunkWindowChunks
	}
	return max
}

// ensureSnapshotChunkWindow returns the per-peer window for the current image,
// resetting it when the cached image identity changed. | ensureSnapshotChunkWindow
// 返回当前镜像的每对端窗口；缓存的镜像身份变化时会重置。
func (n *Node) ensureSnapshotChunkWindow(to NodeID, pr *progress, limit int) *snapshotChunkWindow {
	if n.snapshotChunkPlan.windows == nil {
		n.snapshotChunkPlan.windows = make(map[NodeID]*snapshotChunkWindow, 4)
	}
	max := snapshotChunkWindowLimit(limit)
	w := n.snapshotChunkPlan.windows[to]
	if w == nil {
		w = &snapshotChunkWindow{
			inflight: make(map[uint64]uint64, snapshotChunkWindowChunks),
			next:     pr.snapshotOffset,
			window:   1,
			max:      max,
		}
		n.snapshotChunkPlan.windows[to] = w
		return w
	}
	w.max = max
	if w.window > max {
		w.window = max
	}
	if w.window < 1 {
		w.window = 1
	}
	return w
}

// resetSnapshotChunkWindow clears in-flight state and restarts from the first
// byte the follower has not acknowledged contiguously. | resetSnapshotChunkWindow
// 清除在途状态，并从跟随者尚未连续确认的第一个字节重新开始。
func (n *Node) resetSnapshotChunkWindow(to NodeID, pr *progress, limit int) *snapshotChunkWindow {
	w := n.ensureSnapshotChunkWindow(to, pr, limit)
	for offset := range w.inflight {
		delete(w.inflight, offset)
	}
	w.bytes = 0
	w.next = pr.snapshotOffset
	w.window = 1
	w.probe = false
	return w
}

// fillSnapshotChunkWindow sends chunks until the window is full or the image is
// exhausted. Reading a chunk may touch the filesystem, but each read is bounded
// by the chunk limit; the window only multiplies in-flight network messages,
// never the buffer used to read one chunk. | fillSnapshotChunkWindow 发送分块直到
// 窗口填满或镜像耗尽。读取分块可能访问文件系统，但每次读取都受分块上限约束；窗口只
// 增加在途网络消息，从不增加读取单个分块所用的缓冲。
func (n *Node) fillSnapshotChunkWindow(to NodeID, snap *Snapshot, limit int) {
	pr := n.progress[to]
	if pr == nil || !pr.snapshotChunked || snap == nil {
		return
	}
	if limit <= 0 {
		pr.snapshotInFlight = false
		pr.snapshotErr = errs.Detail(ErrTooLarge,
			"snapshot chunk cannot fit transport frame limit | 快照分块无法适配传输帧上限")
		pr.snapshotErrIndex = snap.Index
		return
	}
	w := n.ensureSnapshotChunkWindow(to, pr, limit)
	total := pr.snapshotSize
	if pr.snapshotOffset > total {
		pr.snapshotOffset = total
	}
	if w.next < pr.snapshotOffset {
		w.next = pr.snapshotOffset
	}
	for len(w.inflight) < w.window && w.bytes < snapshotChunkWindowBytes {
		if w.next >= total {
			if len(w.inflight) == 0 && !w.probe {
				// The payload is complete but the install response was lost. A
				// zero-length chunk makes the follower repeat its contiguous offset
				// without restarting the image. | 负载已完整但安装响应丢失。零长度
				// 分块让跟随者重报其连续偏移，而无需重启镜像。
				n.sendSolo(Message{
					Type: MsgSnapChunk, To: to, Term: n.term,
					LogIndex: total, LogTerm: total,
					Snapshot: &Snapshot{
						Index: snap.Index, Term: snap.Term, ConfState: snap.ConfState,
					},
				})
				w.probe = true
				pr.snapshotSentAt = n.now()
				n.metrics.snapshotChunksOut.Add(1)
			}
			return
		}
		offset := w.next
		size := limit
		if uint64(size) > total-offset {
			size = int(total - offset)
		}
		data, err := n.snapshotChunkData(snap, offset, size)
		if err != nil {
			pr.snapshotInFlight = false
			pr.snapshotErr = err
			pr.snapshotErrIndex = snap.Index
			n.logf("error", "raft cannot read snapshot chunk | raft 无法读取快照分块",
				ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("peer", uint64(to)),
				ydlog.Uint64("snapshot", snap.Index), ydlog.Uint64("offset", offset),
				ydlog.Err(err))
			return
		}
		if len(w.inflight) > 0 && w.bytes+uint64(len(data)) > snapshotChunkWindowBytes {
			return
		}
		n.sendSolo(Message{
			Type: MsgSnapChunk, To: to, Term: n.term,
			LogIndex: offset, LogTerm: total,
			Snapshot: &Snapshot{
				Index: snap.Index, Term: snap.Term, ConfState: snap.ConfState, Data: data,
			},
		})
		w.inflight[offset] = uint64(len(data))
		w.bytes += uint64(len(data))
		w.next = offset + uint64(len(data))
		pr.snapshotInFlight = true
		pr.snapshotSentAt = n.now()
		n.metrics.snapshotChunksOut.Add(1)
	}
}

// sendSnapshotChunk continues a chunk transfer, filling the window from the
// next unacknowledged chunk. | sendSnapshotChunk 继续分块传输，从下一个未确认分块
// 开始填充窗口。
func (n *Node) sendSnapshotChunk(to NodeID, snap *Snapshot, limit int) {
	pr := n.progress[to]
	if pr == nil || !pr.snapshotChunked || snap == nil {
		return
	}
	n.fillSnapshotChunkWindow(to, snap, limit)
}

// retrySnapshotChunks restarts a window after an acknowledgement timeout or a
// lost chunk, resending from the first byte the follower has not confirmed. |
// retrySnapshotChunks 在确认超时或丢块后重启窗口，从跟随者尚未确认的第一个字节重发。
func (n *Node) retrySnapshotChunks(to NodeID, snap *Snapshot, limit int) {
	pr := n.progress[to]
	if pr == nil || !pr.snapshotChunked || snap == nil {
		return
	}
	n.resetSnapshotChunkWindow(to, pr, limit)
	n.fillSnapshotChunkWindow(to, snap, limit)
}

// dropSnapshotChunkWindow forgets one peer's send window when its transfer
// ends or is superseded. | dropSnapshotChunkWindow 在传输结束或被取代时忘记一个
// 对端的发送窗口。
func (n *Node) dropSnapshotChunkWindow(to NodeID) {
	if n.snapshotChunkPlan.windows == nil {
		return
	}
	delete(n.snapshotChunkPlan.windows, to)
}

// handleSnapshotChunkResp advances a chunk transfer. Windowed acknowledgements
// may arrive out of order and duplicates are harmless: every acknowledged
// range is removed, contiguous progress advances the restart cursor, and an
// unknown offset is ignored so a forged response cannot skip chunks. |
// handleSnapshotChunkResp 推进分块传输。窗口确认可以乱序且重复无害：每个已确认区间
// 都会被移除，连续进展推进重启游标，未知偏移被忽略，伪造响应因此无法跳过任何分块。
func (n *Node) handleSnapshotChunkResp(m *Message) {
	if n.state != StateLeader {
		return
	}
	if m.Term > n.term {
		n.becomeFollower(m.Term, 0, true)
		return
	}
	if m.Term < n.term {
		return
	}
	pr := n.progress[m.From]
	if pr == nil || !pr.snapshotChunked || pr.state != snapshot {
		return
	}
	if m.Commit != pr.pendingSnapshot || m.LogIndex > pr.snapshotSize {
		return
	}
	snap := n.latestSnapshot
	if snap == nil || snap.Index != pr.pendingSnapshot {
		return
	}
	w := n.snapshotChunkPlan.windows[m.From]
	known := false
	if w != nil {
		if end, ok := w.inflight[m.LogIndex]; ok {
			known = true
			delete(w.inflight, m.LogIndex)
			if w.bytes >= end {
				w.bytes -= end
			} else {
				w.bytes = 0
			}
			if m.Index >= m.LogIndex+end && m.Index <= pr.snapshotSize {
				// Contiguous progress proves the receiver keeps up; widen slowly
				// so a burst never outruns a slow follower or an old receiver. |
				// 连续进展证明接收方跟得上；缓慢扩大窗口，避免突发超过慢速跟随者或
				// 旧接收方。
				if w.window < w.max {
					w.window++
				}
			} else if m.Index < m.LogIndex+end {
				w.window = 1
			}
		} else if m.LogIndex == pr.snapshotOffset {
			// A stop-and-wait follower or a retransmitted chunk acknowledges the
			// restart cursor itself. | 停等跟随者或重传分块确认的是重启游标本身。
			known = true
			w.probe = false
		} else if m.LogIndex == pr.snapshotSize {
			// Liveness probe response. | 存活探测响应。
			known = true
			w.probe = false
		}
	} else if m.LogIndex == pr.snapshotOffset {
		known = true
	}
	if !known {
		return
	}
	pr.recentActive = true
	pr.snapshotInFlight = false
	if w != nil {
		// A contiguous offset covers every earlier range, even if its own
		// acknowledgement was lost. | 连续偏移覆盖所有更早区间，即使其确认消息丢失。
		for offset, size := range w.inflight {
			if m.Index >= offset+size {
				delete(w.inflight, offset)
				if w.bytes >= size {
					w.bytes -= size
				} else {
					w.bytes = 0
				}
			}
		}
		if m.Index > w.next {
			// The follower cannot have received bytes the leader never sent. |
			// 跟随者不可能收到领导者从未发送的字节。
			m.Index = w.next
		}
		if m.Index > pr.snapshotSize {
			m.Index = pr.snapshotSize
		}
	}
	if m.Index > pr.snapshotOffset {
		pr.snapshotOffset = m.Index
	}
	if pr.snapshotOffset >= pr.snapshotSize {
		// The final chunk is received. Wait for MsgSnapResp; heartbeat retries
		// send the liveness probe if the response was lost. | 最后一块已收到。等待
		// MsgSnapResp；若响应丢失，心跳重试会发送存活探测。
		pr.snapshotSentAt = n.now()
		pr.snapshotInFlight = false
		return
	}
	if w != nil {
		if len(w.inflight) == 0 && w.next > pr.snapshotOffset {
			// Nothing is outstanding but bytes remain: a chunk or its
			// acknowledgement was lost. Restart from the first missing byte. |
			// 没有在途分块但仍有缺失字节：分块或其确认丢失。从第一个缺失字节重启。
			w.next = pr.snapshotOffset
			w.window = 1
			w.probe = false
		}
		n.fillSnapshotChunkWindow(m.From, snap, n.snapshotChunkLimitFor(snap))
		return
	}
	n.retrySnapshotChunks(m.From, snap, n.snapshotChunkLimitFor(snap))
}

// handleSnapshotChunk accepts one chunk and installs the image when complete.
// | handleSnapshotChunk 接收一个分块，并在完整时安装镜像。
func (n *Node) handleSnapshotChunk(m *Message) {
	if m.Snapshot == nil {
		return
	}
	if m.Term < n.term {
		return
	}
	snap := m.Snapshot
	// Bound the snapshot metadata before adopting the term or allocating the
	// reassembly buffer. Invalid chunks leave term, leader and configuration
	// untouched. | 在采用任期或分配重组缓冲前约束快照元数据。非法分块不会改变任期、
	// 领导者或配置。
	if snap.Index == 0 || snap.Index > maxCounter || snap.Term == 0 || snap.Term > maxCounter ||
		snap.Term > m.Term {
		return
	}
	offset := m.LogIndex
	total := m.LogTerm
	if total > uint64(n.maxSnapshotReceive) || offset > total {
		n.send(Message{Type: MsgSnapResp, To: m.From, Term: n.term, Reject: true,
			Index: n.committed, LogIndex: snap.Index})
		return
	}
	if m.Term > n.term {
		n.becomeFollower(m.Term, m.From, true)
	} else {
		if n.state != StateFollower {
			n.becomeFollower(n.term, m.From, false)
		}
		n.setLeader(m.From)
		n.resetElection()
	}
	n.metrics.snapshotChunksIn.Add(1)
	if snap.Index <= n.committed {
		// Report all-bytes-received only while the image is actually being
		// installed: the durable persist callback will then send MsgSnapResp.
		// Once the install completes, the original MsgSnapResp may have been
		// dropped; a chunk ack alone would leave the leader's progress in snapshot
		// state forever, because it waits for MsgSnapResp after next >= size.
		// Re-send MsgSnapResp so snapshotDone can finish the transfer. | 仅在镜像
		// 确实仍在安装时报告“已收到全部字节”：持久化回调随后会发送 MsgSnapResp。
		// 安装完成后原始 MsgSnapResp 可能已丢失；仅回分块确认会让领导者的复制进度永远
		// 停在 snapshot 状态（next >= size 后它在等待 MsgSnapResp）。应重发
		// MsgSnapResp，让 snapshotDone 结束传输。
		if n.incomingSnapshot == nil && snap.Index == n.installingSnapshotIndex &&
			snap.Index > n.durableSnapshotIndex {
			n.sendSnapshotChunkResp(m.From, total, offset, snap.Index)
			return
		}
		n.send(Message{Type: MsgSnapResp, To: m.From, Term: n.term,
			Index: snap.Index, LogIndex: snap.Index})
		return
	}
	if n.installingSnapshotIndex == snap.Index && n.durableSnapshotIndex < snap.Index {
		// The image is complete and its finalize (fsync/rename) or marker write
		// is still in flight. Report all bytes received so the leader waits for
		// the install response instead of restarting the transfer. | 镜像已完整，
		// 定稿（fsync/重命名）或标记写入仍在进行。报告已收到全部字节，让领导者等待安装
		// 响应，而不是重启传输。
		n.sendSnapshotChunkResp(m.From, total, offset, snap.Index)
		return
	}
	if offset == total && total > 0 && len(snap.Data) == 0 {
		// Liveness probe: the leader finished sending but did not see the install
		// response. Ask it to restart from what we are still missing. |
		// 存活探测：领导者已发送完毕但未看到安装响应。让它从仍缺失的位置重启。
		if inc := n.incomingSnapshot; inc != nil && inc.from == m.From && inc.term == m.Term &&
			inc.snap.Index == snap.Index && inc.snap.Term == snap.Term {
			n.sendSnapshotChunkResp(m.From, inc.received, offset, snap.Index)
		} else {
			n.sendSnapshotChunkResp(m.From, 0, offset, snap.Index)
		}
		return
	}
	inc := n.incomingSnapshot
	match := inc != nil && inc.from == m.From && inc.term == m.Term &&
		inc.snap.Index == snap.Index && inc.snap.Term == snap.Term && inc.total == total
	if match {
		// The configuration is validated once, when the transfer starts. Later
		// chunks only need to prove it did not change; re-encoding and fully
		// revalidating a multi-megabyte configuration on every chunk would let a
		// peer turn one image into gigabytes of validation work. | 配置在传输开始时
		// 只校验一次。后续分块只需证明它没有变化；对每个分块重新编码并完整校验数兆字节
		// 的配置，会让一个镜像变成数 GB 的校验工作。
		if !confStateEqual(inc.snap.ConfState, snap.ConfState) {
			n.discardIncomingSnapshot()
			n.sendSnapshotChunkResp(m.From, 0, offset, snap.Index)
			return
		}
	} else if offset != 0 {
		n.sendSnapshotChunkResp(m.From, 0, offset, snap.Index)
		return
	}
	if !match {
		if err := validateConfState(snap.ConfState); err != nil {
			n.send(Message{Type: MsgSnapResp, To: m.From, Term: n.term, Reject: true,
				Index: n.committed, LogIndex: snap.Index})
			return
		}
		// A stale partial image from another sender/term/index must release its
		// slot before the new one is reserved. | 来自其它发送者/任期/索引的过期
		// 部分镜像必须先释放名额，再预留新名额。
		n.discardIncomingSnapshot()
		if !n.acquireSnapshotSlot() {
			// Every host-wide slot is busy. Ask the leader to restart from zero
			// later instead of allocating another image. | 主机级名额已满。让领导者
			// 稍后从零重试，而不是再分配一个镜像。
			n.sendSnapshotChunkResp(m.From, 0, offset, snap.Index)
			return
		}
		var stage SnapshotStage
		var imageStage SnapshotImageStage
		var err error
		if stager, ok := n.storage.(SnapshotImageStager); ok && stager.SnapshotImagesEncrypted() {
			// Encrypted installs stage the final image directly: every chunk is
			// sealed as it arrives, so the temporary file never holds plaintext and
			// the marker path does not rewrite the payload. | 加密安装直接暂存最终
			// 镜像：每个分块到达即被封装，临时文件从不保存明文，标记路径也不再重写
			// 负载。
			imageStage, err = stager.StageSnapshotImage(&Snapshot{
				Index: snap.Index, Term: snap.Term, ConfState: snap.ConfState.clone(),
			})
			if err != nil {
				n.releaseSnapshotSlot()
				n.sendSnapshotChunkResp(m.From, 0, offset, snap.Index)
				return
			}
			stage = imageStage
		} else if stager, ok := n.storage.(SnapshotStager); ok {
			stage, err = stager.StageSnapshot(snap.Index, snap.Term)
			if err != nil {
				n.releaseSnapshotSlot()
				n.sendSnapshotChunkResp(m.From, 0, offset, snap.Index)
				return
			}
		}
		if stage != nil {
			inc = &incomingSnapshot{
				from: m.From, term: m.Term, total: total, slot: true, stage: stage,
				image: imageStage,
				snap: &Snapshot{
					Index:     snap.Index,
					Term:      snap.Term,
					ConfState: snap.ConfState.clone(),
					file:      stage.Name(),
					dataSize:  int64(total),
				},
			}
		} else {
			inc = &incomingSnapshot{
				from: m.From, term: m.Term, total: total, slot: true,
				snap: &Snapshot{
					Index:     snap.Index,
					Term:      snap.Term,
					ConfState: snap.ConfState.clone(),
					Data:      make([]byte, int(total)),
				},
			}
		}
		n.incomingSnapshot = inc
		n.armIncomingSnapshotTimer(inc)
	}
	if offset < inc.received {
		// An already delivered or duplicate chunk only refreshes the sender's
		// window bookkeeping; it must not regress the receive cursor. |
		// 已投递或重复分块只刷新发送方窗口记账，不得让接收游标回退。
		n.sendSnapshotChunkResp(m.From, inc.received, offset, snap.Index)
		return
	}
	if offset > inc.total || uint64(len(snap.Data)) > inc.total-offset {
		// A chunk beyond the declared payload is a malformed image, not a window
		// gap: drop the partial image so the leader restarts cleanly. | 超出声明
		// 负载的分块属于畸形镜像而非窗口缺口：丢弃部分镜像，让领导者干净重启。
		n.discardIncomingSnapshot()
		n.sendSnapshotChunkResp(m.From, 0, offset, snap.Index)
		return
	}
	if len(snap.Data) == 0 && offset < inc.total {
		// Zero-length chunks only exist as the completed-transfer liveness probe,
		// handled above. | 零长度分块只作为已完成传输的存活探测存在，上面已处理。
		n.sendSnapshotChunkResp(m.From, inc.received, offset, snap.Index)
		return
	}
	if !n.bufferIncomingChunk(inc, offset, snap.Data) {
		// The bounded out-of-order window or the staging worker is full. Report
		// the contiguous cursor and let the leader retry this chunk later. |
		// 有界乱序窗口或暂存协程已满。报告连续游标，让领导者稍后重试该分块。
		n.sendSnapshotChunkResp(m.From, inc.received, offset, snap.Index)
		return
	}
	n.armIncomingSnapshotTimer(inc)
	if inc.stage != nil {
		n.drainStagedSnapshotChunks(inc)
		if _, buffered := inc.pending[offset]; !buffered {
			// This chunk was handed to the staging worker; its completion sends
			// the acknowledgement after the bytes reach disk. | 该分块已交给暂存
			// 协程；字节落盘后由完成结果发送确认。
			return
		}
		n.sendSnapshotChunkResp(m.From, inc.received, offset, snap.Index)
		return
	}
	inc.advancePendingMemory()
	n.sendSnapshotChunkResp(m.From, inc.received, offset, snap.Index)
	if inc.received == inc.total {
		complete := inc.snap
		n.discardIncomingSnapshot()
		n.handleSnapshot(&Message{Type: MsgSnap, From: m.From, To: n.id,
			Term: m.Term, Snapshot: complete})
	}
}

// bufferIncomingChunk stores one chunk at its offset inside the bounded
// out-of-order window. A memory image copies the bytes directly into the
// preallocated payload and records only the length; a staged image retains a
// private copy until the staging worker can write it in order. It reports
// false when the chunk must be retried later. | bufferIncomingChunk 在有界乱序窗口
// 内按偏移保存一个分块。内存镜像把字节直接写入预分配负载，只记录长度；磁盘暂存镜像
// 保留私有副本，等暂存协程按序写入。窗口不允许时返回 false，表示稍后重试。
func (n *Node) bufferIncomingChunk(inc *incomingSnapshot, offset uint64, data []byte) bool {
	if inc.writeInFlight && offset == inc.writeOffset {
		return false
	}
	if inc.pending == nil {
		inc.pending = make(map[uint64]pendingSnapshotChunk, snapshotChunkPendingChunks)
	}
	if _, ok := inc.pending[offset]; ok {
		return false
	}
	if len(inc.pending) >= snapshotChunkPendingChunks {
		return false
	}
	if inc.stage == nil {
		end := offset + uint64(len(data))
		if end > inc.total {
			return false
		}
		copy(inc.snap.Data[offset:end], data)
		inc.pending[offset] = pendingSnapshotChunk{size: len(data)}
		return true
	}
	if inc.pendingBytes+len(data) > snapshotChunkPendingBytes {
		// The bound is strict even for the first buffered chunk: a leader that
		// sends a chunk larger than the window budget out of order is asked to
		// retry contiguously instead of growing receiver memory. | 该上限对首个
		// 缓存分块同样严格：乱序发送超出窗口预算分块的领导者会被要求按连续偏移重试，
		// 而不是让接收方增长内存。
		return false
	}
	copied := append([]byte(nil), data...)
	inc.pending[offset] = pendingSnapshotChunk{data: copied, size: len(copied)}
	inc.pendingBytes += len(copied)
	return true
}

// advancePendingMemory applies every buffered memory chunk that became
// contiguous and advances received. The payload bytes were copied at arrival,
// so only lengths move here. | advancePendingMemory 应用所有已连续的缓存内存分块并
// 推进 received。负载字节在到达时已复制，这里只推进长度。
func (inc *incomingSnapshot) advancePendingMemory() {
	for {
		p, ok := inc.pending[inc.received]
		if !ok {
			inc.dropStalePending()
			return
		}
		delete(inc.pending, inc.received)
		inc.received += uint64(p.size)
	}
}

// dropStalePending releases buffered chunks that a contiguous write already
// covered, so a duplicate or a retried boundary cannot pin window memory. |
// dropStalePending 释放已连续写入覆盖的缓存分块，避免重复或重试边界长期占用窗口
// 内存。
func (inc *incomingSnapshot) dropStalePending() {
	for offset, p := range inc.pending {
		if offset < inc.received {
			delete(inc.pending, offset)
			inc.pendingBytes -= len(p.data)
		}
	}
}

// drainStagedSnapshotChunks submits the next contiguous buffered chunk to the
// staging worker. Only one write is outstanding at a time, so the disk queue
// stays bounded and the event loop never writes a stage file itself. |
// drainStagedSnapshotChunks 把下一个连续缓存分块提交给暂存协程。同时只有一个写入，
// 因此磁盘队列有界，事件循环本身从不写暂存文件。
func (n *Node) drainStagedSnapshotChunks(inc *incomingSnapshot) {
	if inc.stage == nil || inc.writeInFlight {
		return
	}
	p, ok := inc.pending[inc.received]
	if !ok {
		return
	}
	delete(inc.pending, inc.received)
	inc.pendingBytes -= len(p.data)
	req := snapshotStageRequest{
		inc: inc, data: p.data, offset: inc.received,
		last: inc.received+uint64(p.size) == inc.total,
	}
	select {
	case n.snapshotStageCh <- req:
		inc.writeInFlight = true
		inc.writeOffset = req.offset
	default:
		// The worker is busy with another transfer; keep the chunk buffered. |
		// 协程正忙于其它传输；保留该分块在缓冲中。
		inc.pending[inc.received] = p
		inc.pendingBytes += len(p.data)
	}
}

// drainSnapshotStageResults discards staged writes whose completion never
// reached the event loop before shutdown. Without this, a completed transfer
// whose result is still buffered would leak its temporary file. | drainSnapshotStageResults
// 丢弃停机前从未到达事件循环的暂存写完成结果。否则已完成但结果仍在缓冲中的传输会
// 泄漏临时文件。
func (n *Node) drainSnapshotStageResults() {
	for {
		select {
		case res := <-n.snapshotFileCh:
			if res.stage == nil {
				continue
			}
			inc := res.stage.inc
			if inc == nil {
				inc = res.stage.expire
			}
			if inc == nil {
				continue
			}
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
		default:
			return
		}
	}
}

// snapshotStageLoop writes inbound chunks to their staging file outside the
// Raft event loop. It owns the stage while a write is in flight and exits when
// the node stops. | snapshotStageLoop 在 Raft 事件循环之外把入站分块写入暂存
// 文件。写入进行期间它持有 stage，并在节点停止时退出。
func (n *Node) snapshotStageLoop() {
	defer n.wg.Done()
	for {
		select {
		case <-n.stopCh:
			return
		case req := <-n.snapshotStageCh:
			inc := req.inc
			written, err := inc.stage.Write(req.data)
			if err == nil && written != len(req.data) {
				err = io.ErrShortWrite
			}
			closed := false
			if err == nil && req.last && inc.image == nil {
				// The raw staging file must be closed before handleSnapshot takes
				// ownership; an encrypted image stays open for Commit. | 原始暂存
				// 文件必须在 handleSnapshot 接管前关闭；加密镜像保持打开等待 Commit。
				err = inc.stage.Close()
				closed = true
			}
			if err != nil && !closed {
				_ = inc.stage.Close()
				closed = true
			}
			clear(req.data)
			res := &snapshotStageResult{
				inc: inc, from: inc.from, term: inc.term, index: inc.snap.Index,
				offset: req.offset, n: written, err: err, last: req.last, closed: closed,
			}
			select {
			case n.snapshotFileCh <- snapshotFileResult{stage: res}:
			case <-n.stopCh:
				// No event loop remains; release the file and host slot here. |
				// 事件循环已不存在；在此释放文件与主机级名额。
				if !closed && inc.stage != nil {
					_ = inc.stage.Close()
				}
				if inc.stage != nil {
					_ = os.Remove(inc.stage.Name())
				}
				n.releaseIncomingSlot(inc)
				return
			}
		}
	}
}

// handleSnapshotStageCompletion applies one staged write on the event loop. It
// acknowledges the chunk only after the bytes reached the stage file, so a
// stalled disk slows the transfer instead of growing an in-memory queue. |
// handleSnapshotStageCompletion 在事件循环上应用一次暂存写。只有字节到达暂存文件
// 后才确认分块，因此慢盘只会减慢传输，而不会让内存队列增长。
func (n *Node) handleSnapshotStageCompletion(res *snapshotStageResult) {
	if res == nil {
		return
	}
	if res.expire != nil {
		n.expireIncomingSnapshotOnLoop(res.expire)
		return
	}
	if res.inc == nil {
		return
	}
	inc := res.inc
	inc.writeInFlight = false
	stale := n.incomingSnapshot != inc || inc.discardAfterWrite ||
		inc.from != res.from || inc.term != res.term || inc.snap.Index != res.index
	if res.err != nil || stale {
		if n.incomingSnapshot == inc {
			n.incomingSnapshot = nil
		}
		n.stopIncomingSnapshotTimer(inc)
		if inc.stage != nil {
			if !res.closed {
				_ = inc.stage.Close()
			}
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
		if res.err != nil {
			n.sendSnapshotChunkResp(res.from, 0, res.offset, res.index)
		}
		return
	}
	inc.received += uint64(res.n)
	delete(inc.pending, res.offset)
	inc.dropStalePending()
	n.drainStagedSnapshotChunks(inc)
	n.sendSnapshotChunkResp(res.from, inc.received, res.offset, inc.snap.Index)
	if inc.received < inc.total || inc.writeInFlight {
		return
	}
	complete := inc.snap
	image := inc.image
	// The stage is closed (raw) or owned by finalize (encrypted). Detach both so
	// discard cannot close a file that handleSnapshot or Commit now owns. |
	// 原始 stage 已关闭，加密镜像归 finalize 所有。两处都分离，避免 discard 关闭
	// 已由 handleSnapshot 或 Commit 持有的文件。
	inc.stage = nil
	inc.image = nil
	n.incomingSnapshot = nil
	n.stopIncomingSnapshotTimer(inc)
	n.releaseIncomingSlot(inc)
	if image != nil {
		from, term := res.from, res.term
		n.installingSnapshotIndex = res.index
		n.wg.Add(1)
		go n.finalizeIncomingSnapshotImage(image, complete, from, term)
		return
	}
	n.handleSnapshot(&Message{Type: MsgSnap, From: res.from, To: n.id,
		Term: res.term, Snapshot: complete})
}

// expireIncomingSnapshotOnLoop drops a partial reassembly whose sender made no
// progress for a full inactivity window, releasing the host-wide install slot.
// A write already in flight keeps the stage and is dropped on completion. |
// expireIncomingSnapshotOnLoop 丢弃发送方在完整无进展窗口内没有进展的部分重组，
// 释放主机级安装名额。已开始的写入保留 stage，并在完成时丢弃。
func (n *Node) expireIncomingSnapshotOnLoop(inc *incomingSnapshot) {
	if inc == nil || n.incomingSnapshot != inc {
		return
	}
	if time.Since(inc.lastProgress) < n.snapshotReassemblyTTL() {
		// Progress raced the timer; the refreshed timer owns the next deadline. |
		// 进展与定时器竞争；刷新后的定时器负责下一个截止时间。
		return
	}
	if inc.writeInFlight {
		// Never close a stage under its writer; the completion path releases it. |
		// 绝不在写入期间关闭 stage；完成路径会释放它。
		inc.discardAfterWrite = true
		return
	}
	n.discardIncomingSnapshot()
}

// finalizeIncomingSnapshotImage runs the encrypted image Commit (header write,
// fsync, rename and staged registration) outside the Raft event loop and
// reports the result through snapshotFileCh. | finalizeIncomingSnapshotImage 在
// Raft 事件循环之外执行加密镜像 Commit（头部写入、fsync、重命名与暂存登记），并
// 通过 snapshotFileCh 回报结果。
func (n *Node) finalizeIncomingSnapshotImage(image SnapshotImageStage, fallback *Snapshot, from NodeID, term uint64) {
	defer n.wg.Done()
	final, err := image.Commit()
	snap := final
	if snap == nil {
		snap = fallback
	}
	result := snapshotFileResult{snap: snap, err: err, to: from, term: term}
	if snap != nil {
		result.key = snapshotLoadKey{index: snap.Index, term: snap.Term}
	}
	// Prefer the stop path when shutdown already began so a committed image is
	// never left registered without the marker that would reference it. | 停机已
	// 开始时优先走停止路径，避免已提交镜像在没有标记引用的情况下仍被登记。
	select {
	case <-n.stopCh:
		if err == nil && final != nil {
			n.discardFinalizedSnapshot(final)
		}
		return
	default:
	}
	select {
	case n.snapshotFileCh <- result:
	case <-n.stopCh:
		// No event loop remains to write the marker; a committed image is
		// unreferenced garbage. | 事件循环已退出，无人写入标记；已提交镜像属于无引用
		// 垃圾。
		if err == nil && final != nil {
			n.discardFinalizedSnapshot(final)
		}
	}
}

// handleSnapshotFileCompletion routes asynchronous snapshot file completions.
// Whole-image loads keep their meaning; a result with a non-zero target and
// load unset is an encrypted chunk-install finalize; everything else is a local
// image write. | handleSnapshotFileCompletion 路由异步快照文件完成结果。整镜像加载
// 保持原语义；target 非零且 load 未置位的结果表示加密分块安装定稿；其余为本地镜像
// 写入。
func (n *Node) handleSnapshotFileCompletion(result snapshotFileResult) {
	if result.stage != nil {
		n.handleSnapshotStageCompletion(result.stage)
		return
	}
	if !result.load && result.to != 0 {
		n.handleFinalizedIncomingSnapshot(result)
		return
	}
	n.handleSnapshotFileResult(result)
}

// handleFinalizedIncomingSnapshot installs an encrypted chunked image after its
// finalize completed off the event loop. A failure asks the leader to restart
// the transfer; a stale term drops the unreferenced image. | handleFinalizedIncomingSnapshot
// 在事件循环之外完成定稿后安装加密分块镜像。失败时请求领导者重启传输；过期任期则
// 删除无引用镜像。
func (n *Node) handleFinalizedIncomingSnapshot(result snapshotFileResult) {
	snap := result.snap
	var index uint64
	if snap != nil {
		index = snap.Index
	}
	if snap != nil && n.installingSnapshotIndex == index {
		// Clear the finalize guard before handleSnapshot, which re-arms it on the
		// install path; an early rejection then cannot leave it stuck. | 在
		// handleSnapshot 前清除定稿守卫；安装路径会重新设置它，提前拒绝时不会残留。
		n.installingSnapshotIndex = 0
	}
	if result.err != nil || snap == nil {
		n.logf("error", "raft cannot finalize encrypted snapshot | raft 无法定稿加密快照",
			ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("snapshot", index),
			ydlog.Err(result.err))
		if result.to != 0 && snap != nil {
			n.sendSnapshotChunkResp(result.to, 0, uint64(snap.dataSize), snap.Index)
		}
		return
	}
	if result.term < n.term {
		n.discardFinalizedSnapshot(snap)
		return
	}
	n.handleSnapshot(&Message{Type: MsgSnap, From: result.to, To: n.id,
		Term: result.term, Snapshot: snap})
}

// discardFinalizedSnapshot removes an image that no marker will reference. |
// discardFinalizedSnapshot 删除不会被任何标记引用的镜像。
func (n *Node) discardFinalizedSnapshot(snap *Snapshot) {
	if snap == nil || snap.file == "" {
		return
	}
	if store, ok := n.storage.(*FileStorage); ok {
		store.unregisterStagedImage(snap.file)
	}
	_ = os.Remove(snap.file)
}

// sendSnapshotChunkResp reports the next contiguous offset the follower needs.
// | sendSnapshotChunkResp 报告跟随者所需的下一连续偏移。
func (n *Node) sendSnapshotChunkResp(to NodeID, next, offset, index uint64) {
	n.send(Message{Type: MsgSnapChunkResp, To: to, Term: n.term,
		Index: next, LogIndex: offset, Commit: index})
}

// snapshotRetryInterval bounds how often a leader re-enqueues a snapshot whose
// response has not arrived. Re-sending every few ticks would multiply a large
// image in the outbound queues while a slow link is still transferring it.
// | snapshotRetryInterval 限制领导者重发尚未收到响应的快照。每隔几个 tick 重发会在
// 慢链路仍在传输时把大镜像在出站队列中复制多份。
const snapshotRetryInterval = 5 * time.Second

// sendSnapshot transfers the latest snapshot to a lagging follower. | sendSnapshot
// 将最新快照传输给落后跟随者。
func (n *Node) sendSnapshot(to NodeID) {
	if n.state != StateLeader {
		return
	}
	pr := n.progress[to]
	if pr == nil {
		return
	}
	if pr.state == snapshot && !pr.snapshotSentAt.IsZero() &&
		n.now().Sub(pr.snapshotSentAt) < snapshotRetryInterval {
		return
	}
	snap := n.latestSnapshot
	if snap == nil {
		n.logf("warn", "raft cannot send snapshot | raft 无法发送快照",
			ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("peer", uint64(to)))
		return
	}
	if snap.Index <= pr.match {
		// A follower that acknowledged through this image normally already has a
		// consistent prefix, so an older image proves nothing and retrying would
		// loop between snapshot and append. A below-match re-probe is the
		// exception: the follower reported a shorter log, so an image below the
		// stale match is exactly what can re-seed it. | 已确认到该镜像的跟随者通常已有
		// 一致前缀，旧镜像无法证明新内容，重试会在快照与追加间循环。match 之下的重新
		// 探测是例外：跟随者报告了更短日志，陈旧 match 之下的镜像正是重新播种所需。
		if !pr.probeBelowMatch {
			if pr.match < n.log.snapshotIndex {
				n.logf("warn", "raft snapshot is older than compacted log | raft 快照落后于已压缩日志",
					ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("peer", uint64(to)),
					ydlog.Uint64("snapshot", snap.Index), ydlog.Uint64("compacted", n.log.snapshotIndex))
				pr.state = snapshot
				pr.pendingSnapshot = 0
				pr.snapshotSentAt = n.now()
				pr.resetSnapshotChunks()
				return
			}
			pr.next = pr.match + 1
			pr.state = probe
			pr.snapshotErr = nil
			pr.snapshotErrIndex = 0
			pr.snapshotSentAt = time.Time{}
			pr.resetSnapshotChunks()
			n.maybeSendAppend(to)
			return
		}
		if snap.Index < n.log.snapshotIndex {
			// Even for a re-probe, an image below the compacted base cannot take
			// the follower past the leader's retained log; resending it would loop
			// forever. Wait for a newer image instead. | 即使重新探测，低于已压缩基点
			// 的镜像也无法让跟随者越过领导者保留的日志；重发会永久循环。应等待更新镜像。
			n.logf("warn", "raft snapshot is older than compacted log | raft 快照落后于已压缩日志",
				ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("peer", uint64(to)),
				ydlog.Uint64("snapshot", snap.Index), ydlog.Uint64("compacted", n.log.snapshotIndex))
			pr.state = snapshot
			pr.pendingSnapshot = 0
			pr.snapshotSentAt = n.now()
			pr.resetSnapshotChunks()
			return
		}
	}
	total := n.snapshotSize(snap)
	if pr.snapshotChunked && pr.pendingSnapshot != snap.Index {
		// A newer local snapshot superseded the image being transferred. |
		// 更新的本地快照取代了正在传输的镜像。
		pr.resetSnapshotChunks()
		n.dropSnapshotChunkWindow(to)
	}
	if pr.snapshotChunked && pr.pendingSnapshot == snap.Index {
		if pr.snapshotSize != uint64(total) {
			pr.resetSnapshotChunks()
			n.dropSnapshotChunkWindow(to)
		} else {
			pr.snapshotInFlight = false
			n.retrySnapshotChunks(to, snap, n.snapshotChunkLimitFor(snap))
			return
		}
	}
	overhead := int64(256 + len(appendConfState(nil, snap.ConfState)))
	for _, p := range snap.ConfState.Addresses {
		overhead += int64(len(p.Addr))
	}
	frameLimit := int64(0)
	if limiter, ok := n.transport.(interface{ FrameLimit() int64 }); ok {
		frameLimit = limiter.FrameLimit()
	}
	chunkSize := n.snapshotChunkBytes
	if chunkSize <= 0 {
		chunkSize = n.snapshotAutoChunkBytes
	}
	// A chunk transfer needs a positive payload budget and an image that either
	// exceeds the configured chunk size or cannot fit one transport frame. |
	// 分块传输需要正的分块预算，且镜像超过配置分块大小或无法放入单个传输帧。
	needsChunks := chunkSize > 0 && total > 0 &&
		n.snapshotChunkLimitFor(snap) > 0 &&
		(total > int64(chunkSize) ||
			(frameLimit > 0 && total+overhead > frameLimit-64))
	if needsChunks {
		if total > maxSnapshotBytes {
			pr.state = snapshot
			pr.pendingSnapshot = snap.Index
			pr.lastSnapshotTick = n.tickCount
			pr.snapshotSentAt = n.now()
			if pr.snapshotErr == nil || pr.snapshotErrIndex != snap.Index {
				pr.snapshotErr = errs.Detail(ErrTooLarge,
					"snapshot %d is %d bytes, chunk reassembly limit is %d",
					snap.Index, total, maxSnapshotBytes)
				pr.snapshotErrIndex = snap.Index
				n.logf("error", "raft snapshot exceeds chunk reassembly limit | raft 快照超过分块重组上限",
					ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("peer", uint64(to)),
					ydlog.Uint64("snapshot", snap.Index), ydlog.Int64("size", total))
			}
			return
		}
		if n.snapshotChunkLimitFor(snap) <= 0 {
			pr.state = snapshot
			pr.pendingSnapshot = snap.Index
			pr.lastSnapshotTick = n.tickCount
			pr.snapshotSentAt = n.now()
			if pr.snapshotErr == nil || pr.snapshotErrIndex != snap.Index {
				pr.snapshotErr = errs.Detail(ErrTooLarge,
					"snapshot chunk does not fit transport frame limit | 快照分块无法适配传输帧上限")
				pr.snapshotErrIndex = snap.Index
			}
			return
		}
		n.startChunkedSnapshot(to, snap, total)
		return
	}
	// Check the metadata size before touching the file: an image that cannot fit
	// the transport must not be read and hashed on the event loop. | 在读取文件前
	// 按元数据检查大小：无法适配传输的镜像不得在事件循环上读取与哈希。
	if frameLimit > 0 {
		size := n.snapshotSize(snap) + 256
		for _, p := range snap.ConfState.Addresses {
			size += int64(len(p.Addr))
		}
		if size > frameLimit-64 {
			pr.state = snapshot
			pr.pendingSnapshot = snap.Index
			pr.lastSnapshotTick = n.tickCount
			pr.snapshotSentAt = n.now()
			if pr.snapshotErr == nil || pr.snapshotErrIndex != snap.Index {
				pr.snapshotErr = errs.Detail(ErrTooLarge,
					"snapshot %d is %d bytes, transport limit is %d", snap.Index, size, frameLimit)
				pr.snapshotErrIndex = snap.Index
				n.logf("error", "raft snapshot exceeds transport frame limit | raft 快照超过传输帧上限",
					ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("peer", uint64(to)),
					ydlog.Uint64("snapshot", snap.Index), ydlog.Int64("size", size),
					ydlog.Int64("limit", frameLimit))
			}
			return
		}
	}
	if snap.Data == nil && snap.file != "" && n.snapshotLoadCh != nil {
		// A whole file-backed image must not be read and hashed on the Raft event
		// loop: a multi-hundred-megabyte read would stall heartbeats and ReadIndex.
		// The bounded loader performs the read and the result is validated against
		// the still-current image before anything is sent. | 整份文件镜像不得在 Raft
		// 事件循环上读取与哈希：数百兆读取会阻塞心跳与 ReadIndex。由有界加载协程读取，
		// 发送前再与当前镜像校验。
		n.requestSnapshotLoad(to, snap)
		return
	}
	data, err := n.snapshotData(snap)
	if err != nil {
		n.snapshotLoadFailed(pr, snap, err)
		return
	}
	n.sendLoadedSnapshot(to, snap, data)
}

// sendLoadedSnapshot sends a whole image that has already been read. | sendLoadedSnapshot
// 发送已读取完成的整镜像。
func (n *Node) sendLoadedSnapshot(to NodeID, snap *Snapshot, data []byte) {
	pr := n.progress[to]
	if pr == nil || snap == nil {
		return
	}
	pr.becomesSnapshot(snap.Index)
	pr.resetSnapshotChunks()
	pr.lastSnapshotTick = n.tickCount
	pr.snapshotSentAt = n.now()
	pr.snapshotErr = nil
	pr.snapshotErrIndex = 0
	n.logf("info", "raft sending snapshot | raft 发送快照",
		ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("peer", uint64(to)),
		ydlog.Uint64("index", snap.Index))
	n.send(Message{Type: MsgSnap, To: to, Term: n.term, Snapshot: &Snapshot{
		Index: snap.Index, Term: snap.Term, ConfState: snap.ConfState, Data: data,
	}})
}

// snapshotLoadFailed records a whole-image load failure in status. The transfer
// stays in snapshot mode so a later retry or a newer image can proceed. |
// snapshotLoadFailed 将整镜像加载失败记录到状态中。传输保持快照模式，便于稍后重试或
// 改用更新镜像。
func (n *Node) snapshotLoadFailed(pr *progress, snap *Snapshot, err error) {
	pr.state = snapshot
	pr.pendingSnapshot = snap.Index
	pr.lastSnapshotTick = n.tickCount
	pr.snapshotSentAt = n.now()
	if pr.snapshotErr == nil || pr.snapshotErrIndex != snap.Index {
		pr.snapshotErr = err
		pr.snapshotErrIndex = snap.Index
		n.logf("error", "raft cannot load snapshot image | raft 无法加载快照镜像",
			ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("snapshot", snap.Index),
			ydlog.Err(err))
	}
}

// requestSnapshotLoad hands one file-backed image to the bounded loader. It
// never blocks the event loop; a full queue leaves the retry throttle in place.
// | requestSnapshotLoad 把文件镜像交给有界加载协程，从不阻塞事件循环；队列满时保留
// 重试节流。
func (n *Node) requestSnapshotLoad(to NodeID, snap *Snapshot) {
	pr := n.progress[to]
	if pr == nil || snap == nil {
		return
	}
	key := snapshotLoadKey{index: snap.Index, term: snap.Term}
	if n.snapshotLoadPending == nil {
		n.snapshotLoadPending = make(map[NodeID]snapshotLoadKey)
	}
	if pending, ok := n.snapshotLoadPending[to]; ok && pending == key {
		return
	}
	// Switch to snapshot mode before the read so no append races the transfer. |
	// 在读取前切换到快照模式，避免追加与传输竞争。
	pr.becomesSnapshot(snap.Index)
	pr.snapshotSentAt = n.now()
	pr.lastSnapshotTick = n.tickCount
	n.snapshotLoadPending[to] = key
	select {
	case n.snapshotLoadCh <- snapshotLoadRequest{snap: snap, key: key, to: to, term: n.term}:
	default:
		delete(n.snapshotLoadPending, to)
	}
}

// snapshotLoaderLoop reads and verifies whole file-backed images outside the
// event loop. It exits when the node stops. | snapshotLoaderLoop 在事件循环之外读取
// 并校验文件镜像；节点停止时退出。
func (n *Node) snapshotLoaderLoop() {
	defer n.wg.Done()
	for {
		select {
		case <-n.stopCh:
			return
		case req := <-n.snapshotLoadCh:
			data, err := n.snapshotData(req.snap)
			result := snapshotFileResult{load: true, snap: req.snap, key: req.key,
				to: req.to, term: req.term, data: data, err: err}
			select {
			case n.snapshotFileCh <- result:
			case <-n.stopCh:
				zero(data)
				return
			}
		}
	}
}

// handleSnapshotLoadResult completes one asynchronous whole-image load. Results
// for an image superseded by a newer install are discarded, and failures are
// exposed through Status instead of stalling the transfer. | handleSnapshotLoadResult
// 完成一次异步整镜像加载。已被更新安装取代的镜像结果会被丢弃，失败通过 Status 暴露
// 而不是让传输停滞。
func (n *Node) handleSnapshotLoadResult(result snapshotFileResult) {
	if n.snapshotLoadPending != nil {
		if pending, ok := n.snapshotLoadPending[result.to]; !ok || pending != result.key {
			zero(result.data)
			return
		}
		delete(n.snapshotLoadPending, result.to)
	}
	pr := n.progress[result.to]
	if pr == nil || n.state != StateLeader || n.term != result.term ||
		pr.state != snapshot || pr.pendingSnapshot != result.key.index {
		zero(result.data)
		return
	}
	if snap := n.latestSnapshot; snap == nil || snap.Index != result.key.index || snap.Term != result.key.term {
		// A newer image superseded this load. Discard it and let the newer image
		// drive the next attempt; sending the old bytes now could regress the
		// follower below the current base. | 更新的镜像取代了本次加载。丢弃结果并由
		// 新镜像驱动下次尝试；此时发送旧字节会让跟随者回退到当前基点之下。
		zero(result.data)
		pr.state = probe
		pr.pendingSnapshot = 0
		pr.inflights.reset()
		pr.snapshotSentAt = n.now()
		pr.resetSnapshotChunks()
		n.maybeSendAppend(result.to)
		return
	}
	if result.err != nil {
		zero(result.data)
		n.snapshotLoadFailed(pr, result.snap, result.err)
		return
	}
	if pr.match >= result.key.index && !pr.probeBelowMatch {
		zero(result.data)
		pr.snapshotDone(pr.match)
		n.maybeSendAppend(result.to)
		return
	}
	// During a below-match re-probe the old match is stale-high; sending the
	// loaded image is what re-seeds the follower, so skip the matched shortcut.
	// | match 之下的重新探测期间旧 match 是陈旧高值；发送已加载镜像才能重新播种该
	// 跟随者，因此跳过“已匹配”快捷路径。
	n.sendLoadedSnapshot(result.to, result.snap, result.data)
}
