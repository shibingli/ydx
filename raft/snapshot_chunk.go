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
	// discardAfterWrite asks the completion handler to drop the transfer instead
	// of acknowledging the waiting chunk. | discardAfterWrite 要求完成处理丢弃该
	// 传输，而不是确认等待中的分块。
	discardAfterWrite bool
	// slotReleased deduplicates host-wide slot release between the event loop
	// and the worker's shutdown path. | slotReleased 在事件循环与协程停机路径之间
	// 去重主机级名额释放。
	slotReleased atomic.Bool
}

// snapshotStageRequest asks the staging worker to write one chunk. data is owned
// by the worker until the completion is queued. | snapshotStageRequest 请求暂存
// 协程写入一个分块。data 在完成结果入队前归协程所有。
type snapshotStageRequest struct {
	inc    *incomingSnapshot
	data   []byte
	offset uint64
	last   bool
}

// snapshotStageResult reports one completed staging write. | snapshotStageResult
// 报告一次完成的暂存写入。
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
}

// snapshotChunkPlan caches the fixed header/configuration overhead and chunk
// limit for one image transfer. | snapshotChunkPlan 缓存一次镜像传输的固定头部/
// 配置开销与分块上限。
type snapshotChunkPlan struct {
	index uint64
	term  uint64
	limit int
	valid bool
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
		return
	}
	n.incomingSnapshot = nil
	if inc.stage != nil {
		_ = inc.stage.Close()
		_ = os.Remove(inc.stage.Name())
		inc.stage = nil
	}
	inc.image = nil
	n.releaseIncomingSlot(inc)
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
	limit := n.snapshotChunkBytes
	if limit <= 0 {
		limit = n.snapshotAutoChunkBytes
		if limit <= 0 || n.snapshotSize(snap) <= int64(limit) {
			return 0
		}
	}
	limiter, ok := n.transport.(interface{ FrameLimit() int64 })
	if !ok {
		return limit
	}
	frame := int(limiter.FrameLimit())
	if frame <= 0 {
		return limit
	}
	// Leave room for the message header, snapshot metadata, configuration and
	// framing. The estimate is deliberately conservative. | 为消息头、快照元数据、
	// 配置与帧格式预留空间；估算有意保守。
	overhead := n.snapshotChunkOverheadFor(snap.ConfState)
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

// startChunkedSnapshot begins an ack-gated chunk transfer. | startChunkedSnapshot
// 开始一个逐块确认的分块传输。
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
	n.logf("info", "raft sending chunked snapshot | raft 发送分块快照",
		ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("peer", uint64(to)),
		ydlog.Uint64("index", snap.Index), ydlog.Int64("bytes", total),
		ydlog.Int("chunk_bytes", n.snapshotChunkBytes))
	n.sendSnapshotChunk(to, snap, n.snapshotChunkLimitFor(snap))
}

// sendSnapshotChunk sends the current chunk or, when the payload is complete, a
// zero-length liveness probe for the install response. limit is computed once
// per transfer. | sendSnapshotChunk 发送当前分块；负载已完成时发送零长度存活探测以
// 获取安装响应。limit 按每次传输只计算一次。
func (n *Node) sendSnapshotChunk(to NodeID, snap *Snapshot, limit int) {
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
	offset := pr.snapshotOffset
	total := pr.snapshotSize
	if offset > total {
		offset = total
	}
	size := 0
	if offset < total {
		size = limit
		if uint64(size) > total-offset {
			size = int(total - offset)
		}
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
	n.sendSolo(Message{
		Type: MsgSnapChunk, To: to, Term: n.term,
		LogIndex: offset, LogTerm: total,
		Snapshot: &Snapshot{
			Index: snap.Index, Term: snap.Term, ConfState: snap.ConfState, Data: data,
		},
	})
	pr.snapshotInFlight = true
	pr.snapshotSentAt = n.now()
	n.metrics.snapshotChunksOut.Add(1)
}

// handleSnapshotChunkResp advances a chunk transfer. | handleSnapshotChunkResp
// 推进分块传输。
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
	// A stale or reordered acknowledgment must not move the transfer backwards.
	// | 过期或乱序的确认不得让传输回退。
	if m.LogIndex != pr.snapshotOffset || m.Commit != pr.pendingSnapshot {
		return
	}
	pr.recentActive = true
	pr.snapshotInFlight = false
	snap := n.latestSnapshot
	if snap == nil || snap.Index != pr.pendingSnapshot {
		return
	}
	next := m.Index
	if next > pr.snapshotSize {
		next = pr.snapshotSize
	}
	pr.snapshotOffset = next
	if next >= pr.snapshotSize {
		// The final chunk is received. Wait for MsgSnapResp; heartbeat retries
		// send the liveness probe if the response was lost. | 最后一块已收到。等待
		// MsgSnapResp；若响应丢失，心跳重试会发送存活探测。
		pr.snapshotSentAt = n.now()
		return
	}
	n.sendSnapshotChunk(m.From, snap, n.snapshotChunkLimitFor(snap))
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
	}
	if offset != inc.received {
		n.sendSnapshotChunkResp(m.From, inc.received, offset, snap.Index)
		return
	}
	if uint64(len(snap.Data)) > inc.total-inc.received {
		n.discardIncomingSnapshot()
		n.sendSnapshotChunkResp(m.From, 0, offset, snap.Index)
		return
	}
	if inc.stage != nil {
		if inc.writeInFlight {
			// One chunk is already being staged. The leader normally waits for
			// this transfer's acknowledgement, so a second chunk means a stray or
			// duplicate message; re-announce the current offset instead of
			// queueing unbounded work. | 已有一个分块正在暂存。领导者通常会等待本次
			// 传输的确认，因此第二个分块属于游离或重复消息；重新通告当前偏移，而不是
			// 排队无限工作。
			n.sendSnapshotChunkResp(m.From, inc.received, offset, snap.Index)
			return
		}
		data := append([]byte(nil), snap.Data...)
		req := snapshotStageRequest{
			inc: inc, data: data, offset: offset,
			last: inc.received+uint64(len(data)) == inc.total,
		}
		select {
		case n.snapshotStageCh <- req:
			inc.writeInFlight = true
			return
		default:
		}
		// The bounded worker is busy; throttle the leader rather than blocking the
		// event loop on disk I/O. | 有界协程繁忙时让领导者重试，而不是让事件循环
		// 阻塞在磁盘 I/O 上。
		n.sendSnapshotChunkResp(m.From, inc.received, offset, snap.Index)
		return
	}
	copy(inc.snap.Data[inc.received:], snap.Data)
	inc.received += uint64(len(snap.Data))
	n.sendSnapshotChunkResp(m.From, inc.received, offset, snap.Index)
	if inc.received == inc.total {
		complete := inc.snap
		if inc.image != nil {
			// The encrypted image stage already holds the final format; Commit
			// seals, fsyncs and renames it, and the marker write later reuses it
			// without touching plaintext. That fsync can cover up to 256 MiB, so it
			// must not run on the Raft event loop: detach the stage, keep the
			// install guard, and finalize on a goroutine that reports back through
			// snapshotFileCh like other deferred image work. | 加密镜像暂存已是最终
			// 格式；Commit 会封存、fsync 并重命名，随后的标记写入直接复用，不再接触
			// 明文。该 fsync 可能覆盖最多 256 MiB，绝不能运行在 Raft 事件循环上：
			// 分离暂存、保持安装守卫，并在协程中定稿，完成后像其它延迟镜像工作一样经
			// snapshotFileCh 回报。
			image := inc.image
			inc.image = nil
			inc.stage = nil
			n.discardIncomingSnapshot()
			n.installingSnapshotIndex = snap.Index
			from, term := m.From, m.Term
			n.wg.Add(1)
			go n.finalizeIncomingSnapshotImage(image, complete, from, term)
			return
		}
		if inc.stage != nil {
			if err := inc.stage.Close(); err != nil {
				n.discardIncomingSnapshot()
				n.sendSnapshotChunkResp(m.From, 0, offset, snap.Index)
				return
			}
			// Detach: the completed file is now owned by handleSnapshot. |
			// 分离：完成后的文件交给 handleSnapshot 所有。
			inc.stage = nil
		}
		n.discardIncomingSnapshot()
		n.handleSnapshot(&Message{Type: MsgSnap, From: m.From, To: n.id,
			Term: m.Term, Snapshot: complete})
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
			if res.stage == nil || res.stage.inc == nil {
				continue
			}
			inc := res.stage.inc
			if inc.stage != nil {
				_ = inc.stage.Close()
				_ = os.Remove(inc.stage.Name())
				inc.stage = nil
			}
			inc.image = nil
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
	if res == nil || res.inc == nil {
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
		if inc.stage != nil {
			if !res.closed {
				_ = inc.stage.Close()
			}
			_ = os.Remove(inc.stage.Name())
			inc.stage = nil
		}
		inc.image = nil
		n.releaseIncomingSlot(inc)
		if res.err != nil {
			n.sendSnapshotChunkResp(res.from, 0, res.offset, res.index)
		}
		return
	}
	inc.received += uint64(res.n)
	n.sendSnapshotChunkResp(res.from, inc.received, res.offset, inc.snap.Index)
	if !res.last {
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
	}
	if pr.snapshotChunked && pr.pendingSnapshot == snap.Index {
		if pr.snapshotSize != uint64(total) {
			pr.resetSnapshotChunks()
		} else {
			pr.snapshotInFlight = false
			n.sendSnapshotChunk(to, snap, n.snapshotChunkLimitFor(snap))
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
	if chunkSize <= 0 && n.snapshotAutoChunkBytes > 0 && total > int64(n.snapshotAutoChunkBytes) {
		chunkSize = n.snapshotAutoChunkBytes
	}
	needsChunks := chunkSize > 0 && total > 0 &&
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
