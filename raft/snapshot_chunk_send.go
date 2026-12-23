package raft

import (
	"time"

	"github.com/shibingli/ydx/errs"
	ydlog "github.com/shibingli/ydx/log"
)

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
	n.restartSnapshotChunkPrefetch(to, snap, uint64(total), limit, pr.snapshotOffset)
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
// exhausted. An in-memory image is sliced directly; a file-backed image is read
// by the per-transfer prefetch worker, so the event loop only moves already-read
// chunks into the window and returns as soon as the next chunk is not ready.
// The read-ahead is bounded by snapshotChunkPrefetchBytes, independently of the
// image size and the in-flight window. | fillSnapshotChunkWindow 发送分块直到窗口
// 填满或镜像耗尽。内存镜像直接切片；文件镜像由每传输的预取协程读取，事件循环只把已读
// 分块移入窗口，下一块未就绪时立即返回。预读量由 snapshotChunkPrefetchBytes 约束，
// 与镜像大小和在途窗口无关。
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
	var prefetch *snapshotChunkPrefetch
	if snap.Data == nil && w.next < total {
		prefetch = n.ensureSnapshotChunkPrefetch(to, limit)
		if prefetch != nil && (!prefetch.started || prefetch.index != snap.Index ||
			prefetch.term != snap.Term || prefetch.total != total || prefetch.limit != limit) {
			// A new transfer or a window reset owns a fresh read position. | 新传输或
			// 窗口重置拥有新的读取位置。
			n.restartSnapshotChunkPrefetch(to, snap, total, limit, w.next)
		}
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
		var data []byte
		if snap.Data != nil {
			size := limit
			if uint64(size) > total-offset {
				size = int(total - offset)
			}
			var err error
			data, err = n.snapshotChunkData(snap, offset, size)
			if err != nil {
				n.snapshotChunkReadFailed(to, pr, snap, offset, err)
				return
			}
		} else {
			if prefetch == nil {
				prefetch = n.ensureSnapshotChunkPrefetch(to, limit)
				if prefetch == nil {
					n.snapshotChunkReadFailed(to, pr, snap, offset,
						errs.Detail(ErrTooLarge, "cannot start snapshot prefetch | 无法启动快照预取"))
					return
				}
			}
			chunk, ok := n.snapshotChunkPrefetchTake(prefetch, snap, limit, offset)
			if !ok {
				// The reader owns the next read; filling resumes when it wakes
				// the event loop. | 下一块读取由读取协程负责；它唤醒事件循环后继续填充。
				return
			}
			if chunk.err != nil {
				n.snapshotChunkReadFailed(to, pr, snap, offset, chunk.err)
				return
			}
			data = chunk.data
		}
		if len(w.inflight) > 0 && w.bytes+uint64(len(data)) > snapshotChunkWindowBytes {
			if prefetch != nil && snap.Data == nil {
				prefetch.pending = &snapshotChunkData{
					to: to, index: snap.Index, term: snap.Term, gen: prefetch.gen,
					offset: offset, data: data,
				}
			}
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

// snapshotChunkReadFailed records a chunk read failure in progress status. The
// transfer stays in snapshot mode so a retry or a newer image can proceed. |
// snapshotChunkReadFailed 把分块读取失败记录到进度状态。传输保持快照模式，便于重试
// 或改用更新镜像。
func (n *Node) snapshotChunkReadFailed(to NodeID, pr *progress, snap *Snapshot, offset uint64, err error) {
	pr.snapshotInFlight = false
	pr.snapshotErr = err
	pr.snapshotErrIndex = snap.Index
	n.logf("error", "raft cannot read snapshot chunk | raft 无法读取快照分块",
		ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("peer", uint64(to)),
		ydlog.Uint64("snapshot", snap.Index), ydlog.Uint64("offset", offset),
		ydlog.Err(err))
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
	n.restartSnapshotChunkPrefetch(to, snap, uint64(n.snapshotSize(snap)), limit, pr.snapshotOffset)
	n.fillSnapshotChunkWindow(to, snap, limit)
}

// dropSnapshotChunkWindow forgets one peer's send window and stops its reader
// when its transfer ends or is superseded. | dropSnapshotChunkWindow 在传输结束或
// 被取代时忘记一个对端的发送窗口并停止其读取协程。
func (n *Node) dropSnapshotChunkWindow(to NodeID) {
	n.stopSnapshotChunkPrefetch(to)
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
	// The receiver lost its reassembly state (process restart or reassembly TTL)
	// and reports the first byte it needs, which is behind our cursor. Treat
	// that report as authoritative and restart from it; otherwise the leader
	// keeps sending offsets the receiver cannot accept forever. |
	// 接收方丢失重组状态（进程重启或重组 TTL 到期）并报告它需要的第一个字节，
	// 该位置在当前游标之前。把这个报告视为权威并从该位置重启；否则领导者会一直
	// 发送接收方无法接受的偏移。
	if m.Index == 0 && pr.snapshotOffset > 0 && pr.snapshotSize > 0 {
		known = true
		pr.snapshotOffset = m.Index
		if w != nil {
			w.inflight = make(map[uint64]uint64, snapshotChunkWindowChunks)
			w.bytes = 0
			w.next = m.Index
			w.window = 1
			w.probe = false
		}
		// The receiver discarded its reassembly, so the reader must rewind too.
		// | 接收方丢弃了重组状态，读取协程也必须回退。
		n.restartSnapshotChunkPrefetch(m.From, snap, pr.snapshotSize,
			n.snapshotChunkLimitFor(snap), m.Index)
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
		// send the liveness probe if the response was lost. No further read is
		// needed, so release the reader now. A later lost-state report recreates
		// it from the reported offset. | 最后一块已收到。等待 MsgSnapResp；若响应丢失，
		// 心跳重试会发送存活探测。不再需要读取，因此立即释放读取协程；之后的丢失状态报告
		// 会按报告偏移重建它。
		pr.snapshotSentAt = n.now()
		pr.snapshotInFlight = false
		n.stopSnapshotChunkPrefetch(m.From)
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
			n.restartSnapshotChunkPrefetch(m.From, snap, pr.snapshotSize,
				n.snapshotChunkLimitFor(snap), pr.snapshotOffset)
		}
		n.fillSnapshotChunkWindow(m.From, snap, n.snapshotChunkLimitFor(snap))
		return
	}
	n.retrySnapshotChunks(m.From, snap, n.snapshotChunkLimitFor(snap))
}

// handleSnapshotChunk accepts one chunk and installs the image when complete.
// | handleSnapshotChunk 接收一个分块，并在完整时安装镜像。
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
	now := n.now()
	if pr.state == snapshot && !pr.snapshotSentAt.IsZero() &&
		now.Sub(pr.snapshotSentAt) < snapshotRetryInterval {
		return
	}
	if !pr.snapshotRejectedAt.IsZero() &&
		now.Sub(pr.snapshotRejectedAt) < snapshotRetryInterval {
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
				n.dropSnapshotChunkWindow(to)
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
			n.dropSnapshotChunkWindow(to)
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
