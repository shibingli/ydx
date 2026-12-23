package raft

// This file moves chunked snapshot reads off the Raft event loop. A per-transfer
// reader goroutine reads a bounded number of chunks ahead while the event loop
// only moves already-read chunks into the acknowledgement-gated send window.
// | 本文件把分块快照读取移出 Raft 事件循环。每个传输一个有界读取协程预读若干
// 分块，事件循环只把已读分块移入逐块确认的发送窗口。

// snapshotChunkPrefetchChunks bounds how many chunks one transfer may read ahead
// of the send window. | snapshotChunkPrefetchChunks 限制单个传输相对发送窗口的
// 预读分块数。
const snapshotChunkPrefetchChunks = 4

// snapshotChunkPrefetchBytes bounds the payload bytes one transfer may read
// ahead. The depth is derived from both this budget and the configured chunk
// size, so a large chunk collapses the read-ahead to a single chunk. |
// snapshotChunkPrefetchBytes 限制单个传输预读的负载字节。深度同时由该预算与配置的
// 分块大小推导，因此大分块会把预读收缩为一块。
const snapshotChunkPrefetchBytes = 16 << 20

// snapshotChunkPrefetchDepth returns the read-ahead depth for one chunk size. It
// is at least one so a transfer always progresses, and never exceeds
// snapshotChunkPrefetchChunks. | snapshotChunkPrefetchDepth 返回给定分块大小的预读
// 深度。至少为一以保证传输推进，且不超过 snapshotChunkPrefetchChunks。
func snapshotChunkPrefetchDepth(limit int) int {
	if limit <= 0 {
		return 1
	}
	depth := snapshotChunkPrefetchBytes / limit
	if depth < 1 {
		depth = 1
	}
	if depth > snapshotChunkPrefetchChunks {
		depth = snapshotChunkPrefetchChunks
	}
	return depth
}

// snapshotChunkData is one chunk produced by a prefetch worker or held by the
// event loop between reads and sends. | snapshotChunkData 是预取协程产生、或由事件
// 循环在读取与发送之间持有的一个分块。
type snapshotChunkData struct {
	// to/index/term/gen identify the transfer the chunk belongs to. A chunk
	// from a superseded generation is discarded instead of sent. | to/index/term/
	// gen 标识分块所属的传输；被取代代次的分块会被丢弃而不是发送。
	to     NodeID
	index  uint64
	term   uint64
	gen    uint64
	offset uint64
	data   []byte
	err    error
}

// snapshotChunkPrefetchCtrl restarts a worker at a new offset or image. The
// event loop owns the generation counter; a worker tags every chunk with the
// generation current when its read started. | snapshotChunkPrefetchCtrl 让协程在
// 新偏移或新镜像处重启。事件循环持有代次计数；协程为每个分块标记读取开始时的代次。
type snapshotChunkPrefetchCtrl struct {
	snap   *Snapshot
	index  uint64
	term   uint64
	offset uint64
	total  uint64
	limit  int
	gen    uint64
}

// snapshotChunkPrefetch is the per-peer read-ahead pipeline. The worker channel
// fields are shared with the reader goroutine; every other field is owned by the
// event loop. | snapshotChunkPrefetch 是每对端的预读流水线。协程通道字段与读取
// 协程共享；其余字段归事件循环所有。
type snapshotChunkPrefetch struct {
	to    NodeID
	depth int
	ready chan snapshotChunkData
	ctrl  chan snapshotChunkPrefetchCtrl
	stop  chan struct{}
	done  chan struct{}

	// Event-loop state. | 事件循环状态。
	index   uint64
	term    uint64
	total   uint64
	limit   int
	gen     uint64
	started bool
	// pending is a chunk the worker already delivered for the next send offset
	// but the byte budget could not accept yet. | pending 是协程已交付给下一个发送
	// 偏移、但字节预算暂时无法接受的分块。
	pending *snapshotChunkData
}

// readSnapshotChunk reads one chunk through the optional test hook. It is called
// only from the prefetch worker, never from the event loop. | readSnapshotChunk
// 通过可选测试钩子读取一个分块。只由预取协程调用，绝不由事件循环调用。
func (n *Node) readSnapshotChunk(snap *Snapshot, offset uint64, size int) ([]byte, error) {
	if n.snapshotChunkLoad != nil {
		return n.snapshotChunkLoad(snap, offset, size)
	}
	return n.snapshotChunkData(snap, offset, size)
}

// snapshotChunkPrefetchLoop reads one image's chunks sequentially ahead of the
// send window. It parks on an exhausted or failed image and exits only on node
// shutdown or transfer stop; a restart command re-arms it without spawning
// another goroutine, so a peer cannot accumulate readers across retries. |
// snapshotChunkPrefetchLoop 在发送窗口之前顺序预读一个镜像的分块。镜像读完或出错后
// 转为空闲，只在节点停机或传输停止时退出；重启命令原地重新激活它而不新建协程，因此
// 重试不会为对端累积读取协程。
func (n *Node) snapshotChunkPrefetchLoop(p *snapshotChunkPrefetch) {
	defer n.wg.Done()
	defer close(p.done)
	var (
		ctrl   snapshotChunkPrefetchCtrl
		cursor uint64
		gen    uint64
		active bool
	)
	for {
		if !active {
			select {
			case <-n.stopCh:
				return
			case <-p.stop:
				return
			case ctrl = <-p.ctrl:
				cursor = ctrl.offset
				gen = ctrl.gen
				active = ctrl.snap != nil && ctrl.offset < ctrl.total
			}
			continue
		}
		select {
		case <-n.stopCh:
			return
		case <-p.stop:
			return
		default:
		}
		// A queued restart supersedes the current position before the read. |
		// 排队中的重启在读取前取代当前位置。
		if next, ok := pollSnapshotChunkCtrl(p); ok {
			ctrl = next
			cursor = next.offset
			gen = next.gen
			active = ctrl.snap != nil && cursor < ctrl.total
			continue
		}
		size := ctrl.limit
		if remaining := ctrl.total - cursor; uint64(size) > remaining {
			size = int(remaining)
		}
		data, err := n.readSnapshotChunk(ctrl.snap, cursor, size)
		// A restart may have arrived while the read was blocked; the bytes
		// belong to the superseded generation and must be discarded before they
		// can occupy read-ahead memory. | 读取阻塞期间可能到达重启命令；这些字节
		// 属于被取代的代次，必须在占用预读内存前丢弃。
		if next, ok := pollSnapshotChunkCtrl(p); ok {
			zero(data)
			ctrl = next
			cursor = next.offset
			gen = next.gen
			active = ctrl.snap != nil && cursor < ctrl.total
			continue
		}
		chunk := snapshotChunkData{
			to: p.to, index: ctrl.index, term: ctrl.term, gen: gen,
			offset: cursor, data: data, err: err,
		}
		select {
		case <-n.stopCh:
			zero(data)
			return
		case <-p.stop:
			zero(data)
			return
		case next := <-p.ctrl:
			zero(data)
			ctrl = next
			cursor = next.offset
			gen = next.gen
			active = ctrl.snap != nil && cursor < ctrl.total
			continue
		case p.ready <- chunk:
		}
		// Wake the event loop. A blocked wake only parks this reader; the
		// read-ahead channel is already the memory bound. | 唤醒事件循环。唤醒阻塞
		// 只会停住本读取协程；预读通道本身就是内存上限。
		select {
		case <-n.stopCh:
			return
		case <-p.stop:
			return
		case n.snapshotChunkReadyCh <- p:
		}
		if err != nil {
			// Report the failure once; the event loop decides whether a newer
			// image restarts the reader. | 失败只报告一次；由事件循环决定是否由更新
			// 镜像重启读取。
			active = false
			continue
		}
		cursor += uint64(len(data))
		active = cursor < ctrl.total
	}
}

// pollSnapshotChunkCtrl consumes one restart command without blocking. |
// pollSnapshotChunkCtrl 非阻塞地消费一个重启命令。
func pollSnapshotChunkCtrl(p *snapshotChunkPrefetch) (snapshotChunkPrefetchCtrl, bool) {
	select {
	case ctrl := <-p.ctrl:
		return ctrl, true
	default:
		return snapshotChunkPrefetchCtrl{}, false
	}
}

// sendSnapshotChunkCtrl delivers a restart command. Only the event loop
// produces commands, and the channel has one slot, so replacing a queued command
// with the newest position is always safe. | sendSnapshotChunkCtrl 发送重启命令。
// 只有事件循环产生命令且通道只有一个槽位，因此用最新位置替换排队命令总是安全的。
func sendSnapshotChunkCtrl(p *snapshotChunkPrefetch, ctrl snapshotChunkPrefetchCtrl) {
	select {
	case <-p.ctrl:
	default:
	}
	select {
	case p.ctrl <- ctrl:
	default:
	}
}

// ensureSnapshotChunkPrefetch returns the per-peer reader, creating it when the
// send window needs one. A depth change recreates the pipeline so its channel
// capacity always matches the current chunk size. | ensureSnapshotChunkPrefetch
// 返回每对端读取协程，在发送窗口需要时创建。深度变化会重建流水线，使通道容量始终
// 匹配当前分块大小。
func (n *Node) ensureSnapshotChunkPrefetch(to NodeID, limit int) *snapshotChunkPrefetch {
	if limit <= 0 {
		return nil
	}
	depth := snapshotChunkPrefetchDepth(limit)
	if n.snapshotChunkPlan.prefetch == nil {
		n.snapshotChunkPlan.prefetch = make(map[NodeID]*snapshotChunkPrefetch, 4)
	}
	p := n.snapshotChunkPlan.prefetch[to]
	if p != nil && p.depth != depth {
		n.stopSnapshotChunkPrefetch(to)
		p = nil
	}
	if p == nil {
		p = &snapshotChunkPrefetch{
			to:    to,
			depth: depth,
			ready: make(chan snapshotChunkData, depth-1),
			ctrl:  make(chan snapshotChunkPrefetchCtrl, 1),
			stop:  make(chan struct{}),
			done:  make(chan struct{}),
		}
		n.snapshotChunkPlan.prefetch[to] = p
		n.wg.Add(1)
		go n.snapshotChunkPrefetchLoop(p)
	}
	return p
}

// restartSnapshotChunkPrefetch repositions the reader at offset after a window
// reset, retry, or a newer image superseded the previous one. All chunks of the
// old generation still queued are released. | restartSnapshotChunkPrefetch 在窗口
// 重置、重试或更新镜像取代旧镜像后把读取协程定位到 offset，并释放旧代次仍在队列中的
// 全部分块。
func (n *Node) restartSnapshotChunkPrefetch(to NodeID, snap *Snapshot, total uint64, limit int, offset uint64) {
	if snap == nil || snap.Data != nil || total == 0 || limit <= 0 {
		return
	}
	p := n.ensureSnapshotChunkPrefetch(to, limit)
	if p == nil {
		return
	}
	p.gen++
	p.started = true
	p.index = snap.Index
	p.term = snap.Term
	p.total = total
	p.limit = limit
	n.drainSnapshotChunkPrefetchReady(p)
	// The worker must not observe later metadata mutations on the live image. A
	// file-backed image has no heap payload, so this copy is cheap. | 协程不得
	// 观察到之后对活动镜像的元数据修改。文件镜像没有堆负载，因此该复制开销很小。
	sendSnapshotChunkCtrl(p, snapshotChunkPrefetchCtrl{
		snap: snap.clone(), index: snap.Index, term: snap.Term,
		offset: offset, total: total, limit: limit, gen: p.gen,
	})
}

// stopSnapshotChunkPrefetch retires one peer's reader. The worker observes the
// close at its next read boundary; buffers already handed to the event loop are
// zeroed here. | stopSnapshotChunkPrefetch 停用一个对端的读取协程。协程在下一个
// 读取边界观察关闭；已交给事件循环的缓冲在此清零。
func (n *Node) stopSnapshotChunkPrefetch(to NodeID) {
	if n.snapshotChunkPlan.prefetch == nil {
		return
	}
	p := n.snapshotChunkPlan.prefetch[to]
	if p == nil {
		return
	}
	delete(n.snapshotChunkPlan.prefetch, to)
	close(p.stop)
	n.drainSnapshotChunkPrefetchReady(p)
}

// stopAllSnapshotChunkPrefetches retires every reader when the image cache is
// invalidated. | stopAllSnapshotChunkPrefetches 在镜像缓存失效时停用全部读取协程。
func (n *Node) stopAllSnapshotChunkPrefetches() {
	for to := range n.snapshotChunkPlan.prefetch {
		n.stopSnapshotChunkPrefetch(to)
	}
}

// drainSnapshotChunkPrefetchReady zeroes and drops chunks the event loop has not
// sent yet. | drainSnapshotChunkPrefetchReady 清零并丢弃事件循环尚未发送的分块。
func (n *Node) drainSnapshotChunkPrefetchReady(p *snapshotChunkPrefetch) {
	if p == nil {
		return
	}
	if p.pending != nil {
		zero(p.pending.data)
		p.pending = nil
	}
	for {
		select {
		case chunk := <-p.ready:
			zero(chunk.data)
		default:
			return
		}
	}
}

// handleSnapshotChunkReady wakes a chunk transfer after its reader produced a
// chunk. It never reads from disk; it only moves ready chunks into the send
// window. | handleSnapshotChunkReady 在读取协程产出一个分块后唤醒分块传输。它从不
// 读取磁盘，只把已就绪分块移入发送窗口。
func (n *Node) handleSnapshotChunkReady(p *snapshotChunkPrefetch) {
	if p == nil {
		return
	}
	if n.snapshotChunkPlan.prefetch[p.to] != p {
		// A superseded reader may still have delivered a chunk before it saw the
		// stop signal; release it so it cannot pin read-ahead memory. | 被取代的
		// 读取协程可能在观察到停止信号前仍交付了一个分块；释放它，避免占用预读内存。
		n.drainSnapshotChunkPrefetchReady(p)
		return
	}
	pr := n.progress[p.to]
	if pr == nil || !pr.snapshotChunked || pr.state != snapshot || pr.pendingSnapshot != p.index {
		// The transfer ended (peer removed, leadership lost) without a drop: no
		// future chunk will be sent, so retire the reader here. | 传输已结束（对端
		// 被移除、领导权丢失）但没有经过 drop：不会再发送分块，在此停用读取协程。
		n.stopSnapshotChunkPrefetch(p.to)
		return
	}
	snap := n.latestSnapshot
	if snap == nil || snap.Index != p.index || snap.Term != p.term || snap.Data != nil {
		n.stopSnapshotChunkPrefetch(p.to)
		return
	}
	n.fillSnapshotChunkWindow(p.to, snap, n.snapshotChunkLimitFor(snap))
}

// reapSnapshotChunkPrefetches stops readers left behind by a leadership or term
// change: every progress map is reset then, so no chunk transfer can survive.
// It costs two comparisons per event-loop pass. | reapSnapshotChunkPrefetches
// 停止领导权或任期变化后遗留的读取协程：此时所有进度映射都会重置，任何分块传输都无法
// 存活。每轮事件循环只做两次比较。
func (n *Node) reapSnapshotChunkPrefetches() bool {
	plan := &n.snapshotChunkPlan
	if plan.roleState == n.state && plan.roleTerm == n.term {
		return false
	}
	plan.roleState = n.state
	plan.roleTerm = n.term
	if len(plan.prefetch) == 0 {
		return false
	}
	n.stopAllSnapshotChunkPrefetches()
	return true
}

// snapshotChunkPrefetchTake returns the ready chunk for offset. Chunks from a
// superseded generation are released; a chunk beyond offset means the reader
// is ahead of a regressed window and is restarted here. | snapshotChunkPrefetchTake
// 返回 offset 处的就绪分块。被取代代次的分块会被释放；分块越过 offset 表示读取
// 协程领先于回退后的窗口，在此重启它。
func (n *Node) snapshotChunkPrefetchTake(p *snapshotChunkPrefetch, snap *Snapshot, limit int, offset uint64) (snapshotChunkData, bool) {
	if p.pending != nil {
		chunk := *p.pending
		p.pending = nil
		if chunk.gen == p.gen && chunk.offset == offset {
			return chunk, true
		}
		zero(chunk.data)
	}
	for {
		select {
		case chunk := <-p.ready:
			if chunk.gen != p.gen {
				zero(chunk.data)
				continue
			}
			if chunk.offset != offset {
				zero(chunk.data)
				if chunk.offset > offset {
					// The reader is ahead of a regressed window: rewind it. |
					// 读取协程领先于回退后的窗口：让它回退。
					n.restartSnapshotChunkPrefetch(p.to, snap, p.total, limit, offset)
					return snapshotChunkData{}, false
				}
				// A duplicate behind the cursor is dropped; a matching chunk may
				// still be queued behind it. | 落后于游标的重复块被丢弃；其后仍可能
				// 排着匹配块。
				continue
			}
			return chunk, true
		default:
			return snapshotChunkData{}, false
		}
	}
}
