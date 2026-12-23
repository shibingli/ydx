package raft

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
	if snap.Index == 0 || snap.Index >= maxSafeCounter || snap.Term == 0 || snap.Term >= maxSafeCounter ||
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
			// Allocate incrementally. The declared total arrives in a tiny frame;
			// reserving the receiver's 256 MiB cap before a single payload byte is
			// delivered would let one peer pin gigabytes across hosts. Capacity
			// grows only with chunks that actually arrive. | 增量分配。声明的总长
			// 来自一条很小的帧；在收到任何负载字节前按接收方 256 MiB 上限预分配，会让
			// 单个对端在多台主机上钉住数 GB 内存。容量只随实际到达的分块增长。
			initial := uint64(snapshotInitialCapacity)
			if total < initial {
				initial = total
			}
			inc = &incomingSnapshot{
				from: m.From, term: m.Term, total: total, slot: true,
				snap: &Snapshot{
					Index:     snap.Index,
					Term:      snap.Term,
					ConfState: snap.ConfState.clone(),
					Data:      make([]byte, 0, initial),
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
		if uint64(cap(inc.snap.Data)) < end {
			capacity := uint64(cap(inc.snap.Data)) * 2
			if capacity < end {
				capacity = end
			}
			if capacity > inc.total {
				capacity = inc.total
			}
			grown := make([]byte, len(inc.snap.Data), capacity)
			copy(grown, inc.snap.Data)
			inc.snap.Data = grown
		}
		if uint64(len(inc.snap.Data)) < end {
			inc.snap.Data = inc.snap.Data[:end]
		}
		copy(inc.snap.Data[offset:end], data)
		inc.pending[offset] = pendingSnapshotChunk{size: len(data)}
		return true
	}
	if inc.pendingBytes+len(data) > snapshotChunkPendingBytes {
		// A contiguous first chunk is always admitted: it is the next staged
		// write, and SnapshotChunkBytes may legitimately exceed the out-of-order
		// window (up to 256 MiB). Only buffering ahead of a gap is bounded. |
		// 连续的首块始终放行：它就是下一次暂存写入，SnapshotChunkBytes 合法值可超过
		// 乱序窗口（最高 256 MiB）。只有跨越缺口的预缓存受窗口约束。
		if offset != inc.received || len(inc.pending) != 0 {
			return false
		}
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
