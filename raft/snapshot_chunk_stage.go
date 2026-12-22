package raft

import (
	"io"
	"os"
)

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
