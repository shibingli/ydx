package raft

import (
	"os"
	"time"

	ydlog "github.com/shibingli/ydx/log"
)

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
