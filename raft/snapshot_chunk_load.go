package raft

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
		n.dropSnapshotChunkWindow(result.to)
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
		n.dropSnapshotChunkWindow(result.to)
		n.maybeSendAppend(result.to)
		return
	}
	// During a below-match re-probe the old match is stale-high; sending the
	// loaded image is what re-seeds the follower, so skip the matched shortcut.
	// | match 之下的重新探测期间旧 match 是陈旧高值；发送已加载镜像才能重新播种该
	// 跟随者，因此跳过“已匹配”快捷路径。
	n.sendLoadedSnapshot(result.to, result.snap, result.data)
}
