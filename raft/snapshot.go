package raft

import (
	"bytes"
	"io"
	"math"
	"os"
	"slices"
	"time"

	"github.com/shibingli/ydx/errs"
	ydlog "github.com/shibingli/ydx/log"
)

// confStateEqual reports whether two configurations are identical. Chunked
// transfers repeat the first chunk's configuration; comparing it on every later
// chunk is cheap and detects a leader that silently changes membership mid-image
// without re-encoding the configuration each time. | confStateEqual 报告两份配置
// 是否完全相同。分块传输会重复首块的配置；在后续每块上比较它开销很小，并且能在不
// 重新编码配置的情况下发现领导者在镜像中途静默改变成员。
func confStateEqual(a, b ConfState) bool {
	if !slices.Equal(a.Voters, b.Voters) ||
		!slices.Equal(a.Learners, b.Learners) ||
		!slices.Equal(a.VotersOutgoing, b.VotersOutgoing) ||
		!slices.Equal(a.LearnersOutgoing, b.LearnersOutgoing) {
		return false
	}
	if len(a.Addresses) != len(b.Addresses) {
		return false
	}
	for i := range a.Addresses {
		if a.Addresses[i] != b.Addresses[i] {
			return false
		}
	}
	return true
}

// dropStaleAppendPersists discards queued append batches whose entries are all
// covered by an installed snapshot. The snapshot replaces the whole log prefix,
// so writing those entries first can only delay the snapshot marker and the
// restore that waits behind it. Their sequence numbers are lower than the
// marker's, and persist acknowledgements release deferred actions up to the
// acknowledged sequence, so the dropped callbacks still run in order and observe
// the new log epoch. Hard-state-only requests are kept: they carry the term and
// vote. | dropStaleAppendPersists 丢弃已被安装快照覆盖的排队追加批次。快照替换整个
// 日志前缀，先写这些日志项只会推迟快照标记以及排在它之后的还原。这些请求的序号低于
// 标记序号，而持久确认会放行截至确认序号的所有延迟动作，因此被丢弃请求的回调仍会按序
// 运行并观察到新的日志代次。仅含硬状态的请求保留：它们携带任期与选票。
func (n *Node) dropStaleAppendPersists(index uint64) {
	if n.immediateStore || index == 0 {
		return
	}
	n.persistMu.Lock()
	queue := n.persistQueue
	var freed int64
	kept := queue[:0]
	for _, req := range queue {
		if req != nil && req.batch.Snapshot == nil && !req.markerOnly &&
			len(req.batch.Entries) > 0 &&
			req.batch.Entries[len(req.batch.Entries)-1].Index <= index {
			freed += req.bytes
			req.batch.Entries = nil
			continue
		}
		kept = append(kept, req)
	}
	for i := len(kept); i < len(queue); i++ {
		queue[i] = nil
	}
	if len(kept) == 0 {
		kept = nil
	}
	n.persistQueue = kept
	n.persistMu.Unlock()
	if freed > 0 {
		n.inboundBytes.Add(-freed)
	}
}

// handleSnapshot installs a leader snapshot. The image is persisted before the
// success response; the state machine restore is queued behind the durability
// barrier so later entries can never be applied before it. | handleSnapshot 安装
// 领导者快照。镜像在成功响应前持久化；状态机还原排在持久化屏障之后，保证后续日志项
// 不会先于它被应用。
// stagedPath returns the raw payload file for a staged received snapshot. |
// stagedPath 返回暂存接收快照的原始负载文件。
func stagedPath(snap *Snapshot) string {
	if snap == nil || snap.Data != nil || snap.file == "" {
		return ""
	}
	return snap.file
}

func (n *Node) handleSnapshot(m *Message) {
	if m.Term < n.term {
		n.send(Message{Type: MsgSnapResp, To: m.From, Term: n.term, Reject: true, Index: n.committed})
		return
	}
	snap := m.Snapshot
	// Validate the image before adopting the term or restoring anything. A
	// poisoned index/term, a snapshot term ahead of its carrying message or an
	// unusable configuration is rejected without changing local state. | 在采用
	// 任期或还原任何状态前校验镜像。被毒化的索引/任期、高于承载消息任期的快照任期或
	// 不可用配置都会被拒绝，且不改变本地状态。
	if snap == nil {
		n.send(Message{Type: MsgSnapResp, To: m.From, Term: n.term, Reject: true,
			Index: n.committed})
		return
	}
	stagedFile := stagedPath(snap)
	stagedOwned := stagedFile != ""
	// A raw staged payload starts at offset zero; an encrypted image stage has
	// already written the final on-disk layout, so only its marker is missing. |
	// 原始暂存负载从偏移零开始；加密镜像暂存已写好最终磁盘布局，只差标记。
	rawStaged := stagedFile != "" && snap.dataOffset == 0
	defer func() {
		if stagedOwned {
			if store, ok := n.storage.(*FileStorage); ok {
				store.unregisterStagedImage(stagedFile)
			}
			_ = os.Remove(stagedFile)
		}
	}()
	if snap.Index == 0 || snap.Index >= maxSafeCounter || snap.Term == 0 || snap.Term >= maxSafeCounter ||
		snap.Term > m.Term {
		n.send(Message{Type: MsgSnapResp, To: m.From, Term: n.term, Reject: true,
			Index: n.committed, LogIndex: snap.Index})
		return
	}
	if n.snapshotSize(snap) > n.maxSnapshotReceive {
		// The image was already decoded within the wire limit, but this node's
		// configured install budget is smaller; reject without restoring or
		// retaining it. | 镜像已在协议线格式上限内解码，但本节点配置的安装预算更小；
		// 不还原、不保留，直接拒绝。
		n.send(Message{Type: MsgSnapResp, To: m.From, Term: n.term, Reject: true,
			Index: n.committed, LogIndex: snap.Index})
		return
	}
	if err := validateConfState(snap.ConfState); err != nil {
		n.send(Message{Type: MsgSnapResp, To: m.From, Term: n.term, Reject: true,
			Index: n.committed, LogIndex: snap.Index})
		return
	}
	// A complete image supersedes any partially reassembled chunk transfer. |
	// 完整镜像取代任何尚未完成的分块重组。
	n.discardIncomingSnapshot()
	// Persist the new term before any response, including a rejection. Responses
	// for a valid snapshot are already tied to the snapshot's own durable write.
	// | 在发送任何响应（包括拒绝）前持久化新任期。合法快照的响应已绑定到快照自身的
	// 持久写入。
	var termSeq uint64
	if m.Term > n.term {
		termSeq = n.becomeFollower(m.Term, m.From, true)
	} else {
		if n.state != StateFollower {
			n.becomeFollower(n.term, m.From, false)
		}
		n.setLeader(m.From)
		n.resetElection()
	}
	if n.installingSnapshotIndex != 0 && snap.Index != n.installingSnapshotIndex &&
		n.installingSnapshotIndex > n.durableSnapshotIndex {
		// Only one whole-image install may be in flight. Otherwise an
		// authenticated member can queue snapshots with increasing indexes and
		// grow the persist queue by one image per message. The sender retries
		// after the current install completes. | 同一时刻只允许一个整包镜像安装。
		// 否则已认证成员可用递增索引排队快照，每条消息增长一个镜像。发送方会在当前
		// 安装完成后重试。
		n.send(Message{Type: MsgSnapResp, To: m.From, Term: n.term, Reject: true,
			Index: n.committed, LogIndex: snap.Index})
		return
	}
	if snap.Index <= n.committed {
		// A duplicate of the install currently being persisted must not be
		// acknowledged before that image and marker are durable. The original
		// callback will send MsgSnapResp; a retry after it completes takes the
		// safe branch below. | 正在持久化的安装的重复请求不得在镜像与标记持久化前
		// 被确认。原回调会发送 MsgSnapResp；其完成后的重试会走下方安全分支。
		if snap.Index == n.installingSnapshotIndex && snap.Index > n.durableSnapshotIndex {
			return
		}
		n.sendAfterTerm(termSeq, m.Term, Message{Type: MsgSnapResp, To: m.From,
			Term: n.term, Index: n.committed, LogIndex: snap.Index})
		return
	}
	n.installingSnapshotIndex = snap.Index
	n.log.restore(snap)
	// Invalidate append-persist callbacks queued before this replacement: their
	// ack must not resurrect entries the snapshot just discarded. | 使快照替换前
	// 排队的追加持久化回调失效：它们的确认不得让快照刚丢弃的日志项复活。
	n.logEpoch++
	// Entries still queued for durability below the new base can never be read
	// again. Dropping them keeps the snapshot marker off the slow path behind
	// obsolete appends, which is what the apply barrier waits on. | 新基点以下仍在
	// 排队持久化的日志项已不可能再被读取。丢弃它们可让快照标记不必排在失效追加之后，
	// 而应用屏障正是等待该标记。
	n.dropStaleAppendPersists(snap.Index)
	// Entries beyond the snapshot are not durable locally until their own
	// persist completes; an older persistedIndex must not authorize applying
	// them early. | 快照之后的日志项在自身持久化完成前并非本地持久化；旧的
	// persistedIndex 不得授权提前应用它们。
	if n.persistedIndex > snap.Index {
		n.persistedIndex = snap.Index
	}
	// The restored image makes every entry up to snap.Index durable locally, so
	// retries for that range can be acknowledged without another persist. |
	// 恢复镜像使 snap.Index 之前的日志项在本地持久化，因此该区间的重试可直接确认。
	n.persistPendingIndex = snap.Index
	staged := snap.Data == nil && snap.file != ""
	// A staged image is published as latestSnapshot only after its final file is
	// durable; an in-memory image has no such write. | 暂存镜像只有在最终文件持久化
	// 后才发布为 latestSnapshot；内存镜像没有这一步。
	if !staged && (n.latestSnapshot == nil || snap.Index > n.latestSnapshot.Index) {
		n.latestSnapshot = snap
	}
	n.lastSnapshot.Store(snap.Index)
	n.setCommitted(snap.Index)
	n.sentApplied = snap.Index
	n.confBase = newMembershipFromState(snap.ConfState)
	n.confBaseIndex = snap.Index
	oldConf := n.conf
	n.conf = n.confBase
	n.confHistory = nil
	n.jointIndex = 0
	if n.conf.joint() {
		n.jointIndex = snap.Index
	}
	n.progress = make(map[NodeID]*progress)
	n.futures.failAll(ErrLeadershipLost)
	n.resolveReads(ErrLeadershipLost)
	n.removeDepartedPeers(oldConf, n.conf)
	n.updatePeerAddresses()
	if n.cfg.OnConfChange != nil {
		n.cfg.OnConfChange(n.conf.confState())
	}
	ready := make(chan struct{})
	task := applyTask{snapshot: snap, snapshotReady: ready}
	if rawStaged {
		task.snapshotFile = stagedFile
	}
	n.applyQueue.push(task)
	stagedOwned = false
	if snap.Data == nil && snap.file != "" && !rawStaged {
		// The encrypted stage already produced the final image; the durability
		// callback publishes these fields after the marker is durable. | 加密暂存已
		// 生成最终镜像；持久化回调在标记持久后发布这些字段。
		snap.finalFile = snap.file
		snap.finalOffset = snap.dataOffset
		snap.finalCrypto = snap.crypto
	}
	// m is a pooled message released when this handler returns; capture the
	// sender before the asynchronous snapshot persistence callback runs. |
	// m 是处理函数返回后即被释放的池化消息；在异步快照持久化回调运行前捕获发送者。
	from := m.From
	n.logf("info", "raft installing snapshot | raft 安装快照",
		ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("index", snap.Index),
		ydlog.Uint64("term", snap.Term))
	n.persistSnapshot(snap, true, func(err error) {
		if err != nil {
			return
		}
		// The image and its marker are durable: the snapshot base is now a
		// persisted prefix, so retries up to this index need no new write. |
		// 镜像与标记已持久化：快照基点成为已持久前缀，该索引以内的重试无需再写。
		if n.persistedIndex < snap.Index {
			n.persistedIndex = snap.Index
		}
		if snap.Index > n.durableSnapshotIndex {
			n.durableSnapshotIndex = snap.Index
		}
		if n.installingSnapshotIndex == snap.Index {
			n.installingSnapshotIndex = 0
		}
		if snap.finalFile != "" {
			snap.file = snap.finalFile
			snap.dataOffset = snap.finalOffset
			snap.crypto = snap.finalCrypto
			if n.latestSnapshot == nil || snap.Index > n.latestSnapshot.Index {
				n.latestSnapshot = snap
			}
		}
		close(ready)
		n.metrics.snapshotsApplied.Add(1)
		n.send(Message{Type: MsgSnapResp, To: from, Term: n.term,
			Index: snap.Index, LogIndex: snap.Index})
	})
}

// handleSnapshotResp finishes a snapshot transfer. | handleSnapshotResp 结束快照传输。
func (n *Node) handleSnapshotResp(m *Message) {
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
	if pr == nil {
		return
	}
	pr.recentActive = true
	if m.Reject {
		// Only a rejection of the transfer currently in flight may cancel it. |
		// 只有针对当前在途传输的拒绝才能取消它。
		if pr.state != snapshot {
			return
		}
		// Ignore a rejection for an older image; otherwise a delayed response
		// could cancel a newer transfer that is already in flight. Followers that
		// reject a nil snapshot report zero and are accepted for any pending
		// transfer. | 忽略针对旧镜像的拒绝；否则迟到响应会取消已在途的新传输。
		// 拒绝空快照的跟随者上报零，可匹配任意在途传输。
		if m.LogIndex != 0 && pr.pendingSnapshot != 0 && m.LogIndex != pr.pendingSnapshot {
			return
		}
		pr.pendingSnapshot = 0
		pr.state = probe
		pr.snapshotErr = nil
		pr.snapshotErrIndex = 0
		pr.snapshotSentAt = time.Time{}
		pr.snapshotRejectedAt = n.now()
		pr.resetSnapshotChunks()
		n.dropSnapshotChunkWindow(m.From)
		// Do not immediately retry the entire image: a reject can be a permanent
		// size/configuration error or an in-flight install. Back off for the same
		// interval as a lost transfer and surface the reason through Status. |
		// 不要立即重传整份镜像：拒绝可能是永久的大小/配置错误或另一个安装仍在途。
		// 按丢失传输相同的间隔退避，并通过 Status 暴露原因。
		return
	}
	// A success response must match the snapshot this leader has in flight. A
	// follower that already committed this base echoes the snapshot index in
	// LogIndex while reporting its commit index in Index, so accept either form.
	// A forged response with an unrelated index must not advance match or
	// commit. | 成功响应必须匹配领导者当前在途的快照。已提交该基点的跟随者会在
	// LogIndex 回显快照索引、在 Index 报告提交索引，因此两种形式都接受；携带无关
	// 索引的伪造响应不得推进 match 或提交。
	if pr.state != snapshot || pr.pendingSnapshot == 0 {
		return
	}
	if m.LogIndex != 0 {
		if m.LogIndex != pr.pendingSnapshot {
			return
		}
	} else if m.Index != pr.pendingSnapshot {
		return
	}
	pr.snapshotErr = nil
	pr.snapshotErrIndex = 0
	pr.snapshotSentAt = time.Time{}
	pr.snapshotRejectedAt = time.Time{}
	pr.resetSnapshotChunks()
	n.dropSnapshotChunkWindow(m.From)
	// A follower that already committed beyond the base echoes the base in
	// LogIndex and its own commit index in Index. The commit index is still
	// capped to the leader's log tail; a response can never claim an index this
	// leader does not have. |
	// 已提交到基点之后的跟随者会在 LogIndex 回显基点、在 Index 报告自身提交索引。
	// 提交索引仍以领导者日志尾部为上限；响应绝不能声称领导者没有的索引。
	if m.Index > n.log.lastIndex {
		m.Index = n.log.lastIndex
	}
	wasProbing := pr.probeBelowMatch
	pr.snapshotDone(m.Index)
	if wasProbing && !pr.probeBelowMatch {
		// An installed base at or above the old match is a valid recovery even
		// without a later AppendEntries acknowledgement. | 安装基点达到或超过旧
		// match 时，即使没有后续 AppendEntries 确认也构成有效恢复。
		n.metrics.probeBelowRecoveries.Add(1)
	}
	n.maybeCommit()
	// A below-match re-probe keeps the old match as an upper bound, not as proof
	// of the current tail; the follower must not be told to campaign yet. | match
	// 之下的重新探测把旧 match 当作上界而非当前尾部证明；此时不得通知跟随者竞选。
	if n.leadTransferee == m.From && !n.transferSent && !pr.probeBelowMatch &&
		pr.match >= n.log.lastIndex {
		n.sendTimeoutNow()
	}
	n.maybeSendAppend(m.From)
}

// snapshotData returns the image payload, loading a file-backed streaming
// snapshot on demand. The returned slice may be the snapshot's own Data. |
// snapshotData 返回镜像负载；文件支持的流式快照按需加载。返回切片可能是快照自身的
// Data。
func (n *Node) snapshotData(snap *Snapshot) ([]byte, error) {
	if snap == nil {
		return nil, errs.Detail(ErrCorrupt, "nil snapshot")
	}
	if snap.Data != nil {
		return snap.Data, nil
	}
	if snap.file == "" {
		// An FSM may return (nil, nil): Snapshot{Index, Term} with neither Data nor
		// a backing file is the legacy empty image, not corruption. Return a
		// non-nil empty slice so it serializes as a real zero-length payload. |
		// FSM 可能返回 (nil, nil)：既无 Data 也无文件的 Snapshot{Index, Term} 是旧式
		// 空镜像，而不是损坏。返回非空切片，使其序列化为真正的零长度负载。
		return []byte{}, nil
	}
	var cipher *dataCipher
	if snap.crypto != nil {
		cipher = snap.crypto.cipher
	} else if store, ok := n.storage.(*FileStorage); ok {
		cipher = store.cipher
	}
	loaded, err := readSnapshotFileWith(snap.file, cipher)
	if err != nil {
		return nil, err
	}
	if loaded.Index != snap.Index || loaded.Term != snap.Term {
		return nil, errs.Detail(ErrCorrupt,
			"snapshot file %d/%d does not match %d/%d | 快照文件与元数据不匹配",
			loaded.Index, loaded.Term, snap.Index, snap.Term)
	}
	return loaded.Data, nil
}

// snapshotPayload is a decrypted or plaintext payload reader backed by one
// image file. | snapshotPayload 是一个由镜像文件支持的解密或明文负载读取器。
type snapshotPayload struct {
	io.Reader
	chunk *snapshotChunkReader
	file  *os.File
}

// Close releases the file and wipes any buffered plaintext. | Close 释放文件并清零
// 缓存的明文。
func (p *snapshotPayload) Close() error {
	if p.chunk != nil {
		_ = p.chunk.Close()
	}
	if p.file != nil {
		return p.file.Close()
	}
	return nil
}

// openSnapshotPayload opens the payload region of a file-backed snapshot and
// wraps encrypted images in an authenticating reader. | openSnapshotPayload 打开
// 文件支持快照的负载区域，并把加密镜像包装为认证读取器。
func openSnapshotPayload(snap *Snapshot) (*snapshotPayload, error) {
	if snap == nil || snap.file == "" {
		return nil, errs.Detail(ErrCorrupt, "snapshot has no backing file | 快照没有底层文件")
	}
	if snap.dataOffset < 0 || snap.dataSize < 0 {
		return nil, errs.Detail(ErrCorrupt, "snapshot offset %d size %d | 快照偏移 %d 大小 %d",
			snap.dataOffset, snap.dataSize, snap.dataOffset, snap.dataSize)
	}
	f, err := os.Open(snap.file)
	if err != nil {
		return nil, errs.Wrap(err, ErrStorage)
	}
	if _, err := f.Seek(snap.dataOffset, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, errs.Wrap(err, ErrStorage)
	}
	if meta := snap.crypto; meta != nil {
		if meta.dataLen != snap.dataSize {
			_ = f.Close()
			return nil, errs.Detail(ErrCorrupt,
				"snapshot metadata length %d, file metadata %d | 快照元数据长度 %d，文件元数据 %d",
				meta.dataLen, snap.dataSize, meta.dataLen, snap.dataSize)
		}
		reader, err := newSnapshotChunkReader(f, meta)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		return &snapshotPayload{Reader: reader, chunk: reader, file: f}, nil
	}
	return &snapshotPayload{Reader: io.LimitReader(f, snap.dataSize), file: f}, nil
}

// restoreSnapshot restores a snapshot image into the FSM. A file-backed image is
// streamed to a StreamingRestoreFSM or read through a bounded heap fallback; the
// whole image is never loaded for a streaming FSM. | restoreSnapshot 把快照镜像还原
// 到状态机。文件镜像会流式交给 StreamingRestoreFSM，或经有界堆回退读取；流式状态机
// 从不加载整份镜像。
func (n *Node) restoreSnapshot(snap *Snapshot) error {
	if snap == nil {
		return nil
	}
	if snap.Data != nil {
		return errs.Wrap(n.restoreSafe(snap.Data), ErrFSMPanic)
	}
	if snap.file == "" {
		// Legacy empty image: an FSM Snapshot that returned (nil, nil) has no
		// backing file and no payload. Restore it as an empty image instead of
		// rejecting a valid restart. | 旧式空镜像：返回 (nil, nil) 的 FSM 快照既无
		// 底层文件也无负载。按空镜像还原，而不是拒绝一次合法重启。
		return errs.Wrap(n.restoreSafe(nil), ErrFSMPanic)
	}
	payload, err := openSnapshotPayload(snap)
	if err != nil {
		return err
	}
	defer payload.Close()
	if _, ok := n.fsm.(StreamingRestoreFSM); ok {
		return errs.Wrap(n.restoreFromSafe(payload), ErrFSMPanic)
	}
	if snap.dataSize > int64(math.MaxInt) {
		return errs.Detail(ErrTooLarge, "snapshot %d is %d bytes | 快照 %d 为 %d 字节",
			snap.Index, snap.dataSize, snap.Index, snap.dataSize)
	}
	data := make([]byte, int(snap.dataSize))
	if _, err := io.ReadFull(payload, data); err != nil {
		return errs.WrapDetail(err, ErrCorrupt, "short snapshot payload | 快照负载过短")
	}
	var extra [1]byte
	if n, err := payload.Read(extra[:]); n != 0 || (err != nil && err != io.EOF) {
		return errs.Detail(ErrCorrupt, "snapshot payload has trailing data | 快照负载存在多余数据")
	}
	return errs.Wrap(n.restoreSafe(data), ErrFSMPanic)
}

// OpenPayload returns a reader over the snapshot's logical state-machine image.
// It works for both in-memory and file-backed snapshots: file-backed images are
// read in place and encrypted images are authenticated and decrypted chunk by
// chunk. The caller must Close the reader. A snapshot with neither Data nor a
// backing file (the legacy empty image) yields an empty reader. The reader
// aliases Data for in-memory snapshots and must not be used after mutating it.
// | OpenPayload 返回快照逻辑状态机镜像的读取器。内存与文件支持快照均可用：文件镜像
// 就地读取，加密镜像逐块认证并解密。调用方必须 Close。既无 Data 也无底层文件的旧式
// 空镜像返回空读取器。内存快照的读取器别名 Data，修改 Data 后不得继续使用。
func (s *Snapshot) OpenPayload() (io.ReadCloser, error) {
	if s == nil {
		return nil, errs.Detail(ErrInvalidConfig, "nil snapshot | 快照为空")
	}
	if s.Data != nil {
		return io.NopCloser(bytes.NewReader(s.Data)), nil
	}
	if s.file == "" {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return openSnapshotPayload(s)
}

// Bytes returns the complete logical payload of the snapshot. It is a
// convenience over OpenPayload for exported consumers; file-backed images are
// decrypted or read in place, and the result is an independent copy that the
// caller may mutate. | Bytes 返回快照完整逻辑负载。它是面向导出调用方的
// OpenPayload 便捷封装；文件镜像就地解密或读取，结果是一份调用方可修改的独立副本。
func (s *Snapshot) Bytes() ([]byte, error) {
	if s == nil {
		return nil, errs.Detail(ErrInvalidConfig, "nil snapshot | 快照为空")
	}
	if s.Data != nil {
		out := make([]byte, len(s.Data))
		copy(out, s.Data)
		return out, nil
	}
	if s.file == "" {
		return []byte{}, nil
	}
	payload, err := openSnapshotPayload(s)
	if err != nil {
		return nil, err
	}
	defer payload.Close()
	size := s.dataSize
	if size < 0 || size > int64(math.MaxInt) {
		return nil, errs.Detail(ErrCorrupt, "snapshot size %d | 快照大小 %d", size, size)
	}
	out := make([]byte, int(size))
	if _, err := io.ReadFull(payload, out); err != nil {
		return nil, errs.WrapDetail(err, ErrCorrupt, "short snapshot payload | 快照负载过短")
	}
	var extra [1]byte
	if n, err := payload.Read(extra[:]); n != 0 || (err != nil && err != io.EOF) {
		return nil, errs.Detail(ErrCorrupt, "snapshot payload has trailing data | 快照负载存在多余数据")
	}
	return out, nil
}

// validateConfState rejects a configuration that cannot form a cluster. | validateConfState
// 拒绝无法组成集群的配置。
func validateConfState(cs ConfState) error {
	if len(cs.Voters) == 0 && len(cs.VotersOutgoing) == 0 {
		return errs.Detail(ErrCorrupt, "snapshot has no voters")
	}
	// Outgoing sets describe the old half of a joint configuration. A learners
	// set without an outgoing voters set is not a reachable state and would give
	// the new configuration no quorum relationship to the old one. | outgoing
	// 集合描述联合配置的旧半部分。只有 learnersOutgoing 而没有 votersOutgoing
	// 不是可达状态，会使新配置与旧配置失去法定人数关系。
	if len(cs.VotersOutgoing) == 0 && len(cs.LearnersOutgoing) > 0 {
		return errs.Detail(ErrCorrupt, "snapshot has outgoing learners without outgoing voters")
	}
	// Reject duplicate or zero identifiers and a node that is both voter and
	// learner in the same half. Duplicates would otherwise collapse silently in
	// the membership map and could produce a configuration with no real quorum. |
	// 拒绝重复或零标识，以及同一半配置中同时为投票成员与学习者的节点。重复项会在成员
	// 映射中静默合并，可能产生没有真实法定人数的配置。
	check := func(name string, ids []NodeID, other map[NodeID]struct{}) error {
		if len(ids) > maxConfNodes {
			return errs.Detail(ErrTooLarge, "snapshot %s has %d nodes | 快照 %s 有 %d 个节点", name, len(ids), name, len(ids))
		}
		seen := make(map[NodeID]struct{}, len(ids))
		for _, id := range ids {
			if id == 0 {
				return errs.Detail(ErrCorrupt, "snapshot %s contains node zero | 快照 %s 含零节点", name, name)
			}
			if _, ok := seen[id]; ok {
				return errs.Detail(ErrCorrupt, "snapshot %s repeats node %d | 快照 %s 重复节点 %d", name, id, name, id)
			}
			seen[id] = struct{}{}
			if other != nil {
				if _, ok := other[id]; ok {
					return errs.Detail(ErrCorrupt,
						"snapshot node %d is both voter and learner | 快照节点 %d 同时是投票成员与学习者", id, id)
				}
			}
		}
		return nil
	}
	learnerSet := make(map[NodeID]struct{}, len(cs.Learners))
	for _, id := range cs.Learners {
		learnerSet[id] = struct{}{}
	}
	outLearnerSet := make(map[NodeID]struct{}, len(cs.LearnersOutgoing))
	for _, id := range cs.LearnersOutgoing {
		outLearnerSet[id] = struct{}{}
	}
	if err := check("voters", cs.Voters, learnerSet); err != nil {
		return err
	}
	if err := check("learners", cs.Learners, nil); err != nil {
		return err
	}
	if err := check("outgoing voters", cs.VotersOutgoing, outLearnerSet); err != nil {
		return err
	}
	if err := check("outgoing learners", cs.LearnersOutgoing, nil); err != nil {
		return err
	}
	members := make(map[NodeID]struct{}, len(cs.Voters)+len(cs.Learners)+len(cs.VotersOutgoing)+len(cs.LearnersOutgoing))
	for _, list := range [][]NodeID{cs.Voters, cs.Learners, cs.VotersOutgoing, cs.LearnersOutgoing} {
		for _, id := range list {
			members[id] = struct{}{}
		}
	}
	addrSeen := make(map[NodeID]struct{}, len(cs.Addresses))
	for _, p := range cs.Addresses {
		if p.ID == 0 {
			return errs.Detail(ErrCorrupt, "snapshot address has node zero | 快照地址含零节点")
		}
		if _, ok := members[p.ID]; !ok {
			return errs.Detail(ErrCorrupt, "snapshot address for non-member %d | 快照地址指向非成员 %d", p.ID, p.ID)
		}
		if _, ok := addrSeen[p.ID]; ok {
			return errs.Detail(ErrCorrupt, "snapshot repeats address for node %d | 快照重复节点 %d 的地址", p.ID, p.ID)
		}
		if len(p.Addr) > maxAddressBytes {
			return errs.Detail(ErrCorrupt, "snapshot address for node %d is too long | 快照节点 %d 的地址过长", p.ID, p.ID)
		}
		addrSeen[p.ID] = struct{}{}
	}
	// The snapshot writer has a 4 MiB configuration budget. Reject an oversized
	// peer-supplied configuration here instead of letting the persist path raise
	// a fatal storage error. | 快照写入方有 4 MiB 配置预算。在此拒绝过大的对端配置，
	// 而不是让持久化路径触发致命的存储错误。
	if encoded := appendConfState(nil, cs); len(encoded) > maxConfBytes {
		return errs.Detail(ErrTooLarge, "snapshot configuration %d bytes exceeds limit %d | 快照配置 %d 字节超过上限 %d",
			len(encoded), maxConfBytes, len(encoded), maxConfBytes)
	}
	return nil
}
