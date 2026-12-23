package raft

import "math"

// maxCounter bounds every term and index accepted from a peer or persisted in a
// log. It stays well below the uint64 overflow point so term+1, index+1 and
// size conversions cannot wrap; no realistic Raft term or log index approaches
// it. | maxCounter 限制从对端接受或写入日志的每个任期与索引，远低于 uint64 溢出点，
// 使 term+1、index+1 与尺寸转换都不会回绕；现实中的 Raft 任期与日志索引远达不到该
// 值。
const maxCounter uint64 = math.MaxInt64

// maxTermJump bounds how far one inbound message may advance the local term.
// A legitimate leader's term grows by one per election, so a single jump past
// this bound can only come from a fault or an attacker trying to exhaust the
// term space; the message is dropped before any state transition. The bound is
// far above any realistic term (one election per second for 136 years) so a
// healthy cluster can never reach it. | maxTermJump 限制单条入站消息可推进本地任期
// 的幅度。合法领导者的任期每次选举只增加一，超过该幅度只能来自故障或试图耗尽任期
// 空间的攻击，消息在任何状态转换前被丢弃。该上界远高于任何现实任期（每秒一次选举
// 连续 136 年），健康集群不可能触及。
const maxTermJump uint64 = 1 << 32

// maxSafeCounter is the highest term or index accepted from a peer or persisted
// in a log. It leaves a full maxTermJump of headroom below maxCounter, so no
// accepted value can bring term+1 or index+1 close to overflow even after the
// largest allowed jump. | maxSafeCounter 是从对端接受或写入日志的最高任期或索引。
// 它在 maxCounter 之下留出完整 maxTermJump 余量，因此即使经过最大允许跳变，任何
// 被接受的值也不会让 term+1 或 index+1 接近溢出。
const maxSafeCounter = maxCounter - maxTermJump

// maxInboundContextBytes bounds the opaque Context of one message. Read
// batching uses at most ~4 KiB; heartbeats use 16 bytes. Without this bound a
// control-lane message could carry tens of MiB of Context and evade the
// data-only receive byte budget. | maxInboundContextBytes 限制单条消息的不透明
// Context。读合批最多约 4 KiB，心跳为 16 字节。没有该上限时，控制通道消息可携带
// 数十 MiB Context 并绕开只对数据消息记账的接收预算。
const maxInboundContextBytes = 64 << 10

// isDataMessage reports whether a message carries persisted payload that is
// charged against MaxInboundBytes. | isDataMessage 报告消息是否携带计入
// MaxInboundBytes 的持久化负载。
func isDataMessage(t MessageType) bool {
	return t == MsgApp || t == MsgSnap || t == MsgSnapChunk
}

// isLeaderRequest reports whether only the leader of the message's term may send
// this type. | isLeaderRequest 报告该类型是否只允许该任期的领导者发送。
func isLeaderRequest(t MessageType) bool {
	switch t {
	case MsgApp, MsgHeartbeat, MsgSnap, MsgSnapChunk, MsgTimeoutNow:
		return true
	default:
		return false
	}
}

// validInbound checks numeric bounds at the ingress boundary, before a message
// is queued or can reach a handler. Poisoned counters such as MaxUint64 and a
// snapshot term ahead of its carrying message are dropped here so no index,
// term or snapshot position can overflow or poison the log. | validInbound 在入口
// 边界、消息入队或到达处理器之前检查数值边界。MaxUint64 之类的毒化计数以及高于承载
// 消息任期的快照任期在此丢弃，任何索引、任期或快照位置都不会溢出或污染日志。
func validInbound(m *Message) bool {
	return validInboundLimits(m, 0, 0, 0)
}

// validInboundLimits applies the receiver's configured byte and entry budgets
// in addition to the structural checks. A member that holds the shared secret
// must not be able to retain an unbounded batch or image per message; zero
// limits disable the corresponding check for internal callers and tests. |
// validInboundLimits 在结构检查之外应用接收方配置的字节与条目预算。持有共享密钥的
// 成员不得用单条消息保留无界批次或镜像；零值对内部调用方与测试关闭对应检查。
func validInboundLimits(m *Message, maxBatchBytes, maxBatchEntries int, maxSnapshotBytes int64) bool {
	if len(m.Context) > maxInboundContextBytes {
		return false
	}
	// Only AppendEntries may carry a log-entry slice. Another type with entries
	// would sit in a control lane and be ignored by its handler, but still retain
	// the decoded payload. | 只有 AppendEntries 可以携带日志项切片。其它类型携带
	// 日志项会留在控制通道、被处理器忽略，却仍保留已解码负载。
	if m.Type != MsgApp && len(m.Entries) > 0 {
		return false
	}
	// Only snapshot delivery may carry a snapshot image. A heartbeat or vote
	// carrying one would be routed to the small control lane while pinning the
	// full image, bypassing the data-message receive budget entirely. |
	// 只有快照投递可以携带快照镜像。心跳或投票携带镜像会被路由到小型控制通道，却钉住
	// 完整镜像，完全绕过数据消息的接收预算。
	if m.Snapshot != nil && m.Type != MsgSnap && m.Type != MsgSnapChunk {
		return false
	}
	// Counters exactly at the ceiling are rejected too: accepting maxCounter as
	// a term exhausts term+1 on every future election, and accepting it as a
	// log or snapshot index makes the log permanently unable to append. A
	// single authenticated frame must not be able to brick a replica. |
	// 等于上限的计数同样拒绝：把 maxCounter 作为任期会耗尽此后每次选举的 term+1，
	// 作为日志/快照索引则使日志永久无法追加。单条已认证帧不得让副本永久失效。
	if m.Term >= maxSafeCounter || m.Index >= maxSafeCounter || m.LogIndex >= maxSafeCounter ||
		m.LogTerm >= maxSafeCounter || m.Commit >= maxSafeCounter ||
		m.RejectHint >= maxSafeCounter || m.RejectTerm >= maxSafeCounter {
		return false
	}
	// A vote request's log term can never exceed the sender's term. Accepting
	// such a request would let a faulty member claim a future log and win an
	// election it could not have won with a valid log. | 投票请求的日志任期绝不能
	// 超过发送方任期。接受它会允许故障成员声明未来日志并赢得其合法日志无法赢得的选举。
	if (m.Type == MsgVote || m.Type == MsgPreVote) && m.LogTerm > m.Term {
		return false
	}
	if m.Type == MsgApp {
		if maxBatchEntries > 0 && len(m.Entries) > maxBatchEntries {
			return false
		}
		bytes := 0
		for i := range m.Entries {
			bytes += m.Entries[i].size()
			if maxBatchBytes > 0 && bytes > maxBatchBytes {
				return false
			}
		}
		// Entries must stay contiguous and inside the bounded range. The wire
		// decoder enforces this for encoded frames; custom in-process transports
		// can bypass it and would otherwise be able to inject gaps or poisoned
		// indexes. | 日志项必须连续且位于有界区间内。线格式解码器会为编码帧强制该约束；
		// 自定义进程内传输可绕过它，否则就能注入缺口或被毒化的索引。
		prev := m.LogIndex
		prevTerm := m.LogTerm
		for i := range m.Entries {
			e := &m.Entries[i]
			if e.Index == 0 || e.Index >= maxSafeCounter || e.Term == 0 || e.Term >= maxSafeCounter ||
				e.Term > m.Term || e.Term < prevTerm || e.Index != prev+1 {
				// An entry term ahead of its carrying message would let an
				// authenticated but faulty peer install a term no election can
				// reproduce; the replica would then reject every legitimate
				// candidate until a later leader truncates the suffix. | 日志项任期
				// 高于承载消息时，已认证但故障的对端可以写入任何选举都无法重现的任期；
				// 副本随后会拒绝所有合法候选，直到后续领导者截断该后缀。
				return false
			}
			prev = e.Index
			prevTerm = e.Term
		}
	}
	if s := m.Snapshot; s != nil {
		if s.Index == 0 || s.Index >= maxSafeCounter || s.Term == 0 || s.Term >= maxSafeCounter ||
			s.Term > m.Term {
			return false
		}
		if maxSnapshotBytes > 0 && int64(len(s.Data)) > maxSnapshotBytes {
			return false
		}
		// Bound the decoded configuration before it can sit in a control lane.
		// The wire size includes every ID and address string allocation. |
		// 在解码后的配置进入控制通道前限制其大小；线长度包含每个 ID 与地址字符串的
		// 分配。
		if confStateWireSize(s.ConfState) > maxConfBytes {
			return false
		}
	}
	return true
}

// acceptSender validates the peer identity before a message can change local
// state. A sender must be a current member, and leader-only requests must come
// from the leader of their term; a lower term is stale and a second leader in
// the local leader's term is a protocol violation. A brand-new Join node has no
// configuration yet and must still accept the leader request that installs its
// first one. | acceptSender 在消息可改变本地状态前校验对端身份。发送者必须是当前
// 成员，且仅领导者可发送的请求必须来自其任期的领导者；更低任期已过期，与本地领导者同
// 任期的第二个领导者属于协议违规。全新 Join 节点尚无配置，仍需接受安装首份配置的
// 领导者请求。
func (n *Node) acceptSender(m *Message) bool {
	if m.From == n.id {
		// A node never sends to itself; a self-addressed frame is spoofing. |
		// 节点从不向自身发送消息；发往自身的帧属于伪造。
		return false
	}
	// TimeoutNow is a leader's instruction to start an immediate election in the
	// leader's own term. A higher-term claim must not be able to install a
	// sender as leader and depose a healthy one; drop it before term handling. |
	// TimeoutNow 是领导者要求在其自身任期内立即竞选的指令。更高任期的声明不得把
	// 发送者安装为领导者并罢免健康领导者；在任期处理前丢弃。
	if m.Type == MsgTimeoutNow {
		return m.Term == n.term && n.state != StateLeader && n.leader == m.From
	}
	if !n.senderAllowed(m.From) {
		if n.conf == nil || !n.conf.empty() || !isLeaderRequest(m.Type) {
			return false
		}
	}
	if !isLeaderRequest(m.Type) {
		return true
	}
	if m.Term > n.term {
		// A higher term starts a new leadership epoch. The handler performs the
		// standard follower transition and installs the sender as leader. |
		// 更高任期开启新的领导纪元；处理器执行标准跟随者转换并安装发送者为领导者。
		return true
	}
	if m.Term < n.term {
		return false
	}
	if n.state == StateLeader {
		return false
	}
	// A follower or candidate that already knows the leader accepts only that
	// leader. With no known leader in this term, the request is the first contact
	// with the elected leader and must be accepted so the follower can learn it.
	// | 已知领导者的跟随者或候选者只接受该领导者。本任期尚无已知领导者时，该请求是与
	// 胜选者的首次接触，必须接受以便跟随者获知领导者。
	return n.leader == 0 || n.leader == m.From
}

// senderAllowed reports whether id is a current member. An injected
// Config.senderFilter takes precedence, letting tests exercise alternative
// membership views without a full cluster. | senderAllowed 报告 id 是否为当前成员。
// 注入的 Config.senderFilter 优先，使测试无需完整集群即可验证其他成员视图。
func (n *Node) senderAllowed(id NodeID) bool {
	if f := n.cfg.senderFilter; f != nil {
		return f(id)
	}
	return n.conf != nil && n.conf.isMember(id)
}

// validateAppendConfig simulates the membership transitions carried by one
// AppendEntries request. A peer-supplied bootstrap or ConfChange entry that
// cannot be decoded or applied is rejected before the term, log or configuration
// changes, so invalid input can never stop the node. | validateAppendConfig 模拟
// 一条 AppendEntries 请求携带的成员转换。无法解码或应用的对端引导/ConfChange 日志项
// 会在任期、日志或配置改变前被拒绝，非法输入因此永远不会让节点停机。
func (n *Node) validateAppendConfig(m *Message) error {
	if len(m.Entries) == 0 || n.conf == nil || n.log == nil {
		return nil
	}
	if m.LogIndex < n.log.snapshotIndex {
		// The log can no longer verify this predecessor; maybeAppend reports a
		// conflict without applying entries. | 日志已无法校验该前驱；maybeAppend 会
		// 报告冲突且不应用日志项。
		return nil
	}
	if m.LogIndex > n.log.lastIndex || n.log.mustTerm(m.LogIndex) != m.LogTerm {
		// The consistency check rejects this request before applying anything. |
		// 一致性检查会在应用任何日志项前拒绝该请求。
		return nil
	}
	// Find the first entry that would actually be applied. Earlier entries match
	// the local log and are skipped by appendConfig. | 找到第一条真正会被应用的日志
	// 项；更早的日志项与本地日志一致，appendConfig 会跳过。
	start := len(m.Entries)
	conflict := false
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Index <= n.log.lastIndex {
			if n.log.mustTerm(e.Index) == e.Term {
				continue
			}
			start = i
			conflict = true
			break
		}
		if e.Index != n.log.lastIndex+1 {
			// A gap cannot be applied; maybeAppend reports a conflict instead. |
			// 缺口无法应用；maybeAppend 会改为报告冲突。
			return nil
		}
		start = i
		break
	}
	if start == len(m.Entries) {
		return nil
	}
	conf := n.conf
	if conflict {
		// A conflicting suffix is truncated before its replacement is applied, so
		// validation must start from the configuration before the conflict. |
		// 冲突后缀会在替换项应用前被截断，因此校验必须从冲突位置之前的配置开始。
		if index := m.Entries[start].Index; index > 0 {
			conf = n.configAt(index - 1)
		}
	}
	if conf == nil {
		return nil
	}
	for i := start; i < len(m.Entries); i++ {
		e := &m.Entries[i]
		switch e.Type {
		case EntryBootstrap:
			cs, err := decodeConfStateBytes(e.Data)
			if err != nil {
				return err
			}
			if err := validateConfState(cs); err != nil {
				return err
			}
			conf = newMembershipFromState(cs)
		case EntryConfChange:
			cc, err := decodeConfChange(e.Data)
			if err != nil {
				return err
			}
			next, err := conf.apply(cc)
			if err != nil {
				return err
			}
			conf = next
		}
	}
	return nil
}
