package raft

import (
	"slices"

	"github.com/shibingli/ydx/errs"
)

// ConfChangeType identifies a membership operation. Values are part of the log
// format and must not change. | ConfChangeType 标识成员操作；数值属于日志格式，
// 不得修改。
type ConfChangeType uint8

const (
	// ConfChangeAddNode adds a voting member. | ConfChangeAddNode 增加投票成员。
	ConfChangeAddNode ConfChangeType = iota + 1
	// ConfChangeRemoveNode removes a member. | ConfChangeRemoveNode 移除成员。
	ConfChangeRemoveNode
	// ConfChangeAddLearner adds a non-voting member. | ConfChangeAddLearner 增加不投票成员。
	ConfChangeAddLearner
	// ConfChangePromote turns a learner into a voter. | ConfChangePromote 将学习者提升为投票成员。
	ConfChangePromote
	// ConfChangeLeaveJoint commits the new configuration of a joint transition.
	// | ConfChangeLeaveJoint 提交联合过渡的新配置。
	ConfChangeLeaveJoint
	// ConfChangeUpdateNode changes one member's transport address without
	// changing membership or quorum. Every replica must understand this value
	// before it can appear in the log; finish upgrading a mixed-version cluster
	// before calling UpdateNodeAddress. | ConfChangeUpdateNode 只修改一个成员的
	// 传输地址，不改变成员集合或法定人数。该值进入日志前所有副本都必须理解它；
	// 混合版本集群应先完成升级，再调用 UpdateNodeAddress。
	ConfChangeUpdateNode
	// ConfChangeRemoveNodeSimple removes one voter without joint consensus. It is
	// used only when the current configuration has exactly two voters and the
	// leader removes the other voter, which is the one case where joint consensus
	// can never commit after that peer fails: the joint entry needs both old
	// voters, so a two-voter group would be left permanently leaderless. The
	// removed node alone can never form a majority of the old two-voter
	// configuration, so committing the new one-voter configuration on the leader
	// does not weaken safety. Every surviving replica must understand this value;
	// in the two-voter case the only survivor is the leader itself. |
	// ConfChangeRemoveNodeSimple 不经联合共识移除一个投票成员。它只用于当前配置恰有
	// 两个投票成员、且领导者移除另一个成员的情况：对端故障后联合条目需要旧集合两票，
	// 永远无法提交，两节点组会永久无 leader。被移除节点自身永远无法组成旧两节点配置
	// 的多数，因此由领导者单独提交新的一节点配置不削弱安全性。所有存活副本都必须理解
	// 该值；两节点场景下唯一的存活者就是领导者本身。
	ConfChangeRemoveNodeSimple
)

// ConfChange is the command stored in an EntryConfChange log entry. | ConfChange
// 是 EntryConfChange 日志项中存储的命令。
type ConfChange struct {
	Addr   string
	NodeID NodeID
	Type   ConfChangeType
}

// membership is an immutable view of the cluster configuration. Joint consensus
// is represented by non-empty outgoing sets. | membership 是集群配置的不可变视图。
// 非空的 outgoing 集合表示联合共识（joint consensus）。
type membership struct {
	voters      map[NodeID]struct{}
	learners    map[NodeID]struct{}
	votersOut   map[NodeID]struct{}
	learnersOut map[NodeID]struct{}
	addrs       map[NodeID]string
}

// newMembership builds an empty or explicit configuration. | newMembership 构建空配置或
// 显式配置。
func newMembership(voters, learners []NodeID, addrs map[NodeID]string) *membership {
	m := &membership{
		voters:      make(map[NodeID]struct{}, len(voters)),
		learners:    make(map[NodeID]struct{}, len(learners)),
		votersOut:   make(map[NodeID]struct{}),
		learnersOut: make(map[NodeID]struct{}),
		addrs:       make(map[NodeID]string, len(addrs)),
	}
	for _, id := range voters {
		m.voters[id] = struct{}{}
	}
	for _, id := range learners {
		m.learners[id] = struct{}{}
	}
	for id, addr := range addrs {
		if addr != "" {
			m.addrs[id] = addr
		}
	}
	return m
}

// newMembershipFromState rebuilds a membership from a serialized view. | newMembershipFromState
// 从序列化视图重建配置。
func newMembershipFromState(cs ConfState) *membership {
	addrs := make(map[NodeID]string, len(cs.Addresses))
	for _, p := range cs.Addresses {
		if p.Addr != "" {
			addrs[p.ID] = p.Addr
		}
	}
	m := &membership{
		voters:      make(map[NodeID]struct{}, len(cs.Voters)),
		learners:    make(map[NodeID]struct{}, len(cs.Learners)),
		votersOut:   make(map[NodeID]struct{}, len(cs.VotersOutgoing)),
		learnersOut: make(map[NodeID]struct{}, len(cs.LearnersOutgoing)),
		addrs:       addrs,
	}
	for _, id := range cs.Voters {
		m.voters[id] = struct{}{}
	}
	for _, id := range cs.Learners {
		m.learners[id] = struct{}{}
	}
	for _, id := range cs.VotersOutgoing {
		m.votersOut[id] = struct{}{}
	}
	for _, id := range cs.LearnersOutgoing {
		m.learnersOut[id] = struct{}{}
	}
	return m
}

// clone returns a mutable copy. Maps are never shared between configurations.
// | clone 返回可变副本；不同配置之间不共享 map。
func (m *membership) clone() *membership {
	if m == nil {
		return newMembership(nil, nil, nil)
	}
	out := &membership{
		voters:      make(map[NodeID]struct{}, len(m.voters)),
		learners:    make(map[NodeID]struct{}, len(m.learners)),
		votersOut:   make(map[NodeID]struct{}, len(m.votersOut)),
		learnersOut: make(map[NodeID]struct{}, len(m.learnersOut)),
		addrs:       make(map[NodeID]string, len(m.addrs)),
	}
	for id := range m.voters {
		out.voters[id] = struct{}{}
	}
	for id := range m.learners {
		out.learners[id] = struct{}{}
	}
	for id := range m.votersOut {
		out.votersOut[id] = struct{}{}
	}
	for id := range m.learnersOut {
		out.learnersOut[id] = struct{}{}
	}
	for id, addr := range m.addrs {
		out.addrs[id] = addr
	}
	return out
}

// joint reports whether a joint transition is in progress. | joint 报告是否处于联合过渡中。
func (m *membership) joint() bool {
	return len(m.votersOut) != 0 || len(m.learnersOut) != 0
}

// isVoter reports whether id votes in any active configuration. | isVoter 报告 id
// 是否在任意生效配置中拥有投票权。
func (m *membership) isVoter(id NodeID) bool {
	_, in := m.voters[id]
	_, out := m.votersOut[id]
	return in || out
}

// isLearner reports whether id is a non-voting member. | isLearner 报告 id 是否为
// 不投票成员。
func (m *membership) isLearner(id NodeID) bool {
	_, in := m.learners[id]
	_, out := m.learnersOut[id]
	return in || out
}

// isMember reports whether id belongs to the configuration at all. | isMember
// 报告 id 是否属于配置。
func (m *membership) isMember(id NodeID) bool {
	return m.isVoter(id) || m.isLearner(id)
}

// empty reports whether no member is configured yet, as on a Join node before
// its first configuration arrives. | empty 报告是否尚未配置任何成员，例如收到首份
// 配置前的 Join 节点。
func (m *membership) empty() bool {
	return len(m.voters) == 0 && len(m.learners) == 0 &&
		len(m.votersOut) == 0 && len(m.learnersOut) == 0
}

// addr returns the transport address for id. | addr 返回 id 的传输地址。
func (m *membership) addr(id NodeID) string {
	return m.addrs[id]
}

// ids returns the sorted identifiers of one set. | ids 返回某个集合的有序标识。
func ids(set map[NodeID]struct{}) []NodeID {
	out := make([]NodeID, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// confState serializes the configuration deterministically. | confState 确定性地
// 序列化配置。
func (m *membership) confState() ConfState {
	cs := ConfState{
		Voters:           ids(m.voters),
		Learners:         ids(m.learners),
		VotersOutgoing:   ids(m.votersOut),
		LearnersOutgoing: ids(m.learnersOut),
	}
	seen := make(map[NodeID]struct{}, len(m.addrs))
	for _, list := range [][]NodeID{cs.Voters, cs.Learners, cs.VotersOutgoing, cs.LearnersOutgoing} {
		for _, id := range list {
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			if addr := m.addrs[id]; addr != "" {
				cs.Addresses = append(cs.Addresses, Peer{ID: id, Addr: addr})
			}
		}
	}
	slices.SortFunc(cs.Addresses, func(a, b Peer) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		default:
			return 0
		}
	})
	return cs
}

// majority reports whether acked covers a strict majority of set. | majority 报告
// acked 是否覆盖 set 的严格多数。
func majority(set map[NodeID]struct{}, acked func(NodeID) bool) bool {
	if len(set) == 0 {
		return false
	}
	need := len(set)/2 + 1
	count := 0
	for id := range set {
		if acked(id) {
			count++
			if count >= need {
				return true
			}
		}
	}
	return false
}

// hasQuorum reports whether acked covers a majority of every active voter set.
// | hasQuorum 报告 acked 是否覆盖每个生效投票集合的多数。
func (m *membership) hasQuorum(acked func(NodeID) bool) bool {
	if !majority(m.voters, acked) {
		return false
	}
	if len(m.votersOut) > 0 && !majority(m.votersOut, acked) {
		return false
	}
	return true
}

// quorumMatch returns the highest index replicated on a majority of every active
// voter set. scratch must have capacity for the larger set and is reused to keep
// commit checks allocation-free. | quorumMatch 返回在每个生效投票集合的多数节点上
// 都已复制的最高索引。scratch 需容纳较大集合，用于让提交检查零分配。
func (m *membership) quorumMatch(progress map[NodeID]*progress, self NodeID, selfMatch uint64, scratch []uint64) uint64 {
	in := setQuorumIndex(m.voters, progress, self, selfMatch, scratch)
	if len(m.votersOut) == 0 {
		return in
	}
	out := setQuorumIndex(m.votersOut, progress, self, selfMatch, scratch)
	if out < in {
		return out
	}
	return in
}

// setQuorumIndex returns the majority-replicated index for one voter set.
// | setQuorumIndex 返回单个投票集合的多数已复制索引。
func setQuorumIndex(set map[NodeID]struct{}, progress map[NodeID]*progress, self NodeID, selfMatch uint64, scratch []uint64) uint64 {
	if len(set) == 0 {
		return 0
	}
	idx := scratch[:0]
	for id := range set {
		if id == self {
			idx = append(idx, selfMatch)
			continue
		}
		if pr := progress[id]; pr != nil {
			idx = append(idx, pr.match)
		} else {
			idx = append(idx, 0)
		}
	}
	slices.Sort(idx)
	return idx[len(idx)-(len(set)/2+1)]
}

// checkAddressUnique rejects an address already assigned to another member.
// Duplicate addresses are not a quorum change but they make the transport
// directory ambiguous: two IDs would dial the same endpoint, and a stale entry
// could route messages to the wrong voter. Empty addresses are allowed because
// some transports resolve peers by ID. | checkAddressUnique 拒绝已分配给其它成员的
// 地址。重复地址不改变法定人数，但会让传输层地址目录产生歧义：两个 ID 拨号同一端点，
// 陈旧条目可能把消息路由到错误的投票成员。空地址允许，因为部分传输按 ID 解析对端。
func (m *membership) checkAddressUnique(id NodeID, addr string) error {
	key := canonicalPeerAddr(addr)
	if key == "" {
		return nil
	}
	for other, existing := range m.addrs {
		if other == id {
			continue
		}
		if canonicalPeerAddr(existing) == key {
			return errs.Detail(ErrInvalidConfig,
				"node %d address %q is already used by node %d | 节点 %d 的地址 %q 已被节点 %d 使用",
				id, addr, other, id, addr, other)
		}
	}
	return nil
}

// apply returns the configuration produced by cc. It never mutates the receiver.
// | apply 返回 cc 产生的配置，不会修改接收者。
func (m *membership) apply(cc ConfChange) (*membership, error) {
	return m.applyInternal(cc, true)
}

// applyReplay re-applies a historical membership entry. Duplicate canonical
// addresses were legal before v0.1.30, so replay must accept them and let the
// operator repair them with UpdateNodeAddress after startup. Every other
// structural check still runs. | applyReplay 重放历史成员变更项。规范地址重复在
// v0.1.30 之前是合法的，因此重放必须接受它们，让运维在启动后用 UpdateNodeAddress
// 修复；其它结构校验仍然执行。
func (m *membership) applyReplay(cc ConfChange) (*membership, error) {
	return m.applyInternal(cc, false)
}

// applyInternal builds the next configuration, optionally enforcing address
// uniqueness. | applyInternal 构建下一份配置，可选强制地址唯一性。
func (m *membership) applyInternal(cc ConfChange, checkAddresses bool) (*membership, error) {
	next := m.clone()
	switch cc.Type {
	case ConfChangeAddNode:
		if next.isMember(cc.NodeID) {
			return nil, errs.Detail(ErrInvalidConfig, "node %d already a member", cc.NodeID)
		}
		if next.joint() {
			return nil, errs.Detail(ErrConfChangeInProgress, "joint configuration")
		}
		if checkAddresses {
			if err := next.checkAddressUnique(cc.NodeID, cc.Addr); err != nil {
				return nil, err
			}
		}
		next.votersOut = cloneSet(next.voters)
		next.learnersOut = cloneSet(next.learners)
		next.voters[cc.NodeID] = struct{}{}
		if cc.Addr != "" {
			next.addrs[cc.NodeID] = cc.Addr
		}
	case ConfChangeRemoveNode:
		if !next.isMember(cc.NodeID) {
			return nil, errs.Detail(ErrUnknownNode, "node %d", cc.NodeID)
		}
		if _, voter := next.voters[cc.NodeID]; voter {
			if next.joint() {
				return nil, errs.Detail(ErrConfChangeInProgress, "joint configuration")
			}
			if len(next.voters) <= 1 {
				return nil, errs.Detail(ErrInvalidConfig, "cannot remove the last voter")
			}
			next.votersOut = cloneSet(next.voters)
			next.learnersOut = cloneSet(next.learners)
			delete(next.voters, cc.NodeID)
		} else {
			delete(next.learners, cc.NodeID)
		}
		delete(next.addrs, cc.NodeID)
	case ConfChangeRemoveNodeSimple:
		// A simple removal is only valid for a two-voter group and never creates
		// outgoing sets. Restricting it to that exact shape keeps every other
		// reconfiguration on the safer joint path. | 简单移除只对两投票成员组有效，
		// 且绝不创建 outgoing 集合。把它限定为该精确形态，使其它所有重配置继续走更
		// 安全的联合路径。
		if next.joint() {
			return nil, errs.Detail(ErrConfChangeInProgress, "joint configuration")
		}
		if _, voter := next.voters[cc.NodeID]; !voter {
			return nil, errs.Detail(ErrUnknownNode, "node %d is not a voter", cc.NodeID)
		}
		if len(next.voters) != 2 {
			return nil, errs.Detail(ErrInvalidConfig,
				"simple removal requires exactly two voters, have %d", len(next.voters))
		}
		delete(next.voters, cc.NodeID)
		delete(next.addrs, cc.NodeID)
	case ConfChangeAddLearner:
		if next.isMember(cc.NodeID) {
			return nil, errs.Detail(ErrInvalidConfig, "node %d already a member", cc.NodeID)
		}
		if next.joint() {
			return nil, errs.Detail(ErrConfChangeInProgress, "joint configuration")
		}
		if checkAddresses {
			if err := next.checkAddressUnique(cc.NodeID, cc.Addr); err != nil {
				return nil, err
			}
		}
		next.learners[cc.NodeID] = struct{}{}
		if cc.Addr != "" {
			next.addrs[cc.NodeID] = cc.Addr
		}
	case ConfChangePromote:
		if _, ok := next.learners[cc.NodeID]; !ok {
			return nil, errs.Detail(ErrUnknownNode, "node %d is not a learner", cc.NodeID)
		}
		if next.joint() {
			return nil, errs.Detail(ErrConfChangeInProgress, "joint configuration")
		}
		next.votersOut = cloneSet(next.voters)
		next.learnersOut = cloneSet(next.learners)
		delete(next.learners, cc.NodeID)
		next.voters[cc.NodeID] = struct{}{}
	case ConfChangeLeaveJoint:
		if !next.joint() {
			return nil, errs.Detail(ErrInvalidConfig, "not in a joint configuration")
		}
		if len(next.voters) == 0 {
			return nil, errs.Detail(ErrInvalidConfig, "new configuration has no voters")
		}
		next.votersOut = make(map[NodeID]struct{})
		next.learnersOut = make(map[NodeID]struct{})
	case ConfChangeUpdateNode:
		if !next.isMember(cc.NodeID) {
			return nil, errs.Detail(ErrUnknownNode, "node %d", cc.NodeID)
		}
		if cc.Addr == "" {
			return nil, errs.Detail(ErrInvalidConfig, "node %d address is empty", cc.NodeID)
		}
		if checkAddresses {
			if err := next.checkAddressUnique(cc.NodeID, cc.Addr); err != nil {
				return nil, err
			}
		}
		next.addrs[cc.NodeID] = cc.Addr
	default:
		return nil, errs.Detail(ErrInvalidConfig, "unknown change type %d", cc.Type)
	}
	return next, nil
}

// cloneSet copies a membership set. | cloneSet 复制成员集合。
func cloneSet(src map[NodeID]struct{}) map[NodeID]struct{} {
	out := make(map[NodeID]struct{}, len(src))
	for id := range src {
		out[id] = struct{}{}
	}
	return out
}
