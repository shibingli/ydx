package raft

import (
	"encoding/binary"

	"github.com/shibingli/ydx/errs"
)

// Wire limits. They bound memory used by a malicious or corrupt peer before any
// allocation proportional to the claimed length happens. | 线格式限制。它们在按声明
// 长度分配内存之前，约束恶意或损坏对端可能造成的内存占用。
const (
	protocolVersion   = 2
	maxMessageBytes   = 256 << 20
	maxEntryBytes     = 64 << 20
	maxSnapshotBytes  = 256 << 20
	maxContextBytes   = 1 << 20
	maxAddressBytes   = 1 << 20
	maxMessageEntries = 1 << 20
	maxConfNodes      = 1 << 16
	// proposalFrameOverhead is a conservative budget for the frame length prefix,
	// frame flags/CRC/HMAC, message header and entry header around one proposal.
	// | proposalFrameOverhead 是单条提案周围帧长度前缀、帧标志/CRC/HMAC、消息头与
	// 日志项头的保守预算。
	proposalFrameOverhead = 512
	// minEntryWireBytes is the smallest possible encoding of one entry: index,
	// term, type and data length. It bounds a claimed count before allocation.
	// | minEntryWireBytes 是单条日志项的最小可能编码：索引、任期、类型与数据长度。
	// 它在分配前约束声明的数量。
	minEntryWireBytes = 4
	// entryInitialCapacity is the largest Entry slice preallocated from a
	// claimed count. The remainder grows only as entries actually decode, so a
	// dense count with a truncated or malformed body cannot force a maximum-size
	// slice up front. | entryInitialCapacity 是按声明数量预分配的最大 Entry 切片。
	// 其余容量只在日志项真正解码时增长，因此声明密集数量但帧体被截断或畸形的载荷无法
	// 在一开始就迫使分配最大切片。
	entryInitialCapacity = 1024
)

// marshalFlags packs optional Message fields. | marshalFlags 打包 Message 的可选字段。
const (
	flagReject   = 1 << 0
	flagContext  = 1 << 1
	flagEntries  = 1 << 2
	flagSnapshot = 1 << 3
)

// MarshalMessage encodes one message using the stable binary wire format.
// | MarshalMessage 使用稳定的二进制线格式编码一条消息。
func MarshalMessage(m Message) ([]byte, error) {
	return encodeMessage(nil, m)
}

// UnmarshalMessage decodes one message and rejects trailing or malformed data.
// | UnmarshalMessage 解码一条消息，并拒绝尾随或损坏的数据。
func UnmarshalMessage(data []byte) (Message, error) {
	if len(data) > maxMessageBytes {
		return Message{}, errs.Detail(ErrTooLarge, "message %d bytes", len(data))
	}
	d := decoder{src: data}
	version := d.byte()
	if d.err != nil {
		return Message{}, d.err
	}
	if version != protocolVersion {
		return Message{}, errs.Detail(ErrUnsupported, "wire version %d, want %d | 线格式版本 %d，期望 %d",
			version, protocolVersion, version, protocolVersion)
	}
	typ := MessageType(d.byte())
	if d.err != nil || typ < MsgHup || typ > maxMessageType {
		if d.err != nil {
			return Message{}, d.err
		}
		if typ > maxMessageType {
			return Message{}, errs.Detail(ErrUnsupported, "message type %d | 消息类型 %d", typ, typ)
		}
		return Message{}, errs.Detail(ErrCorrupt, "message type %d | 消息类型 %d", typ, typ)
	}
	flags := d.byte()
	if d.err != nil {
		return Message{}, d.err
	}
	m := Message{
		Type:       typ,
		Reject:     flags&flagReject != 0,
		From:       NodeID(d.uvarint()),
		To:         NodeID(d.uvarint()),
		Group:      GroupID(d.uvarint()),
		Term:       d.uvarint(),
		LogIndex:   d.uvarint(),
		LogTerm:    d.uvarint(),
		Index:      d.uvarint(),
		Commit:     d.uvarint(),
		RejectHint: d.uvarint(),
		RejectTerm: d.uvarint(),
	}
	if d.err != nil {
		return Message{}, d.err
	}
	if flags&flagContext != 0 {
		m.Context = d.bytes(maxContextBytes)
	}
	if d.err != nil {
		return Message{}, d.err
	}
	if flags&flagEntries != 0 {
		m.Entries = d.entries()
	}
	if d.err != nil {
		return Message{}, d.err
	}
	if flags&flagSnapshot != 0 {
		m.Snapshot = d.snapshot()
	}
	if d.err != nil {
		return Message{}, d.err
	}
	if d.pos != len(d.src) {
		return Message{}, errs.Detail(ErrCorrupt, "trailing %d bytes", len(d.src)-d.pos)
	}
	return m, nil
}

// encodeMessage appends the wire form to dst. The encoded size is computed
// first, so the destination grows at most once and the message body is copied
// directly into the frame buffer instead of through an intermediate
// MarshalMessage slice. | encodeMessage 将线格式追加到 dst。编码长度先计算，
// 因此目标最多增长一次，消息体直接写入帧缓冲，不再经过中间的 MarshalMessage
// 切片。
func encodeMessage(dst []byte, m Message) ([]byte, error) {
	flags, size, err := messageWireSize(m)
	if err != nil {
		return nil, err
	}
	if size > maxMessageBytes || len(dst) > maxMessageBytes-size {
		return nil, errs.Detail(ErrTooLarge, "message %d bytes", len(dst)+size)
	}
	if cap(dst)-len(dst) < size {
		grown := make([]byte, len(dst), len(dst)+size)
		copy(grown, dst)
		dst = grown
	}
	dst = appendMessageWire(dst, m, flags)
	return dst, nil
}

// messageWireSize validates one message's optional fields and returns its
// exact wire size and flags. | messageWireSize 校验消息的可选字段，并返回精确线
// 长度与标志。
func messageWireSize(m Message) (byte, int, error) {
	flags := byte(0)
	if m.Reject {
		flags |= flagReject
	}
	if len(m.Context) > 0 {
		if len(m.Context) > maxContextBytes {
			return 0, 0, errs.Detail(ErrTooLarge, "context %d bytes", len(m.Context))
		}
		flags |= flagContext
	}
	if len(m.Entries) > 0 {
		if len(m.Entries) > maxMessageEntries {
			return 0, 0, errs.Detail(ErrTooLarge, "entries %d", len(m.Entries))
		}
		flags |= flagEntries
	}
	if m.Snapshot != nil {
		if len(m.Snapshot.Data) > maxSnapshotBytes {
			return 0, 0, errs.Detail(ErrTooLarge, "snapshot %d bytes", len(m.Snapshot.Data))
		}
		flags |= flagSnapshot
	}
	size := 3 +
		uvarintLen(uint64(m.From)) + uvarintLen(uint64(m.To)) +
		uvarintLen(uint64(m.Group)) + uvarintLen(m.Term) +
		uvarintLen(m.LogIndex) + uvarintLen(m.LogTerm) +
		uvarintLen(m.Index) + uvarintLen(m.Commit) +
		uvarintLen(m.RejectHint) + uvarintLen(m.RejectTerm)
	if flags&flagContext != 0 {
		size += uvarintLen(uint64(len(m.Context))) + len(m.Context)
	}
	if flags&flagEntries != 0 {
		size += uvarintLen(uint64(len(m.Entries)))
		var prev uint64
		for i := range m.Entries {
			e := &m.Entries[i]
			if i == 0 {
				size += uvarintLen(e.Index)
			} else {
				size += uvarintLen(e.Index - prev)
			}
			prev = e.Index
			size += uvarintLen(e.Term) + 1 + uvarintLen(uint64(len(e.Data))) + len(e.Data)
		}
	}
	if flags&flagSnapshot != 0 {
		s := m.Snapshot
		size += uvarintLen(s.Index) + uvarintLen(s.Term)
		size += confStateWireSize(s.ConfState)
		size += uvarintLen(uint64(len(s.Data))) + len(s.Data)
	}
	return flags, size, nil
}

// appendMessageWire appends one already-validated message. flags must be the
// result of messageWireSize for the same message. | appendMessageWire 追加一条
// 已校验消息。flags 必须是同一消息经 messageWireSize 返回的标志。
func appendMessageWire(dst []byte, m Message, flags byte) []byte {
	dst = append(dst, protocolVersion, byte(m.Type), flags)
	dst = binary.AppendUvarint(dst, uint64(m.From))
	dst = binary.AppendUvarint(dst, uint64(m.To))
	dst = binary.AppendUvarint(dst, uint64(m.Group))
	dst = binary.AppendUvarint(dst, m.Term)
	dst = binary.AppendUvarint(dst, m.LogIndex)
	dst = binary.AppendUvarint(dst, m.LogTerm)
	dst = binary.AppendUvarint(dst, m.Index)
	dst = binary.AppendUvarint(dst, m.Commit)
	dst = binary.AppendUvarint(dst, m.RejectHint)
	dst = binary.AppendUvarint(dst, m.RejectTerm)
	if flags&flagContext != 0 {
		dst = appendBytes(dst, m.Context)
	}
	if flags&flagEntries != 0 {
		dst = appendEntries(dst, m.Entries)
	}
	if flags&flagSnapshot != 0 {
		dst = appendSnapshot(dst, m.Snapshot)
	}
	return dst
}

// uvarintLen returns the encoded length of v. | uvarintLen 返回 v 的编码长度。
func uvarintLen(v uint64) int {
	n := 1
	for v >= 0x80 {
		v >>= 7
		n++
	}
	return n
}

// confStateWireSize returns the exact encoded size of a configuration view
// without allocating. | confStateWireSize 返回配置视图的精确编码长度，且不分配。
func confStateWireSize(cs ConfState) int {
	size := 0
	for _, list := range [][]NodeID{cs.Voters, cs.Learners, cs.VotersOutgoing, cs.LearnersOutgoing} {
		size += uvarintLen(uint64(len(list)))
		for _, id := range list {
			size += uvarintLen(uint64(id))
		}
	}
	size += uvarintLen(uint64(len(cs.Addresses)))
	for _, p := range cs.Addresses {
		size += uvarintLen(uint64(p.ID)) + uvarintLen(uint64(len(p.Addr))) + len(p.Addr)
	}
	return size
}

// appendBytes writes a length-prefixed byte slice. | appendBytes 写入带长度前缀的
// 字节切片。
func appendBytes(dst, b []byte) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(b)))
	return append(dst, b...)
}

// appendString writes a length-prefixed string. | appendString 写入带长度前缀的字符串。
func appendString(dst []byte, s string) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

// appendEntries writes a contiguous entry list with index deltas. | appendEntries
// 使用索引增量写入连续日志项列表。
func appendEntries(dst []byte, entries []Entry) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(entries)))
	var prev uint64
	for i := range entries {
		e := &entries[i]
		if i == 0 {
			dst = binary.AppendUvarint(dst, e.Index)
		} else {
			dst = binary.AppendUvarint(dst, e.Index-prev)
		}
		prev = e.Index
		dst = binary.AppendUvarint(dst, e.Term)
		dst = append(dst, byte(e.Type))
		dst = appendBytes(dst, e.Data)
	}
	return dst
}

// appendSnapshot writes snapshot metadata and data. | appendSnapshot 写入快照元数据与
// 数据。
func appendSnapshot(dst []byte, s *Snapshot) []byte {
	dst = binary.AppendUvarint(dst, s.Index)
	dst = binary.AppendUvarint(dst, s.Term)
	dst = appendConfState(dst, s.ConfState)
	return appendBytes(dst, s.Data)
}

// appendConfState writes a deterministic configuration view. | appendConfState 写入
// 确定性的配置视图。
func appendConfState(dst []byte, cs ConfState) []byte {
	for _, list := range [][]NodeID{cs.Voters, cs.Learners, cs.VotersOutgoing, cs.LearnersOutgoing} {
		dst = binary.AppendUvarint(dst, uint64(len(list)))
		for _, id := range list {
			dst = binary.AppendUvarint(dst, uint64(id))
		}
	}
	dst = binary.AppendUvarint(dst, uint64(len(cs.Addresses)))
	for _, p := range cs.Addresses {
		dst = binary.AppendUvarint(dst, uint64(p.ID))
		dst = appendString(dst, p.Addr)
	}
	return dst
}

// encodeConfChange serializes a membership command. | encodeConfChange 序列化成员命令。
func encodeConfChange(cc ConfChange) ([]byte, error) {
	if cc.Type < ConfChangeAddNode || cc.Type > ConfChangeRemoveNodeSimple {
		return nil, errs.Detail(ErrInvalidConfig, "change type %d", cc.Type)
	}
	if cc.Type != ConfChangeLeaveJoint && cc.NodeID == 0 {
		return nil, errs.Detail(ErrInvalidConfig, "change node must be non-zero")
	}
	if cc.Type == ConfChangeUpdateNode && cc.Addr == "" {
		return nil, errs.Detail(ErrInvalidConfig, "update node address is empty")
	}
	if len(cc.Addr) > maxAddressBytes {
		return nil, errs.Detail(ErrTooLarge, "address %d bytes", len(cc.Addr))
	}
	dst := make([]byte, 0, 16+len(cc.Addr))
	dst = append(dst, byte(cc.Type))
	dst = binary.AppendUvarint(dst, uint64(cc.NodeID))
	dst = appendString(dst, cc.Addr)
	return dst, nil
}

// decodeConfChange parses a membership command. | decodeConfChange 解析成员命令。
func decodeConfChange(data []byte) (ConfChange, error) {
	d := decoder{src: data}
	typ := ConfChangeType(d.byte())
	if d.err != nil || typ < ConfChangeAddNode || typ > ConfChangeRemoveNodeSimple {
		if d.err != nil {
			return ConfChange{}, d.err
		}
		if typ > ConfChangeRemoveNodeSimple {
			return ConfChange{}, errs.Detail(ErrUnsupported, "change type %d | 变更类型 %d", typ, typ)
		}
		return ConfChange{}, errs.Detail(ErrCorrupt, "change type %d | 变更类型 %d", typ, typ)
	}
	cc := ConfChange{Type: typ, NodeID: NodeID(d.uvarint())}
	cc.Addr = d.string(maxAddressBytes)
	if d.err != nil {
		return ConfChange{}, d.err
	}
	if d.pos != len(d.src) {
		return ConfChange{}, errs.Detail(ErrCorrupt, "trailing %d bytes", len(d.src)-d.pos)
	}
	if typ != ConfChangeLeaveJoint && cc.NodeID == 0 {
		return ConfChange{}, errs.Detail(ErrCorrupt, "change node zero")
	}
	return cc, nil
}

// decodeConfStateBytes parses a standalone confined configuration payload.
// | decodeConfStateBytes 解析独立的配置载荷。
func decodeConfStateBytes(data []byte) (ConfState, error) {
	d := decoder{src: data}
	cs := d.confState()
	if d.err != nil {
		return ConfState{}, d.err
	}
	if d.pos != len(data) {
		return ConfState{}, errs.Detail(ErrCorrupt, "trailing %d conf bytes", len(data)-d.pos)
	}
	return cs, nil
}

// decoder is a bounds-checked cursor over a wire payload. | decoder 是带边界检查的
// 线载荷游标。
type decoder struct {
	err error
	src []byte
	pos int
	// allowDuplicateIndex accepts a zero index delta. WAL recovery enables it so
	// logs written by older group-commit implementations, which could coalesce a
	// duplicate append retry, remain fully readable; message decoding keeps the
	// strict contiguous invariant. | allowDuplicateIndex 接受零索引增量。WAL 恢复
	// 启用它，使旧版组提交可能合并重复追加重试而写出的日志仍可完整读取；消息解码
	// 保持严格连续约束。
	allowDuplicateIndex bool
}

// fail records the first decode error. | fail 记录第一个解码错误。
func (d *decoder) fail(err error) {
	if d.err == nil {
		d.err = err
	}
}

// byte reads one byte. | byte 读取一个字节。
func (d *decoder) byte() byte {
	if d.err != nil {
		return 0
	}
	if d.pos >= len(d.src) {
		d.fail(errs.Detail(ErrCorrupt, "truncated byte"))
		return 0
	}
	b := d.src[d.pos]
	d.pos++
	return b
}

// uvarint reads an unsigned varint. | uvarint 读取无符号 varint。
func (d *decoder) uvarint() uint64 {
	if d.err != nil {
		return 0
	}
	v, n := binary.Uvarint(d.src[d.pos:])
	if n <= 0 {
		d.fail(errs.Detail(ErrCorrupt, "bad varint at %d", d.pos))
		return 0
	}
	d.pos += n
	return v
}

// take reads n bytes without copying. | take 读取 n 字节，不复制。
func (d *decoder) take(n int) []byte {
	if d.err != nil {
		return nil
	}
	if n < 0 || n > len(d.src)-d.pos {
		d.fail(errs.Detail(ErrCorrupt, "length %d past end", n))
		return nil
	}
	b := d.src[d.pos : d.pos+n]
	d.pos += n
	return b
}

// bytes reads a length-prefixed slice with a maximum. | bytes 读取带长度前缀且受上限
// 约束的切片。
func (d *decoder) bytes(max int) []byte {
	n := d.uvarint()
	if d.err != nil {
		return nil
	}
	if n > uint64(max) {
		d.fail(errs.Detail(ErrTooLarge, "field %d bytes", n))
		return nil
	}
	return d.take(int(n))
}

// string reads a length-prefixed string with a maximum. | string 读取带长度前缀且受
// 上限约束的字符串。
func (d *decoder) string(max int) string {
	return string(d.bytes(max))
}

// entries reads a contiguous entry list. | entries 读取连续日志项列表。
func (d *decoder) entries() []Entry {
	count := d.uvarint()
	if d.err != nil {
		return nil
	}
	if count > maxMessageEntries {
		d.fail(errs.Detail(ErrTooLarge, "entries %d", count))
		return nil
	}
	// Every entry needs at least four bytes. Without this check a tiny payload
	// could force an allocation of up to maxMessageEntries Entry values. | 每条
	// 日志项至少需要四个字节。缺少该检查时，极小载荷可能迫使分配最多
	// maxMessageEntries 个 Entry。
	if count > uint64(len(d.src)-d.pos)/minEntryWireBytes {
		d.fail(errs.Detail(ErrTooLarge, "entries %d for %d bytes", count, len(d.src)-d.pos))
		return nil
	}
	// Allocate incrementally. A claimed count that passes the byte-budget check
	// but whose body is truncated, malformed, or ends early can otherwise make a
	// post-authentication peer allocate up to maxMessageEntries Entry values
	// (tens of MiB) from a few MiB of wire bytes. Valid frames pay only append
	// growth, and the byte-budget check above still caps the final slice. |
	// 增量分配。通过字节预算检查、但帧体被截断、畸形或提前结束的声明数量，否则可能让
	// 已认证对端仅用几 MiB 线字节就分配最多 maxMessageEntries 个 Entry（数十 MiB）。
	// 合法帧只承担 append 增长成本，且上面的字节预算检查仍限制最终切片。
	capacity := count
	if capacity > entryInitialCapacity {
		capacity = entryInitialCapacity
	}
	entries := make([]Entry, 0, capacity)
	total := 0
	var prev uint64
	for i := uint64(0); i < count; i++ {
		var index uint64
		if i == 0 {
			index = d.uvarint()
		} else {
			delta := d.uvarint()
			if d.err != nil {
				return nil
			}
			if delta != 1 && !(d.allowDuplicateIndex && delta == 0) {
				d.fail(errs.Detail(ErrCorrupt, "entry delta %d", delta))
				return nil
			}
			index = prev + delta
		}
		if d.err != nil {
			return nil
		}
		term := d.uvarint()
		typ := EntryType(d.byte())
		data := d.bytes(maxEntryBytes - total)
		if d.err != nil {
			return nil
		}
		if term == 0 || index == 0 || typ > EntryBootstrap {
			if typ > EntryBootstrap && term != 0 && index != 0 {
				d.fail(errs.Detail(ErrUnsupported, "entry type=%d index=%d term=%d | 日志项类型 %d", typ, index, term, typ))
				return nil
			}
			d.fail(errs.Detail(ErrCorrupt, "bad entry index=%d term=%d type=%d", index, term, typ))
			return nil
		}
		total += len(data)
		if total > maxEntryBytes {
			d.fail(errs.Detail(ErrTooLarge, "entries total %d bytes", total))
			return nil
		}
		entries = append(entries, Entry{Index: index, Term: term, Type: typ, Data: data})
		prev = index
	}
	return entries
}

// snapshot reads a snapshot payload. | snapshot 读取快照载荷。
func (d *decoder) snapshot() *Snapshot {
	s := &Snapshot{
		Index:     d.uvarint(),
		Term:      d.uvarint(),
		ConfState: d.confState(),
		Data:      d.bytes(maxSnapshotBytes),
	}
	if d.err != nil {
		return nil
	}
	if s.Index == 0 || s.Term == 0 {
		d.fail(errs.Detail(ErrCorrupt, "snapshot index=%d term=%d", s.Index, s.Term))
		return nil
	}
	return s
}

// confState reads a serialized configuration. | confState 读取序列化配置。
func (d *decoder) confState() ConfState {
	lists := [4][]NodeID{}
	for i := range lists {
		count := d.uvarint()
		if d.err != nil {
			return ConfState{}
		}
		if count > maxConfNodes {
			d.fail(errs.Detail(ErrTooLarge, "conf nodes %d", count))
			return ConfState{}
		}
		if count > uint64(len(d.src)-d.pos) {
			d.fail(errs.Detail(ErrTooLarge, "conf nodes %d for %d bytes", count, len(d.src)-d.pos))
			return ConfState{}
		}
		list := make([]NodeID, count)
		for j := range list {
			list[j] = NodeID(d.uvarint())
			if d.err != nil {
				return ConfState{}
			}
			if list[j] == 0 {
				d.fail(errs.Detail(ErrCorrupt, "zero node in conf"))
				return ConfState{}
			}
		}
		lists[i] = list
	}
	count := d.uvarint()
	if d.err != nil {
		return ConfState{}
	}
	if count > maxConfNodes {
		d.fail(errs.Detail(ErrTooLarge, "addresses %d", count))
		return ConfState{}
	}
	// Each address needs at least a node id and a length byte. | 每个地址至少需要
	// 一个节点标识和一个长度字节。
	if count > uint64(len(d.src)-d.pos)/2 {
		d.fail(errs.Detail(ErrTooLarge, "addresses %d for %d bytes", count, len(d.src)-d.pos))
		return ConfState{}
	}
	addresses := make([]Peer, count)
	for i := range addresses {
		addresses[i].ID = NodeID(d.uvarint())
		addresses[i].Addr = d.string(maxAddressBytes)
		if d.err != nil {
			return ConfState{}
		}
		if addresses[i].ID == 0 {
			d.fail(errs.Detail(ErrCorrupt, "zero address node"))
			return ConfState{}
		}
	}
	return ConfState{
		Voters:           lists[0],
		Learners:         lists[1],
		VotersOutgoing:   lists[2],
		LearnersOutgoing: lists[3],
		Addresses:        addresses,
	}
}
