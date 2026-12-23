//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	ydx "github.com/shibingli/ydx/rdma"
)

// rawWireSize is the fixed handshake size for the QP-level benchmarks. The
// layout is explicit so both ends agree without a shared struct ABI. |
// rawWireSize 是 QP 级基准的定长握手长度；显式布局避免依赖两端结构体 ABI。
const rawWireSize = 64

// rawWire carries everything the raw QP benchmarks exchange over TCP: queue
// pair parameters and the registered memory region used by one-sided
// operations. | rawWire 携带裸 QP 基准经 TCP 交换的全部信息：队列对参数与单边
// 操作使用的注册内存区。
type rawWire struct {
	QPN   uint32
	PSN   uint32
	RKey  uint32
	QKey  uint32
	Index uint32
	Slots uint32
	MTU   uint16
	LID   uint16
	Addr  uint64
	Size  uint64
	GID   [16]byte
}

// encodeRawWire encodes one handshake record. | encodeRawWire 编码一条握手记录。
func encodeRawWire(v rawWire) [rawWireSize]byte {
	var b [rawWireSize]byte
	binary.BigEndian.PutUint32(b[0:4], v.QPN)
	binary.BigEndian.PutUint32(b[4:8], v.PSN)
	binary.BigEndian.PutUint32(b[8:12], v.RKey)
	binary.BigEndian.PutUint32(b[12:16], v.QKey)
	binary.BigEndian.PutUint32(b[16:20], v.Index)
	binary.BigEndian.PutUint32(b[20:24], v.Slots)
	binary.BigEndian.PutUint16(b[24:26], v.MTU)
	binary.BigEndian.PutUint16(b[26:28], v.LID)
	binary.BigEndian.PutUint64(b[32:40], v.Addr)
	binary.BigEndian.PutUint64(b[40:48], v.Size)
	copy(b[48:64], v.GID[:])
	return b
}

// decodeRawWire decodes one handshake record. | decodeRawWire 解码一条握手记录。
func decodeRawWire(b []byte) rawWire {
	return rawWire{
		QPN:   binary.BigEndian.Uint32(b[0:4]),
		PSN:   binary.BigEndian.Uint32(b[4:8]),
		RKey:  binary.BigEndian.Uint32(b[8:12]),
		QKey:  binary.BigEndian.Uint32(b[12:16]),
		Index: binary.BigEndian.Uint32(b[16:20]),
		Slots: binary.BigEndian.Uint32(b[20:24]),
		MTU:   binary.BigEndian.Uint16(b[24:26]),
		LID:   binary.BigEndian.Uint16(b[26:28]),
		Addr:  binary.BigEndian.Uint64(b[32:40]),
		Size:  binary.BigEndian.Uint64(b[40:48]),
		GID:   [16]byte(b[48:64]),
	}
}

// exchangeRawWire writes local and reads the peer record on one TCP control
// channel. Both peers write before reading, so the 64-byte records cannot
// deadlock on socket buffering. | exchangeRawWire 在一条 TCP 控制通道上写入本地
// 记录并读取对端记录；双端先写后读，64 字节记录不会因套接字缓冲互锁。
func exchangeRawWire(t *testing.T, conn net.Conn, local rawWire) rawWire {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v | 设置超时失败", err)
	}
	defer conn.SetDeadline(time.Time{})
	rec := encodeRawWire(local)
	if err := writeFull(conn, rec[:]); err != nil {
		t.Fatalf("write handshake: %v | 写握手失败", err)
	}
	var peer [rawWireSize]byte
	if _, err := io.ReadFull(conn, peer[:]); err != nil {
		t.Fatalf("read handshake: %v | 读握手失败", err)
	}
	return decodeRawWire(peer[:])
}

// writeFull writes all of b or returns an error. | writeFull 写完整 b 或返回错误。
func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// rawConnectInfo converts a wire record to the ConnectInfo accepted by QP. |
// rawConnectInfo 把握手记录转换为 QP 接受的 ConnectInfo。
func rawConnectInfo(remote rawWire) ydx.ConnectInfo {
	qkey := remote.QKey
	if qkey == 0 {
		qkey = 0x11111111
	}
	return ydx.ConnectInfo{
		QPN: remote.QPN, PSN: remote.PSN, GID: remote.GID,
		LID: remote.LID, MTU: int(remote.MTU), QKey: qkey,
	}
}

// rawLocalWire builds this endpoint's handshake record. | rawLocalWire 构建本端
// 握手记录。
func rawLocalWire(qp *ydx.QP, mr *ydx.MR, index, slots uint32) rawWire {
	info := qp.LocalInfo(0x100000 + index*7919)
	return rawWire{
		QPN: info.QPN, PSN: info.PSN, RKey: mr.RKey(), QKey: info.QKey,
		Index: index, Slots: slots, MTU: uint16(info.MTU), LID: info.LID,
		Addr: uint64(mr.Addr()), Size: uint64(mr.Len()), GID: info.GID,
	}
}

// rawResources owns the verbs objects of one benchmark endpoint. | rawResources
// 拥有基准端点的一组 verbs 对象。
type rawResources struct {
	dev  *ydx.Device
	cqs  []*ydx.CQ
	qps  []*ydx.QP
	srq  *ydx.SRQ
	mr   *ydx.MR
	ln   net.Listener
	tcp  net.Conn
	role string
}

// Close releases objects in the documented order: queue pairs, shared receive
// queue, completion queues, memory region, then device. | Close 按文档顺序释放：
// 队列对、共享接收队列、完成队列、内存区，最后设备。
func (r *rawResources) Close() {
	if r == nil {
		return
	}
	if r.tcp != nil {
		_ = r.tcp.Close()
		r.tcp = nil
	}
	if r.ln != nil {
		_ = r.ln.Close()
		r.ln = nil
	}
	for _, qp := range r.qps {
		if qp != nil {
			_ = qp.Close()
		}
	}
	r.qps = nil
	if r.srq != nil {
		_ = r.srq.Close()
		r.srq = nil
	}
	for _, cq := range r.cqs {
		if cq != nil {
			_ = cq.Close()
		}
	}
	r.cqs = nil
	if r.mr != nil {
		_ = r.mr.Close()
		r.mr = nil
	}
	if r.dev != nil {
		_ = r.dev.Close()
		r.dev = nil
	}
}

// rawCQDepth returns a completion queue deep enough for the requested queue
// depth in both directions. | rawCQDepth 返回足以容纳双向请求队列深度的完成
// 队列深度。
func rawCQDepth(depth int) int {
	if depth < 2 {
		depth = 2
	}
	return 2*depth + 16
}

// newRawResources opens the device, creates the requested queues and one
// registered memory region, then connects a TCP control channel. | newRawResources
// 打开设备、创建请求的队列与一个注册内存区，然后连接 TCP 控制通道。
func newRawResources(t *testing.T, role, addr string, cfg ydx.Config, workers, depth int, typ ydx.QPType, qpAccess, mrAccess ydx.Access, mrSize int, withSRQ bool) *rawResources {
	t.Helper()
	// Keep the library default outstanding read/atomic window (16). Perftest
	// uses the same class of defaults, and raising it past the device limit
	// would make ibv_modify_qp reject RTS. | 保留库默认的在途读/原子窗口（16）。
	// perftest 使用同类默认值；超过设备上限会让 ibv_modify_qp 拒绝 RTS。
	dev, err := ydx.Open(cfg)
	if err != nil {
		t.Fatalf("Open = %v | 打开设备失败", err)
	}
	res := &rawResources{dev: dev, role: role}
	success := false
	defer func() {
		if !success {
			res.Close()
		}
	}()
	cqDepth := rawCQDepth(depth)
	for i := 0; i < workers; i++ {
		cq, err := dev.NewCQ(cqDepth)
		if err != nil {
			t.Fatalf("NewCQ #%d = %v | 创建 CQ 失败", i, err)
		}
		res.cqs = append(res.cqs, cq)
	}
	if withSRQ {
		// Leave headroom above the initially posted receive block: workers repost
		// after each completion, and an exactly-sized SRQ can underflow between a
		// burst of completions and those reposts, producing RNR/retry-exceeded. |
		// 在初始接收块之上保留余量：worker 在每次完成后重投，恰好等深的 SRQ 在完成突发
		// 与重投之间可能瞬时耗尽，触发 RNR/retry-exceeded。
		srq, err := dev.NewSRQ(ydx.SRQConfig{MaxWR: workers*depth + depth, MaxSGE: 1})
		if err != nil {
			t.Fatalf("NewSRQ = %v | 创建 SRQ 失败", err)
		}
		res.srq = srq
	}
	for i := 0; i < workers; i++ {
		qpc := ydx.DefaultQPConfig(res.cqs[i])
		qpc.Type = typ
		qpc.MaxSendWR = depth
		qpc.MaxRecvWR = depth
		qpc.MaxSendSGE = 1
		qpc.MaxRecvSGE = 1
		qpc.Access = qpAccess
		qpc.SignalAll = false
		if res.srq != nil {
			qpc.SRQ = res.srq
		}
		qp, err := dev.NewQP(qpc)
		if err != nil {
			t.Fatalf("NewQP #%d = %v | 创建 QP 失败", i, err)
		}
		res.qps = append(res.qps, qp)
	}
	mr, err := dev.NewMR(mrSize, mrAccess)
	if err != nil {
		t.Fatalf("NewMR = %v | 创建注册内存失败", err)
	}
	res.mr = mr
	switch role {
	case "server":
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("Listen = %v | 监听失败", err)
		}
		res.ln = ln
		if tl, ok := ln.(*net.TCPListener); ok {
			_ = tl.SetDeadline(time.Now().Add(60 * time.Second))
		}
		tcp, err := ln.Accept()
		if err != nil {
			t.Fatalf("Accept = %v | 接受失败", err)
		}
		if tl, ok := ln.(*net.TCPListener); ok {
			_ = tl.SetDeadline(time.Time{})
		}
		res.tcp = tcp
	case "client":
		res.tcp = dialRawTCP(t, addr)
	default:
		t.Fatalf("unknown role %q | 未知角色", role)
	}
	success = true
	return res
}

// dialRawTCP retries the control connection while the peer finishes device,
// QP and MR setup. | dialRawTCP 在对端完成设备、QP 与 MR 初始化期间重试控制连接。
func dialRawTCP(t *testing.T, addr string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var lastErr error
	for {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			return conn
		}
		lastErr = err
		if time.Now().After(deadline) {
			t.Fatalf("Dial = %v | 拨号失败", lastErr)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// connectRawQPs exchanges each QP's parameters and moves it to RTS. | connectRawQPs
// 交换每个 QP 的参数并将其推进到 RTS。
func connectRawQPs(t *testing.T, res *rawResources, depth int) (locals, remotes []rawWire) {
	t.Helper()
	locals = make([]rawWire, len(res.qps))
	remotes = make([]rawWire, len(res.qps))
	for i, qp := range res.qps {
		local := rawLocalWire(qp, res.mr, uint32(i), uint32(depth))
		remote := exchangeRawWire(t, res.tcp, local)
		if err := qp.Connect(ydx.ConnectInfo{
			QPN: local.QPN, PSN: local.PSN, GID: local.GID,
			LID: local.LID, MTU: int(local.MTU), QKey: local.QKey,
		}, rawConnectInfo(remote)); err != nil {
			t.Fatalf("Connect #%d = %v | 连接 QP 失败", i, err)
		}
		locals[i], remotes[i] = local, remote
	}
	return locals, remotes
}

// rawSession is one connected QP plus its TCP control channel. | rawSession 是
// 一个已连接的 QP 及其 TCP 控制通道。
type rawSession struct {
	*rawResources
	local, remote rawWire
}

// newRawSession opens one connected QP and one registered MR. | newRawSession
// 打开一个已连接的 QP 与一个注册内存区。
func newRawSession(t *testing.T, role, addr string, typ ydx.QPType, depth int, qpAccess, mrAccess ydx.Access, mrSize int) *rawSession {
	t.Helper()
	res := newRawResources(t, role, addr, benchConfig(t), 1, depth, typ, qpAccess, mrAccess, mrSize, false)
	local := rawLocalWire(res.qps[0], res.mr, 0, uint32(depth))
	remote := exchangeRawWire(t, res.tcp, local)
	if err := res.qps[0].Connect(ydx.ConnectInfo{
		QPN: local.QPN, PSN: local.PSN, GID: local.GID,
		LID: local.LID, MTU: int(local.MTU), QKey: local.QKey,
	}, rawConnectInfo(remote)); err != nil {
		res.Close()
		t.Fatalf("Connect = %v | 连接 QP 失败", err)
	}
	return &rawSession{rawResources: res, local: local, remote: remote}
}

// signalRawDone tells the peer that the initiator finished. | signalRawDone
// 通知对端发起方已完成。
func signalRawDone(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v | 设置超时失败", err)
	}
	defer conn.SetDeadline(time.Time{})
	if err := writeFull(conn, []byte{0x5a}); err != nil {
		t.Fatalf("write done: %v | 写完成标记失败", err)
	}
}

// waitRawDone blocks until the initiator signals completion. | waitRawDone 阻塞
// 直到发起方发出完成标记。
func waitRawDone(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(120 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v | 设置超时失败", err)
	}
	defer conn.SetDeadline(time.Time{})
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		t.Fatalf("read done: %v | 读完成标记失败", err)
	}
}

// rawSignalReady lets the server tell the client that receive work requests
// are posted and the timed phase may start. | rawSignalReady 让服务端通知客户端
// 接收请求已提交、计时阶段可以开始。
func rawSignalReady(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := writeFull(conn, []byte{0xa5}); err != nil {
		t.Fatalf("write ready: %v | 写就绪标记失败", err)
	}
}

// rawWaitReady blocks until the server signals readiness. | rawWaitReady 阻塞
// 直到服务端发出就绪标记。
func rawWaitReady(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v | 设置超时失败", err)
	}
	defer conn.SetDeadline(time.Time{})
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		t.Fatalf("read ready: %v | 读就绪标记失败", err)
	}
}

// postRaw posts a batch and requires every request to be accepted. | postRaw
// 提交一批请求并要求全部被接受。
func postRaw(t *testing.T, qp *ydx.QP, wrs []ydx.SendWR) {
	t.Helper()
	posted, err := qp.PostSend(wrs)
	if err != nil {
		t.Fatalf("PostSend = %v | 提交发送失败", err)
	}
	if posted != len(wrs) {
		t.Fatalf("PostSend posted %d/%d | 提交请求数量不符", posted, len(wrs))
	}
}

// pollRaw waits for exactly want completions and rejects failed work requests. |
// pollRaw 等待恰好 want 个完成事件并拒绝失败的工作请求。
func pollRaw(t *testing.T, cq *ydx.CQ, want int, deadline time.Duration) []ydx.Completion {
	t.Helper()
	if want <= 0 {
		return nil
	}
	events := make([]ydx.Completion, want)
	got := 0
	end := time.Now().Add(deadline)
	spins := 0
	for got < want {
		n, err := cq.Poll(events[got:])
		if err != nil {
			t.Fatalf("CQ.Poll = %v | 轮询完成队列失败", err)
		}
		for i := 0; i < n; i++ {
			if events[got+i].IsError() {
				t.Fatalf("completion %+v | 完成事件失败", events[got+i])
			}
		}
		got += n
		if got >= want {
			break
		}
		spins++
		if spins&1023 == 0 && time.Now().After(end) {
			t.Fatalf("poll timed out after %d/%d completions | 完成事件轮询超时", got, want)
		}
	}
	return events
}

// rawRecvWR builds one receive work request. | rawRecvWR 构建一个接收工作请求。
func rawRecvWR(addr uintptr, lkey uint32, length int, wrid uint64) ydx.RecvWR {
	return ydx.RecvWR{WRID: wrid, Addr: addr, Length: uint32(length), LKey: lkey}
}

// fillRaw fills b with value. | fillRaw 用 value 填充 b。
func fillRaw(b []byte, value byte) {
	for i := range b {
		b[i] = value
	}
}

// rawSignaled reports whether WR i should request a completion when exactly
// completions are wanted for a batch. The last WR is always signaled so the
// batch has a definitive completion. | rawSignaled 报告在每批需要 completions 个
// 完成事件时第 i 个 WR 是否请求完成；最后一个 WR 总是有信号，确保批次有确定的
// 完成事件。
func rawSignaled(i, batch, completions int) bool {
	if completions < 1 {
		completions = 1
	}
	if completions > batch {
		completions = batch
	}
	if completions == batch {
		return true
	}
	every := batch / completions
	if every < 1 {
		every = 1
	}
	// Signal at every multiple of every, ending with the last WR. Using
	// (i+1)%every avoids the extra signal at i=0 for completions=1. |
	// 在 every 的每个倍数上请求完成，并以最后一个 WR 收尾；使用 (i+1)%every
	// 避免 completions=1 时在 i=0 多出一个完成事件。
	return i == batch-1 || (i+1)%every == 0
}

// countRawSignaled counts the signaled requests in one batch. | countRawSignaled
// 统计一批中被标记为有信号的请求数。
func countRawSignaled(batch, completions int) int {
	n := 0
	for i := 0; i < batch; i++ {
		if rawSignaled(i, batch, completions) {
			n++
		}
	}
	return n
}
