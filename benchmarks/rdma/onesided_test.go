//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"bytes"
	"strconv"
	"testing"
	"time"

	ydx "github.com/shibingli/ydx/rdma"
)

// oneCase is one WRITE, READ or atomic cell. | oneCase 是一个 WRITE、READ 或
// 原子操作单元格。
type oneCase struct {
	op          string
	size        int
	batch       int
	depth       int
	completions int
	iters       int
	warmup      int
	mrSize      int
}

// oneSidedMatrix builds the deterministic one-sided case list. WRITE and READ
// iterate YDX_RDMA_ONEWAY_SIZES; atomic operations always use 8-byte operands.
// Batch 1 is measured as latency, larger batches as throughput. | oneSidedMatrix
// 构建确定性的单边用例列表。WRITE 与 READ 遍历 YDX_RDMA_ONEWAY_SIZES；原子操作
// 固定使用 8 字节操作数。batch 为 1 时测延迟，更大批次测吞吐。
func oneSidedMatrix(t *testing.T) []oneCase {
	t.Helper()
	ops := envStrings(t, "YDX_RDMA_ONEWAY_OPS", []string{"write", "read", "atomic"})
	sizes := envInts(t, "YDX_RDMA_ONEWAY_SIZES", []int{64, 4096, 65536, 262144, 1048576})
	batches := envInts(t, "YDX_RDMA_ONEWAY_BATCHES", []int{1, 16, 64})
	depth := envInt(t, "YDX_RDMA_ONEWAY_DEPTH", 64)
	completions := envInt(t, "YDX_RDMA_COMPLETIONS", 1)
	warmupLat := envInt(t, "YDX_RDMA_WARMUP", 200)
	samples := envInt(t, "YDX_RDMA_SAMPLES", 1000)
	if completions < 1 {
		t.Fatalf("YDX_RDMA_COMPLETIONS must be positive | 每批完成数必须为正")
	}
	if depth < 1 {
		t.Fatalf("YDX_RDMA_ONEWAY_DEPTH must be positive | 单边队列深度必须为正")
	}
	cases := make([]oneCase, 0, len(ops)*len(sizes)*len(batches))
	add := func(op string, size, batch int) {
		caseDepth := depth
		if batch > caseDepth {
			caseDepth = batch
		}
		if batch%completions != 0 {
			t.Fatalf("batch %d must be a multiple of YDX_RDMA_COMPLETIONS=%d | 批量必须是完成数的整数倍", batch, completions)
		}
		mrSize := batch * size
		if mrSize < 8 {
			mrSize = 8
		}
		c := oneCase{
			op: op, size: size, batch: batch, depth: caseDepth,
			completions: completions, mrSize: mrSize,
		}
		if batch == 1 {
			c.iters = samples
			c.warmup = warmupLat
		} else {
			c.iters = roundDown(defaultIterations(t, size), batch)
			c.warmup = roundDown(c.iters/10, batch)
			if c.warmup < batch {
				c.warmup = batch
			}
			if c.warmup > 1024 {
				c.warmup = roundDown(1024, batch)
				if c.warmup < batch {
					c.warmup = batch
				}
			}
		}
		cases = append(cases, c)
	}
	for _, op := range ops {
		switch op {
		case "write", "read":
			for _, size := range sizes {
				if size < 1 {
					t.Fatalf("YDX_RDMA_ONEWAY_SIZES entry %d is invalid | 单边消息大小非法", size)
				}
				for _, batch := range batches {
					if batch < 1 {
						t.Fatalf("YDX_RDMA_ONEWAY_BATCHES entry %d is invalid | 单边批量非法", batch)
					}
					add(op, size, batch)
				}
			}
		case "atomic":
			for _, batch := range batches {
				if batch < 1 {
					t.Fatalf("YDX_RDMA_ONEWAY_BATCHES entry %d is invalid | 单边批量非法", batch)
				}
				add("atomic-fetchadd", 8, batch)
				add("atomic-cas", 8, batch)
			}
		default:
			t.Fatalf("YDX_RDMA_ONEWAY_OPS entry %q must be write, read or atomic | 单边操作类型非法", op)
		}
	}
	return cases
}

// oneAccess is the remote permission set required by one-sided operations. |
// oneAccess 是单边操作需要的远端权限集合。
const oneAccess = ydx.AccessLocalWrite | ydx.AccessRemoteWrite |
	ydx.AccessRemoteRead | ydx.AccessRemoteAtomic

// TestOneSidedCrossHost measures RDMA WRITE, READ and 64-bit atomic throughput
// and latency against a peer-registered memory region. The initiator posts raw
// send work requests through QP.PostSend; the target only maintains its MR and
// signals completion. | TestOneSidedCrossHost 测量面向对端注册内存的 RDMA
// WRITE、READ 与 64 位原子吞吐/延迟。发起方通过 QP.PostSend 提交裸发送请求，
// 目标端只维护 MR 并发送完成标记。
func TestOneSidedCrossHost(t *testing.T) {
	role, base := crossHostEnv(t)
	writer := newBenchWriter(t)
	for i, c := range oneSidedMatrix(t) {
		addr := offsetAddr(t, base, 1000+i)
		t.Logf("case %d/%s size=%d batch=%d depth=%d addr=%s | 单边用例",
			i, c.op, c.size, c.batch, c.depth, addr)
		if role == "server" {
			runOneSidedServer(t, addr, c)
		} else {
			runOneSidedClient(t, addr, c, writer)
		}
	}
}

// runOneSidedServer prepares the target MR and waits for the initiator to
// finish. It verifies the first and last written bytes for WRITE. | runOneSidedServer
// 准备目标 MR 并等待发起方完成；WRITE 用例校验首尾写入字节。
func runOneSidedServer(t *testing.T, addr string, c oneCase) {
	t.Helper()
	s := newRawSession(t, "server", addr, ydx.QPTypeRC, c.depth, oneAccess, oneAccess, c.mrSize)
	defer s.Close()
	switch c.op {
	case "read":
		fillRaw(s.mr.Bytes(), 0xa5)
	case "write":
		fillRaw(s.mr.Bytes(), 0x00)
	}
	rawSignalReady(t, s.tcp)
	waitRawDone(t, s.tcp)
	if c.op == "write" {
		buf := s.mr.Bytes()
		if buf[0] != 0x5a {
			t.Fatalf("remote WRITE first byte %#x, want 0x5a | 远端写入首字节不符", buf[0])
		}
		last := (c.batch - 1) * c.size
		if last < len(buf) && buf[last] != 0x5a {
			t.Fatalf("remote WRITE last-slot byte %#x, want 0x5a | 远端写入末槽字节不符", buf[last])
		}
	}
	t.Logf("server op=%s size=%d batch=%d mr=%d done | 服务端单边用例完成",
		c.op, c.size, c.batch, c.mrSize)
}

// runOneSidedClient runs the initiator side, verifies READ payloads, and
// writes one machine-readable row. | runOneSidedClient 运行发起方，校验 READ
// 负载并写出一行机器可读结果。
func runOneSidedClient(t *testing.T, addr string, c oneCase, writer *benchWriter) {
	t.Helper()
	s := newRawSession(t, "client", addr, ydx.QPTypeRC, c.depth, ydx.AccessLocalWrite, ydx.AccessLocalWrite, c.mrSize)
	defer s.Close()
	rawWaitReady(t, s.tcp)
	if c.op == "write" {
		fillRaw(s.mr.Bytes(), 0x5a)
	}
	r := runOneSidedClientLoop(t, s, c)
	if c.op == "read" {
		if !bytes.Equal(s.mr.Bytes(), bytes.Repeat([]byte{0xa5}, len(s.mr.Bytes()))) {
			t.Fatalf("READ payload mismatch | READ 负载不符")
		}
	}
	signalRawDone(t, s.tcp)
	writer.Write(t, r)
}

// buildOneWR builds one one-sided work request for slot i. | buildOneWR 为第 i
// 个槽位构建一个单边工作请求。
func buildOneWR(s *rawSession, c oneCase, i int, wrid uint64, signaled bool) ydx.SendWR {
	flags := ydx.SendFlags(0)
	if signaled {
		flags = ydx.SendSignaled
	}
	switch c.op {
	case "write":
		off := uintptr(i * c.size)
		return ydx.SendWR{
			WRID: wrid, Addr: s.mr.Addr() + off, Length: uint32(c.size), LKey: s.mr.LKey(),
			RemoteAddr: s.remote.Addr + uint64(i*c.size), RKey: s.remote.RKey,
			Opcode: ydx.OpRDMAWrite, Flags: flags,
		}
	case "read":
		off := uintptr(i * c.size)
		return ydx.SendWR{
			WRID: wrid, Addr: s.mr.Addr() + off, Length: uint32(c.size), LKey: s.mr.LKey(),
			RemoteAddr: s.remote.Addr + uint64(i*c.size), RKey: s.remote.RKey,
			Opcode: ydx.OpRDMARead, Flags: flags,
		}
	case "atomic-fetchadd":
		return ydx.SendWR{
			WRID: wrid, Addr: s.mr.Addr() + uintptr(i*8), Length: 8, LKey: s.mr.LKey(),
			RemoteAddr: s.remote.Addr, RKey: s.remote.RKey,
			CompareAdd: 1, Opcode: ydx.OpAtomicFetchAdd, Flags: flags,
		}
	case "atomic-cas":
		return ydx.SendWR{
			WRID: wrid, Addr: s.mr.Addr() + uintptr(i*8), Length: 8, LKey: s.mr.LKey(),
			RemoteAddr: s.remote.Addr, RKey: s.remote.RKey,
			CompareAdd: 0, Swap: 1, Opcode: ydx.OpAtomicCmpSwap, Flags: flags,
		}
	default:
		return ydx.SendWR{}
	}
}

// oneSidedResult fills the columns common to one-sided rows. | oneSidedResult
// 填充单边结果行共有的列。
func oneSidedResult(s *rawSession, c oneCase) benchResult {
	r := benchResult{
		Test: "onesided_" + c.op, Role: "client", Transport: "ydx-qp", Op: c.op,
		MsgSize: c.size, QPs: 1, Workers: 1, Depth: c.depth, Batch: c.batch,
		CompletionsPerBatch: countRawSignaled(c.batch, c.completions), SRQ: "off",
		Iters: c.iters, Warmup: c.warmup, LatencyScope: "batch",
		Notes: "target MR=" + strconv.Itoa(c.mrSize) + " bytes; completions per batch=" + strconv.Itoa(c.completions),
	}
	fillDevice(&r, s.dev)
	if c.batch == 1 {
		r.LatencyScope = "op"
	}
	return r
}

// runOneSidedClientLoop measures batch-1 latency or multi-message throughput. |
// runOneSidedClientLoop 测量 batch=1 的延迟或多消息吞吐。
func runOneSidedClientLoop(t *testing.T, s *rawSession, c oneCase) benchResult {
	t.Helper()
	r := oneSidedResult(s, c)
	if c.batch == 1 {
		total := c.warmup + c.iters
		durs := make([]int64, 0, c.iters)
		var start time.Time
		for i := 0; i < total; i++ {
			if i == c.warmup {
				start = time.Now()
			}
			wr := buildOneWR(s, c, 0, uint64(i+1), true)
			t0 := time.Now()
			postRaw(t, s.qps[0], []ydx.SendWR{wr})
			pollRaw(t, s.cqs[0], 1, 30*time.Second)
			if i >= c.warmup {
				durs = append(durs, time.Since(t0).Nanoseconds())
			}
		}
		elapsed := time.Since(start)
		r.GBps, r.Msgps = rate(c.iters, c.size, elapsed)
		r.P50NS, r.P99NS, r.MaxNS, r.AvgNS = summarize(durs)
		r.Notes += "; single op latency"
		return r
	}
	signals := countRawSignaled(c.batch, c.completions)
	batches := c.iters / c.batch
	warmupBatches := c.warmup / c.batch
	wrs := make([]ydx.SendWR, c.batch)
	durs := make([]int64, 0, batches)
	var start time.Time
	for b := 0; b < warmupBatches+batches; b++ {
		if b == warmupBatches {
			start = time.Now()
		}
		for i := 0; i < c.batch; i++ {
			wrs[i] = buildOneWR(s, c, i, uint64(b*c.batch+i+1), rawSignaled(i, c.batch, c.completions))
		}
		t0 := time.Now()
		postRaw(t, s.qps[0], wrs)
		pollRaw(t, s.cqs[0], signals, 30*time.Second)
		if b >= warmupBatches {
			durs = append(durs, time.Since(t0).Nanoseconds())
		}
	}
	elapsed := time.Since(start)
	r.GBps, r.Msgps = rate(c.iters, c.size, elapsed)
	r.P50NS, r.P99NS, r.MaxNS, r.AvgNS = summarize(durs)
	if c.iters > 0 {
		r.AvgNS = elapsed.Nanoseconds() / int64(c.iters)
	}
	r.Notes += "; batch post+completion"
	return r
}
