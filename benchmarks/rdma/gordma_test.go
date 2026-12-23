//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"bytes"
	"errors"
	"testing"
	"time"

	ydx "github.com/shibingli/ydx/rdma"
	"github.com/smallnest/gordma"
	"github.com/smallnest/gordma/rdmanet"
)

// gordmaCase is one gordma SEND comparison cell. gordma v0.3.0's high-level
// rdmanet API exposes SEND only, so WRITE/READ comparison stays on perftest. |
// gordmaCase 是一个 gordma SEND 对照单元格。gordma v0.3.0 的高层 rdmanet API
// 只提供 SEND，WRITE/READ 对照交由 perftest。
type gordmaCase struct {
	mode    string
	size    int
	depth   int
	batch   int
	buffer  int
	iters   int
	warmup  int
	samples int
}

// gordmaMatrix builds the deterministic gordma comparison list: 64 B and 4 KiB
// SEND latency plus 4 KiB batch throughput. | gordmaMatrix 构建确定性的 gordma
// 对照列表：64 B 与 4 KiB SEND 延迟，以及 4 KiB 批量吞吐。
func gordmaMatrix(t *testing.T) []gordmaCase {
	t.Helper()
	sizes := envInts(t, "YDX_RDMA_GORDMA_SIZES", []int{64, 4096})
	modes := envStrings(t, "YDX_RDMA_GORDMA_MODES", []string{"lat", "recv"})
	depth := envInt(t, "YDX_RDMA_GORDMA_DEPTH", 64)
	batch := depth
	if batch > 32 {
		batch = 32
	}
	if v := envInt(t, "YDX_RDMA_GORDMA_BATCH", 0); v > 0 {
		if v > depth {
			t.Fatalf("YDX_RDMA_GORDMA_BATCH=%d exceeds depth %d | gordma 批量超过队列深度", v, depth)
		}
		batch = v
	}
	target := envInt64(t, "YDX_RDMA_GORDMA_BYTES", 32<<20)
	warmup := envInt(t, "YDX_RDMA_WARMUP", 200)
	samples := envInt(t, "YDX_RDMA_SAMPLES", 1000)
	buffer := 64 << 10
	var cases []gordmaCase
	for _, mode := range modes {
		if mode != "lat" && mode != "recv" {
			t.Fatalf("YDX_RDMA_GORDMA_MODES entry %q must be lat or recv | gordma 模式非法", mode)
		}
		for _, size := range sizes {
			if size < 1 {
				t.Fatalf("YDX_RDMA_GORDMA_SIZES entry %d is invalid | gordma 消息大小非法", size)
			}
			bc := buffer
			if size > bc {
				bc = slotSizeFor(size)
			}
			iters := int(target) / size
			if iters < 512 {
				iters = 512
			}
			if iters > 20000 {
				iters = 20000
			}
			iters = roundDown(iters, batch)
			warmupMsgs := iters / 10
			if warmupMsgs < 100 {
				warmupMsgs = 100
			}
			warmupMsgs = roundDown(warmupMsgs, batch)
			caseWarmup := warmupMsgs
			if mode == "lat" {
				caseWarmup = warmup
			}
			cases = append(cases, gordmaCase{
				mode: mode, size: size, depth: depth, batch: batch, buffer: bc,
				iters: iters, warmup: caseWarmup, samples: samples,
			})
		}
	}
	return cases
}

// gordmaTarget is the resolved ydx device selection reused for gordma so both
// libraries target the same device and GID. | gordmaTarget 是复用于 gordma 的
// 已解析 ydx 设备选择，使两个库使用同一设备与 GID。
type gordmaTarget struct {
	device    string
	gidIndex  int
	port      int
	pathMTU   int
	activeMTU int
	netdevMTU int
}

// resolveGordmaTarget opens the ydx device long enough to resolve the automatic
// device and GID choice, then closes it before gordma opens its own context. |
// resolveGordmaTarget 短暂打开 ydx 设备以解析自动设备与 GID 选择，然后在
// gordma 打开自己的上下文前关闭。
func resolveGordmaTarget(t *testing.T) gordmaTarget {
	t.Helper()
	dev, err := ydx.Open(benchConfig(t))
	if err != nil {
		t.Skipf("ydx device unavailable: %v | ydx 设备不可用", err)
	}
	defer dev.Close()
	cfg := dev.Config()
	gid := dev.GID()
	return gordmaTarget{
		device: dev.Name(), gidIndex: gid.Index, port: cfg.Port,
		pathMTU: cfg.MTU, activeMTU: dev.PortAttr().ActiveMTU,
		netdevMTU: netdevMTU(gid.NetDev),
	}
}

// options builds the rdmanet options shared by both roles. | options 构建两端共享
// 的 rdmanet 选项。
func (g gordmaTarget) options(c gordmaCase) []rdmanet.Option {
	opts := []rdmanet.Option{
		rdmanet.WithHandshake(),
		rdmanet.WithDevice(g.device),
		rdmanet.WithPort(g.port),
		rdmanet.WithQueueDepth(c.depth),
		rdmanet.WithBufferSize(c.buffer),
		rdmanet.WithPollMode(rdmanet.PollBusy),
	}
	if g.gidIndex >= 0 {
		opts = append(opts, rdmanet.WithGIDIndex(g.gidIndex))
	}
	return opts
}

// TestGordmaCrossHost runs the same-host, same-parameter SEND comparison against
// gordma v0.3.0. It requires a cgo build of the benchmark binary; without cgo or
// libibverbs gordma reports ErrNotSupported and the test skips. | TestGordmaCrossHost
// 用同机同参数与 gordma v0.3.0 做 SEND 对照。基准二进制需以 cgo 构建；无 cgo 或
// libibverbs 时 gordma 返回 ErrNotSupported，测试跳过。
func TestGordmaCrossHost(t *testing.T) {
	role, base := crossHostEnv(t)
	if !gordma.Supported() {
		t.Skip("gordma requires a cgo build with libibverbs | gordma 需要 cgo 与 libibverbs")
	}
	target := resolveGordmaTarget(t)
	writer := newBenchWriter(t)
	for i, c := range gordmaMatrix(t) {
		addr := offsetAddr(t, base, 4000+i)
		t.Logf("case %d/%s size=%d depth=%d batch=%d addr=%s | gordma 对照用例",
			i, c.mode, c.size, c.depth, c.batch, addr)
		var r benchResult
		if role == "server" {
			r = runGordmaServer(t, addr, c, target)
		} else {
			r = runGordmaClient(t, addr, c, target)
		}
		writer.Write(t, r)
	}
}

// gordmaResult fills the columns common to gordma rows. | gordmaResult 填充
// gordma 结果行共有的列。
func gordmaResult(role string, c gordmaCase, target gordmaTarget) benchResult {
	iters := c.iters
	if c.mode == "lat" {
		iters = c.samples
	}
	return benchResult{
		Test: "gordma_send_" + c.mode, Role: role, Transport: "gordma-rdmanet", Op: "send",
		MsgSize: c.size, QPs: 1, Workers: 1, Depth: c.depth, Batch: c.batch,
		SRQ: "off", Iters: iters, Warmup: c.warmup,
		Device: target.device, ActiveMTU: target.activeMTU,
		PathMTU: target.pathMTU, NetdevMTU: target.netdevMTU,
		LatencyScope: "op",
		Notes:        "gordma v0.3.0 rdmanet SEND, busy poll, TCP handshake",
	}
}

// runGordmaServer serves one gordma case. | runGordmaServer 服务一个 gordma 用例。
func runGordmaServer(t *testing.T, addr string, c gordmaCase, target gordmaTarget) benchResult {
	t.Helper()
	ln, err := rdmanet.Listen(addr, target.options(c)...)
	if err != nil {
		if errors.Is(err, gordma.ErrNotSupported) {
			t.Skip("gordma not supported at runtime | gordma 运行时不支持")
		}
		t.Fatalf("gordma Listen = %v | gordma 监听失败", err)
	}
	defer ln.Close()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("gordma Accept = %v | gordma 接受失败", err)
	}
	defer conn.Close()
	r := gordmaResult("server", c, target)
	if c.mode == "lat" {
		total := c.warmup + c.samples
		durs := make([]int64, 0, c.samples)
		var start time.Time
		for i := 0; i < total; i++ {
			if i == c.warmup {
				start = time.Now()
			}
			t0 := time.Now()
			msg, err := conn.RecvMsg()
			if err != nil {
				t.Fatalf("gordma RecvMsg #%d = %v | gordma 接收失败", i, err)
			}
			if err := conn.SendMsg(msg); err != nil {
				t.Fatalf("gordma SendMsg #%d = %v | gordma 回显失败", i, err)
			}
			if i >= c.warmup {
				durs = append(durs, time.Since(t0).Nanoseconds())
			}
		}
		elapsed := time.Since(start)
		r.GBps, r.Msgps = rate(c.samples, c.size, elapsed)
		r.P50NS, r.P99NS, r.MaxNS, r.AvgNS = summarize(durs)
		r.LatencyScope = "echo_service"
		return r
	}
	total := c.iters
	durs := make([]int64, 0, c.iters/c.batch+1)
	received := 0
	var start time.Time
	for received < total {
		t0 := time.Now()
		msgs, err := conn.RecvBatch(c.batch)
		if err != nil {
			t.Fatalf("gordma RecvBatch = %v | gordma 批量接收失败", err)
		}
		if len(msgs) == 0 {
			continue
		}
		if start.IsZero() {
			start = t0
		}
		durs = append(durs, time.Since(t0).Nanoseconds())
		received += len(msgs)
	}
	elapsed := time.Since(start)
	r.Iters = received
	r.GBps, r.Msgps = rate(received, c.size, elapsed)
	r.P50NS, r.P99NS, r.MaxNS, _ = summarize(durs)
	if received > 0 {
		r.AvgNS = elapsed.Nanoseconds() / int64(received)
	}
	r.LatencyScope = "batch_recv"
	if err := conn.SendMsg([]byte{0xa5}); err != nil {
		t.Fatalf("gordma ACK = %v | gordma 发送 ACK 失败", err)
	}
	return r
}

// runGordmaClient drives one gordma case. | runGordmaClient 驱动一个 gordma 用例。
func runGordmaClient(t *testing.T, addr string, c gordmaCase, target gordmaTarget) benchResult {
	t.Helper()
	conn, err := rdmanet.Dial(addr, target.options(c)...)
	if err != nil {
		if errors.Is(err, gordma.ErrNotSupported) {
			t.Skip("gordma not supported at runtime | gordma 运行时不支持")
		}
		t.Fatalf("gordma Dial = %v | gordma 拨号失败", err)
	}
	defer conn.Close()
	r := gordmaResult("client", c, target)
	pattern := make([]byte, c.size)
	fillRaw(pattern, 0x5a)
	if c.mode == "lat" {
		total := c.warmup + c.samples
		durs := make([]int64, 0, c.samples)
		var start time.Time
		for i := 0; i < total; i++ {
			if i == c.warmup {
				start = time.Now()
			}
			t0 := time.Now()
			if err := conn.SendMsg(pattern); err != nil {
				t.Fatalf("gordma SendMsg #%d = %v | gordma 发送失败", i, err)
			}
			msg, err := conn.RecvMsg()
			if err != nil {
				t.Fatalf("gordma RecvMsg #%d = %v | gordma 接收失败", i, err)
			}
			if !bytes.Equal(msg, pattern) {
				t.Fatalf("gordma echo #%d mismatch | gordma 回显内容不符", i)
			}
			if i >= c.warmup {
				durs = append(durs, time.Since(t0).Nanoseconds())
			}
		}
		elapsed := time.Since(start)
		r.GBps, r.Msgps = rate(c.samples, c.size, elapsed)
		r.P50NS, r.P99NS, r.MaxNS, r.AvgNS = summarize(durs)
		return r
	}
	msgs := make([][]byte, c.batch)
	for i := range msgs {
		msgs[i] = pattern
	}
	durs := make([]int64, 0, c.iters/c.batch+1)
	sent := 0
	var start time.Time
	for sent < c.iters {
		n := c.iters - sent
		if n > c.batch {
			n = c.batch
		}
		t0 := time.Now()
		if err := conn.SendBatch(msgs[:n]); err != nil {
			t.Fatalf("gordma SendBatch = %v | gordma 批量发送失败", err)
		}
		sent += n
		if start.IsZero() {
			start = t0
		}
		durs = append(durs, time.Since(t0).Nanoseconds())
	}
	elapsed := time.Since(start)
	r.GBps, r.Msgps = rate(c.iters, c.size, elapsed)
	r.P50NS, r.P99NS, r.MaxNS, _ = summarize(durs)
	r.AvgNS = elapsed.Nanoseconds() / int64(c.iters)
	r.LatencyScope = "batch_post"
	ack, err := conn.RecvMsg()
	if err != nil {
		t.Fatalf("gordma ACK = %v | gordma 等待 ACK 失败", err)
	}
	if len(ack) != 1 {
		t.Fatalf("gordma ACK length %d, want 1 | gordma ACK 长度不符", len(ack))
	}
	return r
}
