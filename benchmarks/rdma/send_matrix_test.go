//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"bytes"
	"runtime"
	"testing"
	"time"

	ydx "github.com/shibingli/ydx/rdma"
)

// sendCase is one cell of the SEND/RECV matrix. | sendCase 是 SEND/RECV 矩阵的
// 一个单元格。
type sendCase struct {
	mode     string
	size     int
	slot     int
	depth    int
	batch    int
	iters    int
	warmup   int
	samples  int
	poolSize int
}

// sendMatrix builds the deterministic case list shared by both roles. It is
// driven by YDX_RDMA_SIZES, YDX_RDMA_DEPTHS and YDX_RDMA_MODES; the order is
// stable so client and server derive identical TCP ports. | sendMatrix 构建两端
// 共享的确定性用例列表，由 YDX_RDMA_SIZES、YDX_RDMA_DEPTHS 与 YDX_RDMA_MODES
// 控制；顺序稳定，使客户端与服务端推导出相同的 TCP 端口。
func sendMatrix(t *testing.T) []sendCase {
	t.Helper()
	sizes := envInts(t, "YDX_RDMA_SIZES", []int{16, 64, 256, 1024, 4096, 16384, 65536, 262144, 1048576})
	depths := envInts(t, "YDX_RDMA_DEPTHS", []int{16, 64, 256})
	modes := envStrings(t, "YDX_RDMA_MODES", []string{"lat", "recv"})
	maxPool := envInt64(t, "YDX_RDMA_MAX_POOL_BYTES", 768<<20)
	warmup := envInt(t, "YDX_RDMA_WARMUP", 200)
	samples := envInt(t, "YDX_RDMA_SAMPLES", 1000)
	if samples < 10 {
		t.Fatalf("YDX_RDMA_SAMPLES=%d must be at least 10 | 采样次数至少为 10", samples)
	}
	cases := make([]sendCase, 0, len(sizes)*len(depths)*len(modes))
	for _, mode := range modes {
		if mode != "lat" && mode != "recv" {
			t.Fatalf("YDX_RDMA_MODES entry %q must be lat or recv | 模式必须是 lat 或 recv", mode)
		}
		for _, size := range sizes {
			if size < 1 || size > 1<<30 {
				t.Fatalf("YDX_RDMA_SIZES entry %d is out of range | 消息大小越界", size)
			}
			slot := slotSizeFor(size)
			for _, depth := range depths {
				if depth < 2 {
					t.Fatalf("YDX_RDMA_DEPTHS entry %d must be at least 2 | 队列深度至少为 2", depth)
				}
				pool := 2 * depth * slot
				if int64(pool) > maxPool {
					t.Logf("skip mode=%s size=%d depth=%d: pools need %d bytes > YDX_RDMA_MAX_POOL_BYTES=%d | 跳过：内存池超过上限",
						mode, size, depth, pool, maxPool)
					continue
				}
				batch := depth
				if batch > 64 {
					batch = 64
				}
				if v := envInt(t, "YDX_RDMA_BATCH", 0); v > 0 {
					if v > depth {
						t.Fatalf("YDX_RDMA_BATCH=%d exceeds depth %d | 批量超过队列深度", v, depth)
					}
					batch = v
				}
				iters := roundDown(defaultIterations(t, size), batch)
				warmupMsgs := iters / 10
				if warmupMsgs < 100 {
					warmupMsgs = 100
				}
				if warmupMsgs > 1000 {
					warmupMsgs = 1000
				}
				warmupMsgs = roundDown(warmupMsgs, batch)
				caseWarmup := warmupMsgs
				if mode == "lat" {
					caseWarmup = warmup
				}
				cases = append(cases, sendCase{
					mode: mode, size: size, slot: slot, depth: depth, batch: batch,
					iters: iters, warmup: caseWarmup, samples: samples, poolSize: pool,
				})
			}
		}
	}
	return cases
}

// sendConnConfig builds the Conn configuration for one matrix cell. | sendConnConfig
// 为一个矩阵单元格构建 Conn 配置。
func sendConnConfig(t *testing.T, c sendCase) ydx.ConnConfig {
	t.Helper()
	cfg := ydx.DefaultConnConfig()
	cfg.Config = benchConfig(t)
	cfg.Slots = c.depth
	cfg.SlotSize = c.slot
	cfg.MaxBatch = c.batch
	cfg.HandshakeTimeout = 30 * time.Second
	cfg.SendTimeout = 60 * time.Second
	cfg.RecvTimeout = 60 * time.Second
	cfg.CQPollBudget = c.batch
	if cfg.CQPollBudget > 256 {
		cfg.CQPollBudget = 256
	}
	if envBool(t, "YDX_RDMA_BUSY_POLL", false) {
		cfg.BusyPoll = true
	}
	return cfg
}

// TestSendMatrixCrossHost runs the SEND/RECV matrix: message sizes from 16 B
// to 1 MiB at queue depths 16/64/256, measuring echo round-trip latency and
// one-way receive throughput. The server either echoes (lat) or receives and
// releases (recv). Both roles must use the same environment. | TestSendMatrixCrossHost
// 运行 SEND/RECV 矩阵：16 B 到 1 MiB、队列深度 16/64/256，测量回显往返延迟与
// 单向接收吞吐。服务端在 lat 模式回显、在 recv 模式纯接收并释放；两端必须使用
// 相同环境变量。
func TestSendMatrixCrossHost(t *testing.T) {
	role, base := crossHostEnv(t)
	writer := newBenchWriter(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for i, c := range sendMatrix(t) {
		addr := offsetAddr(t, base, 100+i)
		t.Logf("case %d/%s size=%d depth=%d batch=%d addr=%s | 用例",
			i, c.mode, c.size, c.depth, c.batch, addr)
		if role == "server" {
			runSendServer(t, addr, c, writer)
		} else {
			runSendClient(t, addr, c, writer)
		}
	}
}

// sendBaseResult fills the columns common to every SEND row. | sendBaseResult
// 填充每一 SEND 行共有的列。
func sendBaseResult(test, role string, c sendCase, dev *ydx.Device) benchResult {
	iters := c.iters
	if c.mode == "lat" {
		iters = c.samples
	}
	r := benchResult{
		Test: test, Role: role, Transport: "ydx-conn-send", Op: c.mode,
		MsgSize: c.size, QPs: 1, Workers: 1, Depth: c.depth, Batch: c.batch,
		CompletionsPerBatch: 0, SRQ: "off",
		Iters: iters, Warmup: c.warmup,
		LatencyScope: "op",
	}
	fillDevice(&r, dev)
	return r
}

// runSendServer serves one matrix cell. | runSendServer 服务一个矩阵单元格。
func runSendServer(t *testing.T, addr string, c sendCase, writer *benchWriter) {
	t.Helper()
	cfg := sendConnConfig(t, c)
	ln, err := ydx.Listen(addr, cfg)
	if err != nil {
		t.Fatalf("Listen = %v | 监听失败", err)
	}
	defer ln.Close()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept = %v | 接受失败", err)
	}
	defer conn.Close()
	r := sendBaseResult("send_"+c.mode, "server", c, conn.Device())
	switch c.mode {
	case "lat":
		r = runSendEchoServer(t, conn, c, r)
	case "recv":
		r = runSendRecvServer(t, conn, c, r)
	}
	writer.Write(t, r)
}

// runSendEchoServer echoes exactly warmup+samples messages and reports its
// per-message service time over the measured portion. | runSendEchoServer 回显
// 恰好 warmup+samples 条消息，并报告测量区间的每条服务耗时。
func runSendEchoServer(t *testing.T, conn *ydx.Conn, c sendCase, r benchResult) benchResult {
	t.Helper()
	total := c.warmup + c.samples
	durs := make([]int64, 0, c.samples)
	pending := make([]*ydx.Buffer, 0, connReleaseWindow(conn, c.depth))
	flush := func() {
		if len(pending) == 0 {
			return
		}
		if err := conn.ReleaseBatch(pending); err != nil {
			t.Fatalf("ReleaseBatch = %v | 批量释放失败", err)
		}
		pending = pending[:0]
	}
	var start time.Time
	for i := 0; i < total; i++ {
		if i == c.warmup {
			start = time.Now()
		}
		t0 := time.Now()
		rb, n, err := conn.RecvBuffer()
		if err != nil {
			t.Fatalf("RecvBuffer #%d = %v | 接收失败", i, err)
		}
		if n != c.size {
			t.Fatalf("RecvBuffer #%d length %d, want %d | 接收长度不符", i, n, c.size)
		}
		tb, err := conn.Alloc(n)
		if err != nil {
			t.Fatalf("Alloc #%d = %v | 获取发送槽位失败", i, err)
		}
		copy(tb.Bytes(), rb.Bytes()[:n])
		if err := conn.SendBuffer(tb, n); err != nil {
			t.Fatalf("SendBuffer #%d = %v | 回显失败", i, err)
		}
		if i >= c.warmup {
			durs = append(durs, time.Since(t0).Nanoseconds())
		}
		pending = append(pending, rb)
		if len(pending) == cap(pending) {
			flush()
		}
	}
	flush()
	elapsed := time.Since(start)
	r.GBps, r.Msgps = rate(c.samples, c.size, elapsed)
	r.P50NS, r.P99NS, r.MaxNS, r.AvgNS = summarize(durs)
	r.Notes = "server echo service time; payload one-way Gb/s"
	drainConn(conn)
	return r
}

// runSendRecvServer receives warmup+iters messages without echoing, then sends
// a one-byte ACK so the client knows every message was consumed. | runSendRecvServer
// 接收 warmup+iters 条消息且不回显，随后发送一字节 ACK 告知客户端全部已消费。
func runSendRecvServer(t *testing.T, conn *ydx.Conn, c sendCase, r benchResult) benchResult {
	t.Helper()
	total := c.warmup + c.iters
	bufs := make([]*ydx.Buffer, c.batch)
	lens := make([]int, c.batch)
	durs := make([]int64, 0, c.iters/c.batch+1)
	received := 0
	measured := 0
	var start time.Time
	for received < total {
		t0 := time.Now()
		n, err := conn.RecvBuffers(bufs, lens)
		if err != nil {
			t.Fatalf("RecvBuffers = %v | 批量接收失败", err)
		}
		if n == 0 {
			continue
		}
		for i := 0; i < n; i++ {
			if lens[i] != c.size {
				t.Fatalf("receive length %d, want %d | 接收长度不符", lens[i], c.size)
			}
		}
		if err := conn.ReleaseBatch(bufs[:n]); err != nil {
			t.Fatalf("ReleaseBatch = %v | 批量释放失败", err)
		}
		before := received
		received += n
		// RecvBuffers may return a short batch that straddles the warmup
		// boundary; count only messages past the boundary. |
		// RecvBuffers 可能返回跨越预热边界的短批次；只统计边界之后的消息。
		warm := before
		if warm < c.warmup {
			warm = c.warmup
		}
		if taken := received - warm; taken > 0 {
			if start.IsZero() {
				start = t0
			}
			measured += taken
			durs = append(durs, time.Since(t0).Nanoseconds())
		}
	}
	elapsed := time.Since(start)
	r.Iters = measured
	if measured > 0 {
		r.GBps, r.Msgps = rate(measured, c.size, elapsed)
		r.AvgNS = elapsed.Nanoseconds() / int64(measured)
	}
	r.P50NS, r.P99NS, r.MaxNS, _ = summarize(durs)
	r.LatencyScope = "batch_recv"
	r.Notes = "server pure receive; ACK after last message"
	ack, err := conn.Alloc(1)
	if err != nil {
		t.Fatalf("Alloc ACK = %v | 分配 ACK 失败", err)
	}
	ack.Bytes()[0] = 0xa5
	if err := conn.SendBuffer(ack, 1); err != nil {
		t.Fatalf("SendBuffer ACK = %v | 发送 ACK 失败", err)
	}
	// Give the provider a moment to post the ACK before the connection closes.
	// | 连接关闭前给提供方一点时间提交 ACK。
	for i := 0; i < 8; i++ {
		if _, err := conn.Process(64); err != nil {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	return r
}

// runSendClient drives one matrix cell from the initiator side. | runSendClient
// 从发起方一侧驱动一个矩阵单元格。
func runSendClient(t *testing.T, addr string, c sendCase, writer *benchWriter) {
	t.Helper()
	cfg := sendConnConfig(t, c)
	conn, err := dialRetry(addr, cfg)
	if err != nil {
		t.Fatalf("Dial = %v | 拨号失败", err)
	}
	defer conn.Close()
	r := sendBaseResult("send_"+c.mode, "client", c, conn.Device())
	switch c.mode {
	case "lat":
		r = runSendEchoClient(t, conn, c, r)
	case "recv":
		r = runSendRecvClient(t, conn, c, r)
	}
	writer.Write(t, r)
}

// runSendEchoClient measures full round trips over the measured samples after
// a fixed warmup. | runSendEchoClient 在固定预热后测量完整往返。
func runSendEchoClient(t *testing.T, conn *ydx.Conn, c sendCase, r benchResult) benchResult {
	t.Helper()
	pattern := make([]byte, c.size)
	fillRaw(pattern, 0x5a)
	total := c.warmup + c.samples
	durs := make([]int64, 0, c.samples)
	pending := make([]*ydx.Buffer, 0, connReleaseWindow(conn, c.depth))
	flush := func() {
		if len(pending) == 0 {
			return
		}
		if err := conn.ReleaseBatch(pending); err != nil {
			t.Fatalf("ReleaseBatch = %v | 批量释放失败", err)
		}
		pending = pending[:0]
	}
	var start time.Time
	for i := 0; i < total; i++ {
		if i == c.warmup {
			start = time.Now()
		}
		t0 := time.Now()
		b, err := conn.Alloc(c.size)
		if err != nil {
			t.Fatalf("Alloc #%d = %v | 获取发送槽位失败", i, err)
		}
		copy(b.Bytes(), pattern)
		if err := conn.SendBuffer(b, c.size); err != nil {
			t.Fatalf("SendBuffer #%d = %v | 发送失败", i, err)
		}
		rb, n, err := conn.RecvBuffer()
		if err != nil {
			t.Fatalf("RecvBuffer #%d = %v | 接收失败", i, err)
		}
		if n != c.size {
			t.Fatalf("echo #%d length %d, want %d | 回显长度不符", i, n, c.size)
		}
		if !bytes.Equal(rb.Bytes()[:n], pattern) {
			t.Fatalf("echo #%d payload mismatch | 回显内容不符", i)
		}
		if i >= c.warmup {
			durs = append(durs, time.Since(t0).Nanoseconds())
		}
		pending = append(pending, rb)
		if len(pending) == cap(pending) {
			flush()
		}
	}
	flush()
	elapsed := time.Since(start)
	r.GBps, r.Msgps = rate(c.samples, c.size, elapsed)
	r.P50NS, r.P99NS, r.MaxNS, r.AvgNS = summarize(durs)
	r.Notes = "client full round trip; payload one-way Gb/s"
	return r
}

// runSendRecvClient posts fixed batches and waits for the server ACK. | runSendRecvClient
// 提交固定批次并等待服务端 ACK。
func runSendRecvClient(t *testing.T, conn *ydx.Conn, c sendCase, r benchResult) benchResult {
	t.Helper()
	total := c.warmup + c.iters
	bufs := make([]*ydx.Buffer, c.batch)
	lens := make([]int, c.batch)
	for i := range lens {
		lens[i] = c.size
	}
	durs := make([]int64, 0, c.iters/c.batch+1)
	sent := 0
	var start time.Time
	for sent < total {
		n := total - sent
		if n > c.batch {
			n = c.batch
		}
		for i := 0; i < n; i++ {
			b, err := conn.Alloc(c.size)
			if err != nil {
				t.Fatalf("Alloc = %v | 获取发送槽位失败", err)
			}
			b.Bytes()[0] = byte(sent + i)
			bufs[i] = b
		}
		t0 := time.Now()
		posted, err := conn.SendBatchBuffers(bufs[:n], lens[:n])
		if err != nil {
			t.Fatalf("SendBatchBuffers = %v | 批量发送失败", err)
		}
		if posted != n {
			t.Fatalf("SendBatchBuffers posted %d/%d | 批量提交数量不符", posted, n)
		}
		sent += posted
		if sent > c.warmup && sent-posted >= c.warmup {
			if start.IsZero() {
				start = t0
			}
			durs = append(durs, time.Since(t0).Nanoseconds())
		}
	}
	elapsed := time.Since(start)
	r.GBps, r.Msgps = rate(c.iters, c.size, elapsed)
	r.P50NS, r.P99NS, r.MaxNS, _ = summarize(durs)
	r.AvgNS = elapsed.Nanoseconds() / int64(c.iters)
	r.LatencyScope = "batch_post"
	r.Notes = "client batch post time; waits for server ACK"
	rb, n, err := conn.RecvBuffer()
	if err != nil {
		t.Fatalf("RecvBuffer ACK = %v | 等待 ACK 失败", err)
	}
	if n != 1 {
		t.Fatalf("ACK length %d, want 1 | ACK 长度不符", n)
	}
	_ = conn.Release(rb)
	return r
}
