//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"bytes"
	"sort"
	"sync"
	"testing"
	"time"

	ydx "github.com/shibingli/ydx/rdma"
)

// connConcCase is one Conn/QP concurrency cell. Each worker owns one Conn and
// therefore one queue pair. | connConcCase 是一个 Conn/QP 并发单元格；每个
// worker 拥有一个 Conn，也就是一个队列对。
type connConcCase struct {
	size    int
	slot    int
	depth   int
	batch   int
	workers int
	warmup  int
	samples int
}

// connConcMatrix builds the deterministic Conn concurrency list. | connConcMatrix
// 构建确定性的 Conn 并发列表。
func connConcMatrix(t *testing.T) []connConcCase {
	t.Helper()
	sizes := envInts(t, "YDX_RDMA_CONC_SIZES", []int{4096, 65536})
	workers := envInts(t, "YDX_RDMA_CONC_WORKERS", []int{1, 2, 4, 8})
	sort.Ints(workers)
	depth := envInt(t, "YDX_RDMA_CONC_DEPTH", 64)
	warmup := envInt(t, "YDX_RDMA_WARMUP", 200)
	samples := envInt(t, "YDX_RDMA_SAMPLES", 1000)
	if samples < 10 {
		t.Fatalf("YDX_RDMA_SAMPLES=%d must be at least 10 | 采样次数至少为 10", samples)
	}
	if depth < 2 {
		t.Fatalf("YDX_RDMA_CONC_DEPTH=%d must be at least 2 | 并发队列深度至少为 2", depth)
	}
	cases := make([]connConcCase, 0, len(sizes)*len(workers))
	for _, size := range sizes {
		if size < 1 {
			t.Fatalf("YDX_RDMA_CONC_SIZES entry %d is invalid | 并发消息大小非法", size)
		}
		slot := slotSizeFor(size)
		for _, n := range workers {
			if n < 1 || n > 64 {
				t.Fatalf("YDX_RDMA_CONC_WORKERS entry %d is out of range | 并发 worker 数越界", n)
			}
			batch := depth
			if batch > 64 {
				batch = 64
			}
			cases = append(cases, connConcCase{
				size: size, slot: slot, depth: depth, batch: batch,
				workers: n, warmup: warmup, samples: samples,
			})
		}
	}
	return cases
}

// connConcConfig builds one per-worker Conn configuration. | connConcConfig
// 构建每个 worker 的 Conn 配置。
func connConcConfig(t *testing.T, c connConcCase) ydx.ConnConfig {
	t.Helper()
	cfg := ydx.DefaultConnConfig()
	cfg.Config = benchConfig(t)
	cfg.Slots = c.depth
	cfg.SlotSize = c.slot
	cfg.MaxBatch = c.batch
	cfg.HandshakeTimeout = 30 * time.Second
	cfg.SendTimeout = 60 * time.Second
	cfg.RecvTimeout = 60 * time.Second
	if envBool(t, "YDX_RDMA_BUSY_POLL", false) {
		cfg.BusyPoll = true
	}
	return cfg
}

// TestConnConcurrentCrossHost measures how aggregate echo throughput, per-op
// round-trip percentiles and scaling efficiency change with 1/2/4/8 Conn/QP
// workers per endpoint. | TestConnConcurrentCrossHost 测量每端 1/2/4/8 个
// Conn/QP 时聚合回显吞吐、每 op 往返百分位与扩展效率的变化。
func TestConnConcurrentCrossHost(t *testing.T) {
	role, base := crossHostEnv(t)
	writer := newBenchWriter(t)
	baseline := map[int]float64{}
	for i, c := range connConcMatrix(t) {
		addr := offsetAddr(t, base, 2000+i)
		t.Logf("case %d size=%d workers=%d depth=%d addr=%s | Conn 并发用例",
			i, c.size, c.workers, c.depth, addr)
		var r benchResult
		if role == "server" {
			r = runConnConcServer(t, addr, c)
		} else {
			r = runConnConcClient(t, addr, c)
		}
		if c.workers == 1 {
			baseline[c.size] = r.GBps
		} else if base := baseline[c.size]; base > 0 {
			r.ScalingEffPct = r.GBps / (float64(c.workers) * base) * 100
		}
		writer.Write(t, r)
	}
}

// echoWorkerResult is one worker's measured samples and terminal error. |
// echoWorkerResult 是一个 worker 的测量样本与最终错误。
type echoWorkerResult struct {
	durs    []int64
	elapsed time.Duration
	err     error
}

// echoServerWorker echoes exactly total messages and records per-message service
// time after warmup. | echoServerWorker 回显恰好 total 条消息，并在预热后记录每
// 条消息的服务耗时。
func echoServerWorker(conn *ydx.Conn, total, warmup, releaseEvery int) echoWorkerResult {
	pending := make([]*ydx.Buffer, 0, releaseEvery)
	flush := func() error {
		if len(pending) == 0 {
			return nil
		}
		if err := conn.ReleaseBatch(pending); err != nil {
			return err
		}
		pending = pending[:0]
		return nil
	}
	out := echoWorkerResult{durs: make([]int64, 0, total-warmup)}
	var start time.Time
	for i := 0; i < total; i++ {
		if i == warmup {
			start = time.Now()
		}
		t0 := time.Now()
		rb, n, err := conn.RecvBuffer()
		if err != nil {
			return echoWorkerResult{err: err}
		}
		tb, err := conn.Alloc(n)
		if err != nil {
			return echoWorkerResult{err: err}
		}
		copy(tb.Bytes(), rb.Bytes()[:n])
		if err := conn.SendBuffer(tb, n); err != nil {
			return echoWorkerResult{err: err}
		}
		if i >= warmup {
			out.durs = append(out.durs, time.Since(t0).Nanoseconds())
		}
		pending = append(pending, rb)
		if len(pending) == cap(pending) {
			if err := flush(); err != nil {
				return echoWorkerResult{err: err}
			}
		}
	}
	if err := flush(); err != nil {
		return echoWorkerResult{err: err}
	}
	out.elapsed = time.Since(start)
	drainConn(conn)
	return out
}

// echoClientWorker measures full round trips after a fixed warmup. | echoClientWorker
// 在固定预热后测量完整往返。
func echoClientWorker(conn *ydx.Conn, pattern []byte, warmup, samples, releaseEvery int) echoWorkerResult {
	pending := make([]*ydx.Buffer, 0, releaseEvery)
	flush := func() error {
		if len(pending) == 0 {
			return nil
		}
		if err := conn.ReleaseBatch(pending); err != nil {
			return err
		}
		pending = pending[:0]
		return nil
	}
	out := echoWorkerResult{durs: make([]int64, 0, samples)}
	var start time.Time
	for i := 0; i < warmup+samples; i++ {
		if i == warmup {
			start = time.Now()
		}
		t0 := time.Now()
		b, err := conn.Alloc(len(pattern))
		if err != nil {
			return echoWorkerResult{err: err}
		}
		copy(b.Bytes(), pattern)
		if err := conn.SendBuffer(b, len(pattern)); err != nil {
			return echoWorkerResult{err: err}
		}
		rb, n, err := conn.RecvBuffer()
		if err != nil {
			return echoWorkerResult{err: err}
		}
		if n != len(pattern) || !bytes.Equal(rb.Bytes()[:n], pattern) {
			return echoWorkerResult{err: errEchoMismatch}
		}
		if i >= warmup {
			out.durs = append(out.durs, time.Since(t0).Nanoseconds())
		}
		pending = append(pending, rb)
		if len(pending) == cap(pending) {
			if err := flush(); err != nil {
				return echoWorkerResult{err: err}
			}
		}
	}
	if err := flush(); err != nil {
		return echoWorkerResult{err: err}
	}
	out.elapsed = time.Since(start)
	return out
}

// errEchoMismatch reports a corrupted echo payload. | errEchoMismatch 表示回显
// 负载损坏。
var errEchoMismatch = &echoMismatchError{}

// echoMismatchError is a package-level sentinel for echo corruption. |
// echoMismatchError 是回显内容损坏的包级哨兵。
type echoMismatchError struct{}

// Error returns the bilingual mismatch message. | Error 返回双语不匹配消息。
func (*echoMismatchError) Error() string { return "echo payload mismatch | 回显内容不符" }

// runConnConcServer accepts workers Conns and echoes on each. | runConnConcServer
// 接受 workers 个 Conn 并在每个连接上回显。
func runConnConcServer(t *testing.T, addr string, c connConcCase) benchResult {
	t.Helper()
	cfg := connConcConfig(t, c)
	ln, err := ydx.Listen(addr, cfg)
	if err != nil {
		t.Fatalf("Listen = %v | 监听失败", err)
	}
	defer ln.Close()
	conns := make([]*ydx.Conn, 0, c.workers)
	for i := 0; i < c.workers; i++ {
		conn, err := ln.Accept()
		if err != nil {
			t.Fatalf("Accept #%d = %v | 接受失败", i, err)
		}
		conns = append(conns, conn)
	}
	defer func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
	}()
	results := make([]echoWorkerResult, c.workers)
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	for i, conn := range conns {
		wg.Add(1)
		go func(i int, conn *ydx.Conn) {
			defer wg.Done()
			<-startGate
			results[i] = echoServerWorker(conn, c.warmup+c.samples, c.warmup, connReleaseWindow(conn, c.depth))
		}(i, conn)
	}
	close(startGate)
	wg.Wait()
	elapsed := maxEchoElapsed(results)
	r := benchResult{
		Test: "conn_concurrent", Role: "server", Transport: "ydx-conn-send", Op: "echo",
		MsgSize: c.size, QPs: c.workers, Workers: c.workers, Depth: c.depth, Batch: c.batch,
		SRQ: "off", Iters: c.workers * c.samples, Warmup: c.workers * c.warmup,
		LatencyScope: "echo_service",
		Notes:        "1 Conn/QP per worker; aggregate echo service time",
	}
	r.GBps, r.Msgps = rate(c.workers*c.samples, c.size, elapsed)
	fillEchoStats(t, &r, results)
	fillDevice(&r, conns[0].Device())
	return r
}

// runConnConcClient dials workers Conns and measures echo round trips. |
// runConnConcClient 拨号 workers 个 Conn 并测量回显往返。
func runConnConcClient(t *testing.T, addr string, c connConcCase) benchResult {
	t.Helper()
	cfg := connConcConfig(t, c)
	conns := make([]*ydx.Conn, 0, c.workers)
	for i := 0; i < c.workers; i++ {
		conn, err := dialRetry(addr, cfg)
		if err != nil {
			t.Fatalf("Dial #%d = %v | 拨号失败", i, err)
		}
		conns = append(conns, conn)
	}
	defer func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
	}()
	pattern := make([]byte, c.size)
	fillRaw(pattern, 0x5a)
	results := make([]echoWorkerResult, c.workers)
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	for i, conn := range conns {
		wg.Add(1)
		go func(i int, conn *ydx.Conn) {
			defer wg.Done()
			<-startGate
			results[i] = echoClientWorker(conn, pattern, c.warmup, c.samples, connReleaseWindow(conn, c.depth))
		}(i, conn)
	}
	close(startGate)
	wg.Wait()
	elapsed := maxEchoElapsed(results)
	r := benchResult{
		Test: "conn_concurrent", Role: "client", Transport: "ydx-conn-send", Op: "echo",
		MsgSize: c.size, QPs: c.workers, Workers: c.workers, Depth: c.depth, Batch: c.batch,
		SRQ: "off", Iters: c.workers * c.samples, Warmup: c.workers * c.warmup,
		LatencyScope: "op",
		Notes:        "1 Conn/QP per worker; aggregate full round trip",
	}
	r.GBps, r.Msgps = rate(c.workers*c.samples, c.size, elapsed)
	fillEchoStats(t, &r, results)
	fillDevice(&r, conns[0].Device())
	return r
}

// maxEchoElapsed returns the slowest worker's measured wall time, which is the
// honest denominator for aggregate concurrent throughput. | maxEchoElapsed
// 返回最慢 worker 的测量墙钟时间，作为聚合并发吞吐的真实分母。
func maxEchoElapsed(results []echoWorkerResult) time.Duration {
	var max time.Duration
	for _, res := range results {
		if res.elapsed > max {
			max = res.elapsed
		}
	}
	return max
}

// fillEchoStats aggregates per-worker samples and fails on worker errors. |
// fillEchoStats 聚合各 worker 样本，并在 worker 出错时失败。
func fillEchoStats(t *testing.T, r *benchResult, results []echoWorkerResult) {
	t.Helper()
	var all []int64
	for i, res := range results {
		if res.err != nil {
			t.Fatalf("worker %d = %v | worker 失败", i, res.err)
		}
		all = append(all, res.durs...)
	}
	r.P50NS, r.P99NS, r.MaxNS, r.AvgNS = summarize(all)
}
