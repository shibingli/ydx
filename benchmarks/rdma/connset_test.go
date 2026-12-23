//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ydx "github.com/shibingli/ydx/rdma"
)

// connSetMode names one comparison side: one device per Conn (the historical
// Dial) or one shared device (ConnSet). | connSetMode 命名对比的一侧：每个 Conn
// 一个设备（历史 Dial）或共享一个设备（ConnSet）。
const (
	connSetModeDevices = "devices"
	connSetModeShared  = "connset"
)

// connSetCase is one (size, mode, Conn count) cell. | connSetCase 是一个
// (大小、模式、Conn 数量) 单元格。
type connSetCase struct {
	mode    string
	size    int
	slot    int
	n       int
	depth   int
	batch   int
	warmup  int
	samples int
}

// connSetMatrix builds the deterministic comparison matrix. Server and client
// must derive the same cells in the same order because each cell owns a TCP
// control port offset. | connSetMatrix 构建确定性的对比矩阵。服务端与客户端必须
// 按相同顺序推导相同单元格，因为每个单元格拥有独立的 TCP 控制端口偏移。
func connSetMatrix(t *testing.T) []connSetCase {
	t.Helper()
	sizes := envInts(t, "YDX_RDMA_CONCSET_SIZES", []int{4096, 65536})
	conns := envInts(t, "YDX_RDMA_CONNS", []int{1, 2, 4, 8})
	depth := envInt(t, "YDX_RDMA_CONCSET_DEPTH", 64)
	warmup := envInt(t, "YDX_RDMA_WARMUP", 100)
	samples := envInt(t, "YDX_RDMA_SAMPLES", 500)
	if depth < 2 {
		t.Fatalf("YDX_RDMA_CONCSET_DEPTH=%d must be at least 2 | 队列深度至少为 2", depth)
	}
	if samples < 10 {
		t.Fatalf("YDX_RDMA_SAMPLES=%d must be at least 10 | 采样次数至少为 10", samples)
	}
	batch := depth
	if batch > 64 {
		batch = 64
	}
	cases := make([]connSetCase, 0, len(sizes)*2*len(conns))
	for _, size := range sizes {
		if size < 1 || size > 1<<20 {
			t.Fatalf("YDX_RDMA_CONCSET_SIZES entry %d is invalid | 消息大小非法", size)
		}
		for _, mode := range []string{connSetModeDevices, connSetModeShared} {
			for _, n := range conns {
				if n < 1 || n > 64 {
					t.Fatalf("YDX_RDMA_CONNS entry %d is out of range | Conn 数量越界", n)
				}
				cases = append(cases, connSetCase{
					mode: mode, size: size, slot: slotSizeFor(size), n: n,
					depth: depth, batch: batch, warmup: warmup, samples: samples,
				})
			}
		}
	}
	return cases
}

// connSetConfig builds the per-connection configuration of one cell. |
// connSetConfig 构建一个单元格的每连接配置。
func connSetConfig(t *testing.T, c connSetCase) ydx.ConnConfig {
	t.Helper()
	cfg := ydx.DefaultConnConfig()
	cfg.Config = benchConfig(t)
	cfg.Slots = c.depth
	cfg.SlotSize = c.slot
	cfg.MaxBatch = c.batch
	cfg.HandshakeTimeout = 60 * time.Second
	cfg.SendTimeout = 60 * time.Second
	cfg.RecvTimeout = 60 * time.Second
	if envBool(t, "YDX_RDMA_BUSY_POLL", false) {
		cfg.BusyPoll = true
	}
	return cfg
}

// TestConnSetSharedDeviceCrossHost compares N Conns dialed with one device
// each against one shared device: setup time, registered pool and RSS growth,
// 4 KiB/64 KiB echo throughput, p50/p99 and scaling efficiency. Set
// YDX_RDMA_ROLE=server|client and YDX_RDMA_ADDR=host:port; without them the
// test skips. | TestConnSetSharedDeviceCrossHost 对比每个 Conn 各用一个设备与
// 共享一个设备：建连时间、注册池与 RSS 增长、4 KiB/64 KiB 回显吞吐、p50/p99 与
// 扩展效率。设置 YDX_RDMA_ROLE=server|client 与 YDX_RDMA_ADDR=host:port；未设置
// 时跳过。
func TestConnSetSharedDeviceCrossHost(t *testing.T) {
	role, base := crossHostEnv(t)
	writer := newBenchWriter(t)
	baseline := map[string]float64{}
	for i, c := range connSetMatrix(t) {
		addr := offsetAddr(t, base, 3000+i)
		t.Logf("case %d mode=%s size=%d conns=%d depth=%d addr=%s | ConnSet 对比用例",
			i, c.mode, c.size, c.n, c.depth, addr)
		var r benchResult
		if role == "server" {
			r = runConnSetServer(t, addr, c)
		} else {
			r = runConnSetClient(t, addr, c)
		}
		key := fmt.Sprintf("%d/%s", c.size, c.mode)
		if c.n == 1 {
			baseline[key] = r.GBps
		} else if b := baseline[key]; b > 0 {
			r.ScalingEffPct = r.GBps / (float64(c.n) * b) * 100
		}
		writer.Write(t, r)
	}
}

// waitTCPListener waits until a TCP listener accepts control connections. The
// probe is closed immediately, so the server's accept loop observes a failed
// handshake and keeps waiting for real Conns. | waitTCPListener 等待 TCP 监听
// 接受控制连接。探测连接立即关闭，服务端接受循环会观察到握手失败并继续等待真实
// Conn。
func waitTCPListener(addr string) error {
	deadline := time.Now().Add(15 * time.Second)
	var lastErr error
	for {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return lastErr
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// acceptConnSet accepts n usable Conns, tolerating connections that the peer
// aborted before the handshake finished (for example the readiness probe). |
// acceptConnSet 接受 n 个可用 Conn，容忍对端在握手完成前中止的连接（例如就绪
// 探测连接）。
func acceptConnSet(t *testing.T, ln *ydx.Listener, n int) []*ydx.Conn {
	t.Helper()
	conns := make([]*ydx.Conn, 0, n)
	deadline := time.Now().Add(30 * time.Second)
	for len(conns) < n {
		conn, err := ln.Accept()
		if err != nil {
			if time.Now().After(deadline) {
				t.Fatalf("Accept after %d/%d Conns = %v | 接受连接超时", len(conns), n, err)
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		conns = append(conns, conn)
	}
	return conns
}

// runConnSetServer accepts n Conns and echoes on each. Both modes share one
// device server-side: the historical Listen already did so, and the connset
// mode exercises the new ListenFromDevice ownership path. |
// runConnSetServer 接受 n 个 Conn 并在每个连接上回显。两种模式在服务端都共享一个
// 设备：历史 Listen 本就如此，connset 模式额外覆盖新的 ListenFromDevice 所有权
// 路径。
func runConnSetServer(t *testing.T, addr string, c connSetCase) benchResult {
	t.Helper()
	cfg := connSetConfig(t, c)
	var ln *ydx.Listener
	var dev *ydx.Device
	if c.mode == connSetModeShared {
		d, err := ydx.Open(cfg.Config)
		if err != nil {
			t.Fatalf("Open = %v | 打开设备失败", err)
		}
		dev = d
		l, err := ydx.ListenFromDevice(d, addr, cfg)
		if err != nil {
			_ = d.Close()
			t.Fatalf("ListenFromDevice = %v | 共享设备监听失败", err)
		}
		ln = l
	} else {
		l, err := ydx.Listen(addr, cfg)
		if err != nil {
			t.Fatalf("Listen = %v | 监听失败", err)
		}
		ln = l
	}
	defer func() {
		_ = ln.Close()
		if dev != nil {
			_ = dev.Close()
		}
	}()
	conns := acceptConnSet(t, ln, c.n)
	defer func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
	}()
	results := make([]echoWorkerResult, c.n)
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
		Test: "connset_shared_device", Role: "server", Transport: "ydx-conn-send", Op: "echo",
		MsgSize: c.size, QPs: c.n, Workers: c.n, Depth: c.depth, Batch: c.batch,
		SRQ: "off", Iters: c.n * c.samples, Warmup: c.n * c.warmup,
		LatencyScope: "echo_service",
		Notes:        fmt.Sprintf("mode=%s shared_device=1 one_device_per_listener=1", c.mode),
	}
	r.GBps, r.Msgps = rate(c.n*c.samples, c.size, elapsed)
	fillEchoStats(t, &r, results)
	fillDevice(&r, conns[0].Device())
	return r
}

// runConnSetClient dials n Conns either one device per Conn or one shared
// device, then measures echo round trips. | runConnSetClient 以每 Conn 一个
// 设备或共享一个设备拨号 n 个 Conn，然后测量回显往返。
func runConnSetClient(t *testing.T, addr string, c connSetCase) benchResult {
	t.Helper()
	cfg := connSetConfig(t, c)
	poolBytes := int64(c.n) * 2 * int64(c.depth) * int64(c.slot)
	cqBytes := int64(c.n) * cqScratchBytesEstimate
	rssBefore := readRSSBytes()
	var conns []*ydx.Conn
	var set *ydx.ConnSet
	var openDur, dialDur time.Duration
	switch c.mode {
	case connSetModeDevices:
		start := time.Now()
		conns = make([]*ydx.Conn, 0, c.n)
		for i := 0; i < c.n; i++ {
			conn, err := dialRetry(addr, cfg)
			if err != nil {
				t.Fatalf("Dial #%d = %v | 拨号失败", i, err)
			}
			conns = append(conns, conn)
		}
		dialDur = time.Since(start)
		defer func() {
			for _, conn := range conns {
				_ = conn.Close()
			}
		}()
	case connSetModeShared:
		start := time.Now()
		s, err := ydx.NewConnSet(cfg, c.n)
		if err != nil {
			t.Fatalf("NewConnSet = %v | 创建连接组失败", err)
		}
		set = s
		openDur = time.Since(start)
		defer func() { _ = set.Close() }()
		// Wait for the listener before timing the set so a slow server start
		// does not inflate the measured connection setup. A partial retry would
		// leave accepted-but-dead Conns on the server, so Dial itself runs once.
		// | 先等待监听就绪再计时，避免服务端启动慢抬高建连时间。部分重试会在
		// 服务端留下已接受但已死亡的 Conn，因此 Dial 本身只尝试一次。
		if err := waitTCPListener(addr); err != nil {
			t.Fatalf("listener %s not ready: %v | 监听未就绪", addr, err)
		}
		start = time.Now()
		conns, err = set.Dial(context.Background(), addr)
		if err != nil {
			t.Fatalf("ConnSet.Dial = %v | 连接组拨号失败", err)
		}
		dialDur = time.Since(start)
	default:
		t.Fatalf("unknown mode %q | 未知模式", c.mode)
	}
	rssDelta := readRSSBytes() - rssBefore
	deviceOpens := 1
	if c.mode == connSetModeDevices {
		deviceOpens = c.n
	}
	t.Logf("setup mode=%s conns=%d device_opens=%d open=%v dial=%v per_conn=%v pool_bytes=%d rss_delta=%d",
		c.mode, c.n, deviceOpens, openDur, dialDur, dialDur/time.Duration(c.n), poolBytes, rssDelta)
	pattern := make([]byte, c.size)
	fillRaw(pattern, 0x5a)
	results := make([]echoWorkerResult, c.n)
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
		Test: "connset_shared_device", Role: "client", Transport: "ydx-conn-send", Op: "echo",
		MsgSize: c.size, QPs: c.n, Workers: c.n, Depth: c.depth, Batch: c.batch,
		SRQ: "off", Iters: c.n * c.samples, Warmup: c.n * c.warmup,
		LatencyScope: "op",
		Notes: fmt.Sprintf("mode=%s device_opens=%d open_us=%d dial_us=%d per_conn_us=%d pool_bytes_req=%d cq_bytes_est=%d rss_delta_bytes=%d",
			c.mode, deviceOpens, openDur.Microseconds(), dialDur.Microseconds(), (dialDur / time.Duration(c.n)).Microseconds(),
			poolBytes, cqBytes, rssDelta),
	}
	r.GBps, r.Msgps = rate(c.n*c.samples, c.size, elapsed)
	fillEchoStats(t, &r, results)
	fillDevice(&r, conns[0].Device())
	return r
}

// cqScratchBytesEstimate estimates the per-CQ completion staging cost: 256
// ibv_wc entries of roughly 64 bytes. | cqScratchBytesEstimate 估算每个 CQ 的
// 完成暂存开销：256 个约 64 字节的 ibv_wc 条目。
const cqScratchBytesEstimate = 256 * 64

// readRSSBytes returns the process resident set size in bytes, or zero when
// /proc/self/status is unavailable. | readRSSBytes 返回进程常驻内存字节数；
// /proc/self/status 不可用时返回零。
func readRSSBytes() int64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return 0
		}
		return kb * 1024
	}
	return 0
}
