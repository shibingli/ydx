//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"fmt"
	"io"
	"net"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ydx "github.com/shibingli/ydx/rdma"
)

// rawConcCase is one QP-level concurrency cell. | rawConcCase 是一个 QP 级并发
// 单元格。
type rawConcCase struct {
	size          int
	depth         int
	batch         int
	workers       int
	transport     string
	srq           bool
	iters         int
	warmupBatches int
	mrServer      int
	mrClient      int
}

// rawConcMatrix builds the deterministic RC/UC and SRQ on/off concurrency list.
// Each case targets YDX_RDMA_CONC_BYTES of aggregate payload. | rawConcMatrix
// 构建确定性的 RC/UC 与 SRQ 开关并发列表；每个用例的目标聚合负载约为
// YDX_RDMA_CONC_BYTES。
func rawConcMatrix(t *testing.T) []rawConcCase {
	t.Helper()
	sizes := envInts(t, "YDX_RDMA_CONC_SIZES", []int{4096, 65536})
	workersList := envInts(t, "YDX_RDMA_CONC_WORKERS", []int{1, 2, 4, 8})
	sort.Ints(workersList)
	transports := envStrings(t, "YDX_RDMA_CONC_TRANSPORTS", []string{"rc", "uc"})
	srqModes := envStrings(t, "YDX_RDMA_CONC_SRQ", []string{"off", "on"})
	depth := envInt(t, "YDX_RDMA_CONC_DEPTH", 64)
	target := envInt64(t, "YDX_RDMA_CONC_BYTES", 64<<20)
	warmupBatches := envInt(t, "YDX_RDMA_CONC_WARMUP_BATCHES", 2)
	maxPool := envInt64(t, "YDX_RDMA_MAX_POOL_BYTES", 768<<20)
	if depth < 2 {
		t.Fatalf("YDX_RDMA_CONC_DEPTH=%d must be at least 2 | 并发队列深度至少为 2", depth)
	}
	batch := depth
	if batch > 32 {
		batch = 32
	}
	if v := envInt(t, "YDX_RDMA_CONC_BATCH", 0); v > 0 {
		if v > depth {
			t.Fatalf("YDX_RDMA_CONC_BATCH=%d exceeds depth %d | 并发批量超过队列深度", v, depth)
		}
		batch = v
	}
	var cases []rawConcCase
	for _, transport := range transports {
		if transport != "rc" && transport != "uc" {
			t.Fatalf("YDX_RDMA_CONC_TRANSPORTS entry %q must be rc or uc | 传输类型必须是 rc 或 uc", transport)
		}
		for _, srqMode := range srqModes {
			srq := false
			switch srqMode {
			case "on":
				srq = true
			case "off":
				srq = false
			default:
				t.Fatalf("YDX_RDMA_CONC_SRQ entry %q must be on or off | SRQ 选项必须是 on 或 off", srqMode)
			}
			for _, size := range sizes {
				if size < 1 {
					t.Fatalf("YDX_RDMA_CONC_SIZES entry %d is invalid | 并发消息大小非法", size)
				}
				for _, workers := range workersList {
					if workers < 1 || workers > 64 {
						t.Fatalf("YDX_RDMA_CONC_WORKERS entry %d is out of range | 并发 worker 数越界", workers)
					}
					perWorker := int(target) / workers / size
					minMsgs := 4 * batch
					if perWorker < minMsgs {
						perWorker = minMsgs
					}
					perWorker = roundDown(perWorker, batch)
					mrServer := workers * depth * size
					mrClient := workers * batch * size
					if int64(mrServer) > maxPool || int64(mrClient) > maxPool {
						t.Logf("skip transport=%s srq=%s size=%d workers=%d: MR %d/%d > %d | 跳过：MR 超上限",
							transport, srqMode, size, workers, mrServer, mrClient, maxPool)
						continue
					}
					cases = append(cases, rawConcCase{
						size: size, depth: depth, batch: batch, workers: workers,
						transport: transport, srq: srq, iters: perWorker * workers,
						warmupBatches: warmupBatches, mrServer: mrServer, mrClient: mrClient,
					})
				}
			}
		}
	}
	return cases
}

// rawConcWorker is one worker's measured samples and terminal error. |
// rawConcWorker 是一个 worker 的测量样本与最终错误。
type rawConcWorker struct {
	durs []int64
	err  error
}

// TestRawConcurrentCrossHost scales one-way SEND over 1/2/4/8 QPs per endpoint,
// for RC and UC with SRQ off/on. It reports aggregate Gb/s, msg/s, batch
// latency percentiles, per-message cost and scaling efficiency. | TestRawConcurrentCrossHost
// 在每端 1/2/4/8 个 QP、RC/UC、SRQ 开/关下扩展单向 SEND，报告聚合 Gb/s、
// msg/s、批量延迟百分位、每消息成本与扩展效率。
func TestRawConcurrentCrossHost(t *testing.T) {
	role, base := crossHostEnv(t)
	writer := newBenchWriter(t)
	baselines := map[string]float64{}
	for i, c := range rawConcMatrix(t) {
		addr := offsetAddr(t, base, 3000+i)
		t.Logf("case %d transport=%s srq=%v size=%d workers=%d addr=%s | 裸 QP 并发用例",
			i, c.transport, c.srq, c.size, c.workers, addr)
		r := runRawConcCase(t, role, addr, c)
		key := fmt.Sprintf("%s/%s/%d/%v", role, c.transport, c.size, c.srq)
		if c.workers == 1 {
			baselines[key] = r.GBps
		} else if base := baselines[key]; base > 0 {
			r.ScalingEffPct = r.GBps / (float64(c.workers) * base) * 100
		}
		writer.Write(t, r)
	}
}

// runRawConcCase sets up one case and dispatches to the role-specific loop. |
// runRawConcCase 建立一个用例并分派到角色相关的循环。
func runRawConcCase(t *testing.T, role, addr string, c rawConcCase) benchResult {
	t.Helper()
	typ := ydx.QPTypeRC
	if c.transport == "uc" {
		typ = ydx.QPTypeUC
	}
	mrSize := c.mrServer
	if role == "client" {
		mrSize = c.mrClient
	}
	res := newRawResources(t, role, addr, benchConfig(t), c.workers, c.depth, typ,
		ydx.AccessLocalWrite, ydx.AccessLocalWrite, mrSize, c.srq)
	defer res.Close()
	connectRawQPs(t, res, c.depth)
	if role == "server" {
		postRawConcRecvs(t, res, c)
		rawSignalReady(t, res.tcp)
		return runRawConcServer(t, res, c)
	}
	rawWaitReady(t, res.tcp)
	return runRawConcClient(t, res, c)
}

// postRawConcRecvs posts depth receive requests per QP, or one shared block on
// an SRQ. WRIDs are global buffer indexes so any worker can repost them. |
// postRawConcRecvs 为每个 QP 提交 depth 个接收请求，或在 SRQ 上提交一个共享块。
// WRID 是全局缓冲区索引，任何 worker 都能重新提交。
func postRawConcRecvs(t *testing.T, res *rawResources, c rawConcCase) {
	t.Helper()
	if res.srq != nil {
		total := c.workers * c.depth
		wrs := make([]ydx.RecvWR, total)
		for idx := 0; idx < total; idx++ {
			wrs[idx] = rawRecvWR(res.mr.Addr()+uintptr(idx*c.size), res.mr.LKey(), c.size, uint64(idx))
		}
		if n, err := res.srq.PostRecv(wrs); err != nil || n != total {
			t.Fatalf("SRQ.PostRecv = %d/%d, %v | 提交共享接收失败", n, total, err)
		}
		return
	}
	for i, qp := range res.qps {
		wrs := make([]ydx.RecvWR, c.depth)
		for j := 0; j < c.depth; j++ {
			idx := i*c.depth + j
			wrs[j] = rawRecvWR(res.mr.Addr()+uintptr(idx*c.size), res.mr.LKey(), c.size, uint64(idx))
		}
		if n, err := qp.PostRecv(wrs); err != nil || n != c.depth {
			t.Fatalf("PostRecv #%d = %d/%d, %v | 提交接收失败", i, n, c.depth, err)
		}
	}
}

// readControlByte reads one control byte with a bounded deadline. |
// readControlByte 在限定时间内读取一个控制字节。
func readControlByte(conn net.Conn, timeout time.Duration) error {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	defer conn.SetReadDeadline(time.Time{})
	var b [1]byte
	_, err := io.ReadFull(conn, b[:])
	return err
}

// writeControlByte writes one control byte with a bounded deadline. |
// writeControlByte 在限定时间内写入一个控制字节。
func writeControlByte(conn net.Conn, value byte, timeout time.Duration) error {
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	defer conn.SetWriteDeadline(time.Time{})
	return writeFull(conn, []byte{value})
}

// runRawConcServer polls receive completions across workers, reposts buffers
// and measures the phase after the client's warmup barrier. | runRawConcServer
// 跨 worker 轮询接收完成、重新提交缓冲区，并测量客户端预热屏障之后的阶段。
func runRawConcServer(t *testing.T, res *rawResources, c rawConcCase) benchResult {
	t.Helper()
	measureCh := make(chan struct{})
	doneCh := make(chan struct{})
	controlErr := make(chan error, 1)
	go func() {
		if err := readControlByte(res.tcp, 180*time.Second); err != nil {
			controlErr <- err
			return
		}
		close(measureCh)
		if err := readControlByte(res.tcp, 180*time.Second); err != nil {
			controlErr <- err
			return
		}
		close(doneCh)
	}()
	stop := make(chan struct{})
	var stopped atomic.Bool
	stopAll := func() {
		if stopped.CompareAndSwap(false, true) {
			close(stop)
		}
	}
	var wg sync.WaitGroup
	var measured atomic.Int64
	results := make([]rawConcWorker, c.workers)
	var srqMu sync.Mutex
	for i := 0; i < c.workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = rawRecvConcWorker(res, i, c, res.srq != nil, &srqMu, &measured, doneCh, stop, stopAll)
		}(i)
	}
	defer func() {
		stopAll()
		wg.Wait()
	}()
	select {
	case <-measureCh:
	case err := <-controlErr:
		t.Fatalf("control read before measure: %v | 预热屏障前控制读取失败", err)
	case <-stop:
		t.Fatalf("receiver worker failed before measure | 预热屏障前接收 worker 失败")
	case <-time.After(120 * time.Second):
		t.Fatalf("timed out waiting for warmup barrier | 等待预热屏障超时")
	}
	start := time.Now()
	wg.Wait()
	elapsed := time.Since(start)
	select {
	case err := <-controlErr:
		t.Fatalf("control read after measure: %v | 预热屏障后控制读取失败", err)
	default:
	}
	received := int(measured.Load())
	r := benchResult{
		Test: "raw_concurrent", Role: "server", Op: "send",
		Transport: "ydx-qp-send-" + c.transport, SRQ: boolMode(c.srq),
		MsgSize: c.size, QPs: c.workers, Workers: c.workers,
		Depth: c.depth, Batch: c.batch, Iters: received,
		LatencyScope: "batch_recv",
		Notes:        "one-way SEND; server polls and reposts; UC is best effort",
	}
	r.GBps, r.Msgps = rate(received, c.size, elapsed)
	if received > 0 {
		r.AvgNS = elapsed.Nanoseconds() / int64(received)
	}
	if received != c.iters {
		diff := c.iters - received
		if diff > 0 {
			r.Errors = diff
			if c.transport == "rc" {
				t.Errorf("RC receive shortfall: %d/%d | RC 接收数量不足", received, c.iters)
			}
			r.Notes += fmt.Sprintf("; lost=%d", diff)
		} else {
			r.Notes += fmt.Sprintf("; extra=%d", -diff)
		}
	}
	fillRawConcStats(t, &r, results)
	fillDevice(&r, res.dev)
	return r
}

// rawRecvConcWorker polls one CQ, validates and reposts every completion. |
// rawRecvConcWorker 轮询一个 CQ，校验并重新提交每个完成事件。
func rawRecvConcWorker(res *rawResources, worker int, c rawConcCase, srq bool, srqMu *sync.Mutex,
	measured *atomic.Int64, done, stop <-chan struct{}, stopAll func()) rawConcWorker {
	out := rawConcWorker{durs: make([]int64, 0, 1024)}
	fail := func(err error) rawConcWorker {
		out.err = err
		stopAll()
		return out
	}
	buf := make([]ydx.Completion, c.batch)
	lastProgress := time.Now()
	deadline := time.Now().Add(120 * time.Second)
	spins := 0
	for {
		select {
		case <-stop:
			return out
		default:
		}
		select {
		case <-done:
			if time.Since(lastProgress) > 100*time.Millisecond {
				return out
			}
		default:
		}
		t0 := time.Now()
		n, err := res.cqs[worker].Poll(buf)
		d := time.Since(t0)
		if err != nil {
			return fail(err)
		}
		if n > 0 {
			lastProgress = time.Now()
			seen := 0
			for i := 0; i < n; i++ {
				wc := buf[i]
				if wc.IsError() {
					return fail(fmt.Errorf("completion %s status %s | 完成事件失败", wc.Opcode, wc.Status))
				}
				if int(wc.Bytes) != c.size {
					return fail(fmt.Errorf("receive %d bytes, want %d | 接收长度不符", wc.Bytes, c.size))
				}
				idx := int(wc.WRID)
				if idx < 0 || idx >= c.workers*c.depth {
					return fail(fmt.Errorf("invalid receive WRID %d | 接收 WRID 非法", idx))
				}
				if res.mr.Bytes()[idx*c.size] == 1 {
					seen++
				}
				wr := rawRecvWR(res.mr.Addr()+uintptr(idx*c.size), res.mr.LKey(), c.size, uint64(idx))
				if srq {
					srqMu.Lock()
					posted, perr := res.srq.PostRecv([]ydx.RecvWR{wr})
					srqMu.Unlock()
					if perr != nil || posted != 1 {
						return fail(fmt.Errorf("SRQ repost %d/1: %v | SRQ 重新提交失败", posted, perr))
					}
				} else {
					posted, perr := res.qps[worker].PostRecv([]ydx.RecvWR{wr})
					if perr != nil || posted != 1 {
						return fail(fmt.Errorf("QP repost %d/1: %v | QP 重新提交失败", posted, perr))
					}
				}
			}
			if seen > 0 {
				out.durs = append(out.durs, d.Nanoseconds())
				measured.Add(int64(seen))
			}
		} else {
			spins++
			if spins&4095 == 0 {
				if time.Now().After(deadline) {
					return fail(fmt.Errorf("receive timed out | 接收超时"))
				}
				runtime.Gosched()
			}
		}
	}
}

// runRawConcClient warms up every worker, signals the measure phase, then
// streams fixed batches on every QP. | runRawConcClient 让每个 worker 预热，发出
// 测量阶段标记，然后在每个 QP 上发送固定批次。
func runRawConcClient(t *testing.T, res *rawResources, c rawConcCase) benchResult {
	t.Helper()
	perWorker := c.iters / c.workers
	results := make([]rawConcWorker, c.workers)
	startGate := make(chan struct{})
	var warmupWG sync.WaitGroup
	var wg sync.WaitGroup
	for i := 0; i < c.workers; i++ {
		warmupWG.Add(1)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = rawSendConcWorker(res, i, c, perWorker, &warmupWG, startGate)
		}(i)
	}
	warmupWG.Wait()
	// Let the receiver drain warmup completions before the measured phase. |
	// 让接收端在测量阶段前排空预热完成事件。
	time.Sleep(20 * time.Millisecond)
	if err := writeControlByte(res.tcp, 0xa5, 30*time.Second); err != nil {
		t.Fatalf("write measure marker: %v | 写测量标记失败", err)
	}
	start := time.Now()
	close(startGate)
	wg.Wait()
	elapsed := time.Since(start)
	if err := writeControlByte(res.tcp, 0x5a, 30*time.Second); err != nil {
		t.Fatalf("write done marker: %v | 写完成标记失败", err)
	}
	r := benchResult{
		Test: "raw_concurrent", Role: "client", Op: "send",
		Transport: "ydx-qp-send-" + c.transport, SRQ: boolMode(c.srq),
		MsgSize: c.size, QPs: c.workers, Workers: c.workers,
		Depth: c.depth, Batch: c.batch, Iters: c.iters,
		Warmup:       c.warmupBatches * c.batch * c.workers,
		LatencyScope: "batch_post",
		Notes:        "one-way SEND; one completion per batch; UC is best effort",
	}
	r.GBps, r.Msgps = rate(c.iters, c.size, elapsed)
	if c.iters > 0 {
		r.AvgNS = elapsed.Nanoseconds() / int64(c.iters)
	}
	fillRawConcStats(t, &r, results)
	fillDevice(&r, res.dev)
	return r
}

// rawSendConcWorker sends warmup batches, waits for the measure gate, then
// streams perWorker measured messages. | rawSendConcWorker 发送预热批次，等待
// 测量门闩，然后发送 perWorker 条测量消息。
func rawSendConcWorker(res *rawResources, worker int, c rawConcCase, perWorker int,
	warmupWG *sync.WaitGroup, start <-chan struct{}) rawConcWorker {
	out := rawConcWorker{durs: make([]int64, 0, perWorker/c.batch+1)}
	if err := rawSendBatches(res, worker, c, c.warmupBatches*c.batch, 0, nil); err != nil {
		warmupWG.Done()
		out.err = err
		return out
	}
	warmupWG.Done()
	<-start
	if err := rawSendBatches(res, worker, c, perWorker, 1, &out.durs); err != nil {
		out.err = err
		return out
	}
	return out
}

// rawSendBatches posts count messages in batches and waits for one completion
// per batch. The first payload byte carries mark (0 warmup, 1 measured) so the
// receiver can exclude warmup completions even if they are polled late. When
// durs is non-nil, each batch duration is appended. | rawSendBatches 按批提交
// count 条消息，每批等待一个完成事件。负载首字节携带 mark（0 预热、1 测量），
// 使接收端即使延迟轮询也能排除预热完成；durs 非空时记录每批耗时。
func rawSendBatches(res *rawResources, worker int, c rawConcCase, count int, mark byte, durs *[]int64) error {
	wrs := make([]ydx.SendWR, c.batch)
	sent := 0
	seq := uint64(worker)<<32 + 1
	for sent < count {
		n := count - sent
		if n > c.batch {
			n = c.batch
		}
		for i := 0; i < n; i++ {
			off := uintptr((worker*c.batch + i) * c.size)
			res.mr.Bytes()[off] = mark
			flags := ydx.SendFlags(0)
			if i == n-1 {
				flags = ydx.SendSignaled
			}
			wrs[i] = ydx.SendWR{
				WRID: seq, Addr: res.mr.Addr() + off, Length: uint32(c.size),
				LKey: res.mr.LKey(), Opcode: ydx.OpSend, Flags: flags,
			}
			seq++
		}
		t0 := time.Now()
		posted, err := res.qps[worker].PostSend(wrs[:n])
		if err != nil || posted != n {
			return fmt.Errorf("PostSend %d/%d: %v | 提交发送失败", posted, n, err)
		}
		events := make([]ydx.Completion, 1)
		got := 0
		deadline := time.Now().Add(60 * time.Second)
		for got < 1 {
			m, perr := res.cqs[worker].Poll(events)
			if perr != nil {
				return perr
			}
			if m > 0 {
				if events[0].IsError() {
					return fmt.Errorf("send completion %s status %s | 发送完成失败",
						events[0].Opcode, events[0].Status)
				}
				got += m
				continue
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("send completion timed out | 发送完成超时")
			}
			runtime.Gosched()
		}
		if durs != nil {
			*durs = append(*durs, time.Since(t0).Nanoseconds())
		}
		sent += n
	}
	return nil
}

// fillRawConcStats aggregates worker samples and fails on worker errors. |
// fillRawConcStats 聚合 worker 样本，并在 worker 出错时失败。
func fillRawConcStats(t *testing.T, r *benchResult, results []rawConcWorker) {
	t.Helper()
	var all []int64
	for i, res := range results {
		if res.err != nil {
			t.Fatalf("worker %d = %v | worker 失败", i, res.err)
		}
		all = append(all, res.durs...)
	}
	// Keep AvgNS as per-message cost set by the caller; batch samples only
	// supply percentiles. | 保留调用方设置的每消息成本；批量样本只提供百分位。
	r.P50NS, r.P99NS, r.MaxNS, _ = summarize(all)
}

// boolMode renders an SRQ switch for the CSV. | boolMode 把 SRQ 开关渲染为 CSV
// 取值。
func boolMode(v bool) string {
	if v {
		return "on"
	}
	return "off"
}
