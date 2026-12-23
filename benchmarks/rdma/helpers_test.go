//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ydjson "github.com/shibingli/ydx/json"
	ydx "github.com/shibingli/ydx/rdma"
)

// dialRetry connects to a benchmark server that may still be creating its
// device, PD and QP for the next matrix cell. The server binds each cell's port
// only after setup, so a client that dials immediately can see ECONNREFUSED;
// retrying closes that startup race without changing the measured path. |
// dialRetry 连接可能仍在为下一个矩阵单元格创建设备、PD 与 QP 的基准服务端。服务端
// 在 setup 完成后才绑定端口，立即拨号会看到 ECONNREFUSED；重试消除启动竞态，不改变
// 被测路径。
func dialRetry(addr string, cfg ydx.ConnConfig) (*ydx.Conn, error) {
	deadline := time.Now().Add(15 * time.Second)
	var lastErr error
	for {
		conn, err := ydx.Dial(addr, cfg)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return nil, lastErr
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestSummarize checks percentile and average calculation. | TestSummarize 校验
// 百分位与平均值计算。
func TestSummarize(t *testing.T) {
	samples := make([]int64, 100)
	for i := range samples {
		samples[i] = int64(i + 1)
	}
	p50, p99, maxNS, avgNS := summarize(samples)
	if p50 != 51 || p99 != 100 || maxNS != 100 || avgNS != 50 {
		t.Fatalf("summarize = %d/%d/%d/%d, want 51/100/100/50 | 统计结果不符",
			p50, p99, maxNS, avgNS)
	}
	if p50, p99, maxNS, avgNS := summarize(nil); p50 != 0 || p99 != 0 || maxNS != 0 || avgNS != 0 {
		t.Fatalf("summarize(nil) = %d/%d/%d/%d | 空样本结果不符", p50, p99, maxNS, avgNS)
	}
}

// TestRawSignaled checks the exact completion count per batch. | TestRawSignaled
// 校验每批精确的完成事件数。
func TestRawSignaled(t *testing.T) {
	cases := []struct {
		batch, completions, want int
	}{
		{1, 1, 1},
		{64, 1, 1},
		{64, 2, 2},
		{64, 16, 16},
		{64, 64, 64},
		{16, 1, 1},
		{16, 4, 4},
	}
	for _, c := range cases {
		if got := countRawSignaled(c.batch, c.completions); got != c.want {
			t.Fatalf("countRawSignaled(%d,%d) = %d, want %d | 完成事件数不符",
				c.batch, c.completions, got, c.want)
		}
		if c.batch > 1 && !rawSignaled(c.batch-1, c.batch, c.completions) {
			t.Fatalf("last WR of batch %d is not signaled | 最后 WR 未请求完成", c.batch)
		}
	}
}

// TestSlotAndWindow checks slot rounding and the receive release window. |
// TestSlotAndWindow 校验槽位取整与接收释放窗口。
func TestSlotAndWindow(t *testing.T) {
	cases := map[int]int{1: 64, 16: 64, 64: 64, 65: 128, 4096: 4096, 1 << 20: 1 << 20}
	for size, want := range cases {
		if got := slotSizeFor(size); got != want {
			t.Fatalf("slotSizeFor(%d) = %d, want %d | 槽位取整不符", size, got, want)
		}
	}
	if releaseWindow(16) != 8 || releaseWindow(64) != 32 || releaseWindow(256) != 64 || releaseWindow(1) != 1 {
		t.Fatalf("releaseWindow mismatch | 释放窗口不符")
	}
}

// TestParseByteCount checks plain and suffixed size parsing. | TestParseByteCount
// 校验纯数字与带后缀的大小解析。
func TestParseByteCount(t *testing.T) {
	cases := map[string]int{
		"16": 16, "1KiB": 1024, "4k": 4096, "1MiB": 1 << 20, "2m": 2 << 20, "1GiB": 1 << 30,
	}
	for text, want := range cases {
		got, err := parseByteCount(text)
		if err != nil || got != want {
			t.Fatalf("parseByteCount(%q) = %d,%v, want %d | 大小解析不符", text, got, err, want)
		}
	}
	if _, err := parseByteCount("-1"); err == nil {
		t.Fatalf("parseByteCount(-1) accepted | 负数不应被接受")
	}
}

// TestRate checks Gb/s and message rate arithmetic. | TestRate 校验 Gb/s 与消息
// 速率计算。
func TestRate(t *testing.T) {
	gbps, msgps := rate(1000, 4096, time.Second)
	if gbps < 0.032767 || gbps > 0.032769 {
		t.Fatalf("gbps = %f, want 0.032768 | Gb/s 不符", gbps)
	}
	if msgps != 1000 {
		t.Fatalf("msgps = %f, want 1000 | 消息速率不符", msgps)
	}
}

// TestRawWireRoundTrip checks the fixed handshake encoding. | TestRawWireRoundTrip
// 校验定长握手编码。
func TestRawWireRoundTrip(t *testing.T) {
	in := rawWire{
		QPN: 7, PSN: 12345, RKey: 0xdeadbeef, QKey: 0x11111111,
		Index: 3, Slots: 64, MTU: 4096, LID: 9, Addr: 0x1122334455667788,
		Size: 1 << 20, GID: [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
	}
	rec := encodeRawWire(in)
	out := decodeRawWire(rec[:])
	if out != in {
		t.Fatalf("rawWire round trip = %+v, want %+v | 握手编码往返不符", out, in)
	}
}

// TestResultRowWidth keeps CSV writers and the header in lockstep. |
// TestResultRowWidth 保证 CSV 行与表头列数一致。
func TestResultRowWidth(t *testing.T) {
	r := benchResult{Test: "x", Role: "server", Transport: "t", Op: "o"}
	if got, want := len(r.resultRow()), len(resultHeader); got != want {
		t.Fatalf("result row has %d columns, header %d | 结果行列数与表头不一致", got, want)
	}
}

// TestBenchWriterCSVAndJSONL verifies the machine-readable output contract. |
// TestBenchWriterCSVAndJSONL 校验机器可读输出契约。
func TestBenchWriterCSVAndJSONL(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "out.csv")
	t.Setenv("YDX_RDMA_OUT", csvPath)
	t.Setenv("YDX_RDMA_FORMAT", "csv")
	w := newBenchWriter(t)
	r := benchResult{Test: "x", Role: "client", Transport: "t", Op: "o", MsgSize: 64}
	w.Write(t, r)
	w.Close()
	data, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatalf("read csv: %v | 读 CSV 失败", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 || lines[0] != strings.Join(resultHeader, ",") {
		t.Fatalf("csv lines = %d, header = %q | CSV 表头或行数不符", len(lines), lines[0])
	}
	if len(strings.Split(lines[1], ",")) != len(resultHeader) {
		t.Fatalf("csv row width %d, header %d | CSV 列数不符",
			len(strings.Split(lines[1], ",")), len(resultHeader))
	}

	jsonlPath := filepath.Join(dir, "out.jsonl")
	t.Setenv("YDX_RDMA_OUT", jsonlPath)
	t.Setenv("YDX_RDMA_FORMAT", "jsonl")
	jw := newBenchWriter(t)
	jw.Write(t, r)
	jw.Close()
	data, err = os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read jsonl: %v | 读 JSONL 失败", err)
	}
	var decoded benchResult
	if err := ydjson.Unmarshal([]byte(strings.TrimSpace(string(data))), &decoded); err != nil {
		t.Fatalf("unmarshal jsonl: %v | 解码 JSONL 失败", err)
	}
	if decoded.Test != "x" || decoded.MsgSize != 64 {
		t.Fatalf("decoded = %+v | JSONL 内容不符", decoded)
	}
}

// TestOffsetAddr checks deterministic per-case port assignment. |
// TestOffsetAddr 校验每个用例的确定性端口分配。
func TestOffsetAddr(t *testing.T) {
	if got := offsetAddr(t, "127.0.0.1:19555", 7); got != "127.0.0.1:19562" {
		t.Fatalf("offsetAddr = %q, want 127.0.0.1:19562 | 端口偏移不符", got)
	}
}
