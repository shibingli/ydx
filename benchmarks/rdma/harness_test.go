//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"bufio"
	"encoding/csv"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ydjson "github.com/shibingli/ydx/json"
	ydx "github.com/shibingli/ydx/rdma"
)

// resultHeader is the stable CSV header shared by every cross-host benchmark.
// Consumers should key on this header rather than column position. | resultHeader
// 是所有跨主机基准共享的稳定 CSV 表头；消费者应按表头而非列位置取值。
var resultHeader = []string{
	"test", "role", "transport", "op", "msg_size", "qps", "workers",
	"depth", "batch", "completions_per_batch", "srq", "iters", "warmup",
	"gbps", "msgps", "p50_ns", "p99_ns", "max_ns", "avg_ns", "errors",
	"cpu", "gomaxprocs", "device", "active_mtu", "path_mtu", "netdev_mtu",
	"latency_scope", "scaling_eff_pct", "notes",
}

// benchResult is one machine-readable row. Percentiles are nanoseconds; Gb/s
// counts payload bits only (no headers or framing). | benchResult 是一行机器
// 可读结果。百分位单位为纳秒；Gb/s 只统计负载比特（不含头部与封装）。
type benchResult struct {
	Test                string  `json:"test"`
	Role                string  `json:"role"`
	Transport           string  `json:"transport"`
	Op                  string  `json:"op"`
	MsgSize             int     `json:"msg_size"`
	QPs                 int     `json:"qps"`
	Workers             int     `json:"workers"`
	Depth               int     `json:"depth"`
	Batch               int     `json:"batch"`
	CompletionsPerBatch int     `json:"completions_per_batch"`
	SRQ                 string  `json:"srq"`
	Iters               int     `json:"iters"`
	Warmup              int     `json:"warmup"`
	GBps                float64 `json:"gbps"`
	Msgps               float64 `json:"msgps"`
	P50NS               int64   `json:"p50_ns"`
	P99NS               int64   `json:"p99_ns"`
	MaxNS               int64   `json:"max_ns"`
	AvgNS               int64   `json:"avg_ns"`
	Errors              int     `json:"errors"`
	CPU                 string  `json:"cpu"`
	GOMAXPROCS          int     `json:"gomaxprocs"`
	Device              string  `json:"device"`
	ActiveMTU           int     `json:"active_mtu"`
	PathMTU             int     `json:"path_mtu"`
	NetdevMTU           int     `json:"netdev_mtu"`
	LatencyScope        string  `json:"latency_scope"`
	ScalingEffPct       float64 `json:"scaling_eff_pct"`
	Notes               string  `json:"notes"`
}

// resultRow flattens a result into the stable column order. | resultRow 按稳定
// 列顺序展开结果。
func (r benchResult) resultRow() []string {
	return []string{
		r.Test, r.Role, r.Transport, r.Op,
		strconv.Itoa(r.MsgSize), strconv.Itoa(r.QPs), strconv.Itoa(r.Workers),
		strconv.Itoa(r.Depth), strconv.Itoa(r.Batch), strconv.Itoa(r.CompletionsPerBatch),
		r.SRQ, strconv.Itoa(r.Iters), strconv.Itoa(r.Warmup),
		strconv.FormatFloat(r.GBps, 'f', 3, 64), strconv.FormatFloat(r.Msgps, 'f', 1, 64),
		strconv.FormatInt(r.P50NS, 10), strconv.FormatInt(r.P99NS, 10),
		strconv.FormatInt(r.MaxNS, 10), strconv.FormatInt(r.AvgNS, 10),
		strconv.Itoa(r.Errors), r.CPU, strconv.Itoa(r.GOMAXPROCS),
		r.Device, strconv.Itoa(r.ActiveMTU), strconv.Itoa(r.PathMTU), strconv.Itoa(r.NetdevMTU),
		r.LatencyScope, strconv.FormatFloat(r.ScalingEffPct, 'f', 2, 64), r.Notes,
	}
}

// benchWriter appends results to YDX_RDMA_OUT in CSV (default) or JSON-lines
// form. When the variable is unset every row is logged instead, so a local run
// still shows the numbers. | benchWriter 以 CSV（默认）或 JSON-lines 形式把结果
// 追加到 YDX_RDMA_OUT；变量为空时只写测试日志，便于本机运行。
type benchWriter struct {
	file   *os.File
	buf    *bufio.Writer
	csv    *csv.Writer
	format string
	mu     sync.Mutex
}

// newBenchWriter opens YDX_RDMA_OUT for append and writes the CSV header when
// the file is new. | newBenchWriter 追加打开 YDX_RDMA_OUT，并在新文件上写入
// CSV 表头。
func newBenchWriter(t *testing.T) *benchWriter {
	t.Helper()
	path := strings.TrimSpace(os.Getenv("YDX_RDMA_OUT"))
	if path == "" {
		return nil
	}
	format := strings.ToLower(envString(t, "YDX_RDMA_FORMAT", "csv"))
	if format != "csv" && format != "jsonl" {
		t.Fatalf("YDX_RDMA_FORMAT=%q must be csv or jsonl | 输出格式必须是 csv 或 jsonl", format)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("open YDX_RDMA_OUT=%q: %v | 打开结果文件失败", path, err)
	}
	buf := bufio.NewWriterSize(f, 64<<10)
	w := &benchWriter{file: f, buf: buf, format: format}
	if format == "csv" {
		w.csv = csv.NewWriter(buf)
	}
	if st, serr := f.Stat(); serr == nil && st.Size() == 0 {
		if format == "csv" {
			if err := w.csv.Write(resultHeader); err != nil {
				t.Fatalf("write header: %v | 写表头失败", err)
			}
			w.csv.Flush()
			if err := w.buf.Flush(); err != nil {
				t.Fatalf("flush header: %v | 刷新表头失败", err)
			}
		}
	}
	t.Cleanup(func() { w.Close() })
	return w
}

// Close flushes and closes the output file. | Close 刷新并关闭输出文件。
func (w *benchWriter) Close() {
	if w == nil || w.file == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.csv != nil {
		w.csv.Flush()
	}
	_ = w.buf.Flush()
	_ = w.file.Close()
	w.file = nil
}

// Write appends one result row atomically across goroutines. | Write 在协程间
// 原子地追加一行结果。
func (w *benchWriter) Write(t *testing.T, r benchResult) {
	t.Helper()
	r.CPU = cpuAllowedList()
	r.GOMAXPROCS = runtime.GOMAXPROCS(0)
	if w == nil {
		t.Logf("result %s | %s", strings.Join(resultHeader, ","), strings.Join(r.resultRow(), ","))
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.format == "jsonl" {
		line, err := ydjson.Marshal(r)
		if err != nil {
			t.Fatalf("marshal result: %v | 编码结果失败", err)
		}
		if _, err := w.buf.Write(line); err != nil {
			t.Fatalf("write result: %v | 写结果失败", err)
		}
		if err := w.buf.WriteByte('\n'); err != nil {
			t.Fatalf("write result newline: %v | 写结果换行失败", err)
		}
	} else {
		if err := w.csv.Write(r.resultRow()); err != nil {
			t.Fatalf("write csv row: %v | 写 CSV 行失败", err)
		}
		w.csv.Flush()
	}
	if err := w.buf.Flush(); err != nil {
		t.Fatalf("flush result: %v | 刷新结果失败", err)
	}
}

// envString returns a trimmed environment value or def. | envString 返回去除
// 空白的环变量值，未设置时返回默认值。
func envString(t *testing.T, key, def string) string {
	t.Helper()
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// envInt parses an integer environment value or returns def. | envInt 解析整数
// 环境变量，未设置时返回默认值。
func envInt(t *testing.T, key string, def int) int {
	t.Helper()
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("%s=%q is not an integer | 环境变量不是整数", key, v)
	}
	return n
}

// envInt64 parses a 64-bit integer environment value or returns def. | envInt64
// 解析 64 位整数环境变量，未设置时返回默认值。
func envInt64(t *testing.T, key string, def int64) int64 {
	t.Helper()
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		t.Fatalf("%s=%q is not an integer | 环境变量不是整数", key, v)
	}
	return n
}

// envBool parses a boolean environment value or returns def. | envBool 解析布尔
// 环境变量，未设置时返回默认值。
func envBool(t *testing.T, key string, def bool) bool {
	t.Helper()
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return def
	}
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		t.Fatalf("%s=%q is not a boolean | 环境变量不是布尔值", key, v)
	}
	return def
}

// envStrings splits a comma-separated environment value or returns def. |
// envStrings 分割逗号分隔的环境变量，未设置时返回默认列表。
func envStrings(t *testing.T, key string, def []string) []string {
	t.Helper()
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		t.Fatalf("%s is empty | 环境变量列表为空", key)
	}
	return out
}

// envInts splits a comma-separated integer environment value or returns def. |
// envInts 分割逗号分隔的整数环境变量，未设置时返回默认列表。
func envInts(t *testing.T, key string, def []int) []int {
	t.Helper()
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	parts := strings.Split(v, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := parseByteCount(p)
		if err != nil {
			t.Fatalf("%s=%q is not an integer | 环境变量列表包含非整数", key, p)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		t.Fatalf("%s is empty | 环境变量列表为空", key)
	}
	return out
}

// parseByteCount parses a plain integer or a K/KiB/M/MiB suffixed size. |
// parseByteCount 解析纯整数或带 K/KiB/M/MiB 后缀的大小。
func parseByteCount(s string) (int, error) {
	s = strings.TrimSpace(s)
	mult := int64(1)
	for _, suffix := range []struct {
		text string
		mult int64
	}{
		{"kib", 1 << 10}, {"kb", 1 << 10}, {"k", 1 << 10},
		{"mib", 1 << 20}, {"mb", 1 << 20}, {"m", 1 << 20},
		{"gib", 1 << 30}, {"gb", 1 << 30}, {"g", 1 << 30},
	} {
		if strings.HasSuffix(strings.ToLower(s), suffix.text) {
			s = strings.TrimSpace(s[:len(s)-len(suffix.text)])
			mult = suffix.mult
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, strconv.ErrSyntax
	}
	if n > int64(^uint(0)>>1)/mult {
		return 0, strconv.ErrRange
	}
	return int(n * mult), nil
}

// summarize returns p50, p99, max and average of the samples. | summarize 返回
// 样本的 p50、p99、最大值与平均值。
func summarize(samples []int64) (p50, p99, maxNS, avgNS int64) {
	if len(samples) == 0 {
		return 0, 0, 0, 0
	}
	cp := make([]int64, len(samples))
	copy(cp, samples)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	var sum int64
	for _, v := range cp {
		sum += v
	}
	p50 = cp[len(cp)/2]
	p99 = cp[len(cp)*99/100]
	if p99 < p50 {
		p99 = p50
	}
	return p50, p99, cp[len(cp)-1], sum / int64(len(cp))
}

// releaseWindow returns how many receive buffers may be held before reposting
// them. Keeping it at half the receive pool guarantees the RQ never empties
// while the peer still has messages in flight. | releaseWindow 返回重新提交前
// 可持有的接收缓冲区数量；保持为接收池的一半，确保对端仍有在途消息时 RQ 不会
// 被清空。
func releaseWindow(depth int) int {
	n := depth / 2
	if n < 1 {
		n = 1
	}
	if n > 64 {
		n = 64
	}
	return n
}

// connReleaseWindow picks half of the provider-granted receive depth, falling
// back to the requested depth when the QP does not report one. | connReleaseWindow
// 取提供方授予接收深度的一半；QP 未报告时回退到请求深度。
func connReleaseWindow(conn *ydx.Conn, fallback int) int {
	depth := fallback
	if conn != nil && conn.QP() != nil {
		if granted := conn.QP().RecvQueueDepth(); granted >= 2 {
			depth = granted
		}
	}
	return releaseWindow(depth)
}

// drainConn gives the provider a short bounded window to reap send
// completions before the endpoint closes. | drainConn 在端点关闭前给提供方一个
// 有界的短暂窗口回收发送完成。
func drainConn(conn *ydx.Conn) {
	for i := 0; i < 16; i++ {
		if _, err := conn.Process(64); err != nil {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

// rate returns Gb/s and messages/s for payload bytes over elapsed. | rate 返回
// 负载字节在 elapsed 上的 Gb/s 与消息/秒。
func rate(messages, size int, elapsed time.Duration) (gbps, msgps float64) {
	if elapsed <= 0 || messages <= 0 {
		return 0, 0
	}
	sec := elapsed.Seconds()
	return float64(messages) * float64(size) * 8 / sec / 1e9, float64(messages) / sec
}

// slotSizeFor rounds a message size up to the 64-byte Conn slot granularity. |
// slotSizeFor 把消息大小向上取整到 Conn 的 64 字节槽位粒度。
func slotSizeFor(size int) int {
	n := (size + 63) / 64 * 64
	if n < 64 {
		n = 64
	}
	return n
}

// defaultIterations returns a fixed message count targeting YDX_RDMA_BYTES per
// throughput case, bounded to keep one run short. Counts, not timers, make the
// sample independent of Windows/virtualised clock granularity. |
// defaultIterations 返回每个吞吐用例的目标消息数，使总量接近 YDX_RDMA_BYTES；
// 使用固定次数而非计时，避免 Windows/虚拟化时钟粒度影响采样。
func defaultIterations(t *testing.T, size int) int {
	target := envInt64(t, "YDX_RDMA_BYTES", 128<<20)
	if v := strings.TrimSpace(os.Getenv("YDX_RDMA_ITERS")); v != "" {
		n := envInt(t, "YDX_RDMA_ITERS", 0)
		if n < 1 {
			t.Fatalf("YDX_RDMA_ITERS must be positive | 迭代次数必须为正")
		}
		return n
	}
	if size <= 0 {
		return 1
	}
	n := int(target / int64(size))
	if n < 1024 {
		n = 1024
	}
	if n > 200000 {
		n = 200000
	}
	return n
}

// roundDown rounds n down to a positive multiple of unit. | roundDown 把 n 向下
// 取整到 unit 的正整数倍。
func roundDown(n, unit int) int {
	if unit < 1 {
		unit = 1
	}
	if n < unit {
		return unit
	}
	return n / unit * unit
}

// crossHostEnv returns the role and base TCP address or skips the test. |
// crossHostEnv 返回角色与基础 TCP 地址，未配置时跳过测试。
func crossHostEnv(t *testing.T) (role, addr string) {
	t.Helper()
	role = strings.TrimSpace(os.Getenv("YDX_RDMA_ROLE"))
	addr = strings.TrimSpace(os.Getenv("YDX_RDMA_ADDR"))
	if role == "" || addr == "" {
		t.Skip("set YDX_RDMA_ROLE and YDX_RDMA_ADDR | 未设置跨主机测试变量")
	}
	if role != "server" && role != "client" {
		t.Fatalf("unknown YDX_RDMA_ROLE %q | 未知角色", role)
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		t.Fatalf("YDX_RDMA_ADDR=%q: %v | 地址非法", addr, err)
	}
	return role, addr
}

// offsetAddr returns base with its port increased by offset, so every matrix
// case owns an independent TCP control port. Both roles must derive the same
// address from the same base and case order. | offsetAddr 返回端口增加 offset
// 的地址，使每个矩阵用例拥有独立 TCP 控制端口；两端必须按相同顺序推导地址。
func offsetAddr(t *testing.T, base string, offset int) string {
	t.Helper()
	host, portText, err := net.SplitHostPort(base)
	if err != nil {
		t.Fatalf("YDX_RDMA_ADDR=%q: %v | 地址非法", base, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		t.Fatalf("YDX_RDMA_ADDR port %q is invalid | 端口非法", portText)
	}
	next := port + offset
	if next > 65535 {
		t.Fatalf("port %d + offset %d exceeds 65535 | 端口偏移越界", port, offset)
	}
	return net.JoinHostPort(host, strconv.Itoa(next))
}

// netdevMTU reads the kernel Ethernet MTU for a RoCE netdev. It returns zero
// when the name is unknown or the attribute is unavailable. | netdevMTU 读取
// RoCE 网卡的内核以太网 MTU；名称未知或属性不可读时返回零。
func netdevMTU(name string) int {
	if name == "" {
		return 0
	}
	data, err := os.ReadFile(filepath.Join("/sys/class/net", name, "mtu"))
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// cpuAllowedList returns the process CPU affinity list on Linux. | cpuAllowedList
// 返回 Linux 上进程的 CPU 亲和列表。
func cpuAllowedList() string {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Cpus_allowed_list:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Cpus_allowed_list:"))
		}
	}
	return "unknown"
}

// fillDevice fills the device and MTU columns shared by every row. It records
// both the verbs path MTU (config/active_mtu) and the kernel netdev MTU, which
// differ on RoCE hosts configured with jumbo frames. | fillDevice 填充每行共享
// 的设备与 MTU 列，同时记录 verbs 路径 MTU（config/active_mtu）与内核网卡 MTU；
// 在启用 jumbo frame 的 RoCE 主机上两者不同。
func fillDevice(r *benchResult, dev *ydx.Device) {
	if dev == nil {
		return
	}
	r.Device = dev.Name()
	r.ActiveMTU = dev.PortAttr().ActiveMTU
	r.PathMTU = dev.Config().MTU
	gid := dev.GID()
	netdev := gid.NetDev
	if netdev == "" {
		netdev = dev.Config().NetDev
	}
	r.NetdevMTU = netdevMTU(netdev)
}
