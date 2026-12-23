package raft

import (
	"context"
	"fmt"
	"sort"
	"sync/atomic"
	"testing"
	"time"
)

// latencySample records one operation's end-to-end latency. Samples are stored
// in a preallocated slice indexed by an atomic cursor so the measurement path
// performs no allocation or lock per operation. | latencySample 记录一次操作的
// 端到端延迟。样本写入预分配切片，由原子游标索引，测量路径每次操作不分配、不加锁。
type latencySample struct {
	ns   []int64
	next atomic.Uint64
}

// record stores one latency and reports whether the sample fit. |
// record 写入一个延迟样本，并返回是否在容量内。
func (s *latencySample) record(d int64) bool {
	i := s.next.Add(1) - 1
	if i >= uint64(len(s.ns)) {
		return false
	}
	s.ns[i] = d
	return true
}

// percentile returns the p-quantile in microseconds. | percentile 返回以微秒计的
// p 分位值。
func percentile(sorted []int64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	return float64(sorted[idx]) / 1e3
}

// logLatency reports p50/p90/p99/p999/max in microseconds. | logLatency 以微秒
// 报告 p50/p90/p99/p999/max。
func logLatency(b *testing.B, label string, s *latencySample, elapsed time.Duration) {
	b.Helper()
	n := int(s.next.Load())
	if n > len(s.ns) {
		n = len(s.ns)
	}
	if n == 0 {
		b.Fatalf("%s: no samples", label)
	}
	ns := append([]int64(nil), s.ns[:n]...)
	sort.Slice(ns, func(i, j int) bool { return ns[i] < ns[j] })
	maxv := float64(ns[len(ns)-1]) / 1e3
	b.Logf("%s samples=%d p50=%.1fus p90=%.1fus p99=%.1fus p999=%.1fus max=%.1fus throughput=%.0f ops/s",
		label, n, percentile(ns, 0.50), percentile(ns, 0.90), percentile(ns, 0.99),
		percentile(ns, 0.999), maxv, float64(n)/elapsed.Seconds())
}

// latencyOp is one measured operation. | latencyOp 是一次被测操作。
type latencyOp func(ctx context.Context) error

// runLatency measures b.N operations from a parallel worker pool and reports
// latency percentiles. The benchmark output is ns/op for comparability and a
// Logf line with microseconds for the latency gate. | runLatency 从并行工作池
// 测量 b.N 次操作并报告延迟分位。基准输出仍保留 ns/op 以便横向比较，同时用 Logf
// 输出微秒分位作为延迟门禁。
func runLatency(b *testing.B, label string, op latencyOp) {
	b.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	samples := &latencySample{ns: make([]int64, b.N)}
	start := time.Now()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			t0 := time.Now()
			if err := op(ctx); err != nil {
				b.Errorf("%s: %v", label, err)
				return
			}
			samples.record(time.Since(t0).Nanoseconds())
		}
	})
	elapsed := time.Since(start)
	b.StopTimer()
	logLatency(b, label, samples, elapsed)
}

// BenchmarkYdxLatencyPercentiles measures write, read and mixed latency
// percentiles on one, three and five in-process nodes. Run with a fixed count
// on an otherwise idle host:
//
//	go test -run '^$' -bench BenchmarkYdxLatencyPercentiles -benchtime=100000x -count=3
//
// | BenchmarkYdxLatencyPercentiles 测量单/三/五节点上的写、读与混合延迟分位。
// 在空闲主机上使用固定次数运行。
func BenchmarkYdxLatencyPercentiles(b *testing.B) {
	for _, size := range []int{1, 3, 5} {
		size := size
		b.Run(fmt.Sprintf("nodes%d", size), func(b *testing.B) {
			for _, readPct := range []int{0, 90, 100} {
				readPct := readPct
				b.Run(fmt.Sprintf("r%d", readPct), func(b *testing.B) {
					b.StopTimer()
					c, leader := newYdxCluster(b, size)
					defer c.close()
					var seq atomic.Uint64
					op := func(ctx context.Context) error {
						if readPct == 100 || (readPct > 0 && int(seq.Add(1))%100 < readPct) {
							idx, err := leader.ReadIndex(ctx)
							if err != nil {
								return err
							}
							return leader.WaitApplied(ctx, idx)
						}
						_, err := leader.Propose(ctx, payload(seq.Add(1), 64))
						return err
					}
					b.StartTimer()
					runLatency(b, fmt.Sprintf("nodes%d-r%d", size, readPct), op)
				})
			}
		})
	}
}

// BenchmarkYdxLatencySequential measures single-client latency, where every
// operation waits for the previous one. This isolates tail latency from
// queueing effects of a parallel workload. | BenchmarkYdxLatencySequential
// 测量单客户端延迟，每次操作都等待上一次完成，从而把尾延迟与并行负载的排队效应
// 分开。
func BenchmarkYdxLatencySequential(b *testing.B) {
	for _, size := range []int{1, 3} {
		size := size
		b.Run(fmt.Sprintf("nodes%d", size), func(b *testing.B) {
			b.StopTimer()
			c, leader := newYdxCluster(b, size)
			defer c.close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			samples := &latencySample{ns: make([]int64, b.N)}
			var seq uint64
			b.StartTimer()
			for i := 0; i < b.N; i++ {
				t0 := time.Now()
				seq++
				if _, err := leader.Propose(ctx, payload(seq, 64)); err != nil {
					b.Fatalf("propose: %v", err)
				}
				samples.record(time.Since(t0).Nanoseconds())
			}
			b.StopTimer()
			sort.Slice(samples.ns, func(i, j int) bool { return samples.ns[i] < samples.ns[j] })
			n := len(samples.ns)
			b.Logf("nodes%d-sequential samples=%d p50=%.1fus p99=%.1fus max=%.1fus",
				size, n, percentile(samples.ns, 0.50), percentile(samples.ns, 0.99),
				float64(samples.ns[n-1])/1e3)
		})
	}
}
