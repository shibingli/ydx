// Package rdma contains cross-host latency, throughput and concurrency
// benchmarks for github.com/shibingli/ydx/rdma, plus same-host comparisons
// against gordma v0.3.0 and perftest. | Package rdma 包含
// github.com/shibingli/ydx/rdma 的跨主机延迟、吞吐与并发基准，以及与 gordma
// v0.3.0、perftest 的同机对照。
//
// Run the same test binary on both hosts with YDX_RDMA_ROLE=server|client and
// YDX_RDMA_ADDR=host:base_port; every cross-host test skips when the variables
// are unset. Device and GID selection is automatic and vendor neutral;
// YDX_RDMA_DEVICE, YDX_RDMA_PORT, YDX_RDMA_NETDEV, YDX_RDMA_GID_INDEX,
// YDX_RDMA_GID_TYPE, YDX_RDMA_MTU and YDX_RDMA_VERBS optionally target specific
// hardware. | 在两端运行同一测试二进制，设置 YDX_RDMA_ROLE=server|client 与
// YDX_RDMA_ADDR=host:base_port；未设置时所有跨主机测试自动跳过。设备与 GID
// 自动选择且与厂商无关；YDX_RDMA_DEVICE、YDX_RDMA_PORT、YDX_RDMA_NETDEV、
// YDX_RDMA_GID_INDEX、YDX_RDMA_GID_TYPE、YDX_RDMA_MTU 与 YDX_RDMA_VERBS
// 可选地指定硬件。
//
// TestSendMatrixCrossHost covers SEND/RECV for 16 B through 1 MiB at queue
// depths 16/64/256, with echo latency and pure-receive throughput.
// TestOneSidedCrossHost covers RDMA WRITE, READ and 64-bit fetch-add/CAS against
// peer-registered memory. TestConnConcurrentCrossHost scales 1/2/4/8 Conn/QPs
// with echo latency; TestRawConcurrentCrossHost scales 1/2/4/8 QPs for RC and
// UC with SRQ on/off. TestGordmaCrossHost compares SEND 64 B/4 KiB against
// gordma v0.3.0 when built with cgo. | TestSendMatrixCrossHost 覆盖 16 B 到
// 1 MiB、队列深度 16/64/256 的 SEND/RECV，包括回显延迟与纯接收吞吐。
// TestOneSidedCrossHost 覆盖面向对端注册内存的 RDMA WRITE、READ 与 64 位
// fetch-add/CAS。TestConnConcurrentCrossHost 以回显延迟扩展 1/2/4/8 个 Conn/QP；
// TestRawConcurrentCrossHost 扩展 1/2/4/8 个 QP 的 RC/UC 与 SRQ 开关。
// TestGordmaCrossHost 在 cgo 构建下与 gordma v0.3.0 对比 64 B/4 KiB SEND。
//
// Results are appended to the path in YDX_RDMA_OUT as CSV (default) or JSON
// lines (YDX_RDMA_FORMAT=jsonl); when the variable is unset rows are only
// logged. The stable columns include test, role,
// transport, op, msg_size, qps (queue pairs per endpoint), depth, batch,
// completions_per_batch, srq, iters, warmup, gbps, msgps, p50/p99/max/avg ns,
// errors, cpu, gomaxprocs, device, active_mtu, path_mtu, netdev_mtu,
// latency_scope and scaling_eff_pct. Warmup and sample counts are fixed, not
// timer-driven, so Windows or virtualised clock granularity does not change the
// sample. | 结果以 CSV（默认）或 JSON lines（YDX_RDMA_FORMAT=jsonl）追加到
// YDX_RDMA_OUT；未设置该变量时只写测试日志。稳定列包括 test、role、transport、op、msg_size、qps（每端队列
// 对数）、depth、batch、completions_per_batch、srq、iters、warmup、gbps、
// msgps、p50/p99/max/avg ns、errors、cpu、gomaxprocs、device、active_mtu、
// path_mtu、netdev_mtu、latency_scope 与 scaling_eff_pct。预热与采样使用固定
// 次数而非计时器，Windows 或虚拟化时钟粒度不会改变样本。
//
// MTU: the four-host ConnectX-5 cluster has kernel netdev MTU 9000 and RoCE
// verbs path MTU 4096. Pass YDX_RDMA_MTU=4096 (and perftest -m 4096); both
// values are recorded in every row. The older "4200/9000 retry-exceeded"
// observation predates this corrected split and needs retesting. | MTU：四机
// ConnectX-5 集群的内核网卡 MTU 为 9000，RoCE verbs 路径 MTU 为 4096。请传
// YDX_RDMA_MTU=4096（perftest 用 -m 4096）；每行同时记录两者。早期
// “4200/9000 retry-exceeded”观察早于该修正口径，需要复测。
//
// Release gate: the module requires github.com/shibingli/ydx/rdma v0.1.13 and
// adds gordma v0.3.0 as a benchmark-only dependency. Until the rdma tag is
// published, run through a temporary go.work outside the repository that
// includes both the rdma and benchmarks/rdma modules; never commit a replace
// directive. | 发布门禁：本模块依赖 github.com/shibingli/ydx/rdma v0.1.13，
// 并新增仅基准使用的 gordma v0.3.0 依赖。rdma 标签发布前，请在仓库之外创建
// 临时 go.work，同时纳入 rdma 与 benchmarks/rdma 两个模块后运行；不得提交
// replace。
package rdma
