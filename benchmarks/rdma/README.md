# benchmarks/rdma — ydx/rdma 跨主机基准

本模块测量 `github.com/shibingli/ydx/rdma` 在真实 RoCE v2 / InfiniBand 网络上的
SEND/RECV、RDMA WRITE/READ、原子操作延迟与吞吐，以及每端 1/2/4/8 个 Conn/QP 的
并发扩展；并提供 gordma v0.3.0 与 perftest 的同机同参数对照。

- 组件模块不得导入本模块；本模块只依赖已发布的 `ydx/rdma`，gordma 与
  `ydx/json` 仅用于基准/结果输出。
- 未设置 `YDX_RDMA_ROLE`/`YDX_RDMA_ADDR` 时所有跨主机测试自动跳过。
- 结果默认写入 `YDX_RDMA_OUT` 指定的 CSV（或 `YDX_RDMA_FORMAT=jsonl`）；
  未设置该变量时只写测试日志，不创建文件。

## 四主机矩阵

测试集群为 4 台 ConnectX-5 / 100 GbE / RoCE v2 主机，数据网 `192.168.2.0/24`，
管理网独立。建议配对与 CPU 绑定：

| 主机 | 数据地址 | 建议角色 | CPU 绑定 |
|---|---|---|---|
| c01 | 192.168.2.1 | server | 0–15 |
| c02 | 192.168.2.2 | client | 0–15 |
| c03 | 192.168.2.3 | server | 0–15 |
| c04 | 192.168.2.4 | client | 16–31 |

推荐先跑 c01↔c02，再跑 c03↔c04；所有主机使用 `mlx5_0`、端口 1、RoCE v2。
服务端与客户端必须使用相同的设备、GID、MTU、矩阵过滤与端口基址。

### MTU 口径（已修正）

- `mlx5_0` 网卡的内核以太网 MTU 为 **9000**（`ping -M do -s 8972` 可通）。
- `ibv_devinfo` 的 `active_mtu=4096` 是 RoCE verbs 路径 MTU，不是网卡 MTU。
- 矩阵统一使用 **netdev MTU 9000 + verbs path MTU 4096**：Go 基准设置
  `YDX_RDMA_MTU=4096`，perftest 传 `-m 4096`（例如
  `ib_send_bw -d mlx5_0 -m 4096 ...`）。结果行同时记录 `active_mtu`、
  `path_mtu` 与 `netdev_mtu`。
- 早期“把 MTU 提高到 4200/9000 出现 retry-exceeded”的观察是在旧口径下得到的，
  **需要在当前 9000/4096 配置下复测**；在复测前不要把该结论当作当前集群事实。

## 构建

`rdma` 模块标签未发布时，在仓库外创建临时 `go.work`：

```bash
cat >/tmp/ydx-go.work <<'EOF'
go 1.27.5
use (
    /path/to/ydx/rdma
    /path/to/ydx/benchmarks/rdma
)
EOF

cd /path/to/ydx/benchmarks/rdma
GOWORK=/tmp/ydx-go.work CGO_ENABLED=0 go test -c -tags rdma -o /tmp/rdma-bench.test .
```

gordma 对照需要 cgo 与 `libibverbs-dev`，单独构建：

```bash
GOWORK=/tmp/ydx-go.work CGO_ENABLED=1 CC=clang \
  go test -c -tags rdma -o /tmp/rdma-bench-cgo.test .
```

纯 Go 构建中的 gordma 是桩实现，`TestGordmaCrossHost` 会自动跳过。

## 运行

两端使用同一二进制、同一环境变量（角色不同），先启动服务端。每个测试使用独立的
端口区段，因此可以单独运行，也可以在同一对主机上顺序运行全部测试：

| 测试 | 端口偏移 | 说明 |
|---|---:|---|
| `TestSendMatrixCrossHost` | +100 | SEND/RECV 矩阵 |
| `TestOneSidedCrossHost` | +1000 | WRITE/READ/原子 |
| `TestConnConcurrentCrossHost` | +2000 | Conn/QP 并发扩展 |
| `TestRawConcurrentCrossHost` | +3000 | 裸 QP RC/UC、SRQ、扩展 |
| `TestGordmaCrossHost` | +4000 | gordma SEND 对照 |

```bash
# 服务端（c01）
YDX_RDMA_ROLE=server YDX_RDMA_ADDR=192.168.2.1:19555 \
YDX_RDMA_DEVICE=mlx5_0 YDX_RDMA_GID_TYPE=rocev2 YDX_RDMA_MTU=4096 \
YDX_RDMA_OUT=/tmp/rdma-c01.csv \
  /tmp/rdma-bench.test -test.run TestSendMatrixCrossHost -test.v

# 客户端（c02，矩阵与端口基址必须一致）
YDX_RDMA_ROLE=client YDX_RDMA_ADDR=192.168.2.1:19555 \
YDX_RDMA_DEVICE=mlx5_0 YDX_RDMA_GID_TYPE=rocev2 YDX_RDMA_MTU=4096 \
YDX_RDMA_OUT=/tmp/rdma-c02.csv \
  /tmp/rdma-bench.test -test.run TestSendMatrixCrossHost -test.v
```

顺序运行全部新矩阵（两端执行同一循环，便于共享环境变量）：

```bash
for t in TestSendMatrixCrossHost TestOneSidedCrossHost \
         TestConnConcurrentCrossHost TestRawConcurrentCrossHost; do
  YDX_RDMA_ROLE=server YDX_RDMA_ADDR=192.168.2.1:19555 \
  YDX_RDMA_DEVICE=mlx5_0 YDX_RDMA_MTU=4096 YDX_RDMA_OUT=/tmp/rdma-c01.csv \
    /tmp/rdma-bench.test -test.run "^${t}$" -test.v
done
```

注意：旧的 `TestConnCrossHost`、`TestConnBandwidthCrossHost`、
`TestRawLatencyCrossHost` 仍使用 `YDX_RDMA_ADDR` 中的固定端口；新矩阵从
`base_port + 100` 起分配端口，因此与旧测试不会冲突。若同时运行多个测试二进制，
请给每个二进制不同的端口基址。

CPU 绑定建议用 `taskset -c 16-31` 包住客户端进程（c04），并在结果行的 `cpu`
列核对 `Cpus_allowed_list`。`YDX_RDMA_BUSY_POLL=1` 会关闭等待循环让出，适合独占核
的延迟测试。

## 测试矩阵

### SEND/RECV（`TestSendMatrixCrossHost`）

- 消息：16 B、64 B、256 B、1 KiB、4 KiB、16 KiB、64 KiB、256 KiB、1 MiB。
- 队列深度：16/64/256；每批不超过 64。
- 模式：`lat` 服务器逐条回显，测完整往返；`recv` 服务器纯接收并批量释放，
  最后回 ACK，测单向接收吞吐。
- 固定预热 200 次、采样 1000 次（`YDX_RDMA_WARMUP`/`YDX_RDMA_SAMPLES`）；
  吞吐按固定消息数（默认每用例约 128 MiB）而非计时采样。
- 1 MiB × 深度 256 时每端收发池约 512 MiB；`YDX_RDMA_MAX_POOL_BYTES` 可限制
  并跳过超限组合。

### 单边操作（`TestOneSidedCrossHost`）

- RDMA WRITE / READ：64 B、4 KiB、64 KiB、256 KiB、1 MiB；批量 1/16/64。
- 原子：fetch-add 与 compare-and-swap，8 字节操作数；批量 1/16/64。
- 两端通过 `Device.NewMR` 注册内存并带外交换地址与 RKey；目标 QP 显式授予
  `AccessRemoteWrite|AccessRemoteRead|AccessRemoteAtomic`。
- batch=1 测单 op 延迟；更大批次测批量吞吐，`completions_per_batch` 默认 1
  （仅最后一个 WR 请求完成），可用 `YDX_RDMA_COMPLETIONS` 增加每批完成数。
- 目标端只维护 MR 并等待完成标记；结果行由发起方输出。

### 并发扩展（`TestConnConcurrentCrossHost`、`TestRawConcurrentCrossHost`）

- Conn：每端 1/2/4/8 个 Conn（各一个 QP），逐条回显，报告聚合 Gb/s、msg/s、
  每 op 往返 p50/p99、每消息成本与相对 1 worker 的扩展效率。
- 裸 QP：每端 1/2/4/8 个 QP，RC/UC，SRQ 开/关；单向 SEND 固定批次。
  客户端在预热批次后发测量标记，服务端只统计标记之后的完成事件。
- UC 为不可靠连接：服务端行可能少于客户端发送数，`errors` 记录差值并在
  `notes` 标注 `lost=`；RC 出现缺口会报错。
- 扩展效率 `scaling_eff_pct = Gb/s(N) / (N × Gb/s(1)) × 100`，按
  `（role, transport, size, srq）` 分组。

### gordma 对照（`TestGordmaCrossHost`）

- gordma v0.3.0 的高层 `rdmanet` API 只提供 SEND；覆盖 64 B 与 4 KiB 延迟、
  4 KiB 批量吞吐。
- 使用 TCP 带外握手、busy poll、相同设备/GID/深度/消息大小；设备与 GID 先由
  `ydx/rdma` 解析再传给 gordma，避免自动选择差异。
- WRITE/READ/原子对比由 perftest 完成。gordma 需 cgo 构建，否则测试跳过。

## 结果字段与口径

`YDX_RDMA_OUT` 文件为 CSV（默认）或 JSON-lines；两端各自写本机文件。字段固定：

| 字段 | 口径 |
|---|---|
| `test` | 测试名，如 `send_lat`、`onesided_write`、`raw_concurrent` |
| `role` | `server` / `client` |
| `transport` | `ydx-conn-send`、`ydx-qp`、`ydx-qp-send-rc`、`ydx-qp-send-uc`、`gordma-rdmanet`、`perftest-RC` |
| `op` | `send`、`write`、`read`、`atomic-fetchadd`、`atomic-cas`、`echo` |
| `msg_size` | 负载字节数 |
| `qps` | **队列对数量**（每端），不是 queries/s |
| `workers` | 并发 worker 数；Conn 场景等于 Conn/QP 数 |
| `depth` | QP/队列深度 |
| `batch` | 单次提交的 WR 数 |
| `completions_per_batch` | 每批请求的完成事件数 |
| `srq` | `on` / `off` |
| `iters` | 计入统计的操作数 |
| `warmup` | 预热操作数（不计入统计） |
| `gbps` | 负载比特 / 测量墙钟 / 1e9；单向口径 |
| `msgps` | 消息数 / 测量墙钟 |
| `p50_ns`/`p99_ns`/`max_ns` | 延迟百分位（纳秒），含义见 `latency_scope` |
| `avg_ns` | 平均每 op 耗时；批量吞吐时等于墙钟/消息数 |
| `errors` | 失败或缺失操作数 |
| `cpu` | `/proc/self/status` 的 `Cpus_allowed_list` |
| `gomaxprocs` | `runtime.GOMAXPROCS(0)` |
| `device` | RDMA 设备名 |
| `active_mtu` | `ibv_query_port` 的 active MTU |
| `path_mtu` | 配置/协商的 verbs 路径 MTU（本集群 4096） |
| `netdev_mtu` | `/sys/class/net/<netdev>/mtu`（本集群 9000） |
| `latency_scope` | `op`、`echo_service`、`batch_post`、`batch_recv`、`perftest_half_rtt` |
| `scaling_eff_pct` | 并发扩展效率，仅并发行非零 |
| `notes` | 口径补充、丢失数、原始输出路径 |

测量约定：

- 延迟与吞吐都用**固定预热次数 + 固定采样次数/消息数**，不依赖短计时器，避免
  Windows/虚拟化时钟粒度影响。
- `lat` 的 Gb/s 按单向负载计算（往返只用于延迟），因此不能与单向吞吐直接比较。
- `batch_post` 是客户端提交一批的耗时；`batch_recv` 是服务端一次轮询接收的耗时，
  包含排队等待，适合横向比较，不等同于单消息 RTT。
- perftest 的 SEND `t_avg` 按“往返/2”报告，`latency_scope=perftest_half_rtt`；
  ydx 的 `op`/`echo_service` 是完整往返，比较时需换算。
- 结果文件按追加写入；同一路径不要同时被两端挂载写入（除非使用可靠追加存储），
  建议每台主机写本地文件后汇总。

## 可调环境变量

| 变量 | 默认 | 作用 |
|---|---|---|
| `YDX_RDMA_ROLE` / `YDX_RDMA_ADDR` | 空 | `server|client` 与 `host:base_port`；为空则跳过 |
| `YDX_RDMA_DEVICE` / `YDX_RDMA_PORT` / `YDX_RDMA_NETDEV` | 自动 | 设备、端口、RoCE 网卡过滤 |
| `YDX_RDMA_GID_INDEX` / `YDX_RDMA_GID_TYPE` | 自动 / `auto` | GID 表索引与类型（`ib`/`rocev1`/`rocev2`） |
| `YDX_RDMA_MTU` | 端口 active MTU | verbs 路径 MTU；本集群设 4096 |
| `YDX_RDMA_VERBS` | 自动 | `libibverbs` 路径覆盖 |
| `YDX_RDMA_OUT` / `YDX_RDMA_FORMAT` | 空 / `csv` | 结果文件与格式（`csv`/`jsonl`） |
| `YDX_RDMA_SIZES` / `YDX_RDMA_DEPTHS` / `YDX_RDMA_MODES` | 见上 | SEND 矩阵过滤，如 `16,4096,1048576` |
| `YDX_RDMA_BATCH` | `min(depth,64)` | SEND 批次上限 |
| `YDX_RDMA_WARMUP` / `YDX_RDMA_SAMPLES` | 200 / 1000 | 延迟预热与采样次数 |
| `YDX_RDMA_BYTES` / `YDX_RDMA_ITERS` | 128 MiB / 自动 | 吞吐目标字节或固定消息数 |
| `YDX_RDMA_MAX_POOL_BYTES` | 768 MiB | 超过则跳过内存池过大的组合 |
| `YDX_RDMA_ONEWAY_OPS` / `YDX_RDMA_ONEWAY_SIZES` | `write,read,atomic` / 见上 | 单边矩阵 |
| `YDX_RDMA_ONEWAY_BATCHES` / `YDX_RDMA_ONEWAY_DEPTH` | `1,16,64` / 64 | 单边批量与深度 |
| `YDX_RDMA_COMPLETIONS` | 1 | 每批完成事件数（必须整除 batch） |
| `YDX_RDMA_CONC_WORKERS` / `YDX_RDMA_CONC_SIZES` | `1,2,4,8` / `4096,65536` | 并发 worker 与消息 |
| `YDX_RDMA_CONC_DEPTH` / `YDX_RDMA_CONC_BATCH` | 64 / `min(depth,32)` | 裸 QP 并发深度与批次 |
| `YDX_RDMA_CONC_TRANSPORTS` / `YDX_RDMA_CONC_SRQ` | `rc,uc` / `off,on` | 传输与 SRQ 开关 |
| `YDX_RDMA_CONC_BYTES` / `YDX_RDMA_CONC_WARMUP_BATCHES` | 64 MiB / 2 | 并发目标字节与预热批次 |
| `YDX_RDMA_BUSY_POLL` | false | Conn 等待循环忙轮询 |
| `YDX_RDMA_GORDMA_*` | 见 `gordma_test.go` | gordma 对照矩阵过滤 |

## 与 perftest 对比

`run-perftest.sh` 按同一操作/大小/深度矩阵调用 `ib_send_bw`、`ib_write_bw`、
`ib_read_bw`、`ib_atomic_bw`（可加 `_lat`），解析文本输出并写成同样的 CSV 字段。

```bash
# c03（服务端）
PERFTEST_DEVICE=mlx5_0 PERFTEST_GID_INDEX=3 PERFTEST_CPU=0-15 \
PERFTEST_NETDEV=enp101s0f0np0 YDX_RDMA_OUT=/tmp/perftest-c03.csv \
  ./run-perftest.sh server

# c04（客户端，核心 16–31）
PERFTEST_SERVER=192.168.2.3 PERFTEST_DEVICE=mlx5_0 PERFTEST_GID_INDEX=3 \
PERFTEST_CPU=16-31 PERFTEST_NETDEV=ens1f0np0 YDX_RDMA_OUT=/tmp/perftest-c04.csv \
  ./run-perftest.sh client
```

- `-q` 是 perftest 的 QP 数（`PERFTEST_QPS`，默认 1）；`-t` 是发送队列深度
  （仅带宽测试），`-r` 是接收队列深度（仅 SEND）。脚本把 `DEPTHS` 映射到
  `-t`/`-r`，perftest 对延迟测试没有等价 tx-depth 旋钮。
- 默认 `PERFTEST_OPS=send_bw,write_bw,read_bw,atomic_bw`；完整延迟矩阵设置
  `PERFTEST_OPS=send_bw,send_lat,write_bw,write_lat,read_bw,read_lat,atomic_bw,atomic_lat`。
- 脚本始终传 `-m 4096`，并记录 `netdev_mtu=9000`；若网卡实际 MTU 不符会打印
  观测值。
- 原子工具固定 8 字节操作数，且没有队列深度旋钮；脚本每个原子矩阵只取
  `DEPTHS` 的首个值作为标签。WRITE/READ/原子只使用 RC。
- perftest 的预热由工具自身实现；脚本固定 `-n` 次数并记录 `warmup=0`，不与
  ydx 的显式预热次数做等价换算。
- 原始输出保存在 `<结果文件>.raw/`，解析失败的行 `errors=1` 并在 `notes` 指向
  原始文件。

## 2026-12-23 四主机矩阵实测（c01↔c02，ConnectX-5，RoCE v2）

环境：`mlx5_0` 100 GbE、netdev MTU **9000**、verbs path MTU **4096**、
`GOMAXPROCS=16`、CPU 0–15，服务端 c01（192.168.2.1）/客户端 c02
（192.168.2.2），两端同一二进制。旧“4200/9000 触发 retry-exceeded”在当前
fabric **不可复现**：`ib_send_bw -m 4096/4200/9000` 均 `rc=0`。

SEND/RECV（Conn；best over depth 16/64/256）：

| 消息 | 最佳吞吐 | msg/s | 延迟 p50 / p99 |
|---|---:|---:|---:|
| 16 B | 1.36 Gb/s | **10.6M** | 5.44 / 8.01 µs |
| 64 B | 2.79 Gb/s | 5.45M | 5.72 / 8.49 µs |
| 4 KiB | **33.0 Gb/s** | 1.01M | 11.17 / 13.85 µs |
| 64 KiB | 34.1 Gb/s | 65.0k | 42.8 / 61.9 µs |
| 1 MiB | 33.4 Gb/s | 3.98k | 586 / 625 µs |

单边操作（裸 QP，深度 64，batch 1/16/64；原子 depth 256、batch 64/128/256）：

| 操作 | 4 KiB | 1 MiB | 8 B 原子 |
|---|---:|---:|---:|
| RDMA WRITE | **30.5 Gb/s**（batch 64） | 32.9 Gb/s（batch 16） | — |
| RDMA READ | **29.0 Gb/s**（batch 64） | 32.9 Gb/s（batch 16） | — |
| fetch-add | — | — | 0.95 Mops/s（batch 256） |
| CAS | — | — | **1.31 Mops/s**（batch 256） |

并发扩展（每端 1/2/4/8 个 Conn 或裸 QP）：

| 路径 | 4 KiB | 64 KiB |
|---|---|---|
| Conn 回显（同步逐条） | 2.85 / 5.42 / 10.2 / **15.75 Gb/s** | 11.9 / 23.2 / 31.3 / 31.1 Gb/s |
| 裸 QP SEND（RC，SRQ on） | 27.3 / 32.9 / 32.9 / **32.5 Gb/s** | 32.0 / 32.9 / 32.9 / 31.3 Gb/s |

perftest 同参数（c02↔c03，`-m 4096 -s 4096 -q 1 -t 64 -r 64`）：SEND
**31.5**、WRITE **31.8**、READ **30.5 Gb/s**；8 B 原子 **1.69 Mops/s**。
gordma v0.3.0（cgo，`libibverbs-dev` 可用）同参数对照：4 KiB 往返
**16.03 / 43.76 µs（p50/p99）**、接收 **21.48 Gb/s**；同轮 ydx/rdma 为
**11.18 / 18.74 µs、32.97 Gb/s**。gordma 只提供 SEND，WRITE/READ/原子由
perftest 对照。

结论：

- 裸 QP 在 2–4 QP 即达到约 **33 Gb/s**，与 perftest 的 C 实现同一水平
  （WRITE/READ 低 5–10%，SEND 1 QP 低约 13%，原子低 22–30%）。链路受 PCIe x4
  约 33 Gb/s 上限约束，不是 100 GbE 标称值。
- `Conn` 是**延迟/易用性**接口（每 op 同步、单在途），4 KiB 8 QP 的
  15.75 Gb/s 是“8 × 每 op 往返”的乘积上限；吞吐场景应使用
  `Conn.SendBatchBuffers` 或裸 `QP.PostSend` 批量提交。
- 8 QP 4 KiB 裸 QP 的 p99：SRQ 关闭 2.35 ms、SRQ 开启 0.38 ms；基准 SRQ 深度
  已从“恰好 workers×depth”增加 depth 余量，修复瞬时耗尽导致的
  retry-exceeded。
- 16 B SEND 的 10.6M msg/s 仍受每消息 Go/门铃成本限制；D3 已把 Pool、
  rxRing、leave/enter 等固定成本从约 100–140 ns 降到约 40–70 ns。

## 历史实测（旧口径，待复测）

以下数据在早期 **verbs path MTU 1024**、ConnectX-5 Ex/PCIe x4 环境测得，仅作历史
参考；当前集群应使用 netdev MTU 9000 + path MTU 4096 重新测量。

| 指标 | ydx/rdma | gordma v0.3.0 | perftest |
|---|---|---|---|
| 往返延迟 p50 / min | 5.5 µs / 5.4 µs | 11.0 µs | 2.59 µs（单程；等价往返约 5.18 µs） |
| 4 KiB SEND 带宽 | 55.1 Gb/s | 32.6 Gb/s | 54.7 Gb/s |

2026-11-06 v0.1.5 复测（同旧口径）：`TestConnCrossHost` 往返 avg 6.37 µs、
p50 5.71 µs、p99 7.74 µs；4 KiB SEND 52.0–55.3 Gb/s；裸 verbs 往返 7.71 µs。

## 说明

- 本模块是基准专用模块，产品模块不得导入。
- `go.mod` 依赖已发布 `github.com/shibingli/ydx/rdma v0.1.15`，并新增仅基准使用
  的 `github.com/smallnest/gordma v0.3.0`（cgo 对照）；标签发布前用仓库外临时
  `go.work` 联调，不提交 `replace`。
- 公开 API 已支持 RC/UC/UD、SRQ、批量 `PostSend`/`PostRecv`、`OpRDMAWrite`、
  `OpRDMARead`、`OpAtomicFetchAdd`、`OpAtomicCmpSwap`，因此单边与原子基准无需
  裸 verbs 私有调用；若后续需要“一次批量 WRITE 带多个完成”或“远程 MR 自动发现”，
  属于产品 API 待补能力。
