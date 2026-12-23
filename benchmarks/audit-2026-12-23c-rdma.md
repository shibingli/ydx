# 2026-12-23c ydx/rdma 四主机性能审计与优化

本报告记录 `ydx/rdma` 在 4 台 ConnectX-5 主机、`192.168.2.0/24` RoCE v2 网络上的
高并发读写/吞吐实测、与 perftest 的对比、低指标项修复与剩余路线图。

## 0. 环境与口径

- 4 台 AMD 主机：c01 192.168.2.1、c02 .2、c03 .3、c04 .4；`mlx5_0`，100 GbE，
  Ethernet/RoCE v2，固件 16.35.4030。
- **MTU 分层（已修正）**：内核 netdev MTU **9000**（`ping -M do -s 8972` 通）；
  `ibv_devinfo` 的 `active_mtu=4096` 是 RoCE verbs 路径 MTU。基准统一使用
  netdev 9000 + path MTU 4096；旧“4200/9000 触发 retry-exceeded”在当前 fabric
  不可复现（`ib_send_bw -m 4096/4200/9000` 均 `rc=0`）。
- 测试二进制 `CGO_ENABLED=0 -tags rdma`，`GOMAXPROCS=16`，c01/c02 CPU 0–15，
  c04 若参与用 16–31；结果 CSV/JSONL 记录 active_mtu/path_mtu/netdev_mtu。
- perftest 对照：`-m 4096 -s 4096 -q 1 -t 64 -r 64`，8B 原子同参数。

## 1. 代码审计结论（D1）

- 裸 QP 数据面已具备批量 WR、零拷贝本地/远端地址、逐 WR 完成信号与批量完成回收；
  `Conn` 便捷层是同步、单在途、带拷贝、每 op 一次堆 channel/map，是主要缺口。
- 每消息固定 Go 成本实测 114–132 ns，热点：leave 路径 ~37%、Pool 原子 20–26%、
  `time.Now` 4%；非 inline SEND 逐条 signal，WRITE_WITH_IMM 逐条 PostRecv。
- 多 QP 缺口在 `Conn`：`Dial` 每个 Conn 新建 Device（8 QP = 8 Device、8 次 sysfs
  扫描、8×8 MiB 池）；裸 QP 可在同一 Device/PD 上建 N QP、共享 CQ。
- `Ring` 配置 BUG：固定 `Open(DefaultConfig())`，并在 `Port==0` 时整体覆盖调用方
  Config，Device/GID/MTU 无法绑定；默认 recv WR 16 小于默认 64，默认配置必失败。
- 早期 55.1 Gb/s / 5.5 µs 数据来自旧汇编跳板与 path MTU 1024；当前 purego 跳板
  每次 provider 调用多一次池取放/填充/拷贝，需在新口径复测。

## 2. 已落地优化（D3）

| 项 | 改动 | 本机前后 |
|---|---|---:|
| Ring Config | 只补零值默认，保留 Device/NetDev/MTU/GID；Open 使用调用方 Config；recv WR=max(Slots,16)、CQ=recvSlots+16 | 配置可用性修复 |
| 单属主 Pool | `PoolConfig.SingleOwner`；Conn rx/tx 池使用普通 LIFO，共享池仍原子 | 44 → 7.4 ns |
| rxRing | 容量取 2 的幂 + 掩码 | 26 → 4 ns |
| enter/leave | closed 后仅 ops==0 广播，Close 先置位再采样 | 32 → 13 ns |
| lazy deadline | 首条/批量首个 QueueFull 才计算 deadline | 7–25 ns/op |
| 选择性 signaling | WRID 编批与序，批尾必 signal，按序释放；单条 SendBuffer 仍每条 | SEND +5–15%（待硬件 A/B） |
| WRITE_WITH_IMM | 一次 poll 收集后单门铃批量补给 | 小消息最高约 2× |
| inline/CQ | inline 探测上限 256→1024；CQ scratch 64→256 | 257B–1KiB p50 −0.2–0.5 µs |
| MTU | `Config.MTU` 保持 256..4096，注释区分 netdev 9000 | 防止误配 |

未做 P0-2 `ConnSet`/共享 Device；API 草案见 D3 报告第 5 节。原子操作仍低于
perftest，主要受每批完成与门铃成本限制。

## 3. 四主机实测（c01↔c02）

SEND/RECV（Conn；best over depth 16/64/256）：

| 消息 | 吞吐 | msg/s | p50 / p99 |
|---|---:|---:|---:|
| 16 B | 1.36 Gb/s | **10.6M** | 5.44 / 8.01 µs |
| 64 B | 2.79 Gb/s | 5.45M | 5.72 / 8.49 µs |
| 4 KiB | **33.0 Gb/s** | 1.01M | 11.17 / 13.85 µs |
| 64 KiB | 34.1 Gb/s | 65.0k | 42.8 / 61.9 µs |
| 1 MiB | 33.4 Gb/s | 3.98k | 586 / 625 µs |

单边（裸 QP，depth 64；原子 depth 256）：

| 操作 | 4 KiB | 1 MiB | 8 B 原子 |
|---|---:|---:|---:|
| WRITE | 30.5 Gb/s（batch 64） | 32.9 Gb/s（batch 16） | — |
| READ | 29.0 Gb/s（batch 64） | 32.9 Gb/s（batch 16） | — |
| fetch-add | — | — | 0.95 Mops/s |
| CAS | — | — | **1.31 Mops/s** |

并发扩展（1/2/4/8 QP，4 KiB）：

| 路径 | Gb/s | 扩展效率 |
|---|---|---:|
| Conn 回显 | 2.85 / 5.42 / 10.2 / 15.75 | 95 / 89 / 69% |
| 裸 QP RC，SRQ on | 27.3 / 32.9 / 32.9 / 32.5 | 60 / 30 / 15% |
| 裸 QP RC，SRQ off | 25.4 / 29.5 / 32.9 / 30.4 | 58 / 32 / 15% |

64 KiB 时裸 QP 在 2 QP 即达到 32.9 Gb/s；4 KiB 的 8 QP 裸 QP 在 SRQ 关闭时
p99 2.35 ms、开启时 0.38 ms，说明 8 QP 时 SRQ 批量补给对尾延迟更稳。

## 4. 与 perftest 对比

perftest（c02↔c03，4 KiB，q1，depth64）：SEND 31.5、WRITE 31.8、READ 30.5 Gb/s，
8B 原子 1.69 Mops/s。

| 指标 | ydx/rdma | perftest | 差距 |
|---|---:|---:|---:|
| SEND 4 KiB | 33.0（Conn best）/ 27.3（裸 QP 1QP） | 31.5 | 裸 QP 1QP −13% |
| WRITE 4 KiB | 30.5（batch64） | 31.8 | −4% |
| READ 4 KiB | 29.0（batch64） | 30.5 | −5% |
| 8B CAS | 1.31M | 1.69M | −22% |
| 8B fetch-add | 0.95M | — | — |

裸 QP 已与 C 实现同一水平；差距主要来自每 op Go 门铃/完成回收与原子批量。
链路约 33 Gb/s 是 PCIe x4 上限，不是 100 GbE 标称值。gordma 对照需 cgo +
`libibverbs-dev`，集群未安装，未取得新数据。

## 5. 低指标项与处理

1. **Ring 无法绑定 Device/GID/MTU**：已修，新增 partial-Config 回归测试。
2. **SRQ 8 QP retry-exceeded**：基准 SRQ 深度从 `workers×depth` 增加 `depth`
   余量，修复瞬时空；8 QP 4 KiB 从失败变为 32.5 Gb/s、p99 0.38 ms。
3. **Conn 同步逐条吞吐低（4 KiB 8 QP 15.75 Gb/s）**：这是“8 × 每 op 往返”的
   乘积上限，不是链路/引擎上限；吞吐场景应使用 `SendBatchBuffers`/裸 QP。已在
   README 明确区分，未为跑分改 Conn 语义。
4. **原子 1.31M vs perftest 1.69M**：加大 batch 到 256 已从 1.18M 提升到 1.31M；
   剩余差距来自每批完成与门铃，后续可测 completion 合并/更大 batch。
5. **基准启动竞态**：客户端拨号增加 15s 重试，消除服务端逐用例重建设备时的
   ECONNREFUSED；不改变被测路径。

## 6. ConnSet 与发布标签复测

- **ConnSet**（`DialFromDevice`/`ListenFromDevice`/`ConnSet`）：N 个 Conn 共享一个
  Device/PD，CQ/MR/池仍隔离。c01↔c02 4 KiB、8 Conn：Device open 1 次、建连
  **24.0 ms**；旧路径 8 个 Device、**129.9 ms**（约 5.4×）；稳定吞吐相同
  （13.3 Gb/s，受 8 个同步 Conn 往返上限约束）。`Device.Close` 在 Conn 存活时
  返回 `ErrBusy`，借用方必须先关 ConnSet/Listener。
- **发布标签复测**（P5，`benchmarks/rdma/v0.1.8`）：4 KiB SEND 32.97 Gb/s、
  1 MiB 32.93、WRITE/READ 30.56/29.06 Gb/s；16 B 11.9M msg/s；Conn 4 KiB
  1/2/4/8 = 2.85/5.43/10.39/12.02–13.20（c01↔c02）与 2.81/5.38/10.09/15.74
  （c03↔c04）。gordma v0.3.0 4 KiB 往返 16.03/43.76 µs、21.48 Gb/s；同轮 ydx
  11.18/18.74 µs、32.97 Gb/s。perftest 4 KiB SEND/WRITE/READ
  32.77/32.77/32.81 Gb/s、原子 1.245 Mops/s，同一量级；1 MiB 的 perftest 均值
  异常（peak 仍 32.88–32.95），不作为结论。
- UC 为不可靠传输：发送端 47–57 Gb/s，但接收端 0.46–2.16 Gb/s 且有丢失
  （lost 615–13349），不能作为吞吐门禁；RC/SRQ 路径才是可靠吞吐指标。

## 7. 未完成

- `ConnSet`/共享 Device（P0-2）：8 Conn 共享一个 Device/PD/CQ，预期降低 8×
  sysfs/池开销；需新公共 API 与硬件 A/B。
- RDMA 原子/小消息进一步优化（完成合并、注册 arena、CQ 事件模式）。
- gordma cgo 对照、4 主机全配对矩阵、UC/SRQ 全矩阵与 p99 跨主机稳定性。
- RDMA 传输已支持 `PeerIdentity`（v3，分块重组后复用流帧），但本轮吞吐矩阵使用
  SharedSecret；身份模式性能需单独 A/B。
