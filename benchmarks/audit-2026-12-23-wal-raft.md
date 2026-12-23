# 2026-12-23 WAL / Raft 安全、兼容与性能审计

本报告记录 ydx `wal` 与 `raft` 两模块的安全、兼容性、协议正确性与性能审计结果，
以及本轮落地的修复、跨主机实测数据与仍未完成的事项。

## 0. 方法与范围

- 六路并行只读审计：WAL 性能、WAL 安全、WAL 兼容/格式、Raft 并发性能、Raft 传输
  安全、Raft 协议正确性。所有结论要求 `file:line` 证据，并在仓库外的工作副本中用
  可复现测试验证关键攻击路径。
- 三节点真实主机（AMD 32 逻辑核、30 GiB、Ubuntu、Go 1.27.5）跨主机验证，管理网
  `192.168.8.0/24`，RDMA 为 `192.168.2.0/24`。TCP 与 RDMA 两条传输、内存与
  `FileStorage`（AES-256-GCM）两种存储。
- 本机与远程均运行 `go test ./...`；`wal` 与 `raft` 在远程以 `-race` 全量通过。
- 基准与故障注入程序位于仓库外，不提交；数字口径见各节。

## 1. WAL 安全修复（已落地）

审计确认：启用元数据 MAC 时，单产物 MAC（META、锚点、TAIL、侧车、`BACKUP.snap`）
实现正确，但 MANIFEST 与段头仍是 CRC-only，并可驱动删除/水位。

| 问题 | 修复 |
|---|---|
| 伪造 MANIFEST `kind=2` 退休记录驱动截断与真实删段 | 启用元数据 MAC 时 v1 MANIFEST **完全不被采用**；分段成员、退休、封印证据与水位只来自目录扫描与已认证 META/锚点 |
| 删除全部已认证见证 + 伪造空 MANIFEST 绕过 `ErrAuth` | 目录是否非空改由真实 `.wal`/`.idx`/MANIFEST/备份判定，绝不从 MANIFEST 推导 |
| 伪造 `kind=1` 摘要（`DataSynced`）跳过重扫并抬高 `nextLSN` | 同上：v1 MANIFEST 的摘要与同步标志在 MAC 模式下不参与水位 |
| 已封最后分段快速路径不校验段头 | 跳过扫描前解码段头并核对 seq/baseLSN/walID；未来版本或外来段落到完整打开并报错 |
| 未知段头 flags / MANIFEST flags / 未来侧车被静默忽略或重建 | 未知值一律 `ErrUnsupported`；被读取的未来侧车不再按当前布局重建 |
| 短于 64 B 的旧 `YDRWAL01` 分段被当作创建残片删除 | 识别旧 magic 后返回 `ErrUnsupported` 并保留文件；只有零长度或可识别的当前格式创建残片才清理 |
| 已验证持久覆盖区间内的损坏提交标记被静默截断 | 为扫描基线增加 `durable` 证据（同步封印、同步前缀、MAC 侧车）；区间内损坏返回 `ErrCorrupt` |
| 加密密钥轮换后旧侧车无法校验，退役旧密钥即无法打开 | `SetActiveKey` 用新活动密钥原子重签全部已认证侧车 |

回归用例：`wal/manifest_trust_test.go`（伪造退休、仅退休 MANIFEST、无见证门禁、
伪造封印摘要、截断旧分段、未知段 flags、未来侧车）。

> 仍未做：下一次提升 `FormatVersion` 时的 MANIFEST 链式 MAC、段头 `.att` 全量
> 认证与 META 携带 manifest seal。v1 MANIFEST 在 MAC 模式下被忽略的代价是 `Open` 需要目录扫描；
> 明文目录仍走原快路径。

## 2. Raft 安全与正确性修复（已落地）

| 问题 | 修复 |
|---|---|
| 单帧 `Term=MaxInt64` 永久耗尽任期空间 | 入口拒绝 `>= maxSafeCounter`（`maxCounter - maxTermJump`），恢复路径同样失败关闭 |
| 单帧任期跳变 | 事件循环丢弃超过 `maxTermJump`（2³²）的任期推进 |
| 转移目标已收到 `TimeoutNow` 后，中止转移仍可重新发布租约 | `transferLeaseBlocked` 粘性抑制本任期租约；读回退到心跳确认 |
| 最后一条 `AppendEntries` 响应丢失后 match 永久停住 | 心跳响应在 `next > lastIndex` 时发送 `next-1` 的空追加探测，由跟随者 ack 或 reject 推进 |
| CheckQuorum 缺少投票租约 | 在最小选举超时内收到领导者的节点忽略更高任期 Vote/PreVote；转移投票以认证上下文放行 |
| 转发读被前领导者拒绝后调用方等到上下文超时 | 任何可解码的 Reject 都结束调用方；成功索引仍校验当前任期/领导者 |
| 超过领导者 `MaxReadBatch` 的批被静默丢弃 | 结构合法但超限的批回送 Reject，调用方可重试 |
| `MaxBatchBytes` 与 `MaxProposalBytes` 无交叉校验 | 校验 `MaxBatchBytes >= MaxProposalBytes + entryOverhead`；默认提案上限预留一条日志项头 |
| `FrameMaxAge` 默认关闭 | 配置密钥时默认五分钟窗口；负值显式关闭；文档同步 |
| 帧解码与快照分块内存放大 | HTTP 帧消息切片增量分配；分块快照负载按到达字节增长（首块上限 4 MiB） |

回归用例：`raft/audit_regression_test.go`。

仍未做：每节点身份绑定/mTLS（当前为集群级共享密钥，持有者可声明任意 `From`）、
帧版本 3 的 sender 绑定、密钥在线轮换与撤销。审计给出的设计见第 5 节。

## 3. 性能优化（已落地）

WAL：

- 冷启动随机读优先加载磁盘侧车（含每记录稠密偏移），侧车缺失的封段一次扫描重建
  稀疏索引并缓存；此前每次随机读从段头向前解码（实测数十毫秒）。
- 首次 `Open` 的 CRC/复制带宽标定改为后台执行，首次打开去掉约 20 ms 固定成本。
- `QueryKey` 命中窗口复用调用方缓冲，长 Key 列表不再每 4096 条分配。

Raft：

- 丢失 ack 的空追加探测只在 `next > lastIndex && match < lastIndex` 时发送，
  正常路径无额外消息。
- 快照分块负载按到达字节增长，避免仅凭声明长度预留 256 MiB。

## 3.1 磁盘格式版本统一（2026-12-23）

按“无历史包袱、单一版本序列、写最高版本、读兼容 3 个小版本”的规则，WAL 全部磁盘
产物统一到 `FormatVersion = 9`，并在各自 `flags` 最高位写 `formatFlagUnified`：

- 段头、MANIFEST、META、锚点、TAIL、`.idx` 侧车、`.bak` 标记与 `BACKUP.snap` 共用
  同一个版本号与统一标记；MAC、稠密偏移、持久高水位等能力改由 flags 位表示，不再用
  版本号区分。
- 写方总是写 9；读方接受 `[6, 9]`；窗口之外、缺少统一标记或未知 flags 一律
  `ErrUnsupported` 失败关闭。
- 统一之前的分散版本（META v3、侧车 v3、锚点 v2、`BACKUP.snap` v8 等）不再读取；
  本仓库不携带历史数据，旧目录需用旧版本导出后重建。
- 守卫测试：`wal/format_test.go`（策略窗口、全部写方版本与标记）、
  `wal/meta_version_test.go`（旧版本拒绝、窗口边界、写方版本）、
  `wal/query_snapshot_test.go`（旧侧车拒绝）。
- 备份快照与 `.bak` 标记另设独立的 `BackupDataVersion`（当前 2）：`FormatVersion`
  描述容器布局，`BackupDataVersion` 描述被备份数据的语义（LSN/高水位/缺口/分段
  字段含义与恢复规则），两者分别写入、分别校验，写方都写最高值，读方各自接受向前
  3 个小版本。`v1→v2` 是恒等转换；提升数据版本必须为兼容窗口内每个旧版本保留转换器，
  且只允许提升到当前版本。
- 升级规则：提升 `FormatVersion` 时必须先迁移旧数据、做本地全量校验，多副本组件
  逐副本确认目标版本一致且无 `Pending` 迁移后才切换；切换后不再写旧版本。
  `v8→v9` 迁移已实现：读取校验 v6–v8 记录后以 v9 重写并生成 MANIFEST `.mac`，
  重读摘要与标签通过后才服务。
- 版本矩阵（写/读/迁移/校验）：

  | 产物 | FormatVersion | 迁移与校验 | BackupDataVersion |
  |---|---|---|---|
  | 段头 | 写 9；读 `[6,9]` + 统一标记 | 不可变，只读；恢复时重写为当前版本并校验头 CRC | —（记录头继承段版本） |
  | META | 写 9；读 `[6,9]` + 统一标记 | 可写 Open 双槽重写，重读比对全部权威字段 | — |
  | 锚点 | 写 9；读 `[6,9]` + 统一标记 | `rewrite` 双槽，重读比对 walID/LSN/缺口 | — |
  | TAIL | 写 9；读 `[6,9]` + 统一标记 | `rewrite` 双槽，重读比对水位 | — |
  | MANIFEST | 写 9；读 `[6,9]` + 统一标记 | 可写 Open 先转换数据版本，再全分片重写、生成/校验 `.mac` 并比对规范摘要；只读不重写 | 每条记录写/读/一致性校验；`v1→v2` 恒等转换，混用版本拒绝 |
  | `.idx` 侧车 | 写 9；读 `[6,9]` + 统一标记 | 逐文件重写并再次解码比对语义 | — |
  | `.bak` 标记 | 写 8；读要求当前版本 | 旧标记视为过期并安全重传 | 要求当前数据版本 |
  | `BACKUP.snap` | 写 9；读 `[6,9]` + 统一标记 | 恢复时转换旧数据版本、迁移段头、跳过旧侧车、写当前 META/锚点/TAIL | 写/读窗口；显式旧版本经转换器写当前，捕获要求 MANIFEST 当前版本 |
  | 记录头 | 无独立版本，继承所在段的 FormatVersion | 段级校验覆盖 | — |

- 框架级规则已写入仓库根 `CLAUDE.md` §3 与 `AGENTS.md` 检查清单，后续所有组件的
  持久化/线格式变更都必须遵循。

## 3.2 版本完整性复核（2026-12-23）

两路独立复核（格式读写全链路、备份双版本链路）发现的缺陷与修复：

- MANIFEST 迁移摘要在仅检查点摘要（kind=3）时误报，折叠多条退休记录时也不一致：
  重写保留检查点语义（kind=3 + DataSynced），摘要按 retireFloor 规范化，并补
  `idxCRC`/`MinTime`/`MaxTime`。新增检查点迁移与摘要规范化测试。
- MANIFEST 迁移改为“暂存旧分片 → 重写 → 重读比对 → 失败恢复旧分片”，校验不再晚于
  破坏性替换。
- 锚点迁移会丢失领先 META 的高水位：迁移前按 `persistAnchorIfChanged` 的规则做
  最大值合并，并在写入前解码校验新槽；同时检测两个槽（不只看 slot 0），支持部分迁移。
- 锚点与侧车解码改为 CRC 先于版本：撕裂版本字节按损坏冗余槽/派生索引处理，只有
  CRC 有效的未来版本才返回 `ErrUnsupported`。
- MANIFEST 快路径遇到未来侧车现在失败关闭；`Query` 重建索引时拒绝覆盖未来版本侧车。
- 备份：恢复前对侧车做完整解码校验（未来/未认证/损坏侧车跳过重建）；快照发布与
  目标复用前校验段头身份与版本，拒绝收养未来版本对象；保留区非零、恢复缺口超限、
  无 MANIFEST 数据版本证据等边界均失败关闭或按容量折叠。
- 备份数据版本转换器：新增 `v1→v2` 恒等转换与目标校验（只允许提升到当前版本）。
  可写 Open 先转换数据版本再随格式版本重写 MANIFEST（摘要仍一致），只读 Open 允许
  旧数据版本且不重写；`EncodeBackupSet` 转换显式旧版本（0 按当前处理），恢复转换
  快照后再发布；MANIFEST 缺失/禁用时捕获仍标当前版本，非当前视图则 poison 并拒绝
  发布。补齐边界、幂等重复 Open、迁移中途崩溃、混合版本拒绝、只读不改写与失败不
  改盘等测试。
- 新增测试：检查点迁移、退休摘要规范化、锚点高水位保留/双槽迁移/撕裂版本、未来
  侧车快路径、只读旧锚点、恢复旧段头/未来侧车、未来目标快照、标记严格版本、
  MAC 写方版本矩阵、Stats 版本上报。

两轮复核确认：所有写路径写统一版本与标记；所有解码器校验版本窗口；META、锚点、
TAIL、MANIFEST、侧车的可写 Open 迁移路径均有本地重读校验；`.bak` 旧标记安全失效
重传；恢复产出当前格式 WAL。

## 3.3 MANIFEST MAC、数据版本转换与迁移报告（2026-12-23）

- **MANIFEST MAC**：`FormatVersion=9` 的每个分片 `NNNNNNNN.mf` 旁挂
  `NNNNNNNN.mac`（24B 头 + 每条记录 24B 截断 HMAC-SHA256）。标签绑定分片索引、
  记录索引、活动密钥 ID 与记录字节；记录 flags bit6 标记覆盖。写方在追加、轮转、
  压缩、重写、迁移与 `SetActiveKey` 时生成/重签；读方逐条校验。标签多于记录、CRC/
  分片索引/密钥 ID 不符失败关闭；标签少于记录（fsync 崩溃窗口）或 `.mac` 缺失只使
  MANIFEST 未认证并回退目录扫描，可写打开重建。认证成功的 MANIFEST 可在 META/锚点
  缺失时驱动恢复快路径。测试覆盖往返、篡改、缺失、截断标签、密钥轮换、8→9 迁移、
  窗口与备份捕获。
- **BackupDataVersion v2 转换器**：v1→v2 恒等转换；可写 Open、`EncodeBackupSet`、
  恢复三条路径先转换再写/发布；目标只能是当前版本，窗口外/未来/无转换器
  `ErrUnsupported`；只读 Open 可检查旧数据但不重写；捕获要求 MANIFEST 当前数据版本
  且（v3 起）有持久证据。17 个边界测试覆盖零/窗口/未来/混合/只读/幂等/崩溃态。
- **迁移报告 API**：`wal.MigrationReport` 与 `(*WAL).MigrationReport()` 暴露
  `From/To` 格式与数据版本、`Migrated`/`Pending`、本地迁移摘要与水位；
  `CompareMigrationReports`/`CompareMigrationReportGroups` 只比较目标版本与迁移完成
  状态（不跨副本比较 WAL 内容摘要），缺组/待迁移/版本不一致返回
  `ErrMigrationMismatch`。raft 侧接线（FileStorage/NodeHost）待 wal 发布后按锁步
  依赖提交，避免未发布 API 破坏 raft 独立构建。

## 4. 跨主机实测（2026-12-23）

三节点、每节点 64 客户端、256 B、30 s（SyncAlways 为 32 客户端、20 s）：

| 传输 / 存储 | 负载 | 吞吐 | p50 | p99 | max |
|---|---|---:|---:|---:|---:|
| TCP / 内存 | 纯写 | 264k ops/s | 213 µs | 755 µs | 4.55 ms |
| RDMA / 内存 | 纯写 | 222k ops/s | 263 µs | 790 µs | 5.34 ms |
| TCP / 内存 | 90% 读 | 领导者 91k 写/s、816k 读/s | 写 595 µs / 读 <1 µs | 写 1.72 ms / 读 58 µs | 48.2 ms |
| RDMA / 内存 | 90% 读 | 领导者 83.5k 写/s、752k 读/s | 写 643 µs / 读 <1 µs | 写 1.86 ms / 读 66 µs | 24.7 ms |
| TCP / 内存 | 100% 读 | 领导者 3.75M 读/s；跟随者 271–309k/s | 领导者 <1 µs；跟随者 236–292 µs | 跟随者 1.59–1.68 ms | — |
| TCP / FS NoSync + AES-GCM | 纯写 | 232k ops/s | 193 µs | 1.98 ms | 28.2 ms |
| TCP / FS SyncAlways + AES-GCM | 纯写 | 14.1k ops/s | 1.95 ms | 7.43 ms | 109 ms |

每次运行结束后用 FSM 位图核对领导者已确认的全部序号，三个副本 `missing=0`
（TCP/RDMA、内存/NoSync/SyncAlways 五种组合）。90% 读运行中发生一次领导者变更
（term 3），全程零错误。

### 4.1 故障注入

**领导者 kill -9**（内存存储，64 客户端，50 s；第 25 s 终止领导者 c02）：c03 在
15 s 内成为新领导者并继续写入 7,773,011 条（约 259k ops/s，p50 217 µs、p99
631 µs、max 11.2 ms），全程零错误、零超时。重建的 c02（内存存储为空）以
pre-candidate 状态反复预投票，但 CheckQuorum 投票租约使健康副本拒绝其投票请求，
未发生任期抖动；它随后通过快照追平到 `applied=12,668,274`。已确认的 7,773,011
条记录在两个存活副本上 `missing=0`。

**网络分区**（iptables 阻断 22102 至两个对端 15 s）：c02 被隔离，c03 当选新
领导者并继续写入 9,941,687 条（约 200k ops/s，p50 228 µs、p99 666 µs、max
9.16 ms），零错误；孤立的 c02 在失去法定人数后停止确认（64 个客户端各记录一次
未确认错误，均为未确认提案）。恢复后三方 `applied=15,056,174`，c03 已确认的
9,941,687 条记录在三个副本上 `missing=0`。

## 5. 未完成与建议顺序

1. **MANIFEST 链式 MAC + 段头 `.att` 全量认证**：按统一规则把 `FormatVersion`
   提升到 9，并为窗口内的 8/7/6 保留解码分支；链式 HMAC（记录位置 + 前标签）、
   walID 绑定子密钥、MAC 模式下恢复 MANIFEST 快路径；旧二进制对 9 返回
   `ErrUnsupported`。

2. **每节点身份 / mTLS**：帧版本 3 携带 sender 与 key ID，按 sender 选择 HMAC
   子密钥；证书 SAN 绑定 NodeID；移除成员即撤销；提供在线轮换。
3. **WAL 写路径**：并行 AEAD/压缩/去重、后台 sealer、默认预分配（需 NVMe A/B）。
4. **Raft 日志**：分段/slab 日志与按字节的日志内存上限，降低大提案下的内存峰值。
5. **YDRWAL01 迁移工具**：旧格式源码在 `raft/v0.1.9`，旧 batch 与当前
   `encodeWALBatch` 同格式，只需换容器；设计见审计报告 A3。
6. **基准**：把跨主机 p99 与故障注入矩阵固化为 `benchmarks/raft` 的可选套件；
   发布标签后按已发布版本复测并更新主表。
7. **未在本轮复跑**：Windows/macOS `-race`、六目标交叉编译、完整基准回归
   （需 CI 与发布标签）。

## 6. 验证状态

- `wal`：`go test ./...` 通过；远程 Linux `-race` 全量通过。
- `raft`：`go test ./...` 通过；远程 Linux `-race` 全量通过。
- `go vet`：两模块零告警；`gofmt` 无差异。
- 跨主机矩阵与故障注入使用仓库外程序，未把本地 `replace` 或测试密钥带入仓库。
- 同机 WAL 基准完整跑完并与既有表一致（`QueryKeyIndexActive` 由 1 alloc 降为 0）。
  Raft 的 in-process 复跑因该主机单调时钟粒度约 0.5 ms、时间型 `-benchtime` 选到
  无界 N 而中止；发布标签后应在计时正常的机器上用固定次数复测，本轮不作为结论。
