// Package raft implements a high-throughput, strongly consistent Raft replica
// with a single-group Node core and a multi-group NodeHost, durable WAL
// storage, snapshots, joint-consensus membership changes, linearizable reads,
// and pluggable TCP, HTTP and RDMA transports. | Package raft 实现高吞吐、强一致的
// Raft 副本，包含单组 Node 核心与多组 NodeHost、持久化 WAL、快照、联合共识成员变更、
// 线性一致读，以及可插拔的 TCP、HTTP 与 RDMA 传输。
//
// # Consistency | 一致性
//
// A successful Propose has been committed by a majority and applied locally.
// ReadIndex returns a committed index that is linearizable with the call; use
// WaitApplied or Barrier before reading the state machine. The leader serves a
// read from its lease only after committing an entry in its current term;
// otherwise it confirms leadership with a heartbeat quorum. Followers forward
// ReadIndex to the leader and wait for their own apply loop. | 成功的 Propose 已被
// 多数派提交并在本地应用。ReadIndex 返回与调用线性一致的已提交索引；读取状态机前
// 使用 WaitApplied 或 Barrier。领导者只有在已提交当前任期日志项后才用租约服务读；
// 否则通过心跳法定人数确认领导权。跟随者将 ReadIndex 转发给领导者，并等待本地应用
// 循环追上。
//
// Followers batch concurrent forwarded reads: queued calls share one
// MsgReadIndexBatch, one leadership-confirmation round and one
// MsgReadIndexBatchResp index. A lone call is forwarded immediately, so
// sequential latency is unchanged. MaxReadBatch (default 64) bounds one batch;
// DisableReadBatch forces the legacy one-request-per-read path during a rolling
// upgrade to a leader that does not understand the new message types. |
// 跟随者会合批并发转发读：排队的调用共享一条 MsgReadIndexBatch、一次领导权确认轮次
// 与一个 MsgReadIndexBatchResp 索引。单条调用立即转发，因此顺序延迟不变。
// MaxReadBatch（默认 64）限制单批数量；滚动升级到不认识新消息类型的旧领导者时用
// DisableReadBatch 强制旧的逐读路径。
//
// Heartbeat responses never lower a follower's match index. If a restarted
// follower reports a shorter log, the leader starts a probe from that position
// and only AppendEntries acknowledgements re-establish progress; a heartbeat is
// a hint, not a negative acknowledgement, so a delayed or rolled-back report
// cannot rewrite the replication ledger used for commit quorum, which keeps the
// previously acknowledged match. The boundary is observable:
// Status.Peers[].ProbeBelowMatch (JSON probe_below_match) marks a follower that
// is re-proving a shorter log, and Stats.ProbeBelowStarts/ProbeBelowRecoveries
// (JSON probe_below_starts/probe_below_recoveries) count entries into and
// recoveries from that state. Alert when starts persistently exceed recoveries:
// it means the follower has not proved the previously acknowledged prefix. If
// storage violates fail-stop and acknowledged data disappears, the probe can
// detect the divergence, but no Raft implementation can preserve safety
// retrospectively; treat it as a storage incident. A snapshot installed below
// the previously matched index keeps the probe state and resumes appends after
// the base; a retried chunked install re-sends the install response when the
// final one was lost. | 心跳响应绝不降低跟随者的
// match 索引。若重启后的跟随者报告更短日志，领导者从该位置开始探测，只有
// AppendEntries 确认才重新建立进度；心跳是提示而非否定确认，迟到或回滚的报告无法
// 改写提交多数所依赖的复制账本，提交多数继续使用此前已确认的 match。该边界可观测：
// Status.Peers[].ProbeBelowMatch（JSON probe_below_match）标记正在重新证明更短日志
// 的跟随者，Stats.ProbeBelowStarts/ProbeBelowRecoveries（JSON
// probe_below_starts/probe_below_recoveries）统计进入与恢复次数。start 持续多于
// recovery 时应告警：跟随者尚未重新证明此前确认的前缀。若存储违反 fail-stop、已确认
// 数据消失，探测能发现分叉，但任何 Raft 实现都无法在事后维持安全性；应按存储事故处理。
// 低于既有 match 的快照安装保持探测状态，并从基点之后继续追加；分块安装的最终响应丢失
// 时，重试会重发安装响应。
//
// # Quick start | 快速开始
//
// A single-node node with memory storage is useful for tests: | 单节点内存存储示例：
//
//	fsm := &myFSM{}
//	store := raft.NewMemStorage()
//	node, err := raft.New(raft.Config{
//		ID: 1, Storage: store, FSM: fsm,
//	})
//	if err != nil { /* handle */ }
//	defer node.Close()
//
//	res, err := node.Propose(ctx, []byte("set key=value"))
//
// A three-node TCP cluster uses NewTCPTransport and the same Config.Peers on
// every node: | 三节点 TCP 集群在每个节点使用 NewTCPTransport 与相同的 Config.Peers：
//
//	tr, err := raft.NewTCPTransport(raft.TCPTransportOptions{
//		ListenAddr:   "192.168.2.2:22102",
//		SharedSecret: secret,
//	})
//	peers := []raft.Peer{
//		{ID: 1, Addr: "192.168.2.2:22102"},
//		{ID: 2, Addr: "192.168.2.3:22102"},
//		{ID: 3, Addr: "192.168.2.4:22102"},
//	}
//	node, err := raft.New(raft.Config{
//		ID: 1, Peers: peers, Storage: store, FSM: fsm, Transport: tr,
//	})
//
// A node joining an existing cluster sets Join and lists the current members
// with their addresses in Peers. That list only seeds the transport address
// book, so the node can answer AppendEntries and snapshot acknowledgements
// before the leader adds it; it does not join through Peers. | 加入已有集群的节点
// 设置 Join，并在 Peers 中列出当前成员及其地址。该列表只填充传输层地址簿，使节点
// 在被领导者加入前就能回复 AppendEntries 与快照确认；它不会通过 Peers 加入集群。
//
// # HTTP transport | HTTP 传输
//
// The YD router is the first-class entry point. HTTPTransport.Handler returns a
// standard http.Handler, and its ServeHTTP method value is directly assignable
// to router.HandlerFuncRaw, so no adapter module or extra dependency is needed:
// mounting shares the router's middleware chain, authentication and
// observability. The same handler also works with net/http. | YD 路由是一等入口。
// HTTPTransport.Handler 返回标准 http.Handler，其 ServeHTTP 方法值可直接赋给
// router.HandlerFuncRaw，因此无需适配模块或额外依赖：挂载后共享路由器的中间件链、
// 认证与可观测性；同一个处理器也适用于原生 net/http。
//
//	tr, _ := raft.NewHTTPTransport(raft.HTTPTransportOptions{
//		ID: 1, Path: "/raft/message", SharedSecret: secret,
//	})
//
//	// YD router: same underlying func type, no raft/ydrouter package | YD 路由：
//	// 底层函数类型相同，无需 raft/ydrouter 包
//	r := router.New()
//	r.HandleRaw(http.MethodPost, "/raft/message", tr.Handler().ServeHTTP)
//
//	// plain net/http compatibility | 原生 net/http 兼容
//	http.Handle("/raft/message", tr.Handler())
//
// Peers then use base URLs such as "http://192.168.2.2:23102". Set
// SharedSecret for HMAC-SHA256 authentication and put TLS in front of the
// server for confidentiality. | 此时 Peers 使用 "http://192.168.2.2:23102" 这类
// 基础 URL。设置 SharedSecret 启用 HMAC-SHA256 认证，并在服务器前使用 TLS 提供
// 保密性。
//
// # Security and limits | 安全与上限
//
// Inbound messages are not authenticated by default. NewTCPTransport,
// NewHTTPTransport and NewRDMATransport therefore reject an empty SharedSecret
// unless AllowInsecure is set explicitly; every multi-node deployment must
// configure TLS and/or SharedSecret (at least 16 bytes), and should use both for
// encryption plus frame integrity. FrameMaxAge adds HMAC-covered timestamps and
// monotonic counters, rejecting stale, future-dated and replayed frames. It is on
// by default with a five-minute window whenever a secret is configured; a
// negative value disables it, and a custom window requires an all-upgraded
// cluster. TLS remains the preferred
// defense on untrusted networks. RDMA needs HMAC plus IPsec/MACsec for
// confidentiality. TCP MaxFrameBytes and HTTP MaxBodyBytes must exceed the
// largest encoded snapshot
// unless chunking is enabled. Config.SnapshotChunkBytes transfers large images
// as ack-gated MsgSnapChunk messages, removing the transport frame limit; the
// receiver stages chunked images on disk when the Storage implements
// SnapshotStager (FileStorage does), so the protocol cap of 256 MiB bounds
// disk use rather than heap. A StreamingRestoreFSM consumes the staged payload
// from a reader; otherwise the node loads the bounded image for Restore.
// Config.MaxSnapshotReceiveBytes caps the accepted image,
// NodeHostConfig.MaxSnapshotInstalls (default 2) bounds concurrent chunked
// installs on one host, and a busy slot makes the leader retry later. Chunk
// messages are enabled by default for images above 4 MiB (or the transport
// frame limit when smaller) and require every peer to understand MsgSnapChunk;
// set DisableSnapshotAutoChunk before a mixed-version rolling upgrade, or
// SnapshotChunkBytes for explicit control. Without chunking, a leader logs an
// explicit error when a snapshot cannot fit instead of retrying silently. |
// 入站消息默认不认证。因此 NewTCPTransport、NewHTTPTransport 与 NewRDMATransport 在
// SharedSecret 为空时拒绝创建，除非显式设置 AllowInsecure；所有多节点部署必须配置 TLS 和/或至少
// 16 字节的 SharedSecret，并建议同时使用以获得加密与帧完整性。FrameMaxAge 增加
// HMAC 覆盖的时间戳与单调计数器，拒绝过期、未来时间与重放帧。配置密钥时默认以
// 五分钟窗口开启；负值关闭，自定义窗口要求全集群已升级。不可信网络仍应优先使用
// TLS。RDMA 需要 HMAC 与 IPsec/MACsec 才能
// 保密。TCP MaxFrameBytes 与 HTTP MaxBodyBytes 必须大于最大快照
// 的编码大小，除非启用分块。Config.SnapshotChunkBytes 通过逐块确认的
// MsgSnapChunk 传输大镜像，解除传输帧上限；接收端仍会重组完整镜像，因此协议上限
// 256 MiB 仍然有效。大于 4 MiB（或更小的传输帧上限）的镜像默认自动分块，要求所有
// 对端理解 MsgSnapChunk；混合版本滚动升级前应设置 DisableSnapshotAutoChunk，或用
// SnapshotChunkBytes 显式控制。未启用分块时，快照无法放下会让领导者记录明确错误，
// 而不是静默重试。
//
// Committed entries are applied only after the local WAL persist completes, so a
// crash cannot expose effects of an entry that was never durable locally. WAL
// group commit keeps the encoding contiguous even when append retries overlap.
// FileStorage keeps term/vote/commit in a dedicated HARDSTATE file; recovery
// merges it with the WAL hard state. A follower can therefore vote while a large
// snapshot image is being written, instead of leaving the group leaderless until
// the snapshot fsync finishes. | 已提交日志项只会在本地 WAL 持久化完成后应用，因此
// 崩溃不会暴露本地从未持久化日志项的副作用。即使追加重试重叠，WAL 组提交仍保持
// 编码区间连续。FileStorage 将 term/vote/commit 保存在独立的 HARDSTATE 文件中，
// 恢复时与 WAL 硬状态合并；跟随者因此能在大型快照镜像写入期间应答选票，而不是让
// 组一直无 leader 到快照 fsync 结束。
//
// FileStorageOptions.RollbackGuard installs the WAL's external monotonicity
// witness. It is called during Load after local recovery and before the store
// publishes a usable state; a non-nil error fails Load with wal.ErrLSNRollback.
// It covers replacement of every file, including TAIL, by an older consistent
// copy. The callback must be safe for concurrent use because a FileStorageFactory
// shares one closure across groups. | FileStorageOptions.RollbackGuard 安装 WAL
// 的外部单调性见证。它在 Load 期间、本地恢复之后、存储发布可用状态之前调用；返回
// 非 nil 错误会以 wal.ErrLSNRollback 使 Load 失败。它覆盖包括 TAIL 在内的全部文件
// 被替换为旧一致副本的情况。FileStorageFactory 会在多个组间共享同一闭包，因此回调
// 必须并发安全。
//
// # Encryption | 加密
//
// FileStorageOptions.Encryption enables data-at-rest encryption for WAL records,
// snapshot images and HARDSTATE. AES-256-GCM and SM4-GCM cover every target;
// ChaCha20-Poly1305 is available for snapshots, HARDSTATE and the Encryptor API,
// while the WAL supports only AES-256-GCM and SM4-GCM. A key ring may hold
// several keys; ActiveKeyID selects the key for new snapshots and HARDSTATE and
// the initial key for an empty WAL, while SetActiveEncryptionKey rotates a
// running store. | FileStorageOptions.Encryption 启用 WAL 记录、快照镜像与
// HARDSTATE 的静态数据加密。AES-256-GCM 与 SM4-GCM 覆盖全部目标；
// ChaCha20-Poly1305 可用于快照、HARDSTATE 与 Encryptor API，而 WAL 仅支持
// AES-256-GCM 与 SM4-GCM。密钥环可保存多个密钥；ActiveKeyID 选择新快照与
// HARDSTATE 的密钥以及空 WAL 的初始密钥，SetActiveEncryptionKey 可在运行中轮换密钥。
//
//	opts := raft.FileStorageOptions{
//		Dir: "/data/raft",
//		Encryption: raft.EncryptionOptions{
//			Keys: []raft.EncryptionKey{
//				{ID: 1, Suite: raft.EncryptionAES256GCM, Bytes: aesKey},
//				{ID: 2, Suite: raft.EncryptionSM4GCM, Bytes: sm4Key},
//			},
//			ActiveKeyID: 2,
//			Targets:     raft.EncryptAll,
//		},
//	}
//
// The same keys drive the standalone one-shot and streaming API, which is
// suitable for encrypting application payloads before Propose or after Apply:
// | 同一组密钥也驱动独立的一次性与流式 API，适合在 Propose 前或 Apply 后加密应用
// 负载：
//
//	enc, err := raft.NewEncryptor(raft.EncryptionOptions{Keys: keys, ActiveKeyID: 2})
//	sealed, err := enc.Encrypt(nil, plaintext, aad)
//	opened, err := enc.Decrypt(nil, sealed, aad)
//
//	w, err := enc.NewEncryptWriter(file, aad)
//	_, err = w.Write(chunk)
//	err = w.Close()
//
//	r, err := enc.NewDecryptReader(file, aad)
//	_, err = io.Copy(dst, r)
//
// Streaming writers seal independent chunks and require Close to write the
// authenticated end marker; readers reject tampering, reordering, truncation and
// trailing data. Encryption applies to new writes; existing plaintext snapshots
// and HARDSTATE remain readable while their target is disabled, and enabling a
// target requires AllowPlaintextFiles to read legacy plaintext files during
// migration. Opening an existing non-empty plaintext WAL with keys requires
// AllowPlaintextWAL, and the WAL keeps its persisted plaintext policy, so
// enabling encryption on existing data needs a fresh WAL directory.
// | 流式写入器逐块独立封装，必须调用 Close 写入认证结束标记；读取器拒绝篡改、乱序、
// 截断与尾部多余数据。加密作用于新写入；对应目标未启用时既有明文快照与 HARDSTATE
// 仍可读取，启用目标后迁移期需用 AllowPlaintextFiles 读取旧明文文件。带密钥打开既有
// 非空明文 WAL 需要 AllowPlaintextWAL，且 WAL 保持已持久化的明文策略，因此要在既有
// 数据上启用加密必须使用新的 WAL 目录。
//
// # Snapshots | 快照
//
// FileStorage writes local images outside the WAL persist goroutine and records
// a small marker afterwards; the marker can share one WAL record and fsync with
// following entries. An FSM may implement StreamingFSM to write the image
// directly to a temporary file instead of materializing a full []byte. Large
// images with Config.SnapshotChunkBytes enabled are sent as bounded, ack-gated
// chunks and read from the file on demand; small snapshots keep a memory copy so
// a single MsgSnap does not touch the filesystem on the event loop.
// FileStorageOptions.SnapshotChecksum can select CRC32C-only images for very
// large states, and SnapshotDir can place images on a separate volume. |
// FileStorage 在 WAL persist 协程之外写入本地镜像，随后记录小型标记；标记可与
// 后续日志项共享一条 WAL 记录和一次 fsync。FSM 可实现 StreamingFSM，将镜像直接
// 写入临时文件，而不在内存中生成完整 []byte。启用 Config.SnapshotChunkBytes 后，
// 大镜像以有界、逐块确认的消息发送并按需从文件读取；小快照保留内存副本，避免单条
// MsgSnap 在事件循环上访问文件系统。FileStorageOptions.SnapshotChecksum 可为超大
// 状态选择仅 CRC32C 镜像，SnapshotDir 可把镜像放到独立卷。
//
// # RDMA transport | RDMA 传输
//
// Real RDMA is an optional build on Linux/amd64 or Linux/arm64 with -tags rdma.
// It uses ydx/rdma, which loads libibverbs through purego at run time and does
// not require cgo; libibverbs.so.1 must be installed. The default pure-Go stub
// returns ErrUnsupported when RDMA is requested. Frames larger than one
// registered slot are chunked, so snapshots and large batches do not need
// oversized slot registrations. | 真实 RDMA 是 Linux/amd64 或 Linux/arm64 下的
// 可选构建，使用 -tags rdma。它依赖 ydx/rdma，经 purego 在运行时加载
// libibverbs，不需要 cgo；系统需安装 libibverbs.so.1。默认纯 Go 桩在请求 RDMA
// 时返回 ErrUnsupported。大于一个注册槽位的帧会被分块，因此快照与大日志批次无需
// 注册超大槽位。
//
//	cfg.RDMA = true
//	cfg.RDMAOptions = raft.RDMATransportOptions{
//		ListenAddr: "192.168.2.2:22102",
//	}
//
// Build with: | 构建命令：
//
//	CGO_ENABLED=0 go build -tags rdma ./...
//
// An explicit Config.Transport always wins over Config.RDMA. RDMA is reliable,
// not encrypted; use IPsec/MACsec or the TLS-enabled TCP/HTTP transports for
// confidentiality. SharedSecret adds frame-level HMAC authentication. | 显式
// Config.Transport 优先于 Config.RDMA。RDMA 提供可靠传输但不加密；保密性请使用
// IPsec/MACsec 或启用 TLS 的 TCP/HTTP 传输。SharedSecret 增加帧级 HMAC 认证。
//
// TCP, HTTP and RDMA transports keep a per-peer control lane for elections,
// heartbeats, acknowledgements and reads, and a data lane for AppendEntries and
// snapshots, so a large batch cannot delay liveness. Order is preserved within
// each lane; Raft tolerates cross-lane reordering. RDMATransportOptions.ReadTimeout
// closes connections that stop delivering frames. | TCP、HTTP 与 RDMA 传输为每个
// 对端保留控制通道（选举、心跳、确认、读）与数据通道（AppendEntries、快照），大
// 批次不会延迟活性；各通道内部保序，Raft 容忍跨通道重排。
// RDMATransportOptions.ReadTimeout 关闭长时间不投递帧的连接。
//
// # Multi-group NodeHost | 多组 NodeHost
//
// NodeHost runs many Raft groups on one member. Groups share the node identity
// and one base transport; messages are multiplexed by GroupID. Each group has
// its own WAL directory, FSM, log, election state, snapshots and apply worker.
// | NodeHost 在一个成员上运行多个 Raft 组。组共享节点身份与一条基础传输；消息按
// GroupID 多路复用。每组拥有独立的 WAL 目录、FSM、日志、选举状态、快照与 apply
// 协程。
//
//	host, err := raft.NewNodeHost(raft.NodeHostConfig{
//		ID:        1,
//		Transport: tcpTransport,
//		Storage:   raft.FileStorageFactory("/data/raft", raft.FileStorageOptions{}),
//		FSM:       func(g raft.GroupID) (raft.FSM, error) { return openFSM(g) },
//	})
//	if err != nil { /* handle */ }
//	defer host.Close()
//	_, err = host.StartGroup(raft.GroupConfig{ID: 10, Peers: peers})
//	res, err := host.Propose(ctx, 10, []byte("set key=value"))
//
// ListGroups scans group-<id> directories for restart recovery. Group IDs must be
// stable and non-zero. | ListGroups 扫描 group-<id> 目录用于重启恢复。组 ID 必须稳定
// 且非零。
//
// # Concurrency and tuning | 并发与调优
//
// Control traffic (elections, heartbeats, leadership transfer and snapshots)
// uses a dedicated high-priority queue, so a saturated replication backlog
// cannot starve the messages that keep the cluster alive. Proposals are
// appended in batches; clients that keep several ProposeAsync calls in flight
// amortize persistence, replication and apply. The intake is lock-striped
// across producers, and a synchronous Propose reuses its Future and proposal
// after completion to keep the hot path allocation-light. PersistBatchDelay
// adds an optional group-commit window for fsync-bound storage; it delays only
// the durable acknowledgement and never blocks the Raft event loop, and its
// adaptive ceiling is twice the configured base. ProposalBatchDelay is retained
// for API compatibility but no longer sleeps on the event loop: doing so also
// delayed ticks and reads and collapsed throughput. Concurrent proposals
// already coalesce through the proposal queue. Config rejects clock settings whose election
// window would overflow time.Duration and queue sizes above sane allocation
// bounds; duplicate member addresses are rejected regardless of list order,
// including the local ID. | 控制流量
// （选举、心跳、领导权转移与快照）使用独立高优先级队列，饱和的复制积压无法饿死维持
// 集群存活的消息。提案按批追加；保持多个 ProposeAsync 在途的客户端可分摊持久化、
// 复制与应用成本。提案入口按生产者锁分片，同步 Propose 在完成后复用 Future 与提案
// 对象，使热路径保持低分配。PersistBatchDelay 为 fsync 主导的存储提供可选组提交
// 窗口；它只延迟持久化确认，绝不阻塞 Raft 事件循环，自适应上限为配置基数的两倍。
// ProposalBatchDelay 为兼容保留但不再在事件循环上睡眠：那会同时延迟 tick 与读并
// 使吞吐塌陷。并发提案已通过提案队列合并。Config 拒绝会让选举窗口溢出
// time.Duration 的时钟参数与超出合理分配上界的队列大小；成员地址重复与列表顺序无关
// 地被拒绝，本地 ID 也不例外。
//
// # Durability | 持久化
//
// FileStorage stores each PersistBatch as one atomic record in a durable
// ydx/wal directory. Append returns only after the record and its commit marker
// are synchronized, and recovery replays records in LSN order. Snapshot files
// remain separate and are protected by CRC32C and SHA-256. A snapshot file is
// trusted only when a durable WAL marker names it, so a crash between the file
// write and the marker leaves the previous log intact. InstallSnapshot markers
// reset stale log entries; local compaction snapshots keep the valid tail.
// Local compaction also retains up to SnapshotCatchUpEntries covered entries in
// memory so slightly lagging followers can catch up with AppendEntries; that
// window is not recovered after a restart. The storage directory is locked
// against a second writer. | FileStorage 把每个 PersistBatch 作为一条原子记录
// 存入持久化的 ydx/wal 目录；Append 在记录及其提交标记同步完成后才返回，恢复按
// LSN 顺序重放。快照文件仍独立存放，并由 CRC32C 与 SHA-256 保护。只有持久 WAL
// 标记引用快照文件时才会信任它，因此文件写入与标记之间的崩溃会保留旧日志。
// InstallSnapshot 标记会丢弃陈旧日志项；本地压缩快照保留有效尾部，并在内存中额外
// 保留最多 SnapshotCatchUpEntries 条已覆盖日志，使略落后的跟随者可用 AppendEntries
// 追上；该窗口重启后不会恢复。存储目录带进程级排他锁。
//
// # State machine contract | 状态机契约
//
// FSM.Apply, FSM.Snapshot and FSM.Restore run on one goroutine in log order.
// Do not call them concurrently. Entry data is owned by the node after Propose;
// Propose copies it, while ProposeOwned transfers ownership. A Future's Index
// and Term are atomic: they read as zero until the proposal enters the log and
// are final once Wait succeeds. A canceled Wait context stops waiting only; an
// entry that already entered the log may still commit. | FSM.Apply、
// FSM.Snapshot 与 FSM.Restore 在单个协程上按日志顺序运行，不得并发调用。Propose
// 后日志项数据归节点所有；Propose 会复制数据，ProposeOwned 转移所有权。Future 的
// Index 与 Term 是原子值：提案进入日志前读作零，Wait 成功后为最终值。Wait 的上下文
// 取消只停止等待；已经进入日志的日志项仍可能提交。
//
// # Membership | 成员变更
//
// AddNode, AddLearner, Promote and RemoveNode use joint consensus and allow one
// change at a time. The changed configuration takes effect when its entry is
// appended; the leader automatically appends the LeaveJoint entry after the
// joint entry commits. Learners receive entries but do not vote. | AddNode、
// AddLearner、Promote 与 RemoveNode 使用联合共识，同一时间只允许一个变更。配置在
// 日志项被追加时生效；联合配置日志项提交后，领导者自动追加 LeaveJoint 日志项。
// 学习者接收日志但不投票。
//
// A voter removal from a two-voter configuration uses ConfChangeRemoveNodeSimple
// instead: a joint entry would need both old voters and could never commit after
// the other voter fails, leaving the group permanently leaderless. The removed
// node alone cannot form a majority of the old configuration, so the surviving
// leader commits the new one-voter configuration directly. If the group already
// lost its leader, restart the surviving voter with Config.ForceNewCluster to
// rewrite the configuration to that node alone; only do this when the other
// members are known to be gone. | 两投票成员组移除投票成员时改用
// ConfChangeRemoveNodeSimple：联合条目需要旧集合两票，对端故障后永远无法提交，
// 集群会永久无 leader。被移除节点自身无法组成旧配置的多数，因此存活的领导者直接
// 提交新的一节点配置。若该组已经失去领导者，用 Config.ForceNewCluster 重启存活的
// 投票成员，把配置改写为仅含该节点；只有确认其它成员已消失时才能这样做。
//
// UpdateNodeAddress changes one member's transport address without touching the
// voter or learner sets; the entry is replicated like any other configuration
// change. Every replica must understand ConfChangeUpdateNode before the API is
// used, so finish upgrading a mixed-version cluster first. A transport that
// implements PeerRemover drops a removed member's address and goroutine once
// its final configuration commits; PeerDirectory makes Config.Peers a fallback
// that never overwrites an explicit address. | UpdateNodeAddress 在不改变投票或
// 学习者集合的情况下修改成员的传输地址；该日志项与其它配置变更一样被复制。调用该
// API 前所有副本都必须理解 ConfChangeUpdateNode，因此混合版本集群应先完成升级。
// 实现 PeerRemover 的传输会在被移除成员的最终配置提交后释放其地址与协程；
// PeerDirectory 使 Config.Peers 只作为回填，不会覆盖显式地址。
//
// # Observability and lifecycle | 可观测性与生命周期
//
// Stats returns lock-free counters. Status is assembled by the event loop. Both
// implement MarshalJSON through ydx/json with stable snake_case fields and a
// named state, suitable for admin HTTP APIs. Close stops the node and closes its
// Storage and Transport; callers must not call Close from an event-loop
// callback. | Stats 返回无锁计数器。Status 由事件循环组装。两者都通过 ydx/json
// 实现 MarshalJSON，使用稳定的 snake_case 字段与名称化状态，适合管理 HTTP API。
// Close 停止节点并关闭其 Storage 与 Transport；调用方不得在事件循环回调中调用
// Close。
package raft
