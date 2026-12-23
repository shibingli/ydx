package raft

import (
	"io"

	"github.com/shibingli/ydx/wal"
)

// MigrationReporter is an optional Storage extension that exposes the WAL
// migration report of a group. A NodeHost collects these reports so an operator
// can verify that every replica reached the same format and backup data
// versions before switching the cluster to a new release. The second return
// value is false before the store is loaded or after it is closed. |
// MigrationReporter 是 Storage 的可选扩展，暴露一个组的 WAL 迁移报告。NodeHost
// 汇总这些报告，使运维在把集群切换到新版本前确认每个副本达到相同的格式与备份数据
// 版本。第二个返回值在存储尚未加载或已关闭时为 false。
type MigrationReporter interface {
	MigrationReport() (wal.MigrationReport, bool)
}

// Recovery is the durable state loaded at startup. Entries must be contiguous
// and immediately follow Snapshot. A Snapshot may be file-backed (Data nil,
// with file/dataSize/dataOffset and optional encryption metadata); the node then
// streams it to a StreamingRestoreFSM or reads a bounded fallback. | Recovery 是
// 启动时加载的持久状态。Entries 必须连续，且紧接在 Snapshot 之后。Snapshot 可能由
// 文件支持（Data 为空，携带 file/dataSize/dataOffset 与可选加密元数据）；节点会把
// 它流式交给 StreamingRestoreFSM，或进行有界回退读取。
type Recovery struct {
	Snapshot  *Snapshot
	Entries   []Entry
	HardState HardState
}

// PersistBatch is one durable write. Truncate, when non-zero, removes every
// stored entry with index >= Truncate before Entries are appended. Snapshot,
// when non-nil, installs a snapshot. SnapshotReplacesLog distinguishes an
// InstallSnapshot (the follower's entire log is stale) from a local compaction
// snapshot (entries after the snapshot remain valid). | PersistBatch 是一次持久写。
// Truncate 非零时先删除索引不小于 Truncate 的已存日志项，再追加 Entries。Snapshot
// 非空时安装快照。SnapshotReplacesLog 区分 InstallSnapshot（跟随者整段旧日志都已
// 失效）与本地压缩快照（快照之后的日志项仍然有效）。
type PersistBatch struct {
	HardState           *HardState
	Snapshot            *Snapshot
	Entries             []Entry
	Truncate            uint64
	SnapshotReplacesLog bool
}

// SnapshotStage is a temporary file that receives a chunked inbound snapshot.
// The node writes chunks sequentially, then either hands the file to the
// snapshot writer or aborts it. Name is the path under the storage's private
// directory, so a crash leaves it for normal temp cleanup. | SnapshotStage 是接收
// 分块入站快照的临时文件。节点按顺序写入分块，随后交给快照写入器或中止；Name 是
// 存储私有目录下的路径，崩溃后会由常规临时文件清理处理。
type SnapshotStage interface {
	io.Writer
	io.Closer
	Name() string
}

// SnapshotStager is an optional Storage extension that stages inbound chunked
// snapshots on disk instead of reassembling them in memory. Implementations
// must create a private, unique file and must tolerate its removal at any time
// after Abort/Close. | SnapshotStager 是可选存储扩展，把入站分块快照暂存到磁盘而
// 非在内存重组。实现必须创建私有唯一文件，并允许在 Abort/Close 后随时删除。
type SnapshotStager interface {
	StageSnapshot(index, term uint64) (SnapshotStage, error)
}

// SnapshotImageStage is an inbound chunked-snapshot stage that writes a complete
// image in its final on-disk format while chunks arrive. Commit makes the image
// durable and returns the snapshot metadata the following marker must reference;
// Abort and Close discard an uncommitted image. Name identifies the temporary
// file for crash cleanup. | SnapshotImageStage 是入站分块快照的暂存器，在分块到达
// 时直接写为最终磁盘格式。Commit 使镜像持久化并返回随后标记应引用的快照元数据；
// Abort 与 Close 丢弃未提交镜像。Name 标识供崩溃清理使用的临时文件。
type SnapshotImageStage interface {
	io.Writer
	io.Closer
	Name() string
	Commit() (*Snapshot, error)
	Abort()
}

// SnapshotImageStager is an optional Storage extension for encrypted installs.
// It writes each inbound chunk through the storage's AEAD writer, so the stage
// file never contains plaintext and the marker path does not rewrite the image.
// | SnapshotImageStager 是加密安装使用的可选存储扩展。它让每个入站分块经过存储的
// AEAD 写入器，暂存文件因此从不包含明文，标记路径也不再重写镜像。
type SnapshotImageStager interface {
	SnapshotImagesEncrypted() bool
	StageSnapshotImage(snap *Snapshot) (SnapshotImageStage, error)
}

// localSnapshotFileStorage is implemented by storages that can write a local
// (non-InstallSnapshot) image independently, then append its WAL marker later.
// This lets a large snapshot fsync overlap ongoing WAL group commits.
// | localSnapshotFileStorage 由能够独立写入本地（非 InstallSnapshot）镜像、随后
// 追加 WAL 标记的存储实现。这样大快照的 fsync 可以与持续的 WAL 组提交重叠。
type localSnapshotFileStorage interface {
	WriteSnapshotFile(snap *Snapshot) error
	PersistLocalSnapshotMarker(snap *Snapshot, hs *HardState) error
	// PersistLocalSnapshotMarkerBatch appends the marker together with one
	// already-durable-ordered WAL batch, so a snapshot costs no extra fsync when
	// traffic follows it. | PersistLocalSnapshotMarkerBatch 将标记与一个已按序排队的
	// WAL 批次一起追加，使快照在后方有流量时不再多付一次 fsync。
	PersistLocalSnapshotMarkerBatch(snap *Snapshot, batch PersistBatch) error
}

// HardStateStorage is an optional storage extension that persists term, vote and
// commit independently of the batch writer. It lets a vote be answered while a
// large snapshot image write is in progress, instead of waiting behind it in the
// WAL queue. Implementations must make the state durable before returning and
// must be safe to call concurrently with Persist. Recovery must merge this state
// with the hard state replayed from the WAL, keeping the highest term and a
// non-zero vote for that term. | HardStateStorage 是可选存储扩展，独立于批次写
// 协程持久化任期、选票与提交索引。它使跟随者能在大型快照镜像写入期间应答选票，
// 而不是在 WAL 队列中等待。实现必须在返回前使状态持久化，并保证可与 Persist
// 并发调用。恢复时必须将该状态与 WAL 重放出的硬状态合并，取最高任期及该任期内的
// 非零选票。
type HardStateStorage interface {
	Storage
	PersistHardState(hs *HardState) error
}

// ImmediateStorage is an optional optimization for in-memory or otherwise
// O(1) stores. When PersistImmediate reports true, the Raft event loop calls
// Persist directly instead of handing the batch to the writer goroutine. The
// store must be fast, non-blocking and safe against the event loop; FileStorage
// deliberately does not implement this. | ImmediateStorage 是内存型或 O(1) 存储的
// 可选优化。PersistImmediate 返回 true 时，Raft 事件循环直接调用 Persist，而不是
// 交给写协程。存储必须快速、非阻塞且可被事件循环安全调用；FileStorage 有意不实现。
type ImmediateStorage interface {
	Storage
	PersistImmediate() bool
}

// ImmediateTransport is an optional optimization for transports whose Send only
// enqueues and never blocks. When SendImmediate reports true the event loop
// calls Send directly and may reuse the message slice after it returns; the
// transport must not retain the slice or its backing array. | ImmediateTransport
// 是 Send 只入队且从不阻塞的传输的可选优化。SendImmediate 返回 true 时，事件循环
// 直接调用 Send，并在返回后复用消息切片；传输不得保留该切片或其底层数组。
type ImmediateTransport interface {
	Transport
	SendImmediate() bool
}

// Storage is the durable backend. Persist must not return until the batch is
// durable for the configured durability level; Raft safety depends on that
// ordering. A Snapshot batch installs the image and its durability marker;
// Compact, which the node calls immediately afterwards, releases the entries the
// image covers. Implementations are used by a single writer goroutine and may
// assume no concurrent Persist calls, but Load and Close must be safe against it.
//
// Ownership: Node.New takes ownership of a caller-supplied Storage only when it
// returns a non-nil Node. On every error path the caller retains ownership and
// must Close the store itself, even though New may already have called Load,
// bootstrapped or partially recovered it. New never calls Close on failure.
// NodeHost takes ownership of every factory-created Storage and closes it
// exactly once on each StartGroup path (failure or success), StopGroup and
// Close. Close must remain idempotent regardless. | Storage 是持久化后端。Persist
// 在批次达到配置的持久级别前不得返回；Raft 安全性依赖该顺序。Snapshot 批次安装镜像
// 及其持久标记；节点随后立即调用 Compact 释放镜像覆盖的日志项。实现由单个写协程调用，
// 可假定 Persist 不并发，但 Load 与 Close 必须能安全并发。
//
// 所有权：Node.New 仅在返回非空 Node 时取得调用方提供的 Storage 所有权。任何错误
// 路径下调用方保留所有权，必须自行关闭存储，即使 New 可能已调用 Load、完成引导或部分
// 恢复。New 失败时绝不调用 Close。NodeHost 取得每个工厂创建的 Storage 所有权，并在
// 每条 StartGroup 路径（失败或成功）、StopGroup 与 Close 上恰好关闭一次。无论如何，
// Close 必须保持幂等。
type Storage interface {
	// Load returns the durable snapshot, hard state and entries after it. The
	// returned Snapshot and Entries become owned by the caller: implementations
	// must not reuse or mutate them afterwards. | Load 返回持久快照、硬状态及其后的
	// 日志项。返回的 Snapshot 与 Entries 归调用方所有：实现此后不得复用或修改它们。
	Load() (Recovery, error)
	// Persist atomically applies one durable batch. | Persist 原子应用一个持久批次。
	Persist(batch PersistBatch) error
	// Compact releases entries through index; the latest snapshot must cover it.
	// | Compact 释放 index 及之前的日志项；最新快照必须覆盖该索引。
	Compact(index uint64) error
	// Close flushes and releases resources. It must be idempotent: the owner may
	// call it after a failed New, and NodeHost may close a store that a failed
	// Node.New already left to its caller. | Close 刷新并释放资源。它必须幂等：
	// 所有者可能在 New 失败后调用它，NodeHost 也可能关闭一个因 Node.New 失败而仍归
	// 调用方的存储。
	Close() error
}
