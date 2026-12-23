package raft

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/wal"
)

const (
	// Storage layout names are referenced by recovery, tests and operations.
	// Keep them in one place instead of repeating path literals. | 存储布局名称由
	// 恢复、测试与运维引用；集中定义，避免重复路径字面量。
	walDirName          = "wal"
	snapshotDirName     = "snapshots"
	hardStateFileName   = "HARDSTATE"
	hardStateTempPrefix = "HARDSTATE-"
	lockFileName        = "LOCK"
	groupDirPrefix      = "group-"
	snapshotFileSuffix  = ".snap"
	snapshotTempPrefix  = ".snap-"
	snapshotTempPattern = snapshotTempPrefix + "*"
	snapshotNameFormat  = "%020d-%020d" + snapshotFileSuffix
	// walSegmentSuffix and walLockFileName are owned by ydx/wal and only used
	// to locate its files from raft tests and documentation. | walSegmentSuffix
	// 与 walLockFileName 属于 ydx/wal，仅在 raft 测试与文档中定位其文件。
	walSegmentSuffix = ".wal"
	walLockFileName  = "wal.lock"

	snapshotMagic = "YDRSNP01"
	// snapshotVersionLegacySHA is the original plaintext layout with an
	// unconditional SHA-256 trailer and no header digest. | snapshotVersionLegacySHA
	// 是原始明文布局：无条件携带 SHA-256 尾部且没有头部摘要。
	snapshotVersionLegacySHA = byte(1)
	// snapshotVersionLegacyCRC adds a checksum-flags byte and may omit the SHA-256
	// comparison while keeping the 32-byte field reserved. It remains readable. |
	// snapshotVersionLegacyCRC 增加校验和标志字节，可省略 SHA-256 比较并保留 32 字节
	// 字段；该格式仍可读取。
	snapshotVersionLegacyCRC = byte(2)
	// snapshotVersion is the new plaintext layout: flags, the payload SHA-256
	// field and a header digest covering index, term, configuration, flags and
	// checksums. | snapshotVersion 是新明文布局：标志、负载 SHA-256 字段，以及覆盖
	// 索引、任期、配置、标志与校验和的头部摘要。
	snapshotVersion    = byte(4)
	snapshotFlagSHA256 = byte(1 << 0)
	maxConfBytes       = 4 << 20
)

// SnapshotChecksum selects the integrity check written for new snapshot images.
// CRC32C detects accidental corruption at negligible cost. Adding SHA-256 gives
// a stronger digest suitable for tamper detection. | SnapshotChecksum 选择新快照
// 镜像写入的完整性校验。CRC32C 以极低开销检测意外损坏；增加 SHA-256 提供适合
// 篡改检测的更强摘要。
type SnapshotChecksum uint8

const (
	// SnapshotChecksumCRC32CSHA256 writes the original layout with both checks.
	// | SnapshotChecksumCRC32CSHA256 写入同时包含两种校验的原始布局。
	SnapshotChecksumCRC32CSHA256 SnapshotChecksum = iota
	// SnapshotChecksumCRC32C writes CRC32C only, saving one full SHA-256 pass
	// over very large images. | SnapshotChecksumCRC32C 仅写入 CRC32C，对超大
	// 镜像节省一次完整 SHA-256 扫描。
	SnapshotChecksumCRC32C
)

// FileStorageOptions configures durable WAL and snapshot storage. | FileStorageOptions
// 配置持久化 WAL 与快照存储。
type FileStorageOptions struct {
	// Dir is the storage root. WAL lives in Dir/wal and snapshots default to
	// Dir/snapshots. | Dir 是存储根目录；WAL 位于 Dir/wal，快照默认为
	// Dir/snapshots。
	Dir string
	// WALDir optionally places WAL segments on a different volume from the
	// snapshots. Empty uses Dir/wal. The directory is owned exclusively by this
	// storage instance; the lock remains in Dir. | WALDir 可选地将 WAL 分段放在与
	// 快照不同的卷；为空时使用 Dir/wal。该目录由本存储实例独占；锁仍位于 Dir。
	WALDir string
	// SnapshotDir optionally places snapshot images on a different volume from
	// the WAL. Empty uses Dir/snapshots. The directory is owned exclusively by
	// this storage instance; the lock remains in Dir. | SnapshotDir 可选地将快照
	// 镜像放在与 WAL 不同的卷；为空时使用 Dir/snapshots。该目录由本存储实例独占；
	// 锁仍位于 Dir。
	SnapshotDir string
	// Encryption configures data-at-rest encryption for WAL records, snapshot
	// files and HARDSTATE. Empty Keys disables encryption. | Encryption 配置 WAL
	// 记录、快照文件与 HARDSTATE 的静态数据加密；Keys 为空表示关闭加密。
	Encryption EncryptionOptions
	// SizePolicy overrides ydx/wal's size-dependent write thresholds (CRC
	// combination, staging join, write buffer). The zero value learns them from
	// measured costs. | SizePolicy 覆盖 ydx/wal 与数据大小相关的写阈值（CRC 合并、
	// 暂存合并、写缓冲）。零值根据实测成本自动学习。
	SizePolicy wal.SizePolicy
	// SegmentSize rotates the WAL after this many bytes. Default 64 MiB.
	// | SegmentSize 在达到该字节数后轮转 WAL，默认 64 MiB。
	SegmentSize int64
	// SnapshotKeep is the number of snapshot files retained. Default 2.
	// | SnapshotKeep 是保留的快照文件数量，默认 2。
	SnapshotKeep int
	// NoSync disables fsync. It is intended only for ephemeral benchmarks and
	// tests where crash durability is not under test. | NoSync 关闭 fsync，仅用于
	// 不测试崩溃持久性的临时基准与测试。
	NoSync bool
	// DurableHighWater enables the WAL's independent two-slot high-water file.
	// It detects an external truncation to a commit-marker boundary or a stale
	// copy rollback and refuses to reuse acknowledged LSNs. Every SyncAlways WAL
	// group commit pays one extra small fsync; leave it off only when the
	// directory is trusted and throughput dominates. | DurableHighWater 启用 WAL
	// 独立双槽高水位文件，可检测把目录外部截断到提交标记边界或旧副本回滚，并拒绝复用
	// 已确认 LSN。每个 SyncAlways WAL 组提交额外付一次小型 fsync；仅在目录可信且吞吐
	// 优先时关闭。
	DurableHighWater bool
	// MetadataMAC authenticates META, the recovery anchor, the durable high-water
	// file and BACKUP.snap with HMAC-SHA256 derived from the encryption keys. It
	// requires Encryption and writes the new authenticated metadata versions, so
	// older binaries cannot read the directory afterwards. | MetadataMAC 使用由
	// 加密密钥派生的 HMAC-SHA256 认证 META、恢复锚点、持久高水位文件与 BACKUP.snap。
	// 它要求启用加密并写入新的认证元数据版本，旧二进制之后无法读取该目录。
	MetadataMAC bool
	// RollbackGuard verifies the recovered WAL against a witness kept outside the
	// WAL directory. It is called at Load before any repair write; a non-nil
	// error fails the load with wal.ErrLSNRollback. It complements
	// DurableHighWater when an attacker can replace every file, including TAIL.
	// | RollbackGuard 用 WAL 目录之外的见证校验恢复结果。它在 Load 期间、任何修复
	// 写入之前调用；返回非 nil 错误会以 wal.ErrLSNRollback 使加载失败。当攻击者能
	// 替换包括 TAIL 在内的全部文件时，它补充 DurableHighWater 的本地检测。
	RollbackGuard wal.RollbackGuard
	// SnapshotChecksum selects the integrity check for new snapshot images.
	// Existing v1/v2 plaintext and v3 encrypted files remain readable; new
	// plaintext files use v4 with a header digest, and encrypted files use v5 with
	// a key check value and header digest. Default CRC32C + SHA-256. |
	// SnapshotChecksum 选择新快照镜像的完整性校验。已有 v1/v2 明文与 v3 加密文件仍可
	// 读取；新明文文件使用带头部摘要的 v4，加密文件使用带密钥校验值与头部摘要的 v5。
	// 默认 CRC32C + SHA-256。
	SnapshotChecksum SnapshotChecksum
}

// FileStorage is a crash-safe Storage backed by WAL segments and snapshot files.
// | FileStorage 是由 WAL 分段与快照文件支撑的崩溃安全 Storage。
type FileStorage struct {
	wlog             *walStore
	cipher           *dataCipher
	snapshot         *Snapshot
	stagedImages     map[string]struct{}
	lockFile         *os.File
	dir              string
	walDir           string
	snapDir          string
	hsPath           string
	recovery         Recovery
	sizePolicy       wal.SizePolicy
	segmentSize      int64
	snapshotKeep     int
	mu               sync.Mutex
	hsMu             sync.Mutex
	snapshotChecksum SnapshotChecksum
	noSync           bool
	durableHighWater bool
	metadataMAC      bool
	rollbackGuard    wal.RollbackGuard
	loaded           bool
	closed           bool
	hsClosed         bool
}

// NewFileStorage creates the directory layout. | NewFileStorage 创建目录布局。
func NewFileStorage(opts FileStorageOptions) (*FileStorage, error) {
	if opts.Dir == "" {
		return nil, errs.Detail(ErrInvalidConfig, "file storage Dir is required")
	}
	if opts.SegmentSize <= 0 {
		opts.SegmentSize = 64 << 20
	}
	if opts.SnapshotKeep <= 0 {
		opts.SnapshotKeep = 2
	}
	if opts.SnapshotChecksum != SnapshotChecksumCRC32CSHA256 &&
		opts.SnapshotChecksum != SnapshotChecksumCRC32C {
		return nil, errs.Detail(ErrInvalidConfig, "unknown SnapshotChecksum %d", opts.SnapshotChecksum)
	}
	cipher, err := newDataCipher(opts.Encryption)
	if err != nil {
		return nil, err
	}
	if opts.MetadataMAC && len(opts.Encryption.Keys) == 0 {
		cipher.wipe()
		return nil, errs.Detail(ErrInvalidConfig,
			"MetadataMAC requires FileStorageOptions.Encryption | MetadataMAC 要求启用 FileStorageOptions.Encryption")
	}
	if opts.MetadataMAC && opts.Encryption.Targets != 0 && opts.Encryption.Targets&EncryptWAL == 0 {
		cipher.wipe()
		return nil, errs.Detail(ErrInvalidConfig,
			"MetadataMAC requires the WAL encryption target | MetadataMAC 要求启用 WAL 加密目标")
	}
	walDir := opts.WALDir
	if walDir == "" {
		walDir = filepath.Join(opts.Dir, walDirName)
	}
	snapDir := opts.SnapshotDir
	if snapDir == "" {
		snapDir = filepath.Join(opts.Dir, snapshotDirName)
	}
	s := &FileStorage{
		dir:              opts.Dir,
		walDir:           walDir,
		snapDir:          snapDir,
		hsPath:           filepath.Join(opts.Dir, hardStateFileName),
		noSync:           opts.NoSync,
		durableHighWater: opts.DurableHighWater,
		metadataMAC:      opts.MetadataMAC,
		rollbackGuard:    opts.RollbackGuard,
		segmentSize:      opts.SegmentSize,
		sizePolicy:       opts.SizePolicy,
		snapshotKeep:     opts.SnapshotKeep,
		snapshotChecksum: opts.SnapshotChecksum,
		cipher:           cipher,
		stagedImages:     make(map[string]struct{}),
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		cipher.wipe()
		return nil, errs.Wrap(err, ErrStorage)
	}
	if err := os.MkdirAll(s.walDir, 0o700); err != nil {
		cipher.wipe()
		return nil, errs.Wrap(err, ErrStorage)
	}
	if err := os.MkdirAll(s.snapDir, 0o700); err != nil {
		cipher.wipe()
		return nil, errs.Wrap(err, ErrStorage)
	}
	lockPath := filepath.Join(opts.Dir, lockFileName)
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		cipher.wipe()
		return nil, errs.Wrap(err, ErrStorage)
	}
	if err := lockDirectory(lockFile); err != nil {
		_ = lockFile.Close()
		cipher.wipe()
		return nil, errs.WrapDetail(err, ErrStorageLocked, "%s", lockPath)
	}
	s.lockFile = lockFile
	// The directory lock makes it safe to remove temporary snapshot files left
	// by a process that crashed mid-write. | 目录锁使清理崩溃进程遗留的临时快照
	// 文件变得安全。
	cleanupSnapshotTemps(s.snapDir)
	if temps, err := filepath.Glob(filepath.Join(s.dir, hardStateTempPrefix+"*.tmp")); err == nil {
		for _, temp := range temps {
			_ = os.Remove(temp)
		}
	}
	return s, nil
}

// StageSnapshot implements SnapshotStager by creating a private temp file in
// the snapshot directory. A crash leaves it for cleanupSnapshotTemps; the node
// removes it after a successful install or abort. | StageSnapshot 在快照目录创建
// 私有临时文件实现 SnapshotStager。崩溃后由 cleanupSnapshotTemps 清理；节点在安装
// 成功或中止后删除。
func (s *FileStorage) StageSnapshot(uint64, uint64) (SnapshotStage, error) {
	f, err := os.CreateTemp(s.snapDir, snapshotTempPattern)
	if err != nil {
		return nil, errs.Wrap(err, ErrStorage)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, errs.Wrap(err, ErrStorage)
	}
	return f, nil
}

// registerStagedImage records an image written by StageSnapshotImage. The next
// Persist carrying that file writes only its marker instead of rewriting the
// image. | registerStagedImage 登记 StageSnapshotImage 写好的镜像。随后携带该文件的
// Persist 只写标记，不再重写镜像。
func (s *FileStorage) registerStagedImage(path string) {
	if path == "" {
		return
	}
	clean := filepath.Clean(path)
	s.mu.Lock()
	if s.closed {
		// A stage that commits after Close can never receive a marker; remove the
		// finalized image instead of registering an unreachable file. | 关闭后完成
		// 的暂存永远等不到标记；删除已定稿镜像，而不是登记一个不可达文件。
		s.mu.Unlock()
		_ = os.Remove(clean)
		return
	}
	if s.stagedImages == nil {
		s.stagedImages = make(map[string]struct{})
	}
	s.stagedImages[clean] = struct{}{}
	s.mu.Unlock()
}

// unregisterStagedImage drops a registration for an image that was never
// referenced by a marker. | unregisterStagedImage 注销一个从未被标记引用的镜像登记。
func (s *FileStorage) unregisterStagedImage(path string) {
	if path == "" {
		return
	}
	clean := filepath.Clean(path)
	s.mu.Lock()
	delete(s.stagedImages, clean)
	s.mu.Unlock()
}

// takeStagedImage consumes a registered image path. The caller must hold s.mu. |
// takeStagedImage 消费一个已登记镜像路径；调用方必须持有 s.mu。
func (s *FileStorage) takeStagedImage(path string) bool {
	if path == "" || len(s.stagedImages) == 0 {
		return false
	}
	clean := filepath.Clean(path)
	if _, ok := s.stagedImages[clean]; !ok {
		return false
	}
	delete(s.stagedImages, clean)
	return true
}

// cleanupSnapshotTemps removes partial snapshot files from a prior crash. | cleanupSnapshotTemps
// 清理上次崩溃遗留的不完整快照文件。
func cleanupSnapshotTemps(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), snapshotTempPrefix) {
			continue
		}
		_ = os.Remove(filepath.Join(dir, entry.Name()))
	}
}

// MigrationReport implements MigrationReporter. It reports the WAL migration
// observed when this store was loaded; the second value is false before Load
// and after Close. | MigrationReport 实现 MigrationReporter，返回该存储加载时
// 观测到的 WAL 迁移；Load 之前与 Close 之后第二个值为 false。
func (s *FileStorage) MigrationReport() (wal.MigrationReport, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.loaded || s.wlog == nil || s.wlog.log == nil {
		return wal.MigrationReport{}, false
	}
	return s.wlog.log.MigrationReport(), true
}

// Load implements Storage. It must be called once before the first Persist; the
// returned entries and snapshot are transferred to the caller and must not be
// requested a second time. | Load 实现 Storage。必须在首次 Persist 前调用一次；
// 返回的日志项与快照移交给调用方，不得再次请求。
func (s *FileStorage) Load() (Recovery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Recovery{}, ErrStopped
	}
	if s.loaded {
		return s.recovery, nil
	}
	return s.loadLocked()
}

// loadLocked opens the snapshot referenced by the WAL and replays segments.
// | loadLocked 打开 WAL 引用的快照并重放分段。
func (s *FileStorage) loadLocked() (Recovery, error) {
	w, rec, marker, err := openWALStore(s.walDir, s.noSync, s.segmentSize, s.sizePolicy,
		s.cipher, s.durableHighWater, s.metadataMAC, s.rollbackGuard)
	if err != nil {
		return Recovery{}, err
	}
	var snap *Snapshot
	if marker.found {
		// Recovery keeps the image file-backed: the apply worker streams it to a
		// StreamingRestoreFSM or reads a bounded fallback, never retaining a whole
		// local image on the heap. The metadata read still verifies the header
		// digest, payload CRC/SHA and every encrypted chunk. | 恢复保持镜像由文件支持：
		// apply 协程流式交给 StreamingRestoreFSM，或有界回退读取，绝不在堆中保留整份
		// 本地镜像。元数据读取仍校验头部摘要、负载 CRC/SHA 与每个加密分块。
		snap, err = readSnapshotMetadataWith(s.snapshotPath(marker.index, marker.term), s.cipher)
		if err != nil {
			_ = w.close()
			if errors.Is(err, ErrInvalidConfig) || errors.Is(err, ErrInvalidKey) ||
				errors.Is(err, ErrKeyNotFound) {
				return Recovery{}, err
			}
			return Recovery{}, errs.Wrap(err, ErrCorrupt)
		}
		if snap.Index != marker.index || snap.Term != marker.term {
			_ = w.close()
			return Recovery{}, errs.Detail(ErrCorrupt,
				"snapshot file %d/%d does not match marker %d/%d",
				snap.Index, snap.Term, marker.index, marker.term)
		}
		if err := validateConfState(snap.ConfState); err != nil {
			_ = w.close()
			return Recovery{}, errs.Wrap(err, ErrCorrupt)
		}
	}
	if err := s.mergeHardStateFile(&rec.hs); err != nil {
		_ = w.close()
		return Recovery{}, err
	}
	s.wlog = w
	s.snapshot = snap
	s.recovery = Recovery{HardState: rec.hs, Snapshot: snap, Entries: rec.entries}
	s.loaded = true
	return s.recovery, nil
}

// Persist implements Storage. | Persist 实现 Storage。
func (s *FileStorage) Persist(batch PersistBatch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrStopped
	}
	if !s.loaded {
		if _, err := s.loadLocked(); err != nil {
			return err
		}
	}
	if batch.Snapshot == nil {
		return s.wlog.append(batch)
	}
	// Snapshots are monotonic. Ignoring an older image here protects the WAL
	// marker and in-memory base from a late local snapshot completing after a
	// newer InstallSnapshot; its hard state is still made durable. | 快照索引单调
	// 递增。此处忽略旧镜像，避免较晚完成的本地快照在更新的 InstallSnapshot 之后
	// 回退 WAL 标记与内存基点；其硬状态仍会持久化。
	if s.snapshot != nil && batch.Snapshot.Index <= s.snapshot.Index {
		// An image staged for this stale snapshot is unreferenced: a newer base
		// already won. Remove it and consume the registration so it cannot be
		// mistaken for a future final image. | 为该陈旧快照暂存的镜像已无引用：
		// 更新的基点已胜出。删除并消费登记，避免被误认为未来的最终镜像。
		if s.takeStagedImage(batch.Snapshot.file) {
			_ = os.Remove(batch.Snapshot.file)
		}
		// Do not silently discard log mutations that accompany a stale snapshot;
		// PersistBatch is atomic and callers are entitled to have them applied. |
		// 不得静默丢弃随陈旧快照一起提交的日志变更；PersistBatch 是原子的，调用方有权
		// 要求这些变更生效。
		if batch.HardState != nil || batch.Truncate != 0 || len(batch.Entries) > 0 {
			return s.wlog.append(PersistBatch{
				HardState: batch.HardState, Truncate: batch.Truncate, Entries: batch.Entries,
			})
		}
		return nil
	}
	// Ordering: the snapshot file is written first, then the WAL marker is made
	// durable. Recovery only trusts snapshots named by a marker, so a crash
	// before the marker leaves the previous log intact. An encrypted chunked
	// install already wrote and fsynced its final image through the AEAD stage;
	// only the marker remains. | 顺序：先写快照文件，再持久化 WAL 标记。恢复只信任带
	// 标记的快照，因此标记前的崩溃会保留旧日志。加密分块安装已通过 AEAD 暂存写入并
	// fsync 最终镜像，此时只差标记。
	stagedImage := s.takeStagedImage(batch.Snapshot.file)
	if !stagedImage {
		if err := s.writeSnapshotFile(batch.Snapshot, s.noSync); err != nil {
			return err
		}
	}
	// A local compaction snapshot can share the active segment: entries after
	// the snapshot base are still valid and recovery skips older ones. An
	// InstallSnapshot replaces the whole prior log; compactAll below drops every
	// record before the new marker, including records already written to the
	// active segment, so no physical rotation is required. | 本地压缩快照可与活动
	// 分段共用：快照基点之后的日志项仍有效，恢复会跳过更旧的日志项。InstallSnapshot
	// 替换此前整段日志；下面的 compactAll 会删除新标记之前的全部记录，包括已写入活动
	// 分段的记录，因此无需物理轮转。
	marker := PersistBatch{
		HardState:           batch.HardState,
		Snapshot:            &Snapshot{Index: batch.Snapshot.Index, Term: batch.Snapshot.Term},
		SnapshotReplacesLog: batch.SnapshotReplacesLog,
	}
	if err := s.wlog.append(marker); err != nil {
		if stagedImage && batch.Snapshot.file != "" {
			// No marker references this image, so it is unreferenced garbage. |
			// 没有标记引用该镜像，它属于无引用的垃圾文件。
			_ = os.Remove(batch.Snapshot.file)
		}
		return err
	}
	// Only the index and term of the newest snapshot are needed for staleness
	// checks and pruning. Keeping the full data here would duplicate a large
	// image in memory for the lifetime of the store. | 最新快照仅需索引与任期用于
	// 过期检查与清理；在存储生命周期内保留完整数据会复制一份大镜像。
	s.snapshot = &Snapshot{Index: batch.Snapshot.Index, Term: batch.Snapshot.Term}
	if batch.SnapshotReplacesLog {
		// An InstallSnapshot replaces the entire prior log. Compact(index) keeps
		// records whose entries extend beyond the snapshot, including stale
		// records from before the marker, so the reset path must remove them now.
		// Local snapshots are compacted by the node through Storage.Compact.
		// | InstallSnapshot 替换此前整段日志。Compact(index) 会保留日志项超过快照
		// 的记录，其中包括标记之前的过期记录，因此重置路径必须立即删除；本地快照
		// 由节点通过 Storage.Compact 压缩。
		_ = s.wlog.compactAll()
	}
	s.pruneSnapshotsLocked()
	return nil
}

// Compact implements Storage. | Compact 实现 Storage。
func (s *FileStorage) Compact(index uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrStopped
	}
	if !s.loaded {
		if _, err := s.loadLocked(); err != nil {
			return err
		}
	}
	if err := s.wlog.compact(index); err != nil {
		return err
	}
	s.pruneSnapshotsLocked()
	return nil
}

// Close implements Storage. | Close 实现 Storage。
func (s *FileStorage) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.hsMu.Lock()
	s.hsClosed = true
	s.hsMu.Unlock()
	var err error
	if s.wlog != nil {
		err = s.wlog.close()
	}
	if s.lockFile != nil {
		if cerr := s.lockFile.Close(); cerr != nil && err == nil {
			err = errs.Wrap(cerr, ErrStorage)
		}
		s.lockFile = nil
	}
	// Best-effort zeroization: drop the raft-side master keys and derived AEAD
	// cache after the WAL and lock are closed. Registered staged images have no
	// durable marker (a sticky persist failure or a crash-before-marker leaves
	// them registered), so remove them before releasing the directory lock. |
	// 尽力清零：关闭 WAL 与锁之后丢弃 raft 侧主密钥与派生 AEAD 缓存。已登记的暂存
	// 镜像没有持久标记（粘性持久化失败或标记前崩溃会留下登记），因此在释放目录锁前删除。
	for path := range s.stagedImages {
		_ = os.Remove(path)
	}
	s.cipher.wipe()
	s.stagedImages = nil
	return err
}
