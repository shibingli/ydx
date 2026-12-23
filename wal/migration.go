package wal

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/shibingli/ydx/errs"
)

// MigrationReport describes the on-disk version migration observed by one
// successful Open. A report is captured after every migration step finishes, so
// a failed Open never publishes one. FromFormatVersion and
// FromBackupDataVersion hold the lowest old version observed on disk; zero
// means no old artifact (or, for FromFormatVersion only, that an old MANIFEST
// proved a migration was needed but no surviving artifact carried a readable
// old version). | MigrationReport 描述一次成功 Open 观测到的磁盘版本迁移。报告在
// 全部迁移步骤完成后捕获，迁移失败的 Open 不会发布报告。FromFormatVersion 与
// FromBackupDataVersion 是观测到的最低旧版本；零表示没有旧产物（仅对
// FromFormatVersion 而言，零也可能表示旧 MANIFEST 证明需要迁移，但没有任何幸存产物
// 携带可读的旧版本号）。
type MigrationReport struct {
	// ManifestDigest is a canonical SHA-256 over the MANIFEST view, META, TAIL
	// and live segment summaries captured immediately after Open. It proves that
	// a local migration preserved state and that two copies of the same
	// directory agree; it is not comparable across independently created
	// replicas because walID, LSNs and segment layout differ per directory. |
	// ManifestDigest 是 Open 完成后立即捕获的 MANIFEST 视图、META、TAIL 与活动
	// 段摘要的规范 SHA-256。它用于证明本地迁移保留了状态，以及同一目录的两份副本
	// 一致；不同副本各自创建时 walID、LSN 与分段布局不同，因此不能跨副本比较。
	ManifestDigest string `json:"manifest_digest"`
	// FirstLSN is the lowest readable LSN at call time. | FirstLSN 是调用时可读的
	// 最低 LSN。
	FirstLSN uint64 `json:"first_lsn"`
	// LastLSN is the committed high-water LSN at call time. | LastLSN 是调用时的
	// 已提交高水位 LSN。
	LastLSN uint64 `json:"last_lsn"`
	// CommitSeq is the committed sequence at call time. | CommitSeq 是调用时的已
	// 提交序号。
	CommitSeq uint64 `json:"commit_seq"`
	// Segments is the number of live segment files at call time. | Segments 是
	// 调用时的存活分段文件数。
	Segments uint64 `json:"segments"`
	// FromFormatVersion is the lowest container version observed before the
	// migration, or zero when nothing old was seen. | FromFormatVersion 是迁移前
	// 观测到的最低容器版本；未观测到旧版本时为零。
	FromFormatVersion uint16 `json:"from_format_version"`
	// ToFormatVersion is the container version this build writes and requires. |
	// ToFormatVersion 是本构建写入并要求的容器版本。
	ToFormatVersion uint16 `json:"to_format_version"`
	// FromBackupDataVersion is the lowest backup data-semantics version observed
	// before the migration, or zero when nothing old was seen. The manifest is
	// the only artifact that records this version, so the value is the lowest
	// old version inside the compatibility window. | FromBackupDataVersion 是
	// 迁移前观测到的最低备份数据语义版本；未观测到旧版本时为零。只有 MANIFEST
	// 记录该版本，因此取值为兼容窗口内最低的旧版本。
	FromBackupDataVersion uint16 `json:"from_backup_data_version"`
	// ToBackupDataVersion is the data-semantics version the directory now
	// carries: BackupDataVersion for a writable open, or the surviving manifest
	// version for a read-only open that inspected old data without converting
	// it. | ToBackupDataVersion 是目录当前携带的数据语义版本：可写打开为
	// BackupDataVersion；只读打开检查旧数据但未转换时，为幸存的 MANIFEST 版本。
	ToBackupDataVersion uint16 `json:"to_backup_data_version"`
	// Migrated reports that this writable Open rewrote at least one artifact or
	// converted the backup data-semantics version. | Migrated 表示本次可写打开
	// 重写了至少一个产物或转换了备份数据语义版本。
	Migrated bool `json:"migrated"`
	// Pending reports that old artifacts were observed but left unchanged
	// because this Open was read-only. A pending directory must be opened
	// writable before it can pass a replica comparison. | Pending 表示观测到旧
	// 产物，但本次为只读打开而未改动。待迁移目录必须以可写方式打开后才能通过副本
	// 比对。
	Pending bool `json:"pending_migration"`
}

// migrationObservation is the immutable migration state captured by Open. It is
// written only before workers start, so readers need no lock. | migrationObservation
// 是 Open 捕获的不可变迁移状态；它只在 worker 启动前写入，读取无需加锁。
type migrationObservation struct {
	digest     string
	fromFormat uint16
	fromData   uint16
	toData     uint16
	migrated   bool
	pending    bool
}

// MigrationReport returns the migration report for this WAL. Format/data
// versions, the digest and the migration outcome are fixed at Open; the LSN,
// commit and segment fields are read live with atomics, a seqlock and a short
// read lock. The digest therefore describes the post-Open state and stays
// stable across calls, while the watermark fields advance with new commits. |
// MigrationReport 返回该 WAL 的迁移报告。格式/数据版本、摘要与迁移结果在 Open 时
// 固定；LSN、提交与分段字段通过原子读取、seqlock 与短读锁实时获取。因此摘要描述
// Open 完成时的状态并在多次调用间保持稳定，水位字段则随新提交推进。
func (w *WAL) MigrationReport() MigrationReport {
	r := MigrationReport{
		FromFormatVersion:     w.migration.fromFormat,
		ToFormatVersion:       FormatVersion,
		FromBackupDataVersion: w.migration.fromData,
		ToBackupDataVersion:   w.migration.toData,
		ManifestDigest:        w.migration.digest,
		Migrated:              w.migration.migrated,
		Pending:               w.migration.pending,
	}
	r.FirstLSN = w.FirstLSN()
	snap := w.Snapshot()
	r.LastLSN = snap.LastLSN
	r.CommitSeq = snap.CommitSeq
	w.mu.RLock()
	r.Segments = uint64(len(w.segments))
	w.mu.RUnlock()
	return r
}

// noteOldFormatVersion records one observed pre-migration container version.
// The lowest observed value wins; zero records "an old artifact exists but its
// version is unknown". A writable caller also marks the directory migrated. |
// noteOldFormatVersion 记录一个观测到的迁移前容器版本。取观测到的最低值；零表示
// “存在旧产物但版本未知”。可写调用方还会把目录标记为已迁移。
func (w *WAL) noteOldFormatVersion(version uint16) {
	if !w.opts.readOnly {
		w.migration.migrated = true
	}
	if version == 0 {
		return
	}
	if w.migration.fromFormat == 0 || version < w.migration.fromFormat {
		w.migration.fromFormat = version
	}
}

// captureMigrationEvidence folds every old-version flag still visible after the
// current recovery or migration step into the observation. Old-version flags
// are cleared by successful migrations, so Open calls this both right after
// recover and again after every migration step. | captureMigrationEvidence 把
// 当前恢复或迁移步骤后仍可见的旧版本标志合并进观测。成功迁移会清除旧版本标志，
// 因此 Open 在 recover 之后以及全部迁移步骤之后各调用一次。
func (w *WAL) captureMigrationEvidence() {
	sawOld := false
	noteFormat := func(version uint16) {
		sawOld = true
		if version != 0 && (w.migration.fromFormat == 0 || version < w.migration.fromFormat) {
			w.migration.fromFormat = version
		}
	}
	if w.meta != nil && w.meta.sawOldVersion {
		noteFormat(w.meta.oldVersion)
	}
	if w.anchorFile != nil && w.anchorFile.sawOldVersion {
		noteFormat(w.anchorFile.oldVersion)
	}
	if w.hwm != nil && w.hwm.sawOldVersion {
		noteFormat(w.hwm.oldVersion)
	}
	if w.manifest != nil && w.manifest.sawOldFormat {
		sawOld = true
	}
	if w.manifest != nil && w.manifest.sawOldDataVersion {
		sawOld = true
		// The manifest decoder rejects versions below the compatibility window,
		// so the lowest accepted old data version is the strongest fact a
		// surviving record proves. With BackupDataVersion 2 that is exactly 1. |
		// MANIFEST 解码会拒绝兼容窗口以下的数据版本，因此兼容窗口内最低的旧数据
		// 版本是幸存记录能证明的最强事实；BackupDataVersion 为 2 时恰好是 1。
		if w.migration.fromData == 0 {
			w.migration.fromData = MinCompatibleBackupDataVersion()
		}
	}
	if w.sawOldSidecars {
		// Sidecars found by recovery's directory scan carry no version here;
		// detectOldSidecars records the exact version through
		// noteOldFormatVersion. | 恢复目录扫描发现的侧车在此没有版本号；
		// detectOldSidecars 会通过 noteOldFormatVersion 记录精确版本。
		noteFormat(0)
	}
	if !sawOld {
		return
	}
	if w.opts.readOnly {
		w.migration.pending = true
	} else {
		w.migration.migrated = true
	}
}

// finalizeMigrationReport records the target data version and computes the
// canonical digest. It runs at the end of Open, before any worker starts, so
// META, TAIL, the MANIFEST view and the segment list are quiescent. |
// finalizeMigrationReport 记录目标数据版本并计算规范摘要。它在 Open 末尾、任何
// worker 启动前运行，因此 META、TAIL、MANIFEST 视图与分段列表都处于静止状态。
func (w *WAL) finalizeMigrationReport() {
	w.migration.toData = w.currentBackupDataVersion()
	w.migration.digest = w.computeMigrationDigest()
}

// currentBackupDataVersion returns the data-semantics version the directory now
// carries. | currentBackupDataVersion 返回目录当前携带的数据语义版本。
func (w *WAL) currentBackupDataVersion() uint16 {
	if w.manifest != nil {
		return w.manifest.dataVersion()
	}
	return BackupDataVersion
}

// migrationDigestDomain separates this canonical hash from every other digest
// in the package. | migrationDigestDomain 把该规范摘要与包内其它摘要区分开。
const migrationDigestDomain = "ydx-wal-migration-report-v1"

// computeMigrationDigest hashes the post-Open migration state: manifest view
// (through digestManifestData), META, TAIL and live segment summaries. Per-file
// generation counters are deliberately excluded because a migration advances
// them without changing semantic state; createdNano is also excluded because
// it is a local timestamp. | computeMigrationDigest 对 Open 完成后的迁移状态做
// 哈希：MANIFEST 视图（经 digestManifestData）、META、TAIL 与活动段摘要。按文件
// 的代次计数被有意排除，因为迁移会推进它们而不改变语义状态；createdNano 同样被
// 排除，它是本地时间戳。
func (w *WAL) computeMigrationDigest() string {
	h := sha256.New()
	var scratch [8]byte
	put := func(v uint64) {
		binary.LittleEndian.PutUint64(scratch[:], v)
		_, _ = h.Write(scratch[:])
	}
	put16 := func(v uint16) {
		binary.LittleEndian.PutUint16(scratch[:2], v)
		_, _ = h.Write(scratch[:2])
	}
	putBool := func(v bool) {
		if v {
			put(1)
			return
		}
		put(0)
	}
	_, _ = h.Write([]byte(migrationDigestDomain))
	put16(FormatVersion)
	put16(w.currentBackupDataVersion())
	_, _ = h.Write(w.walID[:])
	if w.manifest != nil {
		data := w.manifest.snapshot()
		digest, _ := digestManifestData(data)
		_, _ = h.Write(digest[:])
		put16(w.manifest.dataVersion())
		putBool(w.manifest.hasDataVersionEvidence())
		put(w.manifest.segmentCount())
	} else {
		digest, _ := digestManifestData(newManifestData())
		_, _ = h.Write(digest[:])
		put16(BackupDataVersion)
		putBool(false)
		put(0)
	}
	if w.meta != nil && w.meta.hasState {
		st := w.meta.state
		_, _ = h.Write(st.walID[:])
		put(st.firstLSN)
		put(st.nextLSN)
		put(st.commitSeq)
		put(st.gapFloor)
		put(uint64(st.activeKeyID))
		put(st.activeKeyKCV)
		put(uint64(st.flags))
	} else {
		put(0)
	}
	if w.hwm != nil && w.hwm.has {
		st := w.hwm.state
		_, _ = h.Write(st.walID[:])
		put(st.firstLSN)
		put(st.nextLSN)
		put(st.commitSeq)
		put(uint64(st.flags))
	} else {
		put(0)
	}
	w.mu.RLock()
	segments := append([]*segment(nil), w.segments...)
	w.mu.RUnlock()
	put(uint64(len(segments)))
	for _, seg := range segments {
		seg.metaMu.RLock()
		put(seg.seq)
		put(seg.baseLSN)
		put(seg.lastLSN)
		put(uint64(seg.size))
		put(seg.recordCount)
		put(uint64(seg.crc))
		put(seg.commitSeq)
		seg.metaMu.RUnlock()
	}
	return hex.EncodeToString(h.Sum(nil))
}

// complete reports whether the report proves the directory reached its target
// versions. | complete 报告该目录是否已证明达到目标版本。
func (r MigrationReport) complete() bool {
	if r.Pending {
		return false
	}
	if r.FromFormatVersion != 0 && r.FromFormatVersion < r.ToFormatVersion && !r.Migrated {
		return false
	}
	if r.FromBackupDataVersion != 0 && r.FromBackupDataVersion < r.ToBackupDataVersion && !r.Migrated {
		return false
	}
	return true
}

// CompareMigrationReports verifies that a set of per-replica reports agrees on
// the target container and backup data versions and that every report proves a
// completed migration. It is the cross-replica upgrade gate an upper layer such
// as raft calls after collecting one report from every replica; reports for
// different groups must be compared separately. The manifest digest, walID,
// LSNs and segment layout are deliberately not compared: independently created
// replicas differ in all of them, and log/state-machine consistency remains the
// consensus layer's responsibility. An empty or single-element slice passes
// after the per-report checks. A mismatch or incomplete migration returns
// ErrMigrationMismatch. | CompareMigrationReports 校验一组按副本采集的报告在目标
// 容器与备份数据版本上一致，且每份报告证明迁移已完成。它是上层（如 raft）从每个
// 副本收集一份报告后调用的跨副本升级门禁；不同组的报告必须分开比较。MANIFEST
// 摘要、walID、LSN 与分段布局故意不比较：独立创建的副本在这些字段上全都不同，日志
// 与状态机一致性仍由共识层负责。空切片或单元素切片在逐报告校验后通过。版本不一致
// 或迁移未完成返回 ErrMigrationMismatch。
func CompareMigrationReports(reports []MigrationReport) error {
	for i, report := range reports {
		if report.ToFormatVersion == 0 || report.ToBackupDataVersion == 0 {
			return errs.Detail(ErrMigrationMismatch,
				"replica %[1]d has an empty migration report | 副本 %[1]d 的迁移报告为空", i)
		}
		if !report.complete() {
			return errs.Detail(ErrMigrationMismatch,
				"replica %[1]d has an incomplete migration: from format/data version %[2]d/%[3]d to %[4]d/%[5]d, migrated=%[6]t pending=%[7]t | 副本 %[1]d 的迁移未完成：格式/数据版本从 %[2]d/%[3]d 到 %[4]d/%[5]d，migrated=%[6]t pending=%[7]t",
				i, report.FromFormatVersion, report.FromBackupDataVersion,
				report.ToFormatVersion, report.ToBackupDataVersion, report.Migrated, report.Pending)
		}
		if i == 0 {
			continue
		}
		first := reports[0]
		if report.ToFormatVersion != first.ToFormatVersion || report.ToBackupDataVersion != first.ToBackupDataVersion {
			return errs.Detail(ErrMigrationMismatch,
				"replica %[1]d is at format/data version %[2]d/%[3]d, replica 0 is at %[4]d/%[5]d | 副本 %[1]d 的格式/数据版本为 %[2]d/%[3]d，副本 0 为 %[4]d/%[5]d",
				i, report.ToFormatVersion, report.ToBackupDataVersion,
				first.ToFormatVersion, first.ToBackupDataVersion)
		}
	}
	return nil
}

// CompareMigrationReportGroups is CompareMigrationReports for one map per
// replica, keyed by a caller-defined group identifier. Every replica must
// contain every group; a group missing from any replica is an error, so a
// stopped or never-started replica cannot silently pass the gate. Groups are
// compared independently. | CompareMigrationReportGroups 是面向“每个副本一份
// 组映射”的 CompareMigrationReports，键由调用方定义。每个副本必须包含每个组；任一
// 副本缺少某组即报错，因此已停止或从未启动的副本无法静默通过门禁。各组独立比较。
func CompareMigrationReportGroups[K comparable](replicas ...map[K]MigrationReport) error {
	if len(replicas) == 0 {
		return nil
	}
	seen := make(map[K]struct{})
	for _, reports := range replicas {
		for id := range reports {
			seen[id] = struct{}{}
		}
	}
	for id := range seen {
		batch := make([]MigrationReport, len(replicas))
		for i, reports := range replicas {
			report, ok := reports[id]
			if !ok {
				return errs.Detail(ErrMigrationMismatch,
					"group %v is missing from replica %d | 组 %v 在副本 %d 中缺失", id, i, id, i)
			}
			batch[i] = report
		}
		if err := CompareMigrationReports(batch); err != nil {
			return err
		}
	}
	return nil
}
