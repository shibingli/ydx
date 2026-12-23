package wal

import "github.com/shibingli/ydx/errs"

// On-disk format version policy. | 磁盘格式版本策略。
//
// Every WAL artifact — segment headers, MANIFEST records, META slots, recovery
// anchors, TAIL slots, .idx sidecars, .bak markers and BACKUP.snap — stores the
// same FormatVersion. There are no per-artifact version numbers. Writers always
// emit the highest version this build knows; readers accept FormatVersion and
// the three previous minor versions and fail closed on anything older or newer.
//
// The formatFlagUnified bit distinguishes artifacts written by this unified
// scheme from pre-unification files. This repository carries no legacy data, so
// a file without the bit is rejected instead of being guessed at: artifacts
// from before the unification used scattered version numbers (META v3, sidecar
// v3, BACKUP.snap v8, ...) that cannot be mapped onto one sequence.
//
// 所有 WAL 产物——段头、MANIFEST 记录、META 槽、恢复锚点、TAIL 槽、.idx 侧车、
// .bak 标记与 BACKUP.snap——都存储同一个 FormatVersion，不再有按产物各自编号的
// 版本。写方总是写本构建已知的最高版本；读方接受当前版本与向前 3 个小版本，更旧或
// 更新一律失败关闭。
//
// formatFlagUnified 位用于区分统一方案写出的产物与统一之前的文件。本仓库不携带
// 历史数据，因此没有该位的文件直接拒绝，而不是猜测解释：统一之前的产物使用分散的
// 版本号（META v3、侧车 v3、BACKUP.snap v8 等），无法映射到单一序列。
const (
	// FormatVersion is the single on-disk format version written by this build.
	// Bumping it requires the migration path described in README (rewrite
	// mutable metadata, verify local digests, verify every replica, then switch)
	// and tests proving older versions migrate and verify; never bump the
	// constant alone. | FormatVersion 是本构建写入的唯一磁盘格式版本。提升它必须
	// 同时实现 README 中的迁移路径（重写可变元数据、校验本地摘要、逐副本校验后切换）
	// 与“旧版本可迁移且校验一致”的测试，不得只改常量。
	// Version 9 adds the authenticated MANIFEST: record flag bit 6 marks a
	// shard covered by a sibling .mac file, and every v9 record is bound to its
	// shard index, record index and active key ID by a truncated HMAC-SHA256. |
	// 版本 9 增加已认证 MANIFEST：记录标志 bit 6 表示该分片旁挂 .mac 文件，每条
	// v9 记录都由截断 HMAC-SHA256 绑定分片索引、记录索引与活动密钥 ID。
	FormatVersion uint16 = 9
	// FormatCompatibilityWindow is how many previous minor format versions a
	// reader accepts. | FormatCompatibilityWindow 是读方接受的向前小版本数。
	FormatCompatibilityWindow = 3
	// MinCompatibleFormatVersion is the lowest accepted version. |
	// MinCompatibleFormatVersion 是最低可接受版本。
	MinCompatibleFormatVersion = FormatVersion - FormatCompatibilityWindow

	// formatFlagUnified marks an artifact written after the version unification.
	// It is bit 15 in every artifact's flags field. | formatFlagUnified 标记版本
	// 统一之后写入的产物，位于每个产物 flags 字段的 bit 15。
	formatFlagUnified uint16 = 1 << 15
)

// Backup snapshots carry two independent versions. | 备份快照携带两个独立版本。
//
// FormatVersion describes the container layout: where fields sit, how the
// trailer is encoded, and how to parse the bytes. BackupDataVersion describes
// the semantics of the backed-up data: which LSN/high-water/gap/segment fields
// are meaningful and how restore interprets them. A layout change bumps
// FormatVersion; a semantic change bumps BackupDataVersion. When both change,
// both are bumped. Keeping them separate lets a data-semantics change ship
// without a new container layout, and a container change without pretending the
// restored data changed meaning.
//
// Writers always emit BackupDataVersion. Readers accept the current version and
// three previous minor data versions (at least 1) and fail closed with
// ErrUnsupported outside that window, exactly like the container format.
//
// FormatVersion 描述容器布局：字段位置、尾部编码与字节解析方式。BackupDataVersion
// 描述被备份数据的语义：哪些 LSN/高水位/缺口/分段字段有意义，以及恢复如何解释它们。
// 布局变化提升 FormatVersion；语义变化提升 BackupDataVersion；两者都变时同时提升。
// 分离后，数据语义变化不必改变容器布局，容器变化也不必假装恢复数据的含义变了。
//
// 写方总是写 BackupDataVersion；读方接受当前版本与向前 3 个小数据版本（最低 1），
// 窗口外以 ErrUnsupported 失败关闭，与容器格式一致。
const (
	// BackupDataVersion is the backup data-semantics version written by this
	// build. Version 2 adds persisted data-version witnesses and enforcement on
	// top of v1; the field meanings and restore rules are unchanged, so the
	// v1→v2 conversion is an identity migration. | BackupDataVersion 是本构建写入
	// 的备份数据语义版本。版本 2 在 v1 之上增加持久的数据版本见证与强制校验；字段
	// 含义与恢复规则不变，因此 v1→v2 是恒等迁移。
	BackupDataVersion uint16 = 2
	// BackupDataCompatibilityWindow is how many previous data versions a reader
	// accepts. | BackupDataCompatibilityWindow 是读方接受的向前数据版本数。
	BackupDataCompatibilityWindow = 3
)

// MinCompatibleBackupDataVersion is the lowest accepted backup data version.
// | MinCompatibleBackupDataVersion 是最低可接受的备份数据版本。
func MinCompatibleBackupDataVersion() uint16 {
	v, w := BackupDataVersion, uint16(BackupDataCompatibilityWindow)
	if v <= w {
		return 1
	}
	return v - w
}

// checkBackupDataVersion validates a backup snapshot's data-semantics version.
// | checkBackupDataVersion 校验备份快照的数据语义版本。
func checkBackupDataVersion(version uint16) error {
	if version > BackupDataVersion {
		return errs.Detail(ErrUnsupported,
			"backup data version %[1]d is newer than %[2]d | 备份数据版本 %[1]d 高于 %[2]d",
			version, BackupDataVersion)
	}
	if version < MinCompatibleBackupDataVersion() {
		return errs.Detail(ErrUnsupported,
			"backup data version %[1]d is older than the supported window [%[2]d,%[3]d] | 备份数据版本 %[1]d 低于支持窗口 [%[2]d,%[3]d]",
			version, MinCompatibleBackupDataVersion(), BackupDataVersion)
	}
	return nil
}

// checkFormatVersion validates one artifact's format version and unified marker.
// A version above FormatVersion carries fields this build cannot honor; a
// version below the window or an artifact without the unified marker predates
// the unified scheme. Both fail closed with ErrUnsupported. |
// checkFormatVersion 校验单个产物的格式版本与统一标记。高于 FormatVersion 的版本
// 含本构建无法兑现的字段；低于窗口或缺少统一标记的产物属于统一之前的格式。两者都以
// ErrUnsupported 失败关闭。
func checkFormatVersion(version, flags uint16) error {
	if version > FormatVersion {
		return errs.Detail(ErrUnsupported,
			"format version %[1]d is newer than %[2]d | 格式版本 %[1]d 高于 %[2]d",
			version, FormatVersion)
	}
	if version < MinCompatibleFormatVersion {
		return errs.Detail(ErrUnsupported,
			"format version %[1]d is older than the supported window [%[2]d,%[3]d] | 格式版本 %[1]d 低于支持窗口 [%[2]d,%[3]d]",
			version, MinCompatibleFormatVersion, FormatVersion)
	}
	if flags&formatFlagUnified == 0 {
		return errs.Detail(ErrUnsupported,
			"artifact predates the unified format version %[1]d; this repository carries no legacy format readers | 产物早于统一格式版本 %[1]d；本仓库不提供历史格式读取",
			FormatVersion)
	}
	return nil
}
