package wal

import "github.com/shibingli/ydx/errs"

// backup data-version migration. | 备份数据版本迁移。
//
// A backup carries BackupDataVersion, independent of the container
// FormatVersion. When a build raises BackupDataVersion it must keep a converter
// for every version inside the compatibility window so a writable Open and a
// restore can upgrade old data instead of failing closed. v1→v2 is an identity
// conversion: v2 only adds persisted witnesses and enforcement, without
// changing any field meaning or restore rule.
//
// A converter may only promote data to the version this build writes. Targeting
// any other version is ErrUnsupported rather than a silent down- or cross-grade,
// and every boundary (zero, current, inside the window without a converter,
// future) fails closed instead of panicking.
//
// 备份携带独立于容器 FormatVersion 的 BackupDataVersion。构建提升该版本时，必须
// 为兼容窗口内的每个旧版本保留转换器，使可写 Open 与恢复能够升级旧数据，而不是
// 失败关闭。v1→v2 是恒等转换：v2 只增加持久见证与强制校验，不改变任何字段含义或
// 恢复规则。
//
// 转换器只允许把数据提升到本构建写出的版本。目标为其它版本时返回 ErrUnsupported，
// 而不是静默降级或跨级；零、当前、窗口内无转换器与未来版本等边界一律失败关闭，
// 不会 panic。

// backupDataVersionNeedsEvidenceFrom is the first data version whose semantics
// differ from its predecessor. v2 is an identity of v1, so a WAL without a
// MANIFEST record may still label a backup v2; later versions require durable
// evidence before capture. | backupDataVersionNeedsEvidenceFrom 是首个语义不同于
// 前一版本的数据版本。v2 与 v1 是恒等关系，因此没有 MANIFEST 记录的 WAL 仍可把
// 备份标记为 v2；更晚的版本在捕获前必须有持久证据。
const backupDataVersionNeedsEvidenceFrom uint16 = 3

// backupCaptureDataVersion resolves the data version a capture may label and
// enforces the durable-evidence gate. Versions at or above
// backupDataVersionNeedsEvidenceFrom have semantics that differ from their
// predecessor, so a missing MANIFEST or one without a persisted data-version
// witness fails closed. A version below that gate is an identity of v1 and may
// be written without evidence. A manifest view at any non-current data version
// is also rejected: current data must never be relabelled. |
// backupCaptureDataVersion 解析捕获可标记的数据版本并执行持久证据门禁。达到
// backupDataVersionNeedsEvidenceFrom 的版本语义不同于前一版本，因此 MANIFEST
// 缺失或没有持久数据版本见证时失败关闭；低于该门禁的版本与 v1 恒等，可无证据
// 写出。MANIFEST 视图不是当前数据版本时同样拒绝：绝不用其它版本重标当前数据。
func backupCaptureDataVersion(version uint16, m *manifest) (uint16, error) {
	if version >= backupDataVersionNeedsEvidenceFrom &&
		(m == nil || !m.hasDataVersionEvidence()) {
		return 0, errs.Detail(ErrUnsupported,
			"backup data version %[1]d requires durable MANIFEST evidence | 备份数据版本 %[1]d 需要 MANIFEST 持久证据", version)
	}
	dataVersion := version
	if m != nil {
		dataVersion = m.dataVersion()
	}
	if dataVersion != version {
		return 0, errs.Detail(ErrUnsupported,
			"backup data version %[1]d is not the current %[2]d | 备份数据版本 %[1]d 不是当前 %[2]d",
			dataVersion, version)
	}
	return dataVersion, nil
}

// checkBackupDataConversionTarget rejects a conversion that would not land on
// the version this build writes. | checkBackupDataConversionTarget 拒绝没有落到
// 本构建写出版本的转换。
func checkBackupDataConversionTarget(to uint16) error {
	if to != BackupDataVersion {
		return errs.Detail(ErrUnsupported,
			"backup data conversion target %[1]d is not the current %[2]d | 备份数据转换目标 %[1]d 不是当前版本 %[2]d",
			to, BackupDataVersion)
	}
	return nil
}

// convertManifestDataVersionTo upgrades a manifest view from one data version
// to another. Only the current version is a valid target; an out-of-window or
// future source, or a source without a converter, is ErrUnsupported. |
// convertManifestDataVersionTo 把 MANIFEST 视图从一个数据版本升级到另一个。
// 只有当前版本是合法目标；窗口外或未来的来源、以及没有转换器的来源都返回
// ErrUnsupported。
func convertManifestDataVersionTo(data manifestData, from, to uint16) (manifestData, error) {
	if err := checkBackupDataConversionTarget(to); err != nil {
		return manifestData{}, err
	}
	if from == to {
		return data, nil
	}
	if err := checkBackupDataVersion(from); err != nil {
		return manifestData{}, err
	}
	switch from {
	case 1:
		// v1→v2: no semantic change, add the persisted witness. |
		// v1→v2：无语义变化，补充持久见证。
		data.dataVersion = to
		data.dataVersionSet = true
		return data, nil
	default:
		return manifestData{}, errs.Detail(ErrUnsupported,
			"no MANIFEST converter from backup data version %[1]d to %[2]d | 没有从备份数据版本 %[1]d 到 %[2]d 的 MANIFEST 转换器",
			from, to)
	}
}

// convertManifestDataVersion upgrades a manifest view to BackupDataVersion. |
// convertManifestDataVersion 把 MANIFEST 视图升级到 BackupDataVersion。
func convertManifestDataVersion(data manifestData, from uint16) (manifestData, error) {
	return convertManifestDataVersionTo(data, from, BackupDataVersion)
}

// convertBackupSetDataVersionTo upgrades a backup set from one data version to
// another. Only the current version is a valid target; an out-of-window or
// future source, or a source without a converter, is ErrUnsupported. |
// convertBackupSetDataVersionTo 把备份集从一个数据版本升级到另一个。只有当前
// 版本是合法目标；窗口外或未来的来源、以及没有转换器的来源都返回 ErrUnsupported。
func convertBackupSetDataVersionTo(set BackupSet, from, to uint16) (BackupSet, error) {
	if err := checkBackupDataConversionTarget(to); err != nil {
		return BackupSet{}, err
	}
	if from == to {
		return set, nil
	}
	if err := checkBackupDataVersion(from); err != nil {
		return BackupSet{}, err
	}
	switch from {
	case 1:
		// v1→v2: no semantic change, relabel with the converted witness. |
		// v1→v2：无语义变化，以转换后的见证重标。
		set.DataVersion = to
		return set, nil
	default:
		return BackupSet{}, errs.Detail(ErrUnsupported,
			"no backup converter from data version %[1]d to %[2]d | 没有从数据版本 %[1]d 到 %[2]d 的备份转换器",
			from, to)
	}
}

// convertBackupSetDataVersion upgrades a backup set to BackupDataVersion. |
// convertBackupSetDataVersion 把备份集升级到 BackupDataVersion。
func convertBackupSetDataVersion(set BackupSet, from uint16) (BackupSet, error) {
	return convertBackupSetDataVersionTo(set, from, BackupDataVersion)
}
