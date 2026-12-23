package legacy

import "github.com/shibingli/ydx/errs"

// Sentinel errors returned by the legacy migration package. | 旧格式迁移包返回的哨兵错误。
var (
	// ErrInvalidOptions reports unusable option values or conflicting paths. |
	// ErrInvalidOptions 表示选项值不可用或路径冲突。
	ErrInvalidOptions = errs.New("legacy: invalid options | legacy：非法选项")

	// ErrInvalidSource reports a source that is not a readable directory holding
	// a legacy WAL. | ErrInvalidSource 表示源不是可读目录或未包含旧 WAL。
	ErrInvalidSource = errs.New("legacy: invalid source | legacy：源目录非法")

	// ErrUnsafeSource reports a symlink, non-regular file or path escape in the
	// source tree. | ErrUnsafeSource 表示源树中存在符号链接、非普通文件或路径逃逸。
	ErrUnsafeSource = errs.New("legacy: unsafe source entry | legacy：源目录项不安全")

	// ErrInvalidName reports a segment or snapshot file name that is not the
	// canonical legacy name. | ErrInvalidName 表示分段或快照文件名不是规范旧名称。
	ErrInvalidName = errs.New("legacy: invalid file name | legacy：文件名非法")

	// ErrEmptySource reports a source without any legacy segment file. |
	// ErrEmptySource 表示源中没有任何旧分段文件。
	ErrEmptySource = errs.New("legacy: source has no segments | legacy：源没有分段")

	// ErrCorrupt reports legacy bytes that violate the container or batch
	// format. | ErrCorrupt 表示旧字节违反容器或批次格式。
	ErrCorrupt = errs.New("legacy: corrupt legacy data | legacy：旧数据损坏")

	// ErrTooLarge reports a declared segment, record, entry or snapshot length
	// above the configured or legacy limit. | ErrTooLarge 表示声明的分段、记录、
	// 日志项或快照长度超过配置或旧格式上限。
	ErrTooLarge = errs.New("legacy: declared length is too large | legacy：声明长度过大")

	// ErrSourceChanged reports a source file whose size changed while it was
	// being read. | ErrSourceChanged 表示读取期间源文件大小发生变化。
	ErrSourceChanged = errs.New("legacy: source changed during migration | legacy：迁移期间源发生变化")

	// ErrDestinationExists reports an existing destination path. |
	// ErrDestinationExists 表示目标路径已存在。
	ErrDestinationExists = errs.New("legacy: destination exists | legacy：目标已存在")

	// ErrDestinationIO reports a destination staging, synchronization or rename
	// failure. | ErrDestinationIO 表示目标暂存、同步或重命名失败。
	ErrDestinationIO = errs.New("legacy: destination I/O failure | legacy：目标 I/O 失败")

	// ErrDestinationOverlap reports source and destination paths that overlap. |
	// ErrDestinationOverlap 表示源与目标路径重叠。
	ErrDestinationOverlap = errs.New("legacy: source and destination overlap | legacy：源与目标路径重叠")

	// ErrSnapshotHandling reports legacy snapshots that need an explicit policy. |
	// ErrSnapshotHandling 表示旧快照需要显式策略。
	ErrSnapshotHandling = errs.New("legacy: snapshots require an explicit policy | legacy：快照需要显式策略")

	// ErrSnapshotMissing reports a WAL snapshot marker without its image file. |
	// ErrSnapshotMissing 表示 WAL 快照标记缺少对应镜像文件。
	ErrSnapshotMissing = errs.New("legacy: referenced snapshot is missing | legacy：引用的快照缺失")

	// ErrSnapshotInvalid reports a malformed or damaged legacy snapshot image. |
	// ErrSnapshotInvalid 表示旧快照镜像格式错误或已损坏。
	ErrSnapshotInvalid = errs.New("legacy: invalid snapshot image | legacy：快照镜像非法")

	// ErrVerify reports a destination that failed post-write verification. |
	// ErrVerify 表示目标未通过写入后校验。
	ErrVerify = errs.New("legacy: destination verification failed | legacy：目标校验失败")
)
