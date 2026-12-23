// Package legacy migrates raft/v0.1.9 YDRWAL01 write-ahead logs into the current
// ydx/wal directory format. | Package legacy 把 raft/v0.1.9 的 YDRWAL01 预写日志
// 迁移为当前 ydx/wal 目录格式。
//
// # Legacy container | 旧容器
//
// A legacy segment is an append-only file named %020d.wal. It starts with the
// eight-byte ASCII magic "YDRWAL01" and then repeats: a four-byte little-endian
// payload length, a four-byte little-endian CRC32C (Castagnoli) over the whole
// payload, a one-byte record type fixed at 1, and the batch payload. The batch
// payload is byte-identical to the current raft encodeWALBatch output, so
// migration copies payload[1:] verbatim into one ydx/wal record and never
// re-encodes entries. | 旧分段是名为 %020d.wal 的只追加文件，以八字节 ASCII 魔数
// "YDRWAL01" 开头，随后重复：四字节小端负载长度、覆盖整个负载的四字节小端 CRC32C
// （Castagnoli）、固定为 1 的一字节记录类型，以及批次负载。批次负载与当前 raft
// 的 encodeWALBatch 输出逐字节一致，因此迁移把 payload[1:] 原样复制为一条
// ydx/wal 记录，从不重新编码日志项。
//
// # Guarantees | 保证
//
// The source directory is opened read-only and never modified. Every segment
// magic, length, CRC32C, record type, batch flag, entry bound and replay rule is
// validated. Segment sequence gaps are allowed because compaction deletes whole
// segments, but entry indexes must replay without gaps. Only an incomplete
// record or segment header at the end of the highest numbered segment may be
// skipped, and only when tail truncation is enabled; a bad CRC, length, type or
// batch always fails. | 源目录只以只读方式打开，绝不修改。逐段校验魔数、长度、
// CRC32C、记录类型、批次 flags、日志项边界与重放规则。允许分段序号缺口，因为压缩
// 会整段删除；但日志项索引必须无缺口地重放。只有最高序号分段末尾不完整的记录或
// 段头可以跳过，并且仅在启用尾部截断时；坏 CRC、长度、类型或批次始终失败。
//
// A new WAL is built in a staging directory next to dst with ydx/wal's public
// Open, AppendDirect and Sync API, so it always uses whichever format version
// the linked ydx/wal writes. The staging WAL is closed, reopened read-only, and
// verified: LSNs must be contiguous from the base assigned by ydx/wal, every
// payload SHA-256 must match the source record, and the replayed HardState,
// snapshot marker and entries must be identical. Only then is the staging
// directory renamed to dst. On any failure dst stays absent and the staging
// directory is removed. | 新 WAL 在 dst 的兄弟暂存目录中通过 ydx/wal 公开的
// Open、AppendDirect 与 Sync API 构建，因此始终使用所链接 ydx/wal 写出的格式版本。
// 暂存 WAL 关闭后以只读方式重新打开并校验：LSN 必须从 ydx/wal 分配的基点连续，
// 每条负载 SHA-256 必须与源记录一致，重放出的 HardState、快照标记与日志项必须
// 完全相同。只有全部通过才把暂存目录重命名为 dst。任何失败都保持 dst 不存在并
// 删除暂存目录。
//
// # Snapshots | 快照
//
// Legacy YDRSNP01 images (versions 1 and 2) are validated and can be copied with
// WithSnapshotDir. If the source contains snapshots, an explicit policy is
// required: either copy them or call WithIgnoreSnapshots. A WAL marker without
// its image fails unless WithAllowMissingSnapshots is set. When the result is
// handed to raft, place the WAL directory at <raft-root>/wal and the copied
// snapshot directory at <raft-root>/snapshots, or point FileStorageOptions at
// both explicitly. | 旧 YDRSNP01 镜像（版本 1 与 2）会被校验，并可通过
// WithSnapshotDir 复制。源中存在快照时必须显式选择策略：复制它们或调用
// WithIgnoreSnapshots。WAL 标记缺少镜像时会失败，除非设置
// WithAllowMissingSnapshots。交给 raft 时，把 WAL 目录放在 <raft-root>/wal，把
// 复制出的快照目录放在 <raft-root>/snapshots，或显式设置 FileStorageOptions 的
// 两个路径。
//
// # Library usage | 库用法
//
//	report, err := legacy.Migrate(ctx, "/var/lib/raft", "/var/lib/raft-new", legacy.WithSnapshotDir("/var/lib/raft-new-snapshots"))
//	if err != nil {
//		return err
//	}
//	fmt.Println(report.Records, report.SourceSHA256 == report.DestinationSHA256)
//
// # Command usage | 命令用法
//
// The module also ships an executable entry point under cmd/main. Build it as
// ydxwal-migrate; it uses the same API and prints the report as JSON: | 模块还在
// cmd/main 提供可执行入口。把它构建为 ydxwal-migrate，它与库使用同一 API 并以
// JSON 输出报告：
//
//	go build -o ydxwal-migrate ./cmd/main
//	./ydxwal-migrate -src /var/lib/raft -dst /var/lib/raft-new \
//	    -snapshot-dir /var/lib/raft-new-snapshots
//
// The package performs no network or external-service access and is pure Go.
// | 本包不访问网络或外部服务，且为纯 Go 实现。
package legacy
