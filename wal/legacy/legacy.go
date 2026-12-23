package legacy

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/wal"
)

// options is the normalized Migrate configuration. | options 是归一化的 Migrate
// 配置。
type options struct {
	snapshotDir          string
	reportFile           string
	maxSegmentBytes      int64
	maxSnapshotBytes     int64
	allowTailTruncation  bool
	ignoreSnapshots      bool
	allowMissingSnapshot bool
}

// defaultOptions returns the fail-closed defaults. | defaultOptions 返回失败关闭的
// 默认值。
func defaultOptions() options {
	return options{
		reportFile:          "MIGRATION.json",
		maxSegmentBytes:     defaultMaxSegmentBytes,
		maxSnapshotBytes:    defaultMaxSnapshotBytes,
		allowTailTruncation: true,
	}
}

// Option customizes Migrate. | Option 定制 Migrate。
type Option func(*options)

// WithAllowTailTruncation controls whether an incomplete record or segment
// header at the end of the highest numbered segment is skipped. It defaults to
// true, matching raft/v0.1.9 recovery. A bad CRC, length, type or batch is never
// tolerated. | WithAllowTailTruncation 控制是否跳过最高序号分段末尾不完整的记录
// 或段头。默认 true，与 raft/v0.1.9 恢复一致；CRC、长度、类型或批次错误永不
// 容忍。
func WithAllowTailTruncation(allow bool) Option {
	return func(o *options) { o.allowTailTruncation = allow }
}

// WithIgnoreSnapshots migrates the WAL without reading, validating or copying
// any snapshot image. It is required when a WAL references snapshots that the
// operator will handle separately. | WithIgnoreSnapshots 迁移 WAL 而不读取、校验或
// 复制任何快照镜像。当 WAL 引用由运维单独处理的快照时必须显式使用。
func WithIgnoreSnapshots(ignore bool) Option {
	return func(o *options) { o.ignoreSnapshots = ignore }
}

// WithAllowMissingSnapshots permits a snapshot marker whose image is absent
// from the source snapshot directory. It does not permit malformed images. |
// WithAllowMissingSnapshots 允许快照标记对应的镜像不在源快照目录中；它不允许
// 格式错误的镜像。
func WithAllowMissingSnapshots(allow bool) Option {
	return func(o *options) { o.allowMissingSnapshot = allow }
}

// WithSnapshotDir copies every validated legacy snapshot image into dir. The
// directory must not exist; it is published only after all images are verified.
// | WithSnapshotDir 把所有已校验旧快照镜像复制到 dir。该目录必须不存在，并且只在
// 全部镜像校验通过后发布。
func WithSnapshotDir(dir string) Option {
	return func(o *options) { o.snapshotDir = dir }
}

// WithReportFile sets the report file name inside the migrated WAL directory.
// It must be a base name. An empty name disables the report. The default is
// MIGRATION.json. | WithReportFile 设置迁移后 WAL 目录内的报告文件名。它必须是
// 基本文件名；空名称禁用报告；默认 MIGRATION.json。
func WithReportFile(name string) Option {
	return func(o *options) { o.reportFile = name }
}

// WithMaxSegmentBytes bounds one source segment file. The default is one GiB,
// which covers the 64 MiB rotation target plus one 256 MiB legacy record. |
// WithMaxSegmentBytes 限制单个源分段文件。默认一 GiB，足以覆盖 64 MiB 轮转目标
// 加一条 256 MiB 旧记录。
func WithMaxSegmentBytes(n int64) Option {
	return func(o *options) { o.maxSegmentBytes = n }
}

// WithMaxSnapshotBytes bounds one source snapshot image. The default is four
// GiB. | WithMaxSnapshotBytes 限制单个源快照镜像，默认四 GiB。
func WithMaxSnapshotBytes(n int64) Option {
	return func(o *options) { o.maxSnapshotBytes = n }
}

// SnapshotReport records one copied legacy snapshot image. |
// SnapshotReport 记录一个已复制的旧快照镜像。
type SnapshotReport struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// Report summarizes one successful migration. SourceSHA256 and
// DestinationSHA256 are the SHA-256 of the concatenated per-record payload
// digests, so equal values prove every record payload survived byte-for-byte. |
// Report 汇总一次成功迁移。SourceSHA256 与 DestinationSHA256 是逐记录负载摘要
// 拼接后的 SHA-256；两值相等即证明每条记录负载都逐字节保留。
type Report struct {
	SourceWALDir      string           `json:"source_wal_dir"`
	DestinationWALDir string           `json:"destination_wal_dir"`
	SnapshotDir       string           `json:"snapshot_dir,omitempty"`
	SourceSHA256      string           `json:"source_sha256"`
	DestinationSHA256 string           `json:"destination_sha256"`
	Snapshots         []SnapshotReport `json:"snapshots,omitempty"`
	Segments          int              `json:"segments"`
	EmptySegments     int              `json:"empty_segments"`
	Records           int              `json:"records"`
	RecordBytes       int64            `json:"record_bytes"`
	TornTailBytes     int64            `json:"torn_tail_bytes,omitempty"`
	FirstLSN          uint64           `json:"first_lsn"`
	LastLSN           uint64           `json:"last_lsn"`
	IgnoredSnapshots  bool             `json:"ignored_snapshots,omitempty"`
}

// Migrate converts a legacy raft/v0.1.9 YDRWAL01 directory into a current
// ydx/wal directory. src may be the legacy WAL directory or a raft storage root
// containing wal/. It is always opened read-only. A new WAL is built in a
// sibling staging directory, reopened and verified record by record, and only
// then renamed to dst. Any failure removes the staging directory and leaves dst
// absent or unchanged. | Migrate 把 raft/v0.1.9 的 YDRWAL01 目录转换为当前
// ydx/wal 目录。src 可以是旧 WAL 目录或包含 wal/ 的 raft 存储根，始终只读。新
// WAL 在兄弟暂存目录中构建，逐条重新打开校验后才重命名为 dst。任何失败都会删除
// 暂存目录，并保持 dst 不存在或原状。
func Migrate(ctx context.Context, src, dst string, opts ...Option) (Report, error) {
	o := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if err := o.validate(); err != nil {
		return Report{}, err
	}
	if err := checkContext(ctx); err != nil {
		return Report{}, err
	}
	if strings.TrimSpace(src) == "" || strings.TrimSpace(dst) == "" {
		return Report{}, errs.Detail(ErrInvalidOptions, "src and dst are required")
	}
	layout, err := discoverSource(src)
	if err != nil {
		return Report{}, err
	}
	dstRaw, err := filepath.Abs(dst)
	if err != nil {
		return Report{}, errs.WrapDetail(err, ErrInvalidOptions, "resolve destination %q", dst)
	}
	dstAbs := resolvePath(dstRaw)
	snapRaw := ""
	snapDstAbs := ""
	if o.snapshotDir != "" {
		snapRaw, err = filepath.Abs(o.snapshotDir)
		if err != nil {
			return Report{}, errs.WrapDetail(err, ErrInvalidOptions, "resolve snapshot dir %q", o.snapshotDir)
		}
		snapDstAbs = resolvePath(snapRaw)
	}
	if err := checkSeparation(layout, dstAbs, snapDstAbs); err != nil {
		return Report{}, err
	}
	if err := ensureAbsent(dstRaw); err != nil {
		return Report{}, err
	}
	if err := ensureAbsent(dstAbs); err != nil {
		return Report{}, err
	}
	if snapDstAbs != "" {
		if err := ensureAbsent(snapRaw); err != nil {
			return Report{}, err
		}
		if err := ensureAbsent(snapDstAbs); err != nil {
			return Report{}, err
		}
	}
	segs, err := listSegments(layout, o.maxSegmentBytes)
	if err != nil {
		return Report{}, err
	}
	var snaps []snapshotFile
	if !o.ignoreSnapshots {
		snaps, err = collectSnapshots(ctx, layout, o)
		if err != nil {
			return Report{}, err
		}
		if len(snaps) > 0 && snapDstAbs == "" {
			return Report{}, errs.Detail(ErrSnapshotHandling,
				"%d legacy snapshots under %q; use WithSnapshotDir or WithIgnoreSnapshots",
				len(snaps), layout.snapDir)
		}
	} else if snapDstAbs != "" {
		return Report{}, errs.Detail(ErrInvalidOptions,
			"WithIgnoreSnapshots conflicts with a snapshot destination")
	}
	if snapDstAbs != "" {
		if err := ensureAbsent(snapDstAbs); err != nil {
			return Report{}, err
		}
	}

	staging, err := makeStaging(dstAbs)
	if err != nil {
		return Report{}, err
	}
	success := false
	snapStaging := ""
	snapPublished := ""
	defer func() {
		if success {
			return
		}
		_ = os.RemoveAll(staging)
		if snapStaging != "" {
			_ = os.RemoveAll(snapStaging)
		}
		if snapPublished != "" {
			_ = os.RemoveAll(snapPublished)
		}
	}()

	log, err := wal.Open(staging,
		wal.WithSyncPolicy(wal.SyncNever()),
		wal.WithCheckpointBytes(1<<40),
		wal.WithMaxRecordBytes(legacyMaxRecord+4096),
	)
	if err != nil {
		return Report{}, errs.WrapDetail(err, ErrDestinationIO, "open staging WAL")
	}
	closed := false
	defer func() {
		if !closed {
			_ = log.Close()
		}
	}()
	nextLSN := uint64(0)
	haveLSN := false
	stats, err := scanSegments(ctx, segs, o, func(rec legacyRecord) error {
		lsn, err := log.AppendDirect(ctx, wal.Record{Data: rec.batchRaw})
		if err != nil {
			return errs.WrapDetail(err, ErrDestinationIO,
				"append record at segment %d offset %d", rec.seq, rec.offset)
		}
		if haveLSN && lsn != nextLSN {
			return errs.Detail(ErrVerify, "append returned LSN %d, want %d", lsn, nextLSN)
		}
		nextLSN = lsn + 1
		haveLSN = true
		return nil
	})
	if err != nil {
		return Report{}, err
	}
	if err := log.Sync(); err != nil {
		return Report{}, errs.WrapDetail(err, ErrDestinationIO, "sync staging WAL")
	}
	if err := log.Close(); err != nil {
		return Report{}, errs.WrapDetail(err, ErrDestinationIO, "close staging WAL")
	}
	closed = true
	if !o.ignoreSnapshots {
		if err := checkSnapshotReference(stats.state.marker, snaps, o.allowMissingSnapshot); err != nil {
			return Report{}, err
		}
	}
	if snapDstAbs != "" && len(snaps) > 0 {
		snapStaging, err = makeStaging(snapDstAbs)
		if err != nil {
			return Report{}, err
		}
		for i := range snaps {
			if err := copySnapshot(ctx, snaps[i], snapStaging); err != nil {
				return Report{}, err
			}
		}
		if err := syncDir(snapStaging); err != nil {
			return Report{}, errs.WrapDetail(err, ErrDestinationIO, "sync snapshot staging")
		}
	}
	first, last, dstDigest, err := verifyDestination(ctx, staging, stats.hashes, stats.state)
	if err != nil {
		return Report{}, err
	}
	srcDigest := aggregateDigest(stats.hashes)
	if srcDigest != dstDigest {
		return Report{}, errs.Detail(ErrVerify, "aggregate payload SHA-256 differs")
	}
	report := Report{
		SourceWALDir:      layout.walDir,
		DestinationWALDir: dstAbs,
		SnapshotDir:       snapDstAbs,
		SourceSHA256:      hex.EncodeToString(srcDigest[:]),
		DestinationSHA256: hex.EncodeToString(dstDigest[:]),
		Segments:          stats.segments,
		EmptySegments:     stats.emptySegments,
		Records:           stats.records,
		RecordBytes:       stats.recordBytes,
		TornTailBytes:     stats.tornTailBytes,
		FirstLSN:          first,
		LastLSN:           last,
		IgnoredSnapshots:  o.ignoreSnapshots,
	}
	if stats.records == 0 {
		report.FirstLSN = 0
		report.LastLSN = 0
	}
	for i := range snaps {
		report.Snapshots = append(report.Snapshots, SnapshotReport{
			Name:   snaps[i].name,
			SHA256: hex.EncodeToString(snaps[i].digest[:]),
		})
	}
	if len(snaps) == 0 {
		// No image was copied, so no snapshot directory is published. |
		// 没有复制任何镜像，因此不会发布快照目录。
		report.SnapshotDir = ""
	}
	if err := writeReportFile(staging, o.reportFile, report); err != nil {
		return Report{}, err
	}
	if err := syncDir(staging); err != nil {
		return Report{}, errs.WrapDetail(err, ErrDestinationIO, "sync staging directory")
	}
	if snapStaging != "" {
		if err := ensureAbsent(snapDstAbs); err != nil {
			return Report{}, err
		}
		if err := os.Rename(snapStaging, snapDstAbs); err != nil {
			return Report{}, errs.WrapDetail(err, ErrDestinationIO, "publish snapshot dir %q", snapDstAbs)
		}
		snapPublished = snapDstAbs
		snapStaging = ""
	}
	if err := ensureAbsent(dstAbs); err != nil {
		return Report{}, err
	}
	if err := os.Rename(staging, dstAbs); err != nil {
		return Report{}, errs.WrapDetail(err, ErrDestinationIO, "publish %q", dstAbs)
	}
	success = true
	_ = syncDir(filepath.Dir(dstAbs))
	if snapPublished != "" {
		_ = syncDir(filepath.Dir(snapPublished))
	}
	return report, nil
}

// validate rejects option combinations that cannot be honored safely. |
// validate 拒绝无法安全满足的选项组合。
func (o options) validate() error {
	if o.maxSegmentBytes <= 0 {
		return errs.Detail(ErrInvalidOptions, "max segment bytes %d", o.maxSegmentBytes)
	}
	if o.maxSnapshotBytes <= 0 {
		return errs.Detail(ErrInvalidOptions, "max snapshot bytes %d", o.maxSnapshotBytes)
	}
	if o.reportFile != "" {
		if filepath.Base(o.reportFile) != o.reportFile ||
			o.reportFile == "." || o.reportFile == ".." ||
			strings.ContainsAny(o.reportFile, `/\`) {
			return errs.Detail(ErrInvalidOptions, "report file %q must be a base name", o.reportFile)
		}
	}
	return nil
}

// checkSeparation rejects destinations inside the source tree or containing it.
// | checkSeparation 拒绝位于源树内或包含源树的目标。
func checkSeparation(layout sourceLayout, dst, snapDst string) error {
	protected := []string{layout.root, layout.walDir}
	if layout.snapDir != "" {
		protected = append(protected, layout.snapDir)
	}
	for _, src := range protected {
		if pathWithin(src, dst) || pathWithin(dst, src) {
			return errs.Detail(ErrDestinationOverlap, "%q and %q overlap", src, dst)
		}
	}
	if snapDst == "" {
		return nil
	}
	for _, src := range protected {
		if pathWithin(src, snapDst) || pathWithin(snapDst, src) {
			return errs.Detail(ErrDestinationOverlap, "%q and %q overlap", src, snapDst)
		}
	}
	if pathWithin(dst, snapDst) || pathWithin(snapDst, dst) {
		return errs.Detail(ErrDestinationOverlap, "%q and %q overlap", dst, snapDst)
	}
	return nil
}

// pathWithin reports whether child is base or lies below it. |
// pathWithin 报告 child 是否为 base 或位于其下。
func pathWithin(base, child string) bool {
	rel, err := filepath.Rel(base, child)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// ensureAbsent requires path not to exist. | ensureAbsent 要求 path 不存在。
func ensureAbsent(path string) error {
	_, err := os.Lstat(path)
	if err == nil {
		return errs.Detail(ErrDestinationExists, "%q already exists", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return errs.WrapDetail(err, ErrDestinationIO, "stat %q", path)
	}
	return nil
}

// makeStaging creates a private sibling directory on the destination file
// system so the final rename stays atomic. | makeStaging 在目标文件系统上创建
// 私有兄弟目录，使最终重命名保持原子。
func makeStaging(dst string) (string, error) {
	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", errs.WrapDetail(err, ErrDestinationIO, "create parent %q", parent)
	}
	staging, err := os.MkdirTemp(parent, filepath.Base(dst)+".migrate-")
	if err != nil {
		return "", errs.WrapDetail(err, ErrDestinationIO, "create staging under %q", parent)
	}
	return staging, nil
}

// checkContext reports a canceled or expired context. | checkContext 报告已取消或
// 超时的上下文。
func checkContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

// resolvePath resolves symlinks in the longest existing prefix of path. |
// resolvePath 解析 path 最长已存在前缀中的符号链接。
func resolvePath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	parent := filepath.Dir(path)
	if parent == path {
		return path
	}
	return filepath.Join(resolvePath(parent), filepath.Base(path))
}
