// Command ydxwal-migrate converts a legacy raft YDRWAL01 WAL directory into the
// current ydx/wal format. | 命令 ydxwal-migrate 把旧 raft YDRWAL01 WAL 目录转换为
// 当前 ydx/wal 格式。
package main

import (
	"context"
	"flag"
	"os"
	"os/signal"

	"github.com/shibingli/ydx/json"
	"github.com/shibingli/ydx/wal/legacy"
)

// main parses flags and runs the migration. | main 解析参数并执行迁移。
func main() {
	var (
		src             = flag.String("src", "", "legacy WAL directory or raft storage root | 旧 WAL 目录或 raft 存储根")
		dst             = flag.String("dst", "", "new WAL directory; must not exist | 新 WAL 目录，必须不存在")
		snapshotDir     = flag.String("snapshot-dir", "", "copy validated legacy snapshots here | 把已校验旧快照复制到此处")
		reportFile      = flag.String("report", "MIGRATION.json", "report name inside dst, empty disables it | dst 内报告名，空值禁用")
		strictTail      = flag.Bool("strict-tail", false, "reject an incomplete trailing record | 拒绝尾部不完整记录")
		ignoreSnapshots = flag.Bool("ignore-snapshots", false, "migrate WAL only, leave snapshots to the operator | 只迁移 WAL，快照由运维处理")
		allowMissing    = flag.Bool("allow-missing-snapshots", false, "allow a marker without its image | 允许标记缺少镜像")
		maxSegment      = flag.Int64("max-segment-bytes", 0, "source segment size limit, 0 uses the default | 源分段大小上限，0 使用默认值")
		maxSnapshot     = flag.Int64("max-snapshot-bytes", 0, "source snapshot size limit, 0 uses the default | 源快照大小上限，0 使用默认值")
	)
	flag.Parse()
	if *src == "" || *dst == "" {
		os.Stderr.WriteString("ydxwal-migrate: -src and -dst are required\n")
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	opts := []legacy.Option{
		legacy.WithAllowTailTruncation(!*strictTail),
		legacy.WithIgnoreSnapshots(*ignoreSnapshots),
		legacy.WithAllowMissingSnapshots(*allowMissing),
		legacy.WithReportFile(*reportFile),
	}
	if *snapshotDir != "" {
		opts = append(opts, legacy.WithSnapshotDir(*snapshotDir))
	}
	if *maxSegment > 0 {
		opts = append(opts, legacy.WithMaxSegmentBytes(*maxSegment))
	}
	if *maxSnapshot > 0 {
		opts = append(opts, legacy.WithMaxSnapshotBytes(*maxSnapshot))
	}
	report, err := legacy.Migrate(ctx, *src, *dst, opts...)
	if err != nil {
		os.Stderr.WriteString("ydxwal-migrate: " + err.Error() + "\n")
		os.Exit(1)
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		os.Stderr.WriteString("ydxwal-migrate: encode report: " + err.Error() + "\n")
		os.Exit(1)
	}
	data = append(data, '\n')
	if _, err := os.Stdout.Write(data); err != nil {
		os.Exit(1)
	}
}
