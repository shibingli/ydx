package raft

import (
	"errors"
	"testing"
	"time"

	"github.com/shibingli/ydx/wal"
)

// TestFileStorageMigrationReport verifies the optional MigrationReporter
// extension reports the WAL versions only after Load and stops after Close. |
// TestFileStorageMigrationReport 验证可选的 MigrationReporter 扩展只在 Load 后
// 报告 WAL 版本，Close 后停止报告。
func TestFileStorageMigrationReport(t *testing.T) {
	st, err := NewFileStorage(FileStorageOptions{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.MigrationReport(); ok {
		t.Fatal("report available before Load")
	}
	if _, err := st.Load(); err != nil {
		t.Fatal(err)
	}
	report, ok := st.MigrationReport()
	if !ok {
		t.Fatal("report unavailable after Load")
	}
	if report.ToFormatVersion != wal.FormatVersion {
		t.Fatalf("ToFormatVersion = %d, want %d", report.ToFormatVersion, wal.FormatVersion)
	}
	if report.ToBackupDataVersion != wal.BackupDataVersion {
		t.Fatalf("ToBackupDataVersion = %d, want %d", report.ToBackupDataVersion, wal.BackupDataVersion)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.MigrationReport(); ok {
		t.Fatal("report available after Close")
	}
}

// TestNodeHostMigrationReports verifies a NodeHost collects per-group reports
// and that wal.CompareMigrationReportGroups accepts two replicas at the same
// versions while rejecting a mismatched target. | TestNodeHostMigrationReports
// 验证 NodeHost 汇总每组报告，wal.CompareMigrationReportGroups 接受版本一致的两个
// 副本并拒绝不一致的目标。
func TestNodeHostMigrationReports(t *testing.T) {
	net := NewMemNetwork()
	defer net.Close()
	start := func(id NodeID) *NodeHost {
		tr, err := net.NewTransport(id)
		if err != nil {
			t.Fatal(err)
		}
		host, err := NewNodeHost(NodeHostConfig{
			ID:        id,
			Transport: tr,
			Storage:   FileStorageFactory(t.TempDir(), FileStorageOptions{}),
			FSM:       func(GroupID) (FSM, error) { return newKVFSM(), nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := host.StartGroup(GroupConfig{
			ID: 10, Peers: []Peer{{ID: id}},
			TickInterval: 5 * time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		}); err != nil {
			_ = host.Close()
			t.Fatal(err)
		}
		return host
	}
	h1 := start(1)
	h2 := start(2)
	defer func() {
		_ = h1.Close()
		_ = h2.Close()
	}()
	r1 := h1.MigrationReports()
	r2 := h2.MigrationReports()
	if len(r1) != 1 || len(r2) != 1 {
		t.Fatalf("reports = %d/%d, want 1/1", len(r1), len(r2))
	}
	if r1[10].ToFormatVersion != wal.FormatVersion || r1[10].ToBackupDataVersion != wal.BackupDataVersion {
		t.Fatalf("unexpected report: %+v", r1[10])
	}
	if err := wal.CompareMigrationReportGroups(r1, r2); err != nil {
		t.Fatalf("matching replicas rejected: %v", err)
	}
	bad := map[GroupID]wal.MigrationReport{10: {
		ToFormatVersion:     wal.FormatVersion + 1,
		ToBackupDataVersion: wal.BackupDataVersion,
	}}
	if err := wal.CompareMigrationReportGroups(r1, bad); !errors.Is(err, wal.ErrMigrationMismatch) {
		t.Fatalf("mismatched replica err = %v, want ErrMigrationMismatch", err)
	}
}
