package raft

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestConfigRejectsNegativeOptionalLimits verifies negative values are reported
// instead of silently replaced by defaults. | TestConfigRejectsNegativeOptionalLimits
// 验证负值会被报告，而不是被静默替换为默认值。
func TestConfigRejectsNegativeOptionalLimits(t *testing.T) {
	cases := []struct {
		name  string
		apply func(*Config)
	}{
		{"ElectionStagger", func(c *Config) { c.ElectionStagger = -1 }},
		{"PreVoteSubsetThreshold", func(c *Config) { c.PreVoteSubsetThreshold = -1 }},
		{"PreVoteSubsetExtra", func(c *Config) { c.PreVoteSubsetExtra = -1 }},
		{"SnapshotChunkBytes", func(c *Config) { c.SnapshotChunkBytes = -1 }},
		{"MaxSnapshotReceiveBytes", func(c *Config) { c.MaxSnapshotReceiveBytes = -1 }},
		{"ProposalBatchDelay", func(c *Config) { c.ProposalBatchDelay = -1 }},
		{"ProposalBatchDelayTooLong", func(c *Config) { c.ProposalBatchDelay = 10 * time.Millisecond }},
		{"PersistBatchDelay", func(c *Config) { c.PersistBatchDelay = -1 }},
		{"MaxReadBatch", func(c *Config) { c.MaxReadBatch = -1 }},
		{"DisableSnapshotAutoChunkConflict", func(c *Config) {
			c.DisableSnapshotAutoChunk = true
			c.SnapshotAutoChunkBytes = 1 << 20
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{ID: 1, Storage: NewMemStorage(), FSM: newKVFSM()}
			tc.apply(&cfg)
			cfg.defaults()
			if err := cfg.validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("validate err = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

// TestNewClusterRejectsCanonicalDuplicateAddress verifies that peer addresses
// which differ only by case, implicit HTTP scheme or a trailing slash are
// rejected for a brand-new bootstrap while Config.validate still accepts them
// as historical transport seeds. | TestNewClusterRejectsCanonicalDuplicateAddress
// 验证仅大小写、隐式 HTTP scheme 或末尾斜杠不同的对端地址在全新引导中被拒绝，
// 而 Config.validate 仍把它们作为历史传输种子接受。
func TestNewClusterRejectsCanonicalDuplicateAddress(t *testing.T) {
	peers := []Peer{{ID: 1, Addr: "Host:9000"}, {ID: 2, Addr: "http://host:9000/"}}
	cfg := Config{ID: 1, Storage: NewMemStorage(), FSM: newKVFSM(), Peers: peers}
	cfg.defaults()
	if err := cfg.validate(); err != nil {
		t.Fatalf("validate rejected historical seeds: %v", err)
	}
	if err := validateNewClusterPeers(peers); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("validateNewClusterPeers err = %v, want ErrInvalidConfig", err)
	}
}

// TestConfigRejectsJoinWithForceNewCluster verifies the two startup modes cannot
// be combined. | TestConfigRejectsJoinWithForceNewCluster 验证两种启动模式不能
// 组合使用。
func TestConfigRejectsJoinWithForceNewCluster(t *testing.T) {
	cfg := Config{ID: 1, Storage: NewMemStorage(), FSM: newKVFSM(), Join: true, ForceNewCluster: true}
	cfg.defaults()
	if err := cfg.validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("validate err = %v, want ErrInvalidConfig", err)
	}
}

// limitTransport reports a fixed frame limit so the proposal-size cross-check can
// be exercised without a real listener. | limitTransport 报告固定帧上限，使提案
// 大小交叉校验无需真实监听即可测试。
type limitTransport struct{ limit int64 }

func (*limitTransport) Start(func(Message)) error             { return nil }
func (*limitTransport) Send(context.Context, []Message) error { return nil }
func (*limitTransport) UpdatePeer(NodeID, string)             {}
func (*limitTransport) Close() error                          { return nil }
func (t *limitTransport) FrameLimit() int64                   { return t.limit }

// TestSnapshotAutoChunkDefault verifies the safe default and the mixed-version
// opt-out. | TestSnapshotAutoChunkDefault 验证安全默认值与混合版本退出开关。
func TestSnapshotAutoChunkDefault(t *testing.T) {
	cfg := Config{ID: 1, Storage: NewMemStorage(), FSM: newKVFSM()}
	cfg.defaults()
	if cfg.SnapshotAutoChunkBytes != defaultSnapshotAutoChunkBytes {
		t.Fatalf("auto chunk = %d, want %d", cfg.SnapshotAutoChunkBytes, defaultSnapshotAutoChunkBytes)
	}
	disabled := Config{ID: 1, Storage: NewMemStorage(), FSM: newKVFSM(), DisableSnapshotAutoChunk: true}
	disabled.defaults()
	if disabled.SnapshotAutoChunkBytes != 0 {
		t.Fatalf("disabled auto chunk = %d, want 0", disabled.SnapshotAutoChunkBytes)
	}
	if err := disabled.validate(); err != nil {
		t.Fatalf("disabled config rejected: %v", err)
	}
}

// TestNewRejectsProposalLargerThanFrame verifies a single accepted proposal can
// always be encoded into one transport frame. | TestNewRejectsProposalLargerThanFrame
// 验证单条已接受提案总能编码进一个传输帧。
func TestNewRejectsProposalLargerThanFrame(t *testing.T) {
	_, err := New(Config{
		ID: 1, Peers: []Peer{{ID: 1}, {ID: 2}}, Storage: NewMemStorage(), FSM: newKVFSM(),
		Transport:     &limitTransport{limit: 1024},
		MaxBatchBytes: 512, MaxProposalBytes: 2048,
	})
	if err == nil || !strings.Contains(err.Error(), "MaxProposalBytes") {
		t.Fatalf("New err = %v, want MaxProposalBytes frame-limit error", err)
	}
}
