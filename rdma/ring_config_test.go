package rdma

import "testing"

// ringTestSecret is the minimum-length secret accepted by normalizeRingConfig.
// | ringTestSecret 是 normalizeRingConfig 接受的最短密钥。
var ringTestSecret = []byte("0123456789abcdef")

// TestRingConfigNormalizeDefaultsZeroDeviceFields proves a zero Config keeps
// the historical tuned defaults. | TestRingConfigNormalizeDefaultsZeroDeviceFields
// 证明零值 Config 保持历史的调优默认值。
func TestRingConfigNormalizeDefaultsZeroDeviceFields(t *testing.T) {
	cfg, err := normalizeRingConfig(RingConfig{Addr: "127.0.0.1:1", Secret: ringTestSecret})
	if err != nil {
		t.Fatalf("normalizeRingConfig = %v | 规范化失败", err)
	}
	def := DefaultConfig()
	got := cfg.Config
	if got.Port != def.Port {
		t.Fatalf("port = %d, want %d | 端口不符", got.Port, def.Port)
	}
	if got.GIDIndex != AutoGIDIndex {
		t.Fatalf("gid index = %d, want auto | 应使用自动 GID", got.GIDIndex)
	}
	if got.QueueDepth != DefaultQueueDepth || got.HopLimit != DefaultHopLimit {
		t.Fatalf("queue/hop = %d/%d | 队列深度或跳数不符", got.QueueDepth, got.HopLimit)
	}
	if got.Timeout != DefaultTimeout || got.RetryCount != DefaultRetryCount ||
		got.RNRRetry != DefaultRNRRetry || got.MinRNRTimer != DefaultMinRNRTimer {
		t.Fatalf("timer/retry defaults = %+v | 定时与重试默认值不符", got)
	}
	if got.MaxRDMAtomic != DefaultMaxRDMAtomic || got.MaxDestRDMAtomic != DefaultMaxRDMAtomic {
		t.Fatalf("atomic defaults = %d/%d | 原子默认值不符", got.MaxRDMAtomic, got.MaxDestRDMAtomic)
	}
}

// TestRingConfigNormalizeKeepsCallerDeviceConfig proves the Ring now binds to
// the caller's Device, Port, GID and MTU instead of replacing the whole Config
// when Port was zero. | TestRingConfigNormalizeKeepsCallerDeviceConfig 证明 Ring
// 现在绑定调用方的 Device、Port、GID 与 MTU，而不是在 Port 为零时整体替换 Config。
func TestRingConfigNormalizeKeepsCallerDeviceConfig(t *testing.T) {
	want := Config{
		VerbsLibrary: "/opt/lib/libibverbs.so",
		Device:       "mlx5_1",
		NetDev:       "ens9",
		Port:         2,
		GIDIndex:     7,
		MTU:          4096,
		QueueDepth:   128,
	}
	cfg, err := normalizeRingConfig(RingConfig{
		Addr: "127.0.0.1:1", Secret: ringTestSecret, Config: want,
	})
	if err != nil {
		t.Fatalf("normalizeRingConfig = %v | 规范化失败", err)
	}
	got := cfg.Config
	if got.VerbsLibrary != want.VerbsLibrary || got.Device != want.Device || got.NetDev != want.NetDev {
		t.Fatalf("device binding lost: %+v | 设备绑定丢失", got)
	}
	if got.Port != want.Port || got.GIDIndex != want.GIDIndex || got.MTU != want.MTU {
		t.Fatalf("port/gid/mtu = %d/%d/%d, want %d/%d/%d | 端口或 GID/MTU 不符",
			got.Port, got.GIDIndex, got.MTU, want.Port, want.GIDIndex, want.MTU)
	}
	if got.QueueDepth != want.QueueDepth {
		t.Fatalf("queue depth = %d, want %d | 队列深度不符", got.QueueDepth, want.QueueDepth)
	}
}

// TestRingConfigNormalizeKeepsDeviceWithoutPort proves a partial Config that
// sets only Device/NetDev/MTU survives, because Port is filled in place. The
// historical code replaced every field with defaults whenever Port was zero. |
// TestRingConfigNormalizeKeepsDeviceWithoutPort 证明只设置 Device/NetDev/MTU 的
// 部分 Config 会保留：Port 只做就地补值。历史代码在 Port 为零时把每个字段都替换为
// 默认值。
func TestRingConfigNormalizeKeepsDeviceWithoutPort(t *testing.T) {
	cfg, err := normalizeRingConfig(RingConfig{
		Addr: "127.0.0.1:1", Secret: ringTestSecret,
		Config: Config{Device: "mlx5_2", NetDev: "ens10", MTU: 4096},
	})
	if err != nil {
		t.Fatalf("normalizeRingConfig = %v | 规范化失败", err)
	}
	if cfg.Config.Device != "mlx5_2" || cfg.Config.NetDev != "ens10" || cfg.Config.MTU != 4096 {
		t.Fatalf("partial device config lost: %+v | 部分设备配置丢失", cfg.Config)
	}
	if cfg.Config.Port != DefaultPort {
		t.Fatalf("port = %d, want %d | 端口默认值未填充", cfg.Config.Port, DefaultPort)
	}
	if cfg.Config.GIDIndex != AutoGIDIndex {
		t.Fatalf("gid index = %d, want auto | GID 零值应回落为自动选择", cfg.Config.GIDIndex)
	}
}

// TestRingDeviceConfigKeepsExplicitGID proves an explicit table index is kept.
// | TestRingDeviceConfigKeepsExplicitGID 证明显式 GID 表索引会被保留。
func TestRingDeviceConfigKeepsExplicitGID(t *testing.T) {
	if got := ringDeviceConfig(Config{GIDIndex: 3}).GIDIndex; got != 3 {
		t.Fatalf("gid index = %d, want 3 | 显式 GID 索引被改写", got)
	}
}
