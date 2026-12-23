//go:build linux && rdma && (amd64 || arm64)

package rdma

import "testing"

// TestRingResourcesHonorDeviceConfig proves Ring opens the caller's device and
// carries its Port, GID and MTU into the queue pair instead of silently using
// DefaultConfig. It needs RDMA hardware and skips only when no device exists;
// a configuration regression fails instead of skipping. |
// TestRingResourcesHonorDeviceConfig 证明 Ring 打开调用方的设备并把 Port、GID 与
// MTU 带入队列对，而不是静默使用 DefaultConfig。该测试需要 RDMA 硬件，仅在无设备
// 时跳过；配置回归会失败而不是跳过。
func TestRingResourcesHonorDeviceConfig(t *testing.T) {
	if !Supported() {
		t.Skip("libibverbs is unavailable | libibverbs 不可用")
	}
	if _, err := ListDevices(); err != nil {
		t.Skipf("no RDMA device: %v | 没有 RDMA 设备", err)
	}
	cfg := testConfig(t)
	cfg.MTU = 1024
	cfg.QueueDepth = 32
	ringCfg := RingConfig{
		Addr: "127.0.0.1:1", Secret: []byte("0123456789abcdef"),
		Config: cfg, SlotSize: 4096, Slots: 8,
	}
	res, err := newRingResources(ringCfg, 64*4096)
	if err != nil {
		t.Fatalf("newRingResources = %v | Ring 资源创建失败", err)
	}
	defer res.Close()
	got := res.dev.Config()
	if got.MTU != cfg.MTU {
		t.Fatalf("device MTU = %d, want %d | 设备 MTU 未按调用方配置打开", got.MTU, cfg.MTU)
	}
	if cfg.Device != "" && res.dev.Name() != cfg.Device {
		t.Fatalf("device = %q, want %q | 未打开调用方指定的设备", res.dev.Name(), cfg.Device)
	}
	if res.dev.Port() != cfg.Port {
		t.Fatalf("port = %d, want %d | 端口未传递到设备", res.dev.Port(), cfg.Port)
	}
	if cfg.GIDIndex >= 0 && got.GIDIndex != cfg.GIDIndex {
		t.Fatalf("gid index = %d, want %d | GID 索引未传递到设备", got.GIDIndex, cfg.GIDIndex)
	}
	if got.GIDIndex != res.dev.GID().Index {
		t.Fatalf("configured gid %d differs from selected %d | 配置 GID 与实际选择不一致",
			got.GIDIndex, res.dev.GID().Index)
	}
	if cfg.NetDev != "" && res.dev.GID().NetDev != cfg.NetDev {
		t.Fatalf("netdev = %q, want %q | NetDev 未传递到 GID 选择", res.dev.GID().NetDev, cfg.NetDev)
	}
	if info := res.qp.LocalInfo(123456); info.MTU != cfg.MTU {
		t.Fatalf("qp path MTU = %d, want %d | 队列对路径 MTU 未传递", info.MTU, cfg.MTU)
	}
}
