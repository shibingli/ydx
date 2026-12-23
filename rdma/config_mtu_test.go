package rdma

import "testing"

// TestConfigMTURange proves Config.MTU accepts only verbs path MTUs. A jumbo
// Ethernet netdev MTU of 9000 belongs to the L2 layer and must never be passed
// as the verbs path MTU. | TestConfigMTURange 证明 Config.MTU 只接受 verbs 路径
// MTU。jumbo 以太网 netdev MTU 9000 属于二层，绝不能作为 verbs 路径 MTU 传入。
func TestConfigMTURange(t *testing.T) {
	for _, mtu := range []int{0, 256, 512, 1024, 2048, 4096} {
		cfg := DefaultConfig()
		cfg.MTU = mtu
		if err := cfg.normalize(); err != nil {
			t.Fatalf("normalize(mtu=%d) = %v | 合法 MTU 被拒绝", mtu, err)
		}
	}
	for _, mtu := range []int{1, 1500, 4200, 9000, 65536} {
		cfg := DefaultConfig()
		cfg.MTU = mtu
		if err := cfg.normalize(); err == nil {
			t.Fatalf("normalize(mtu=%d) = nil, want error | 非法 MTU 被接受", mtu)
		}
	}
}
