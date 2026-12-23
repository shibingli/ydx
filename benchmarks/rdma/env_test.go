//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"os"
	"strconv"
	"strings"
	"testing"

	ydx "github.com/shibingli/ydx/rdma"
)

// benchConfig returns the benchmark configuration with optional environment
// overrides, so the same benchmarks run on RDMA hardware from any vendor. The
// recognised variables are YDX_RDMA_DEVICE, YDX_RDMA_PORT, YDX_RDMA_NETDEV,
// YDX_RDMA_GID_INDEX, YDX_RDMA_GID_TYPE, YDX_RDMA_MTU and YDX_RDMA_VERBS.
// YDX_RDMA_MTU is the RoCE/IB verbs path MTU, not the kernel netdev MTU: on the
// four-host ConnectX-5 cluster the netdev MTU is 9000 while the verbs path MTU
// is 4096. | benchConfig 返回带可选环境变量覆盖的基准配置，使同一基准可运行于
// 任意厂商的 RDMA 硬件。识别的变量为 YDX_RDMA_DEVICE、YDX_RDMA_PORT、
// YDX_RDMA_NETDEV、YDX_RDMA_GID_INDEX、YDX_RDMA_GID_TYPE、YDX_RDMA_MTU 与
// YDX_RDMA_VERBS。YDX_RDMA_MTU 是 RoCE/IB 的 verbs 路径 MTU，不是内核网卡 MTU：
// 在四机 ConnectX-5 集群上网卡 MTU 为 9000，verbs 路径 MTU 为 4096。
func benchConfig(t *testing.T) ydx.Config {
	t.Helper()
	cfg := ydx.DefaultConfig()
	if v := strings.TrimSpace(os.Getenv("YDX_RDMA_DEVICE")); v != "" {
		cfg.Device = v
	}
	if v := strings.TrimSpace(os.Getenv("YDX_RDMA_NETDEV")); v != "" {
		cfg.NetDev = v
	}
	if v := strings.TrimSpace(os.Getenv("YDX_RDMA_VERBS")); v != "" {
		cfg.VerbsLibrary = v
	}
	if v := strings.TrimSpace(os.Getenv("YDX_RDMA_MTU")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatalf("YDX_RDMA_MTU=%q is invalid | 路径 MTU 环境变量非法", v)
		}
		switch n {
		case 256, 512, 1024, 2048, 4096:
			cfg.MTU = n
		default:
			t.Fatalf("YDX_RDMA_MTU=%q must be 256/512/1024/2048/4096 | 路径 MTU 取值非法", v)
		}
	}
	if v := strings.TrimSpace(os.Getenv("YDX_RDMA_PORT")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			t.Fatalf("YDX_RDMA_PORT=%q is invalid | 端口环境变量非法", v)
		}
		cfg.Port = n
	}
	if v := strings.TrimSpace(os.Getenv("YDX_RDMA_GID_INDEX")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			t.Fatalf("YDX_RDMA_GID_INDEX=%q is invalid | GID 索引环境变量非法", v)
		}
		cfg.GIDIndex = n
	}
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("YDX_RDMA_GID_TYPE"))); v {
	case "", "auto", "unknown":
		cfg.GIDType = ydx.GIDTypeUnknown
	case "ib", "infiniband":
		cfg.GIDType = ydx.GIDTypeInfiniBand
	case "rocev1", "v1":
		cfg.GIDType = ydx.GIDTypeRoCEv1
	case "rocev2", "v2":
		cfg.GIDType = ydx.GIDTypeRoCEv2
	default:
		t.Fatalf("YDX_RDMA_GID_TYPE=%q is invalid | GID 类型环境变量非法", v)
	}
	return cfg
}
