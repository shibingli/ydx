package rdma

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/shibingli/ydx/json"
)

// Ring errors. | Ring 错误。
var (
	ErrRingFull     = errors.New("rdma: ring is full | rdma：Ring 已满")
	ErrRingTimeout  = errors.New("rdma: ring operation timed out | rdma：Ring 操作超时")
	ErrRingClosed   = errors.New("rdma: ring closed | rdma：Ring 已关闭")
	ErrRingProtocol = errors.New("rdma: ring protocol error | rdma：Ring 协议错误")
)

// RingConfig configures one one-sided RDMA ring. Addr is the TCP handshake
// address; the RDMA device is selected by Config. Secret is mandatory for the
// v2 handshake and ACK frames. | RingConfig 配置单边 RDMA Ring。Addr 是 TCP 握手
// 地址，RDMA 设备由 Config 选择；v2 握手与 ACK 帧必须配置 Secret。
type RingConfig struct {
	Addr     string
	Secret   []byte
	Config   Config
	SlotSize int
	Slots    int
	Timeout  time.Duration
}

// RingInfo is exchanged by the versioned v2 handshake. | RingInfo 由版本化 v2
// 握手交换。
type RingInfo struct {
	QPN      uint32 `json:"qpn"`
	PSN      uint32 `json:"psn"`
	GID      [16]byte
	MTU      int    `json:"mtu"`
	Addr     uint64 `json:"addr"`
	RKey     uint32 `json:"rkey"`
	SlotSize int    `json:"slot_size"`
	Slots    int    `json:"slots"`
}

// RingMessage is one received one-sided write. The caller must persist the
// payload and then call Ring.Ack(seq). | RingMessage 是一次收到的单边写；调用方
// 持久化后必须调用 Ring.Ack(seq)。
type RingMessage struct {
	Data []byte
	Slot int
	Seq  uint32
	Imm  uint32
}

const (
	ringHandshakeMagic = "FXR2"
	ringHandshakeLen   = 4 + 1 + 4 + 32
	ringMaxFrame       = 1 << 20
)

type ringHandshake struct {
	Info RingInfo `json:"info"`
}

func normalizeRingConfig(cfg RingConfig) (RingConfig, error) {
	if cfg.Addr == "" {
		return cfg, errors.New("rdma: ring address required | rdma：Ring 地址必填")
	}
	if len(cfg.Secret) < 16 {
		return cfg, errors.New("rdma: ring secret must be at least 16 bytes | rdma：Ring 密钥至少 16 字节")
	}
	if cfg.SlotSize <= 8 || cfg.SlotSize > 1<<20 {
		cfg.SlotSize = 64 << 10
	}
	if cfg.Slots <= 0 || cfg.Slots > 4096 {
		cfg.Slots = 64
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	cfg.Config = ringDeviceConfig(cfg.Config)
	if cfg.Config.CQDepth < cfg.Config.QueueDepth {
		cfg.Config.CQDepth = cfg.Config.QueueDepth
	}
	cfg.Config.CQDepth = cfg.Config.QueueDepth
	return cfg, nil
}

// ringDeviceConfig fills the zero-value device fields from DefaultConfig
// without discarding an explicitly configured Device, NetDev, GID or MTU.
// Replacing the whole Config whenever Port was zero silently moved every Ring
// onto the default device and GID. GIDIndex zero now means "use the default
// automatic selection", so an explicit GID table entry 0 must be requested by
// Device or NetDev selection instead. | ringDeviceConfig 从 DefaultConfig 填充
// 设备的零值字段，不丢弃调用方显式配置的 Device、NetDev、GID 或 MTU。此前 Port
// 为零就整体替换 Config，会让所有 Ring 静默落到默认设备与 GID。GIDIndex 零值表示
// 使用默认自动选择，因此无法表达“表项 0”；请改用 Device 或 NetDev 选择。
func ringDeviceConfig(cfg Config) Config {
	def := DefaultConfig()
	if cfg.Port == 0 {
		cfg.Port = def.Port
	}
	if cfg.GIDIndex == 0 {
		cfg.GIDIndex = def.GIDIndex
	}
	if cfg.HopLimit == 0 {
		cfg.HopLimit = def.HopLimit
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = def.Timeout
	}
	if cfg.RetryCount == 0 {
		cfg.RetryCount = def.RetryCount
	}
	if cfg.RNRRetry == 0 {
		cfg.RNRRetry = def.RNRRetry
	}
	if cfg.MinRNRTimer == 0 {
		cfg.MinRNRTimer = def.MinRNRTimer
	}
	if cfg.MaxRDMAtomic == 0 {
		cfg.MaxRDMAtomic = def.MaxRDMAtomic
	}
	if cfg.MaxDestRDMAtomic == 0 {
		cfg.MaxDestRDMAtomic = def.MaxDestRDMAtomic
	}
	if cfg.QueueDepth == 0 {
		cfg.QueueDepth = def.QueueDepth
	}
	return cfg
}

func writeRingFrame(w io.Writer, secret []byte, value any) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(payload) > ringMaxFrame {
		return ErrRingProtocol
	}
	frame := make([]byte, ringHandshakeLen+len(payload))
	copy(frame[0:4], ringHandshakeMagic)
	frame[4] = 2
	binary.BigEndian.PutUint32(frame[5:9], uint32(len(payload)))
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(frame[0:9])
	_, _ = mac.Write(payload)
	copy(frame[9:41], mac.Sum(nil))
	copy(frame[41:], payload)
	for len(frame) > 0 {
		n, err := w.Write(frame)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}

func readRingFrame(r io.Reader, secret []byte, out any) error {
	header := make([]byte, 9)
	if _, err := io.ReadFull(r, header); err != nil {
		return err
	}
	if string(header[0:4]) != ringHandshakeMagic || header[4] != 2 {
		return ErrRingProtocol
	}
	size := int(binary.BigEndian.Uint32(header[5:9]))
	if size < 0 || size > ringMaxFrame {
		return ErrRingProtocol
	}
	body := make([]byte, 32+size)
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(header)
	_, _ = mac.Write(body[32:])
	if !hmac.Equal(mac.Sum(nil), body[:32]) {
		return ErrRingProtocol
	}
	return json.Unmarshal(body[32:], out)
}

func writeRingAck(w io.Writer, secret []byte, seq uint32) error {
	return writeRingFrame(w, secret, map[string]uint32{"ack": seq})
}

func readRingAck(r io.Reader, secret []byte) (uint32, error) {
	var ack map[string]uint32
	if err := readRingFrame(r, secret, &ack); err != nil {
		return 0, err
	}
	seq, ok := ack["ack"]
	if !ok {
		return 0, ErrRingProtocol
	}
	return seq, nil
}

// maxRingMemory bounds the memory region backing one ring. | maxRingMemory 限制单个 Ring 的
// 内存区域大小。
const maxRingMemory = 256 << 20

// ringMemoryBytes returns the MR size for cfg, rejecting an overflowing geometry. |
// ringMemoryBytes 返回 cfg 对应的 MR 大小，几何尺寸溢出时拒绝。
func ringMemoryBytes(cfg RingConfig) (int, error) {
	if cfg.SlotSize <= 0 || cfg.Slots <= 0 || cfg.Slots > maxRingMemory/cfg.SlotSize {
		return 0, ErrInvalidConfig
	}
	return cfg.Slots * cfg.SlotSize, nil
}
