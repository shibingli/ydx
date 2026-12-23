package rdma

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// newTestDevice returns a Device with allocated state and no usable verbs
// backend. It lets ownership, lifecycle and cancelled-dial tests run on hosts
// without RDMA hardware; tests using it must never reach provider calls. |
// newTestDevice 返回已分配状态但没有可用 verbs 后端的设备，使所有权、生命周期
// 与取消拨号测试可在无 RDMA 硬件的主机上运行；使用它的测试不得触达提供方调用。
func newTestDevice() *Device {
	return &Device{state: &deviceState{}}
}

// TestConnSetRejectsInvalidSize proves both constructors validate the Conn
// count before touching a device. | TestConnSetRejectsInvalidSize 证明两个构造
// 函数在接触设备前校验 Conn 数量。
func TestConnSetRejectsInvalidSize(t *testing.T) {
	if set, err := NewConnSet(DefaultConnConfig(), 0); !errors.Is(err, ErrInvalidConfig) || set != nil {
		t.Fatalf("NewConnSet(n=0) = %v, %v | 零大小连接组未被拒绝", set, err)
	}
	if set, err := NewConnSetFromDevice(newTestDevice(), DefaultConnConfig(), 0); !errors.Is(err, ErrInvalidConfig) || set != nil {
		t.Fatalf("NewConnSetFromDevice(n=0) = %v, %v | 零大小连接组未被拒绝", set, err)
	}
}

// TestConnSetFromNilDevice proves a nil or zero device is refused. |
// TestConnSetFromNilDevice 证明 nil 或零值设备会被拒绝。
func TestConnSetFromNilDevice(t *testing.T) {
	if set, err := NewConnSetFromDevice(nil, DefaultConnConfig(), 1); !errors.Is(err, ErrClosed) || set != nil {
		t.Fatalf("NewConnSetFromDevice(nil) = %v, %v | nil 设备未被拒绝", set, err)
	}
	if set, err := NewConnSetFromDevice(&Device{}, DefaultConnConfig(), 1); !errors.Is(err, ErrClosed) || set != nil {
		t.Fatalf("NewConnSetFromDevice(zero) = %v, %v | 零值设备未被拒绝", set, err)
	}
}

// TestDialFromDeviceRejectsUnusable proves DialFromDevice never dials for a
// nil, zero or closed device. | TestDialFromDeviceRejectsUnusable 证明
// DialFromDevice 不会为 nil、零值或已关闭设备拨号。
func TestDialFromDeviceRejectsUnusable(t *testing.T) {
	cfg := DefaultConnConfig()
	if c, err := DialFromDevice(nil, "127.0.0.1:9", cfg); !errors.Is(err, ErrClosed) || c != nil {
		t.Fatalf("DialFromDevice(nil) = %v, %v | nil 设备未被拒绝", c, err)
	}
	if c, err := DialFromDevice(&Device{}, "127.0.0.1:9", cfg); !errors.Is(err, ErrClosed) || c != nil {
		t.Fatalf("DialFromDevice(zero) = %v, %v | 零值设备未被拒绝", c, err)
	}
	closed := newTestDevice()
	closed.closed.Store(true)
	if c, err := DialFromDevice(closed, "127.0.0.1:9", cfg); !errors.Is(err, ErrClosed) || c != nil {
		t.Fatalf("DialFromDevice(closed) = %v, %v | 已关闭设备未被拒绝", c, err)
	}
}

// TestDialFromDeviceContextCanceled proves the context-aware dial refuses a
// cancelled context before opening the TCP control channel. |
// TestDialFromDeviceContextCanceled 证明带上下文的拨号在打开 TCP 控制通道前拒绝
// 已取消的上下文。
func TestDialFromDeviceContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c, err := DialFromDeviceContext(ctx, newTestDevice(), "192.0.2.1:9", DefaultConnConfig())
	if c != nil {
		t.Fatalf("DialFromDeviceContext returned a Conn on a cancelled context | 取消上下文仍返回连接")
	}
	if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrNetwork) {
		t.Fatalf("DialFromDeviceContext = %v, want context.Canceled and ErrNetwork | 取消错误链不符", err)
	}
}

// TestConnSetBorrowedDeviceStaysOpen proves ConnSet never closes a device it
// does not own and that Close is idempotent. | TestConnSetBorrowedDeviceStaysOpen
// 证明 ConnSet 不关闭其不拥有的设备，且 Close 幂等。
func TestConnSetBorrowedDeviceStaysOpen(t *testing.T) {
	dev := newTestDevice()
	set, err := NewConnSetFromDevice(dev, DefaultConnConfig(), 2)
	if err != nil {
		t.Fatalf("NewConnSetFromDevice = %v | 创建连接组失败", err)
	}
	if set.Device() != dev {
		t.Fatal("ConnSet.Device does not return the borrowed device | ConnSet.Device 未返回借用设备")
	}
	if conns := set.Conns(); len(conns) != 0 {
		t.Fatalf("Conns before Dial = %d, want 0 | 拨号前不应有连接", len(conns))
	}
	if err := set.Close(); err != nil {
		t.Fatalf("Close = %v | 关闭失败", err)
	}
	if dev.closed.Load() {
		t.Fatal("ConnSet closed a borrowed device | ConnSet 关闭了借用设备")
	}
	if err := set.Close(); err != nil {
		t.Fatalf("second Close = %v | 二次关闭失败", err)
	}
	if _, err := set.Dial(context.Background(), "127.0.0.1:9"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Dial after Close = %v, want ErrClosed | 关闭后拨号未被拒绝", err)
	}
}

// TestConnSetRejectsSecondDial proves a set that already dialed refuses to
// dial again, so callers cannot silently build a second batch of Conns. |
// TestConnSetRejectsSecondDial 证明已完成拨号的连接组拒绝再次拨号，调用方无法
// 静默建立第二批 Conn。
func TestConnSetRejectsSecondDial(t *testing.T) {
	set, err := NewConnSetFromDevice(newTestDevice(), DefaultConnConfig(), 1)
	if err != nil {
		t.Fatalf("NewConnSetFromDevice = %v | 创建连接组失败", err)
	}
	set.mu.Lock()
	set.dialed = true
	set.mu.Unlock()
	defer set.Close()
	if _, err := set.Dial(context.Background(), "192.0.2.1:9"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("second Dial = %v, want ErrInvalidConfig | 二次拨号未被拒绝", err)
	}
}

// TestConnSetDialCanceledContext proves a cancelled context aborts before the
// first Conn is attempted and leaves the set reusable. |
// TestConnSetDialCanceledContext 证明已取消的上下文在建立首个 Conn 前中止，且连接组
// 保持可重试。
func TestConnSetDialCanceledContext(t *testing.T) {
	dev := newTestDevice()
	set, err := NewConnSetFromDevice(dev, DefaultConnConfig(), 2)
	if err != nil {
		t.Fatalf("NewConnSetFromDevice = %v | 创建连接组失败", err)
	}
	defer set.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conns, err := set.Dial(ctx, "127.0.0.1:9")
	if conns != nil {
		t.Fatalf("Dial returned %d conns on cancelled context | 取消上下文仍返回连接", len(conns))
	}
	if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrNetwork) {
		t.Fatalf("Dial = %v, want context.Canceled and ErrNetwork | 取消错误链不符", err)
	}
	if conns := set.Conns(); len(conns) != 0 {
		t.Fatalf("Conns after cancelled Dial = %d, want 0 | 取消拨号后不应有连接", len(conns))
	}
}

// TestConnSetDialAndCloseRace proves Close and a failing Dial may run
// concurrently without hanging, leaking Conns or closing the borrowed device.
// | TestConnSetDialAndCloseRace 证明 Close 与失败的 Dial 可并发运行，不挂起、
// 不遗留连接，也不关闭借用设备。
func TestConnSetDialAndCloseRace(t *testing.T) {
	// TEST-NET-1 is never routed, and a 1 ms TCP budget keeps every attempt a
	// fast failure, so the test cannot accidentally reach a real peer (which
	// would exercise provider calls on the fake device). | TEST-NET-1 永不路由，
	// 1 毫秒 TCP 预算使每次尝试都是快速失败，测试不会意外连到真实对端（那会在伪造
	// 设备上触达提供方调用）。
	addr := "192.0.2.1:9"
	for round := 0; round < 20; round++ {
		dev := newTestDevice()
		cfg := DefaultConnConfig()
		cfg.HandshakeTimeout = time.Millisecond
		set, err := NewConnSetFromDevice(dev, cfg, 4)
		if err != nil {
			t.Fatalf("round %d: NewConnSetFromDevice = %v | 创建连接组失败", round, err)
		}
		var wg sync.WaitGroup
		var dialErr, closeErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, dialErr = set.Dial(context.Background(), addr)
		}()
		go func() {
			defer wg.Done()
			closeErr = set.Close()
		}()
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: Dial/Close hung | 拨号与关闭挂起", round)
		}
		if closeErr != nil {
			t.Fatalf("round %d: Close = %v | 关闭失败", round, closeErr)
		}
		if dialErr != nil && !errors.Is(dialErr, ErrNetwork) && !errors.Is(dialErr, ErrClosed) {
			t.Fatalf("round %d: Dial = %v, want ErrNetwork or ErrClosed | 拨号错误不符", round, dialErr)
		}
		if conns := set.Conns(); len(conns) != 0 {
			t.Fatalf("round %d: %d Conns survived a failed Dial | 失败拨号遗留连接", round, len(conns))
		}
		if dev.closed.Load() {
			t.Fatalf("round %d: borrowed device closed | 借用设备被关闭", round)
		}
	}
}

// TestListenFromDeviceOwnership proves ListenFromDevice validates the device
// and that Listener.Close leaves a borrowed device open. |
// TestListenFromDeviceOwnership 证明 ListenFromDevice 校验设备，且 Listener.Close
// 保持借用设备打开。
func TestListenFromDeviceOwnership(t *testing.T) {
	cfg := DefaultConnConfig()
	if ln, err := ListenFromDevice(nil, "127.0.0.1:0", cfg); !errors.Is(err, ErrClosed) || ln != nil {
		t.Fatalf("ListenFromDevice(nil) = %v, %v | nil 设备未被拒绝", ln, err)
	}
	if ln, err := ListenFromDevice(&Device{}, "127.0.0.1:0", cfg); !errors.Is(err, ErrClosed) || ln != nil {
		t.Fatalf("ListenFromDevice(zero) = %v, %v | 零值设备未被拒绝", ln, err)
	}
	dev := newTestDevice()
	ln, err := ListenFromDevice(dev, "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("ListenFromDevice = %v | 监听失败", err)
	}
	if ln.Device() != dev {
		t.Fatal("Listener.Device does not return the borrowed device | Listener.Device 未返回借用设备")
	}
	if ln.Addr() == nil {
		t.Fatal("Listener.Addr is nil | 监听地址为空")
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("Listener.Close = %v | 关闭监听失败", err)
	}
	if dev.closed.Load() {
		t.Fatal("Listener closed a borrowed device | 监听关闭了借用设备")
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("second Listener.Close = %v | 二次关闭监听失败", err)
	}
}
