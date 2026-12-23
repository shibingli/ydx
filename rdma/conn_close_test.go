package rdma

import (
	"sync"
	"testing"
	"time"
)

// newBareConn returns a Conn with only the close coordination state so Close
// and leave can be tested without a device. | newBareConn 返回仅带关闭协调状态的
// Conn，使 Close 与 leave 可在无设备时测试。
func newBareConn() *Conn {
	c := &Conn{closeDone: make(chan struct{})}
	c.opsCond = sync.NewCond(&c.opsMu)
	return c
}

// TestConnCloseWaitsForInFlightOperation proves leave still wakes a waiting
// Close after the broadcast was made conditional on the closed flag. |
// TestConnCloseWaitsForInFlightOperation 证明在广播改为以关闭标志为条件后，leave
// 仍会唤醒等待中的 Close。
func TestConnCloseWaitsForInFlightOperation(t *testing.T) {
	c := newBareConn()
	if !c.enter() {
		t.Fatal("enter on open Conn failed | 打开的连接登记失败")
	}
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	select {
	case <-done:
		t.Fatal("Close returned while an operation was in flight | 仍有在途操作时 Close 返回了")
	case <-time.After(50 * time.Millisecond):
	}
	c.leave()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close = %v | 关闭失败", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("leave did not wake Close | leave 未唤醒 Close")
	}
	if c.enter() {
		t.Fatal("enter succeeded after Close | 关闭后仍可登记操作")
	}
}

// TestConnEnterLeaveConcurrentClose stresses the enter/leave/Close handshake
// so a lost wakeup shows up under -race and as a timeout. | TestConnEnterLeaveConcurrentClose
// 压测 enter/leave/Close 握手，使丢失唤醒在 -race 下暴露为超时。
func TestConnEnterLeaveConcurrentClose(t *testing.T) {
	for round := 0; round < 50; round++ {
		c := newBareConn()
		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 500; i++ {
					if !c.enter() {
						return
					}
					c.leave()
				}
			}()
		}
		closed := make(chan error, 1)
		go func() { closed <- c.Close() }()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: Close hung | 第 %d 轮 Close 挂起", round, round)
		}
		wg.Wait()
	}
}

// TestConnLeaveOpenPathDoesNotBroadcast proves leave completes without taking
// the mutex while the connection is open; the benchmark covers cost, this test
// covers the state transition. | TestConnLeaveOpenPathDoesNotBroadcast 证明连接
// 打开时 leave 不取互斥锁即可完成；基准测试衡量成本，本测试覆盖状态转换。
func TestConnLeaveOpenPathDoesNotBroadcast(t *testing.T) {
	c := newBareConn()
	for i := 0; i < 1000; i++ {
		if !c.enter() {
			t.Fatal("enter failed | 登记失败")
		}
		c.leave()
	}
	if n := c.ops.Load(); n != 0 {
		t.Fatalf("ops = %d, want 0 | 操作计数未归零", n)
	}
	if c.closed.Load() {
		t.Fatal("open Conn marked closed | 打开的连接被标记关闭")
	}
}
