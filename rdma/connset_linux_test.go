//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// TestConnSetLoopback proves several Conns share one caller-owned device and
// protection domain while keeping independent completion queues, and that
// closing the set releases the Conns but not the device. |
// TestConnSetLoopback 证明多个 Conn 共享调用方拥有的设备与保护域，同时保留独立
// 完成队列；关闭连接组释放 Conns 但不释放设备。
func TestConnSetLoopback(t *testing.T) {
	cfg := testConnConfig(t)
	dev := openTestDevice(t)
	ln, err := ListenFromDevice(dev, "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("ListenFromDevice = %v | 共享设备监听失败", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan []*Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conns := make([]*Conn, 0, 2)
		for len(conns) < 2 {
			c, aerr := ln.Accept()
			if aerr != nil {
				acceptErr <- aerr
				return
			}
			conns = append(conns, c)
		}
		accepted <- conns
	}()
	set, err := NewConnSetFromDevice(dev, cfg, 2)
	if err != nil {
		t.Fatalf("NewConnSetFromDevice = %v | 创建连接组失败", err)
	}
	clientConns, err := set.Dial(context.Background(), ln.Addr().String())
	if err != nil {
		_ = set.Close()
		t.Fatalf("ConnSet.Dial = %v | 连接组拨号失败", err)
	}
	var serverConns []*Conn
	select {
	case serverConns = <-accepted:
	case aerr := <-acceptErr:
		_ = set.Close()
		t.Fatalf("Accept = %v | 接受失败", aerr)
	case <-time.After(10 * time.Second):
		_ = set.Close()
		t.Fatal("Accept timed out | 接受超时")
	}
	t.Cleanup(func() { _ = set.Close() })
	defer func() {
		for _, c := range serverConns {
			_ = c.Close()
		}
	}()
	if len(clientConns) != 2 || len(serverConns) != 2 {
		t.Fatalf("conns = %d/%d, want 2/2 | 连接数不符", len(clientConns), len(serverConns))
	}
	for i := 1; i < len(clientConns); i++ {
		if clientConns[i].Device() != dev {
			t.Fatal("ConnSet Conn does not share the caller device | ConnSet 的 Conn 未共享调用方设备")
		}
		if serverConns[i].Device() != dev {
			t.Fatal("accepted Conn does not share the listener device | 接受的 Conn 未共享监听设备")
		}
		if clientConns[i].CQ() == clientConns[i-1].CQ() {
			t.Fatal("Conns share a completion queue | Conn 共享了完成队列")
		}
		if serverConns[i].CQ() == serverConns[i-1].CQ() {
			t.Fatal("accepted Conns share a completion queue | 接受的 Conn 共享了完成队列")
		}
	}
	payloads := [][]byte{[]byte("connset-conn-0"), []byte("connset-conn-1")}
	for i, c := range clientConns {
		if err := c.Send(payloads[i]); err != nil {
			t.Fatalf("Send #%d = %v | 发送失败", i, err)
		}
	}
	for _, c := range serverConns {
		got, err := c.Recv()
		if err != nil {
			t.Fatalf("Recv = %v | 接收失败", err)
		}
		matched := false
		for _, want := range payloads {
			if bytes.Equal(got, want) {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("unexpected payload %q | 负载不符", got)
		}
		if err := c.Send(got); err != nil {
			t.Fatalf("echo Send = %v | 回显失败", err)
		}
	}
	for i, c := range clientConns {
		got, err := c.Recv()
		if err != nil {
			t.Fatalf("echo Recv #%d = %v | 接收回显失败", i, err)
		}
		if !bytes.Equal(got, payloads[i]) {
			t.Fatalf("echo #%d = %q, want %q | 回显不符", i, got, payloads[i])
		}
	}
	// ConnSet.Close must leave the borrowed device open and usable. |
	// ConnSet.Close 必须保持借用设备打开且可用。
	if err := set.Close(); err != nil {
		t.Fatalf("ConnSet.Close = %v | 关闭连接组失败", err)
	}
	if dev.closed.Load() {
		t.Fatal("ConnSet closed the borrowed device | 连接组关闭了借用设备")
	}
	cq, err := dev.NewCQ(8)
	if err != nil {
		t.Fatalf("NewCQ after ConnSet.Close = %v | 连接组关闭后设备不可用", err)
	}
	_ = cq.Close()
}
