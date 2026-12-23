package raft

import (
	"context"
	"errors"
	"testing"
	"time"
)

// rdmaIdentityConfig builds one transport-level identity from fixture key
// material. | rdmaIdentityConfig 从固定密钥材料构建一个传输层身份配置。
func rdmaIdentityConfig(local NodeID, privs, pubs map[NodeID][]byte, epoch uint64) *PeerIdentity {
	peers := make(map[NodeID][]byte, len(pubs)-1)
	for id, pub := range pubs {
		if id != local {
			peers[id] = pub
		}
	}
	return &PeerIdentity{LocalID: local, PrivateKey: privs[local], Peers: peers, Epoch: epoch}
}

// TestRDMAIdentityOptions verifies the RDMA options accept an identity without a
// shared secret, resolve FrameMaxAge with identity-only configuration, and fail
// closed on invalid identity material. Options are validated on every build,
// including the non-RDMA stub. | TestRDMAIdentityOptions 验证 RDMA 选项允许不配置
// 共享密钥的身份、在仅身份配置下解析 FrameMaxAge，并对非法身份材料直接失败。选项在
// 所有构建（含非 RDMA 桩）中校验。
func TestRDMAIdentityOptions(t *testing.T) {
	privs, pubs, _ := rdmaIdentityFixture(t, 2, 3)
	good := rdmaIdentityConfig(1, privs, pubs, 3)
	base := RDMATransportOptions{ListenAddr: "127.0.0.1:0", PeerIdentity: good}
	if err := validateRDMAOptions(base); err != nil {
		t.Fatalf("identity-only options rejected: %v", err)
	}
	// FrameMaxAge without any shared secret must count the identity as a key
	// source; otherwise a positive window would be a configuration error. |
	// 没有任何共享密钥时，FrameMaxAge 必须把身份计为密钥来源；否则正窗口会被判为
	// 配置错误。
	aged := base
	aged.FrameMaxAge = time.Minute
	if err := validateRDMAOptions(aged); err != nil {
		t.Fatalf("identity-only FrameMaxAge rejected: %v", err)
	}
	// A valid identity transport either binds (rdma build with libibverbs) or
	// reports ErrUnsupported; it must never be a configuration error. |
	// 合法身份传输要么成功绑定（带 libibverbs 的 rdma 构建），要么返回
	// ErrUnsupported；绝不能被判为配置错误。
	if tr, err := NewRDMATransport(base); err != nil {
		if !errors.Is(err, ErrUnsupported) {
			t.Fatalf("NewRDMATransport error = %v, want nil or ErrUnsupported", err)
		}
	} else {
		_ = tr.Close()
	}
	// Invalid identity material fails closed before the platform check. |
	// 非法身份材料在平台检查前直接失败。
	bad := map[string]*PeerIdentity{
		"zero-local": {
			LocalID: 0, PrivateKey: privs[1],
			Peers: map[NodeID][]byte{2: pubs[2]},
		},
		"short-private": {
			LocalID: 1, PrivateKey: []byte("short"),
			Peers: map[NodeID][]byte{2: pubs[2]},
		},
		"short-peer": {
			LocalID: 1, PrivateKey: privs[1],
			Peers: map[NodeID][]byte{2: []byte("short")},
		},
		"self-peer": {
			LocalID: 1, PrivateKey: privs[1],
			Peers: map[NodeID][]byte{1: pubs[1]},
		},
	}
	for name, id := range bad {
		opts := RDMATransportOptions{ListenAddr: "127.0.0.1:0", PeerIdentity: id}
		if err := validateRDMAOptions(opts); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%s error = %v, want ErrInvalidConfig", name, err)
		}
	}
	// Identity does not relax the shared-secret length or derivation rules. |
	// 身份不放松共享密钥长度或派生规则。
	shortSecret := base
	shortSecret.SharedSecret = []byte("short")
	if err := validateRDMAOptions(shortSecret); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("short secret error = %v, want ErrInvalidConfig", err)
	}
	derive := base
	derive.DerivePerGroupKeys = true
	if err := validateRDMAOptions(derive); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("derive without secret error = %v, want ErrInvalidConfig", err)
	}
	// Identity and explicit group secrets may be combined; invalid group secrets
	// still fail closed. | 身份可与显式组密钥组合；非法组密钥仍然直接失败。
	grouped := base
	grouped.GroupSecrets = map[GroupID][]byte{1: []byte("group-1-secret-0123456789")}
	if err := validateRDMAOptions(grouped); err != nil {
		t.Fatalf("identity with GroupSecrets rejected: %v", err)
	}
	badGroup := base
	badGroup.GroupSecrets = map[GroupID][]byte{1: []byte("short")}
	if err := validateRDMAOptions(badGroup); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("identity with short group secret error = %v, want ErrInvalidConfig", err)
	}
}

// TestRDMAIdentitySharedStreamDelivery verifies the identity-only send path that
// RDMA shares with TCP: a pairwise frame is queued, delivered and authenticated
// without any shared secret. RDMA uses the same streamTransport, so this covers
// its queue admission and frame encoding without requiring RDMA hardware. |
// TestRDMAIdentitySharedStreamDelivery 验证 RDMA 与 TCP 共用的仅身份发送路径：没有
// 共享密钥时成对帧仍可入队、投递并认证。RDMA 复用同一 streamTransport，因此无需 RDMA
// 硬件即可覆盖其入队与帧编码。
func TestRDMAIdentitySharedStreamDelivery(t *testing.T) {
	privs, pubs, _ := rdmaIdentityFixture(t, 2, 11)
	newTransport := func(local NodeID) *TCPTransport {
		t.Helper()
		opts := TCPTransportOptions{
			ListenAddr:   "127.0.0.1:0",
			PeerIdentity: rdmaIdentityConfig(local, privs, pubs, 11),
			FrameMaxAge:  time.Minute,
		}
		tr, err := NewTCPTransport(opts)
		if err != nil {
			t.Fatalf("node %d transport: %v", local, err)
		}
		return tr
	}
	receiver := newTransport(2)
	defer receiver.Close()
	sender := newTransport(1)
	defer sender.Close()
	in := make(chan Message, 1)
	if err := receiver.Start(func(m Message) { in <- m }); err != nil {
		t.Fatal(err)
	}
	if err := sender.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	sender.UpdatePeer(2, receiver.Addr())
	if err := sender.Send(context.Background(), []Message{
		{Type: MsgHeartbeat, From: 1, To: 2, Term: 9},
	}); err != nil {
		t.Fatalf("identity-only Send: %v", err)
	}
	select {
	case m := <-in:
		if m.From != 1 || m.To != 2 || m.Term != 9 {
			t.Fatalf("delivered %+v", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("identity-only frame not delivered")
	}
}
