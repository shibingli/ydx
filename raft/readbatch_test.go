package raft

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/shibingli/ydx/errs"
)

// TestFollowerReadBatchDisabled verifies DisableReadBatch keeps the legacy
// single-request path working during a rolling upgrade. |
// TestFollowerReadBatchDisabled 验证 DisableReadBatch 在滚动升级期间保持旧的
// 逐条请求路径可用。
func TestFollowerReadBatchDisabled(t *testing.T) {
	c := newTestCluster(t, 3, func(cfg *Config) { cfg.DisableReadBatch = true })
	leader := c.waitLeader(5 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := leader.Propose(ctx, []byte("a=1")); err != nil {
		t.Fatal(err)
	}
	var follower *Node
	for id, node := range c.nodes {
		if id != leader.ID() {
			follower = node
			break
		}
	}
	if follower.readBatchCh != nil {
		t.Fatal("read batch channel exists with DisableReadBatch")
	}
	idx, err := follower.ReadIndex(ctx)
	if err != nil {
		t.Fatalf("legacy follower read: %v", err)
	}
	if err := follower.WaitApplied(ctx, idx); err != nil {
		t.Fatal(err)
	}
}

// TestReadBatchContextRoundTrip verifies the batch header preserves every
// epoch/request context and rejects malformed lengths. |
// TestReadBatchContextRoundTrip 验证合批头部保留每个纪元/请求上下文，并拒绝畸形长度。
func TestReadBatchContextRoundTrip(t *testing.T) {
	reqs := []forwardedRead{{id: 7}, {id: 9}, {id: 11}}
	data := encodeReadBatch(reqs, 0x1122334455667788)
	body, count, ok := decodeReadBatch(data, 64)
	if !ok || count != len(reqs) || len(body) != count*readBatchContextLen {
		t.Fatalf("decode = (%d, %v), body=%d", count, ok, len(body))
	}
	for i, want := range reqs {
		off := i * readBatchContextLen
		if got := uint64(body[off+8])<<56 | uint64(body[off+9])<<48 |
			uint64(body[off+10])<<40 | uint64(body[off+11])<<32 |
			uint64(body[off+12])<<24 | uint64(body[off+13])<<16 |
			uint64(body[off+14])<<8 | uint64(body[off+15]); got != want.id {
			t.Fatalf("context %d id = %d, want %d", i, got, want.id)
		}
	}
	if _, _, ok := decodeReadBatch(data[:len(data)-1], 64); ok {
		t.Fatal("truncated batch accepted")
	}
	if _, _, ok := decodeReadBatch(data, 2); ok {
		t.Fatal("batch exceeding the configured maximum accepted")
	}
}

// TestFollowerReadBatchConcurrent verifies concurrent follower reads through
// the batch lane return linearizable indexes and preserve every caller's
// context. | TestFollowerReadBatchConcurrent 验证并发跟随者读经合批通道返回
// 线性一致索引，并保留每个调用方的上下文。
func TestFollowerReadBatchConcurrent(t *testing.T) {
	c := newTestCluster(t, 3, nil)
	leader := c.waitLeader(5 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	first, err := leader.Propose(ctx, []byte("a=1"))
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	var follower *Node
	for id, node := range c.nodes {
		if id != leader.ID() {
			follower = node
			break
		}
	}
	if follower.readBatchCh == nil {
		t.Fatal("follower read batching is not enabled by default")
	}
	if err := follower.WaitApplied(ctx, first.Index); err != nil {
		t.Fatalf("wait applied: %v", err)
	}

	const readers = 64
	start := make(chan struct{})
	errCh := make(chan error, readers)
	var wg sync.WaitGroup
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			idx, err := follower.ReadIndex(ctx)
			if err != nil {
				errCh <- err
				return
			}
			if idx < first.Index {
				errCh <- errs.Detail(ErrUnavailable,
					"follower read index %d is older than committed %d | 跟随者读索引 %d 旧于已提交 %d",
					idx, first.Index, idx, first.Index)
				return
			}
			if err := follower.WaitApplied(ctx, idx); err != nil {
				errCh <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("batched follower read: %v", err)
	}
}
