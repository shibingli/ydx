package raft

import (
	"sync"
	"testing"
)

// TestShardedCounterExactConcurrent verifies that concurrent additions to every
// shard sum exactly. | TestShardedCounterExactConcurrent 验证并发向所有槽位累加
// 后的总和精确。
func TestShardedCounterExactConcurrent(t *testing.T) {
	var c shardedCounter
	const (
		workers = 16
		per     = 1000
	)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < per; j++ {
				c.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := c.Load(); got != workers*per {
		t.Fatalf("Load = %d, want %d", got, workers*per)
	}
}
