package wal

import (
	"container/heap"
	"time"
)

// backupQueueEntry is one scheduled wake-up. Entries are immutable; an item's
// gen advances whenever its due time changes, so stale entries are skipped in
// O(log n) without rescanning the item map. | backupQueueEntry 是一次计划唤醒。
// 条目不可变；条目的 due 改变时 gen 递增，因此陈旧条目以 O(log n) 跳过，无需
// 重扫条目映射。
type backupQueueEntry struct {
	item *backupItem
	due  time.Time
	gen  uint64
}

// backupHeap orders wake-ups by due time, then sequence. | backupHeap 按到期
// 时间、再按序号排序唤醒。
type backupHeap []backupQueueEntry

// Len reports the heap size. | Len 返回堆大小。
func (h backupHeap) Len() int { return len(h) }

// Less orders by due time and then sequence. | Less 按到期时间、再按序号排序。
func (h backupHeap) Less(i, j int) bool {
	if !h[i].due.Equal(h[j].due) {
		return h[i].due.Before(h[j].due)
	}
	return h[i].item.seg.seq < h[j].item.seg.seq
}

// Swap exchanges two entries. | Swap 交换两个条目。
func (h backupHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

// Push appends one entry. | Push 追加一个条目。
func (h *backupHeap) Push(x any) { *h = append(*h, x.(backupQueueEntry)) }

// Pop removes the last entry. | Pop 移除最后一个条目。
func (h *backupHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = backupQueueEntry{}
	*h = old[:n-1]
	return e
}

// scheduleBackupLocked pushes a wake-up for item. The caller holds backupMu. |
// scheduleBackupLocked 为条目压入一次唤醒；调用方持有 backupMu。
func (w *WAL) scheduleBackupLocked(item *backupItem) {
	item.gen++
	heap.Push(&w.backupQ, backupQueueEntry{item: item, due: item.nextTry, gen: item.gen})
}
