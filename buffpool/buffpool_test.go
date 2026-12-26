package buffpool

import (
	"math"
	"runtime"
	"sync"
	"testing"
	"unsafe"
)

// tierCapacities mirrors the internal size classes for test assertions. | tierCapacities 镜像内部尺寸分级，供测试断言使用。
var tierCapacities = []int{1 << 10, 2 << 10, 4 << 10, 8 << 10, 16 << 10, 32 << 10, 64 << 10, 128 << 10, 256 << 10}

// drainClasses empties every size class so a test observes only its own Put calls.
// | drainClasses 清空所有分级，使测试只观察到自己的 Put 调用。
func drainClasses() {
	// Replacing the pool also discards sync.Pool victim caches, so repeated
	// test runs (-count=N) start from a genuinely empty pool instead of seeing
	// buffers retained by a previous run.
	// 替换池同时丢弃 sync.Pool 的 victim 缓存，使重复测试（-count=N）从真正空的池
	// 开始，而不是看到上一轮保留的缓冲。
	for i := range pools {
		pools[i] = sync.Pool{}
	}
}

func TestGetSizeClasses(t *testing.T) {
	cases := []struct {
		name string
		n    int
		want int
	}{
		{"负数取最小分级", -1, 1 << 10},
		{"零取最小分级", 0, 1 << 10},
		{"小于最小分级", 1, 1 << 10},
		{"恰好最小分级", 1 << 10, 1 << 10},
		{"最小分级加一", 1<<10 + 1, 2 << 10},
		{"恰好 2 KiB", 2 << 10, 2 << 10},
		{"2 KiB 加一", 2<<10 + 1, 4 << 10},
		{"恰好 4 KiB", 4 << 10, 4 << 10},
		{"4 KiB 加一", 4<<10 + 1, 8 << 10},
		{"恰好 8 KiB", 8 << 10, 8 << 10},
		{"恰好 16 KiB", 16 << 10, 16 << 10},
		{"恰好 32 KiB", 32 << 10, 32 << 10},
		{"恰好 64 KiB", 64 << 10, 64 << 10},
		{"恰好 128 KiB", 128 << 10, 128 << 10},
		{"恰好 256 KiB", 256 << 10, 256 << 10},
		{"超过上限按需分配", 256<<10 + 1, 256<<10 + 1},
		{"超大请求按需分配", 4 << 20, 4 << 20},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Get(tc.n)
			if len(p) != 0 {
				t.Fatalf("Get(%d) len = %d, 期望 0", tc.n, len(p))
			}
			if cap(p) < tc.n {
				t.Fatalf("Get(%d) cap = %d, 小于请求值", tc.n, cap(p))
			}
			if cap(p) != tc.want {
				t.Fatalf("Get(%d) cap = %d, 期望 %d", tc.n, cap(p), tc.want)
			}
			Put(p)
		})
	}
}

func TestPutDropsOversizedAndOddCapacities(t *testing.T) {
	drainClasses()
	Put(make([]byte, 0, MaxSize+8))
	Put(make([]byte, 0, 3))
	Put(make([]byte, 0, 3<<10))
	Put(make([]byte, 0, 3<<20))
	Put(nil)
	for i := range pools {
		if v := pools[i].Get(); v != nil {
			t.Fatalf("分级 %d 收到了不应归还的缓冲 | class %d received a buffer it must have dropped", i, i)
		}
	}
}

func TestPutAcceptsExactlySizedForeignSlice(t *testing.T) {
	drainClasses()
	// A caller-built slice is safe to pool as long as its capacity is a class size.
	// | 只要容量恰好是分级尺寸，调用方自行创建的切片同样可以安全归还。
	p := make([]byte, 8, 4<<10)
	copy(p, "bufpool!")
	Put(p)
	q := Get(4 << 10)
	if len(q) != 0 || cap(q) != 4<<10 {
		t.Fatalf("Get(4 KiB) = len %d cap %d, 期望 len 0 cap %d", len(q), cap(q), 4<<10)
	}
	Put(q)
}

func TestGetPutReusesWithoutAllocation(t *testing.T) {
	// The race detector accounts one allocation per pooled cycle, so the strict
	// allocation count is only meaningful in a normal build. | 竞态检测器会为每个池循环
	// 计一次分配，因此严格的分配计数只在普通构建中有效。
	if raceEnabled {
		p := Get(4 << 10)
		if len(p) != 0 || cap(p) != 4<<10 {
			t.Fatalf("Get(4 KiB) = len %d cap %d", len(p), cap(p))
		}
		Put(p)
		t.Skip("race instrumentation counts one allocation per Get/Put cycle | race 插桩使每个 Get/Put 循环计一次分配")
	}
	// A GC between tests may have emptied the pools, so prime them after a forced GC
	// and before the measurement starts. | 测试之间可能发生 GC 并清空池，因此先强制 GC
	// 再预热，最后才开始测量。
	runtime.GC()
	for _, size := range tierCapacities {
		Put(Get(size))
	}
	allocs := testing.AllocsPerRun(1000, func() {
		for _, size := range tierCapacities {
			p := Get(size)
			if cap(p) < size {
				t.Fatalf("Get(%d) cap = %d", size, cap(p))
			}
			Put(p)
		}
	})
	if allocs != 0 {
		t.Fatalf("复用后仍有 %v allocs/op, 期望 0", allocs)
	}
}

func TestGetContentsAreNotZeroed(t *testing.T) {
	drainClasses()
	p := Get(1 << 10)
	full := p[:cap(p)]
	for i := range full {
		full[i] = 0xAA
	}
	base := unsafe.SliceData(p)
	Put(p)

	q := Get(1 << 10)
	defer Put(q)
	if unsafe.SliceData(q) != base {
		// The pool handed out another block (a GC may drop items at any time);
		// the contract makes no promise about its contents either way. | 池返回了
		// 另一块（GC 随时可能丢弃条目）；契约对这种情况的内容不作任何承诺。
		return
	}
	// The same block came back: every byte must still carry the previous owner's
	// pattern. That is exactly why callers must not assume zeroed memory. | 同一块
	// 被取回时，每个字节都必须保留前一个使用者的内容。这正是调用方不得假设零值的原因。
	for i, b := range q[:cap(q)] {
		if b != 0xAA {
			t.Fatalf("复用的缓冲第 %d 字节 = %#x, 期望保留 0xAA | recycled buffer byte %d = %#x, want 0xAA", i, b, i, b)
		}
	}
}

func TestGetPutConcurrent(t *testing.T) {
	const (
		workers = 16
		rounds  = 500
	)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				size := tierCapacities[(id+i)%len(tierCapacities)]
				p := Get(size)
				if len(p) != 0 || cap(p) < size {
					t.Errorf("worker %d: Get(%d) = len %d cap %d", id, size, len(p), cap(p))
					return
				}
				p = append(p, byte(id+i))
				if p[0] != byte(id+i) {
					t.Errorf("worker %d: 缓冲区写入后读回不一致", id)
					return
				}
				Put(p)
			}
		}(w)
	}
	wg.Wait()
}

// TestPutAcceptsEveryClass verifies that every published class capacity maps to
// its own slot and is accepted by Put. sync.Pool may drop items on GC, so the
// test checks the mapping rather than expecting a specific item to survive. |
// TestPutAcceptsEveryClass 验证每个公开分级容量映射到对应槽位并被 Put 接纳。
// sync.Pool 可能在 GC 时丢弃条目，因此测试检查映射而不是要求某个条目必然存活。
func TestPutAcceptsEveryClass(t *testing.T) {
	for i, size := range tierCapacities {
		if got := classForCapacity(size); got != i {
			t.Fatalf("classForCapacity(%d) = %d, 期望 %d | got %d, want %d", size, got, i, got, i)
		}
		Put(make([]byte, 0, size))
	}
}

// TestSizeClassTableMatchesLookup pins the class table, MaxSize and the lookup
// helpers to one another. A mismatch could make classForSize or
// classForCapacity return an index outside pools and panic on the hot path. |
// TestSizeClassTableMatchesLookup 将尺寸分级表、MaxSize 与查找函数互相钉住；一旦
// 不一致，classForSize/classForCapacity 可能返回 pools 之外的下标并让热路径 panic。
func TestSizeClassTableMatchesLookup(t *testing.T) {
	if len(tierSizes) == 0 {
		t.Fatal("尺寸分级表为空 | size class table is empty")
	}
	if tierSizes[0] != minSize {
		t.Fatalf("tierSizes[0] = %d, 期望 minSize %d | got %d, want %d", tierSizes[0], minSize, tierSizes[0], minSize)
	}
	if last := tierSizes[len(tierSizes)-1]; last != MaxSize {
		t.Fatalf("最大分级 = %d, 期望 MaxSize %d | largest class = %d, want %d", last, MaxSize, last, MaxSize)
	}
	for i, size := range tierSizes {
		if want := minSize << i; size != want {
			t.Fatalf("tierSizes[%d] = %d, 期望 %d | got %d, want %d", i, size, want, size, want)
		}
		if got := classForSize(size); got != i {
			t.Fatalf("classForSize(%d) = %d, 期望 %d | got %d, want %d", size, got, i, got, i)
		}
		if got := classForCapacity(size); got != i {
			t.Fatalf("classForCapacity(%d) = %d, 期望 %d | got %d, want %d", size, got, i, got, i)
		}
		if i+1 < len(tierSizes) {
			if got := classForSize(size + 1); got != i+1 {
				t.Fatalf("classForSize(%d) = %d, 期望 %d | got %d, want %d", size+1, got, i+1, got, i+1)
			}
		}
		if got := classForCapacity(size + 1); got != -1 {
			t.Fatalf("classForCapacity(%d) = %d, 期望 -1 | got %d, want -1", size+1, got, got)
		}
	}
	checks := []struct {
		name string
		got  int
		want int
	}{
		{"classForSize(0)", classForSize(0), 0},
		{"classForSize(-1)", classForSize(-1), 0},
		{"classForSize(math.MinInt)", classForSize(math.MinInt), 0},
		{"classForSize(MaxSize)", classForSize(MaxSize), len(tierSizes) - 1},
		{"classForSize(MaxSize+1)", classForSize(MaxSize + 1), -1},
		{"classForSize(math.MaxInt)", classForSize(math.MaxInt), -1},
		{"classForCapacity(0)", classForCapacity(0), -1},
		{"classForCapacity(minSize-1)", classForCapacity(minSize - 1), -1},
		{"classForCapacity(MaxSize+1)", classForCapacity(MaxSize + 1), -1},
		{"classForCapacity(2*MaxSize)", classForCapacity(2 * MaxSize), -1},
		{"classForCapacity(math.MaxInt)", classForCapacity(math.MaxInt), -1},
		{"classForCapacity(math.MinInt)", classForCapacity(math.MinInt), -1},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Fatalf("%s = %d, 期望 %d | got %d, want %d", tc.name, tc.got, tc.want, tc.got, tc.want)
		}
	}
}

// TestGetCapacityCoversEveryRequest walks every request size up to MaxSize and
// checks that Get returns exactly the smallest class that fits and always a
// zero length. Sizes above MaxSize must be allocated exactly and never enter
// the pool. | TestGetCapacityCoversEveryRequest 遍历 MaxSize 以内的每个请求大小，
// 验证 Get 恰好返回能容纳请求的最小分级且长度恒为零；超过 MaxSize 的请求必须按精确大小
// 分配且不入池。
func TestGetCapacityCoversEveryRequest(t *testing.T) {
	want := minSize
	for n := 0; n <= MaxSize; n++ {
		for want < n {
			want <<= 1
		}
		p := Get(n)
		if len(p) != 0 {
			t.Fatalf("Get(%d) len = %d, 期望 0 | got %d, want 0", n, len(p), len(p))
		}
		if cap(p) != want {
			t.Fatalf("Get(%d) cap = %d, 期望 %d | got %d, want %d", n, cap(p), want, cap(p), want)
		}
		Put(p)
	}
	for _, n := range []int{MaxSize + 1, MaxSize + 12345, 1 << 20} {
		p := Get(n)
		if len(p) != 0 || cap(p) != n {
			t.Fatalf("Get(%d) = len %d cap %d, 期望 len 0 cap %d | got len %d cap %d, want len 0 cap %d", n, len(p), cap(p), n, len(p), cap(p), n)
		}
		Put(p)
	}
}

// TestPutDropsPowerOfTwoAboveMaxSize covers a power-of-two capacity larger than
// MaxSize: the size bound must reject it before any class index is derived. |
// TestPutDropsPowerOfTwoAboveMaxSize 覆盖大于 MaxSize 的 2 的幂容量：必须由尺寸上限
// 拒绝，而不是被映射到表外下标。
func TestPutDropsPowerOfTwoAboveMaxSize(t *testing.T) {
	drainClasses()
	Put(make([]byte, 0, 2*MaxSize))
	for i := range pools {
		if v := pools[i].Get(); v != nil {
			t.Fatalf("分级 %d 收到了超过 MaxSize 的缓冲 | class %d received a buffer above MaxSize", i, i)
		}
	}
}

// TestGetReturnsDistinctBlocks verifies that two buffers checked out at the
// same time never alias each other; aliasing would let one request overwrite
// another's payload. | TestGetReturnsDistinctBlocks 验证同时取出的两个缓冲互不重叠；
// 重叠会让一个请求覆盖另一个请求的数据。
func TestGetReturnsDistinctBlocks(t *testing.T) {
	drainClasses()
	a := Get(4 << 10)
	b := Get(4 << 10)
	defer Put(a)
	defer Put(b)
	if len(a) != 0 || len(b) != 0 {
		t.Fatalf("Get 返回了非零长度 | Get returned non-zero lengths: %d, %d", len(a), len(b))
	}
	af, bf := a[:cap(a)], b[:cap(b)]
	for i := range bf {
		bf[i] = 0x55
	}
	for i := range af {
		af[i] = 0xAA
	}
	for i := range bf {
		if bf[i] != 0x55 {
			t.Fatalf("两个 4 KiB 缓冲在偏移 %d 处重叠 | 4 KiB buffers overlap at offset %d", i, i)
		}
	}
}

// TestPutAcceptsClassSizedWindowInsideLargerAllocation documents that a
// class-sized window is pooled as-is: only that window is handed out, while
// the rest of the allocation stays with the caller (and stays alive while the
// window is pooled). | TestPutAcceptsClassSizedWindowInsideLargerAllocation 说明容量
// 恰好为分级的窗口按原样入池：只分发该窗口，分配区其余部分仍归调用方（并在窗口入池期间
// 保持存活）。
func TestPutAcceptsClassSizedWindowInsideLargerAllocation(t *testing.T) {
	drainClasses()
	backing := make([]byte, 2<<10)
	for i := range backing[:1<<10] {
		backing[i] = 0x11
	}
	for i := 1 << 10; i < len(backing); i++ {
		backing[i] = 0x22
	}
	tail := backing[1<<10:]
	base := unsafe.SliceData(tail)
	Put(tail)

	q := Get(1 << 10)
	defer Put(q)
	if len(q) != 0 || cap(q) != 1<<10 {
		t.Fatalf("Get(1 KiB) = len %d cap %d, 期望 len 0 cap %d | got len %d cap %d", len(q), cap(q), 1<<10, len(q), cap(q))
	}
	if unsafe.SliceData(q) == base {
		for i, b := range q[:cap(q)] {
			if b != 0x22 {
				t.Fatalf("池化窗口第 %d 字节 = %#x, 期望 0x22 | pooled window byte %d = %#x, want 0x22", i, b, i, b)
			}
		}
	}
	for i, b := range backing[:1<<10] {
		if b != 0x11 {
			t.Fatalf("池化窗口覆盖了调用方保留的前半区，偏移 %d = %#x | pooled window overlapped the caller's half at offset %d = %#x", i, b, i, b)
		}
	}
}

// TestGetPutConcurrentWithGC exercises Get/Put while the collector runs, which
// is when sync.Pool may drop entries; every checkout must still yield a clean
// zero-length slice with the promised capacity. | TestGetPutConcurrentWithGC 在
// 回收器运行时执行 Get/Put（此时 sync.Pool 可能丢弃条目）；每次取出的切片仍必须是长度
// 为 0、容量符合承诺的干净切片。
func TestGetPutConcurrentWithGC(t *testing.T) {
	const (
		workers = 8
		rounds  = 250
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 3; i++ {
			runtime.GC()
		}
	}()
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				size := tierCapacities[(id*7+i)%len(tierCapacities)]
				p := Get(size)
				if len(p) != 0 || cap(p) < size {
					t.Errorf("worker %d: Get(%d) = len %d cap %d", id, size, len(p), cap(p))
					return
				}
				p = append(p, byte(id))
				Put(p)
			}
		}(w)
	}
	wg.Wait()
	<-done
}
