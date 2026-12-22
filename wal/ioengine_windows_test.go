//go:build windows

package wal

import (
	"bytes"
	"os"
	"testing"
)

// windowsChunkFixture builds parts that exceed the single-copy staging ceiling
// while keeping every part small enough for the bounded chunk path. |
// windowsChunkFixture 构建超过单次复制上限、但每个分片都足够小以走有界分块路径的
// 分片集合。
func windowsChunkFixture() [][]byte {
	parts := make([][]byte, 0, 20000)
	total := 0
	for i := 0; len(parts) < 20000 && total <= maxStagingJoinBytes; i++ {
		n := (i * 37) % 601 // 0..600, so chunk boundaries fall inside parts
		if n == 0 {
			parts = append(parts, nil)
			continue
		}
		p := make([]byte, n)
		for j := range p {
			p[j] = byte(i*31 + j)
		}
		parts = append(parts, p)
		total += n
	}
	return parts
}

// TestWindowsChunkJoinedWrite verifies the bounded Windows chunk join writes
// every part at its exact offset, including zero-length parts and chunk
// boundaries that fall inside a part. | TestWindowsChunkJoinedWrite 验证 Windows
// 有界分块合并把每个分片写到精确偏移，包括零长度分片与落在分片内部的分块边界。
func TestWindowsChunkJoinedWrite(t *testing.T) {
	opts := defaultOptions()
	opts.maxWritevParts = 512
	engine := defaultIOEngine(&opts)
	defer engine.Close()
	f, err := os.CreateTemp(t.TempDir(), "chunkjoin-*.wal")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer f.Close()
	const prefixLen = 123
	prefix := bytes.Repeat([]byte{0xff}, prefixLen)
	if _, err := f.WriteAt(prefix, 0); err != nil {
		t.Fatalf("prefix: %v", err)
	}
	parts := windowsChunkFixture()
	total, _ := totalParts(parts)
	if total <= maxStagingJoinBytes {
		t.Fatalf("fixture bytes %d do not exceed the single-copy limit %d", total, maxStagingJoinBytes)
	}
	if err := engine.WriteAt(f, parts, prefixLen, true); err != nil {
		t.Fatalf("write: %v", err)
	}
	data, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(data) != prefixLen+int(total) {
		t.Fatalf("file length %d, want %d", len(data), prefixLen+int(total))
	}
	if !bytes.Equal(data[:prefixLen], prefix) {
		t.Fatalf("prefix bytes changed")
	}
	off := prefixLen
	for i, p := range parts {
		if !bytes.Equal(data[off:off+len(p)], p) {
			t.Fatalf("part %d at %d mismatch", i, off)
		}
		off += len(p)
	}
}

// TestWindowsPositionalShortTail verifies the direct positional path writes a
// final short part and leaves earlier bytes untouched. | TestWindowsPositionalShortTail
// 验证直接位置路径写出末尾短分片，且不改动之前的字节。
func TestWindowsPositionalShortTail(t *testing.T) {
	opts := defaultOptions()
	engine := defaultIOEngine(&opts)
	defer engine.Close()
	f, err := os.CreateTemp(t.TempDir(), "positional-*.wal")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer f.Close()
	parts := [][]byte{
		[]byte("alpha"),
		nil,
		[]byte("beta-gamma"),
		bytes.Repeat([]byte("z"), 17),
	}
	total, _ := totalParts(parts)
	if err := engine.WriteAt(f, parts, 50, false); err != nil {
		t.Fatalf("write: %v", err)
	}
	data, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(data) != 50+int(total) {
		t.Fatalf("file length %d, want %d", len(data), 50+int(total))
	}
	want := append(bytes.Repeat([]byte{0}, 50), bytes.Join(parts, nil)...)
	if !bytes.Equal(data, want) {
		t.Fatalf("positional write mismatch")
	}
}
