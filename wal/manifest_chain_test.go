package wal

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// fixManifestMACV10CRCs recomputes both the v9-compatible prefix CRC and the
// slot CRC for every alternating slot after a test mutation. |
// fixManifestMACV10CRCs 在测试改动后为每个交替槽重算 v9 兼容前缀 CRC 与槽 CRC。
func fixManifestMACV10CRCs(raw []byte) {
	for base := 0; base+manifestMACV10SlotSize <= len(raw); base += manifestMACV10SlotSize {
		slot := raw[base : base+manifestMACV10SlotSize]
		binary.LittleEndian.PutUint32(slot[macOffCRC:], checksum(slot[:macOffCRC]))
		binary.LittleEndian.PutUint32(slot[manifestMACV10CRCOffset:], checksum(slot[:manifestMACV10CRCOffset]))
	}
}

// mutateManifestMACV10Slots applies mutate to every alternating header slot. |
// mutateManifestMACV10Slots 对每个交替头部槽应用 mutate。
func mutateManifestMACV10Slots(raw []byte, mutate func(slot []byte)) {
	for base := 0; base+manifestMACV10SlotSize <= len(raw); base += manifestMACV10SlotSize {
		mutate(raw[base : base+manifestMACV10SlotSize])
	}
	fixManifestMACV10CRCs(raw)
}

// TestManifestChainedMacLayout verifies the v10 header carries walID, record
// count, root tag and a seal that binds the final tag. |
// TestManifestChainedMacLayout 验证 v10 头部携带 walID、记录数、根标签与绑定最后
// 标签的封印。
func TestManifestChainedMacLayout(t *testing.T) {
	dir := t.TempDir()
	key := metadataTestKey(0x51)
	opts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20), WithMetadataKey(key)}
	writeManifestFixture(t, dir, opts...)
	shards, macs := manifestMACNames(t, dir)
	if len(shards) == 0 || len(macs) == 0 {
		t.Fatal("fixture wrote no authenticated shard")
	}
	for i := range shards {
		raw, err := os.ReadFile(filepath.Join(dir, manifestDirName, manifestMACName(i)))
		if err != nil {
			t.Fatal(err)
		}
		h, err := decodeManifestMACHeader(raw[:manifestMACV10HeaderSize])
		if err != nil {
			t.Fatal(err)
		}
		if h.version != FormatVersion || h.shardIndex != uint32(i) || h.walID == ([16]byte{}) {
			t.Fatalf(".mac %d header = version %d shard %d walID %x", i, h.version, h.shardIndex, h.walID)
		}
		records := (len(raw) - manifestMACV10HeaderSize) / manifestMACSize
		if h.recordCount != uint64(records) {
			t.Fatalf(".mac %d seals %d records, has %d tags", i, h.recordCount, records)
		}
		if h.rootTag != [manifestMACSize]byte(raw[manifestMACV10HeaderSize:manifestMACV10HeaderSize+manifestMACSize]) {
			t.Fatalf(".mac %d root tag does not equal the first tag", i)
		}
		shard, err := os.ReadFile(filepath.Join(dir, manifestDirName, shards[i]))
		if err != nil {
			t.Fatal(err)
		}
		mac := newManifestMACForTest(t, opts...)
		if err := verifyManifestShardMAC(mac, i, shard, raw); err != nil {
			t.Fatalf("verify chained shard %d: %v", i, err)
		}
		mac.close()
	}
}

// TestManifestChainedMacTamperFailsClosed verifies a changed count, root tag,
// seal, tag order, shard index or walID fails closed. |
// TestManifestChainedMacTamperFailsClosed 验证改动计数、根标签、封印、标签顺序、
// 分片索引或 walID 都会失败关闭。
func TestManifestChainedMacTamperFailsClosed(t *testing.T) {
	key := metadataTestKey(0x63)
	baseOpts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20), WithMetadataKey(key)}
	cases := []struct {
		name   string
		mutate func(t *testing.T, dir string)
	}{
		{
			name: "record count",
			mutate: func(t *testing.T, dir string) {
				path := filepath.Join(dir, manifestDirName, manifestMACName(0))
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				mutateManifestMACV10Slots(raw, func(slot []byte) {
					binary.LittleEndian.PutUint64(slot[macV10OffRecordCount:], 1)
				})
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "root tag",
			mutate: func(t *testing.T, dir string) {
				path := filepath.Join(dir, manifestDirName, manifestMACName(0))
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				mutateManifestMACV10Slots(raw, func(slot []byte) {
					slot[macV10OffRootTag] ^= 0x01
				})
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "seal",
			mutate: func(t *testing.T, dir string) {
				path := filepath.Join(dir, manifestDirName, manifestMACName(0))
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				mutateManifestMACV10Slots(raw, func(slot []byte) {
					slot[macV10OffSealTag] ^= 0x01
				})
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "tag order",
			mutate: func(t *testing.T, dir string) {
				path := filepath.Join(dir, manifestDirName, manifestMACName(0))
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if len(raw) < manifestMACV10HeaderSize+2*manifestMACSize {
					t.Fatal("fixture shard has fewer than two records")
				}
				a := raw[manifestMACV10HeaderSize:]
				b := raw[manifestMACV10HeaderSize+manifestMACSize:]
				tmp := append([]byte(nil), a[:manifestMACSize]...)
				copy(a[:manifestMACSize], b[:manifestMACSize])
				copy(b[:manifestMACSize], tmp)
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "walID",
			mutate: func(t *testing.T, dir string) {
				path := filepath.Join(dir, manifestDirName, manifestMACName(0))
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				mutateManifestMACV10Slots(raw, func(slot []byte) {
					slot[macV10OffWalID] ^= 0x01
				})
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "cross shard",
			mutate: func(t *testing.T, dir string) {
				// Swap two shard sidecars so each claims the other's index. |
				// 交换两个分片的旁挂文件，使它们声称对方的分片索引。
				_, macs := manifestMACNames(t, dir)
				if len(macs) < 2 {
					t.Fatal("fixture wrote fewer than two shards")
				}
				a := filepath.Join(dir, manifestDirName, macs[0])
				b := filepath.Join(dir, manifestDirName, macs[1])
				da, err := os.ReadFile(a)
				if err != nil {
					t.Fatal(err)
				}
				db, err := os.ReadFile(b)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(a, db, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(b, da, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.name == "cross shard" {
				writeManifestFixture(t, dir, WithSegmentMaxBytes(240), WithCheckpointBytes(1<<20),
					WithManifestShardRecords(2), WithMetadataKey(key))
			} else {
				writeManifestFixture(t, dir, baseOpts...)
			}
			tc.mutate(t, dir)
			if _, err := Open(dir, append(append([]Option(nil), baseOpts...), WithManifestShardRecords(2))...); !errors.Is(err, ErrAuth) {
				t.Fatalf("Open after %s tamper err = %v, want ErrAuth", tc.name, err)
			}
		})
	}
}

// TestManifestChainedMacExtraTagsTruncated verifies tags beyond the sealed
// count, which an interrupted append leaves, are discarded by a writable open
// and the authenticated prefix remains usable. |
// TestManifestChainedMacExtraTagsTruncated 验证中断追加留下的、超出封印计数的标签
// 会被可写打开丢弃，已认证前缀仍可用。
func TestManifestChainedMacExtraTagsTruncated(t *testing.T) {
	dir := t.TempDir()
	key := metadataTestKey(0x77)
	opts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20), WithMetadataKey(key)}
	first, _ := writeManifestFixture(t, dir, opts...)
	path := filepath.Join(dir, manifestDirName, manifestMACName(0))
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, make([]byte, 2*manifestMACSize)...)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("Open with extra tags: %v", err)
	}
	if _, err := w.Read(first); err != nil {
		t.Fatalf("read after extra tags: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != before.Size() {
		t.Fatalf(".mac size after repair = %d, want %d", after.Size(), before.Size())
	}
}

// TestManifestMACV10TornHeaderSlotSurvives verifies a torn header slot leaves
// the previous slot authoritative, and an append repairs the torn slot. |
// TestManifestMACV10TornHeaderSlotSurvives 验证撕裂头部槽保留上一槽权威，追加会
// 修复撕裂槽。
func TestManifestMACV10TornHeaderSlotSurvives(t *testing.T) {
	dir := t.TempDir()
	key := metadataTestKey(0x99)
	opts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20), WithMetadataKey(key)}
	writeManifestFixture(t, dir, opts...)
	path := filepath.Join(dir, manifestDirName, manifestMACName(0))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt slot 0 in the middle of the extended fields; its CRCs no longer
	// match, so only slot 1 is valid. | 破坏槽 0 扩展字段中部；其 CRC 不再匹配，
	// 因此只有槽 1 有效。
	raw[macV10OffRecordCount] ^= 0x01
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("Open with a torn header slot: %v", err)
	}
	for i := 0; i < 8; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := decodeManifestMACV10Slot(raw[:manifestMACV10SlotSize]); err != nil || !ok {
		t.Fatalf("slot 0 not repaired: ok=%v err=%v", ok, err)
	}
	if _, ok, err := decodeManifestMACV10Slot(raw[manifestMACV10SlotSize:manifestMACV10HeaderSize]); err != nil || !ok {
		t.Fatalf("slot 1 invalid: ok=%v err=%v", ok, err)
	}
}

// TestManifestMACV10PartialTagWriteFallsBack verifies a non-boundary tag length,
// which only an interrupted write can produce, degrades to the unauthenticated
// directory scan instead of bricking Open. |
// TestManifestMACV10PartialTagWriteFallsBack 验证只有中断写入才会产生的非边界标签
// 长度会降级为未认证目录扫描，而不是让 Open 无法打开。
func TestManifestMACV10PartialTagWriteFallsBack(t *testing.T) {
	dir := t.TempDir()
	key := metadataTestKey(0x9d)
	opts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20), WithMetadataKey(key)}
	first, _ := writeManifestFixture(t, dir, opts...)
	path := filepath.Join(dir, manifestDirName, manifestMACName(0))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, info.Size()-5); err != nil {
		t.Fatal(err)
	}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("Open with a partially written tag: %v", err)
	}
	if _, err := w.Read(first); err != nil {
		t.Fatalf("read after fallback: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// The writable open rebuilt the authenticated pair. | 可写打开重建了认证对。
	mac := newManifestMACForTest(t, opts...)
	defer mac.close()
	man, _, _, authenticated, err := openManifest(dir, true, 4096, 0.5, 0o600, true,
		manifestAuth{mac: mac})
	if err != nil {
		t.Fatalf("openManifest after repair: %v", err)
	}
	defer man.closeHandle()
	if !authenticated {
		t.Fatal("manifest was not re-authenticated after a partial tag write")
	}
}

// TestManifestV9MACReadableInWindow verifies a v9 .mac stream is accepted while
// version 9 is inside the compatibility window, and a writable open rewrites it
// to the chained v10 layout. |
// TestManifestV9MACReadableInWindow 验证版本 9 仍在兼容窗口内时接受 v9 .mac 流，
// 且可写打开会把它重写为链式 v10 布局。
func TestManifestV9MACReadableInWindow(t *testing.T) {
	dir := t.TempDir()
	key := metadataTestKey(0x8b)
	opts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20), WithMetadataKey(key)}
	writeManifestFixture(t, dir, opts...)

	shards, _ := manifestMACNames(t, dir)
	shardPath := filepath.Join(dir, manifestDirName, shards[0])
	shard, err := os.ReadFile(shardPath)
	if err != nil {
		t.Fatal(err)
	}
	// Downgrade records to v9 and build a matching legacy tag stream. |
	// 把记录降为 v9 并构建匹配的旧式标签流。
	for off := 0; off+int(manifestHeaderSize) <= len(shard); off += int(manifestHeaderSize) {
		rec := shard[off : off+int(manifestHeaderSize)]
		binary.LittleEndian.PutUint16(rec[mfOffVersion:], 9)
		fixManifestRecordCRCForTest(rec)
	}
	if err := os.WriteFile(shardPath, shard, 0o600); err != nil {
		t.Fatal(err)
	}
	mac := newManifestMACForTest(t, opts...)
	defer mac.close()
	out := make([]byte, manifestMACHeaderSize, manifestMACHeaderSize+len(shard)/int(manifestHeaderSize)*manifestMACSize)
	encodeManifestMACHeader(out, manifestMACHeader{version: 9, shardIndex: 0, activeKeyID: 0})
	var input [12 + int(manifestHeaderSize)]byte
	for off := 0; off+int(manifestHeaderSize) <= len(shard); off += int(manifestHeaderSize) {
		rec := shard[off : off+int(manifestHeaderSize)]
		tag, err := mac.sign(manifestMACDomain, manifestMACData(input[:], 0, off/int(manifestHeaderSize), 0, rec), 0)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, tag[:manifestMACSize]...)
	}
	if err := os.WriteFile(filepath.Join(dir, manifestDirName, manifestMACName(0)), out, 0o600); err != nil {
		t.Fatal(err)
	}
	man, exists, corrupt, authenticated, err := openManifest(dir, true, 4096, 0.5, 0o600, true, manifestAuth{mac: mac})
	if err != nil {
		t.Fatalf("read-only open of v9 .mac: %v", err)
	}
	if !exists || corrupt || !authenticated {
		t.Fatalf("exists=%v corrupt=%v authenticated=%v", exists, corrupt, authenticated)
	}
	man.closeHandle()

	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("migrating Open: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, manifestDirName, manifestMACName(0)))
	if err != nil {
		t.Fatal(err)
	}
	if v := binary.LittleEndian.Uint16(raw[macOffVersion:]); v != FormatVersion {
		t.Fatalf(".mac version after migration = %d, want %d", v, FormatVersion)
	}
}
