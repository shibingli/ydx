package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// v9 MANIFEST MAC tests. The per-shard .mac sidecar authenticates every 120-byte
// record with a truncated HMAC-SHA256 that binds shard index, record index and
// the active key ID. | v9 MANIFEST MAC 测试。每分片的 .mac 旁挂文件用截断
// HMAC-SHA256 认证每条 120 字节记录，并绑定分片索引、记录索引与活动密钥 ID。

func manifestMACNames(t *testing.T, dir string) (shards, macs []string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, manifestDirName))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseManifestShardIndex(e.Name()); ok {
			shards = append(shards, e.Name())
			continue
		}
		if _, ok := parseManifestMACIndex(e.Name()); ok {
			macs = append(macs, e.Name())
		}
	}
	sort.Strings(shards)
	sort.Strings(macs)
	return shards, macs
}

func readManifestMACForTest(t *testing.T, dir string, index int) (manifestMACHeader, [][]byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, manifestDirName, manifestMACName(index)))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < manifestMACHeaderSize {
		t.Fatalf(".mac %d is %d bytes", index, len(raw))
	}
	headerSize := manifestMACHeaderSize
	if _, chained := manifestMACFileVersion(raw); chained {
		headerSize = manifestMACV10HeaderSize
	}
	if len(raw) < headerSize {
		t.Fatalf(".mac %d is %d bytes, need header %d", index, len(raw), headerSize)
	}
	h, err := decodeManifestMACHeader(raw[:headerSize])
	if err != nil {
		t.Fatalf("decode .mac header %d: %v", index, err)
	}
	var tags [][]byte
	for off := headerSize; off+manifestMACSize <= len(raw); off += manifestMACSize {
		tags = append(tags, append([]byte(nil), raw[off:off+manifestMACSize]...))
	}
	return h, tags
}

func fixManifestRecordCRCForTest(rec []byte) {
	binary.LittleEndian.PutUint32(rec[mfOffCRC:], checksum(rec[:manifestCRCOffset]))
}

func fixManifestMACHeaderCRCForTest(raw []byte) {
	// v10 headers hold two alternating slots; repair both so a mutation cannot
	// survive in the slot the reader falls back to. | v10 头部包含两个交替槽；
	// 两个都修复，避免改动在读取方回退的槽中存活。
	for base := 0; base+manifestMACV10SlotSize <= len(raw); base += manifestMACV10SlotSize {
		slot := raw[base : base+manifestMACV10SlotSize]
		binary.LittleEndian.PutUint32(slot[manifestMACCRCOffset:], checksum(slot[:manifestMACCRCOffset]))
		binary.LittleEndian.PutUint32(slot[manifestMACV10CRCOffset:], checksum(slot[:manifestMACV10CRCOffset]))
		if len(raw) == manifestMACHeaderSize {
			break
		}
	}
	binary.LittleEndian.PutUint32(raw[manifestMACCRCOffset:], checksum(raw[:manifestMACCRCOffset]))
}

func newManifestMACForTest(t *testing.T, opts ...Option) *metadataMAC {
	t.Helper()
	mac, err := metadataMACForOptions(opts)
	if err != nil {
		t.Fatal(err)
	}
	return mac
}

func patchManifestShardsForTest(t *testing.T, dir string, mutate func(index int, rec []byte)) {
	t.Helper()
	shards, _ := manifestMACNames(t, dir)
	for i, name := range shards {
		data, err := os.ReadFile(filepath.Join(dir, manifestDirName, name))
		if err != nil {
			t.Fatal(err)
		}
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			mutate(i, data[off:off+int(manifestHeaderSize)])
		}
		if err := os.WriteFile(filepath.Join(dir, manifestDirName, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func removeManifestMACFiles(t *testing.T, dir string) {
	t.Helper()
	_, macs := manifestMACNames(t, dir)
	for _, name := range macs {
		if err := os.Remove(filepath.Join(dir, manifestDirName, name)); err != nil {
			t.Fatal(err)
		}
	}
}

func writeManifestFixture(t *testing.T, dir string, opts ...Option) (first, last uint64) {
	t.Helper()
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 48)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	first, last = w.FirstLSN(), w.LastLSN()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return first, last
}

// TestManifestMACRoundTrip verifies every shard has a matching .mac whose tags
// verify, records carry the MAC flag, and openManifest reports authentication. |
// TestManifestMACRoundTrip 验证每个分片都有匹配的 .mac、标签可校验、记录带 MAC
// 标志，且 openManifest 报告已认证。
func TestManifestMACRoundTrip(t *testing.T) {
	dir := t.TempDir()
	key := metadataTestKey(0xA7)
	opts := []Option{
		WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20),
		WithMetadataKey(key),
	}
	first, last := writeManifestFixture(t, dir, opts...)
	shards, macs := manifestMACNames(t, dir)
	if len(shards) == 0 || len(shards) != len(macs) {
		t.Fatalf("shards %v, macs %v; want one .mac per .mf", shards, macs)
	}
	for i := range shards {
		if macs[i] != manifestMACName(i) {
			t.Fatalf("mac[%d] = %s, want %s", i, macs[i], manifestMACName(i))
		}
		h, tags := readManifestMACForTest(t, dir, i)
		if h.version != FormatVersion {
			t.Fatalf(".mac %d version = %d, want %d", i, h.version, FormatVersion)
		}
		if h.flags&formatFlagUnified == 0 || h.flags&manifestMACFlag == 0 {
			t.Fatalf(".mac %d flags 0x%04x lack unified/MAC bits", i, h.flags)
		}
		if h.shardIndex != uint32(i) {
			t.Fatalf(".mac %d shardIndex = %d", i, h.shardIndex)
		}
		raw, err := os.ReadFile(filepath.Join(dir, manifestDirName, manifestShardName(i)))
		if err != nil {
			t.Fatal(err)
		}
		records := len(raw) / int(manifestHeaderSize)
		if len(tags) != records {
			t.Fatalf(".mac %d has %d tags for %d records", i, len(tags), records)
		}
		for off := 0; off+int(manifestHeaderSize) <= len(raw); off += int(manifestHeaderSize) {
			if raw[off+mfOffFlags]&manifestFlagMAC == 0 {
				t.Fatalf("shard %d record at %d lacks the MAC flag", i, off)
			}
		}
	}
	mac := newManifestMACForTest(t, opts...)
	defer mac.close()
	man, exists, corrupt, authenticated, err := openManifest(dir, true, 4096, 0.5, 0o600, true,
		manifestAuth{mac: mac})
	if err != nil {
		t.Fatalf("openManifest: %v", err)
	}
	if !exists || corrupt || !authenticated {
		t.Fatalf("exists=%v corrupt=%v authenticated=%v, want true/false/true", exists, corrupt, authenticated)
	}
	man.closeHandle()

	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if w.FirstLSN() != first || w.LastLSN() != last {
		t.Fatalf("state changed: first %d/%d last %d/%d", w.FirstLSN(), first, w.LastLSN(), last)
	}
	if _, err := w.Read(first); err != nil {
		t.Fatalf("read after MAC round trip: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestManifestMACTamperFailsClosed verifies a changed record, tag, shard index,
// active key ID, tag count or header CRC fails Open with an authentication
// error instead of silently ignoring the manifest. |
// TestManifestMACTamperFailsClosed 验证记录、标签、分片索引、活动密钥 ID、标签数量或
// 头部 CRC 被改动时，Open 以认证错误失败关闭，而不是静默忽略 MANIFEST。
func TestManifestMACTamperFailsClosed(t *testing.T) {
	key := metadataTestKey(0xB3)
	baseOpts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20), WithMetadataKey(key)}
	cases := []struct {
		name    string
		mutate  func(t *testing.T, dir string)
		wantErr error
	}{
		{
			name: "record",
			mutate: func(t *testing.T, dir string) {
				// Change an unauthenticated-but-CRC-valid field (minTime) so only
				// the MAC can detect it. | 改动 CRC 仍合法、只有 MAC 能发现的字段。
				shards, _ := manifestMACNames(t, dir)
				path := filepath.Join(dir, manifestDirName, shards[0])
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				rec := data[:manifestHeaderSize]
				rec[mfOffMinTime] ^= 0x01
				fixManifestRecordCRCForTest(rec)
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrAuth,
		},
		{
			name: "tag",
			mutate: func(t *testing.T, dir string) {
				path := filepath.Join(dir, manifestDirName, manifestMACName(0))
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				data[manifestMACV10HeaderSize] ^= 0x01
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrAuth,
		},
		{
			name: "shard index",
			mutate: func(t *testing.T, dir string) {
				path := filepath.Join(dir, manifestDirName, manifestMACName(0))
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				for base := 0; base+manifestMACV10SlotSize <= len(data); base += manifestMACV10SlotSize {
					binary.LittleEndian.PutUint32(data[base+manifestMACOffShardIndex:], 1)
				}
				fixManifestMACHeaderCRCForTest(data)
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrAuth,
		},
		{
			name: "active key id",
			mutate: func(t *testing.T, dir string) {
				path := filepath.Join(dir, manifestDirName, manifestMACName(0))
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				for base := 0; base+manifestMACV10SlotSize <= len(data); base += manifestMACV10SlotSize {
					binary.LittleEndian.PutUint32(data[base+manifestMACOffActiveKeyID:], 999)
				}
				fixManifestMACHeaderCRCForTest(data)
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrAuth,
		},
		{
			// Tags past the header-sealed count belong to an interrupted append.
			// A writable open discards them; they never authenticate a record. |
			// 超出头部封印计数的标签属于中断的追加。可写打开会丢弃它们；它们从未
			// 认证任何记录。
			name: "extra tag",
			mutate: func(t *testing.T, dir string) {
				path := filepath.Join(dir, manifestDirName, manifestMACName(0))
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				data = append(data, make([]byte, manifestMACSize)...)
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: nil,
		},
		{
			// Version 10 appends tags before the header count advances, so a
			// shorter tag stream cannot be a crash window: it is a truncated or
			// forged authentication stream and fails closed. |
			// 版本 10 在头部计数推进前追加标签，因此更短的标签流不可能是崩溃窗口：
			// 它是被截断或伪造的认证流，失败关闭。
			name: "missing tag",
			mutate: func(t *testing.T, dir string) {
				path := filepath.Join(dir, manifestDirName, manifestMACName(0))
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, data[:len(data)-manifestMACSize], 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrAuth,
		},
		{
			name: "header crc",
			mutate: func(t *testing.T, dir string) {
				path := filepath.Join(dir, manifestDirName, manifestMACName(0))
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				for base := 0; base+manifestMACV10SlotSize <= len(data); base += manifestMACV10SlotSize {
					data[base+manifestMACHeaderSize-1] ^= 0x01
				}
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrAuth,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeManifestFixture(t, dir, baseOpts...)
			if len(tc.name) > 0 {
				shards, macs := manifestMACNames(t, dir)
				if len(shards) == 0 || len(macs) == 0 {
					t.Fatal("fixture wrote no MAC shard")
				}
			}
			tc.mutate(t, dir)
			w, err := Open(dir, baseOpts...)
			if !errors.Is(err, tc.wantErr) {
				if w != nil {
					_ = w.Close()
				}
				t.Fatalf("Open err = %v, want %v", err, tc.wantErr)
			}
			if w != nil {
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// TestManifestMACMissingFallsBack verifies deleting .mac makes the manifest
// unauthenticated: Open falls back to the directory scan, serves the data, and a
// writable Open regenerates authenticated shards. |
// TestManifestMACMissingFallsBack 验证删除 .mac 后 MANIFEST 未认证：Open 回退目录
// 扫描、数据可读，可写 Open 会重新生成已认证分片。
func TestManifestMACMissingFallsBack(t *testing.T) {
	dir := t.TempDir()
	key := metadataTestKey(0xC5)
	opts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20), WithMetadataKey(key)}
	first, last := writeManifestFixture(t, dir, opts...)
	removeManifestMACFiles(t, dir)

	mac := newManifestMACForTest(t, opts...)
	defer mac.close()
	man, exists, corrupt, authenticated, err := openManifest(dir, true, 4096, 0.5, 0o600, true,
		manifestAuth{mac: mac})
	if err != nil {
		t.Fatalf("openManifest without .mac: %v", err)
	}
	if !exists || corrupt || authenticated {
		t.Fatalf("exists=%v corrupt=%v authenticated=%v, want true/false/false", exists, corrupt, authenticated)
	}
	man.closeHandle()

	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("Open without .mac: %v", err)
	}
	if w.FirstLSN() != first || w.LastLSN() != last {
		t.Fatalf("state changed: first %d/%d last %d/%d", w.FirstLSN(), first, w.LastLSN(), last)
	}
	if _, err := w.Read(first); err != nil {
		t.Fatalf("read after fallback: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	_, macs := manifestMACNames(t, dir)
	if len(macs) == 0 {
		t.Fatal("writable Open did not regenerate .mac files")
	}
	man2, _, _, authenticated, err := openManifest(dir, true, 4096, 0.5, 0o600, true,
		manifestAuth{mac: mac})
	if err != nil {
		t.Fatalf("openManifest after regeneration: %v", err)
	}
	if !authenticated {
		t.Fatal("regenerated manifest is not authenticated")
	}
	man2.closeHandle()
}

// TestManifestMACWithoutKey verifies a plaintext WAL writes neither .mac files
// nor the MAC record flag. | TestManifestMACWithoutKey 验证无密钥 WAL 不写 .mac，
// 也不设置记录 MAC 标志。
func TestManifestMACWithoutKey(t *testing.T) {
	dir := t.TempDir()
	opts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20)}
	writeManifestFixture(t, dir, opts...)
	shards, macs := manifestMACNames(t, dir)
	if len(shards) == 0 {
		t.Fatal("fixture wrote no manifest shard")
	}
	if len(macs) != 0 {
		t.Fatalf(".mac files written without a metadata key: %v", macs)
	}
	raw, err := os.ReadFile(filepath.Join(dir, manifestDirName, shards[0]))
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off+int(manifestHeaderSize) <= len(raw); off += int(manifestHeaderSize) {
		if raw[off+mfOffFlags]&manifestFlagMAC != 0 {
			t.Fatalf("record at %d has the MAC flag without a key", off)
		}
	}
}

// TestManifestMACReadOnlyLeavesBytes verifies a read-only authenticated Open
// neither rewrites shards nor .mac files. | TestManifestMACReadOnlyLeavesBytes
// 验证只读认证 Open 不重写分片与 .mac。
func TestManifestMACReadOnlyLeavesBytes(t *testing.T) {
	dir := t.TempDir()
	key := metadataTestKey(0xD1)
	opts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20), WithMetadataKey(key)}
	first, _ := writeManifestFixture(t, dir, opts...)
	shards, macs := manifestMACNames(t, dir)
	snapshot := func(names []string) map[string][]byte {
		out := make(map[string][]byte, len(names))
		for _, name := range names {
			data, err := os.ReadFile(filepath.Join(dir, manifestDirName, name))
			if err != nil {
				t.Fatal(err)
			}
			out[name] = data
		}
		return out
	}
	beforeShards, beforeMACs := snapshot(shards), snapshot(macs)
	w, err := Open(dir, append(opts, WithReadOnly(true))...)
	if err != nil {
		t.Fatalf("read-only Open: %v", err)
	}
	if _, err := w.Read(first); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for name, want := range beforeShards {
		got, err := os.ReadFile(filepath.Join(dir, manifestDirName, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("read-only Open rewrote %s", name)
		}
	}
	for name, want := range beforeMACs {
		got, err := os.ReadFile(filepath.Join(dir, manifestDirName, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("read-only Open rewrote %s", name)
		}
	}
}

// TestManifestFormatV9MigrationWithMAC verifies an 8→9 migration rewrites old
// records at v9, adds the MAC flag and .mac tags, upgrades a v1 backup data
// version, and keeps the recovered state; a read-only Open leaves the old bytes.
// | TestManifestFormatV9MigrationWithMAC 验证 8→9 迁移把旧记录重写为 v9、增加
// MAC 标志与 .mac 标签、升级 v1 备份数据版本并保留恢复状态；只读 Open 不改字节。
func TestManifestFormatV9MigrationWithMAC(t *testing.T) {
	dir := t.TempDir()
	key := metadataTestKey(0xD7)
	opts := []Option{
		WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 10), WithMetadataKey(key),
	}
	first, last := writeManifestFixture(t, dir, opts...)
	// Simulate a pre-MAC v8 manifest: records at v8, no MAC flag, data v1, and
	// no .mac sidecars. | 模拟 MAC 之前的 v8 MANIFEST：记录为 v8、无 MAC 标志、
	// 数据版本 v1，且没有 .mac。
	patchManifestShardsForTest(t, dir, func(_ int, rec []byte) {
		binary.LittleEndian.PutUint16(rec[mfOffVersion:], 8)
		rec[mfOffFlags] &^= manifestFlagMAC
		binary.LittleEndian.PutUint16(rec[mfOffDataVersion:], 1)
		fixManifestRecordCRCForTest(rec)
	})
	removeManifestMACFiles(t, dir)

	ro, err := Open(dir, append(append([]Option(nil), opts...), WithReadOnly(true))...)
	if err != nil {
		t.Fatalf("read-only Open of v8 MAC directory: %v", err)
	}
	ro.Close()
	shards, _ := manifestMACNames(t, dir)
	raw, err := os.ReadFile(filepath.Join(dir, manifestDirName, shards[0]))
	if err != nil {
		t.Fatal(err)
	}
	if v := binary.LittleEndian.Uint16(raw[mfOffVersion:]); v != 8 {
		t.Fatalf("read-only Open rewrote a record to v%d", v)
	}

	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("migrating Open: %v", err)
	}
	if w.FirstLSN() != first || w.LastLSN() != last {
		t.Fatalf("state changed: first %d/%d last %d/%d", w.FirstLSN(), first, w.LastLSN(), last)
	}
	if _, err := w.Read(first); err != nil {
		t.Fatalf("read after migration: %v", err)
	}
	if !w.manifest.authenticated {
		t.Fatal("migrated manifest was not authenticated")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	shards, macs := manifestMACNames(t, dir)
	if len(shards) == 0 || len(shards) != len(macs) {
		t.Fatalf("shards %v, macs %v after migration", shards, macs)
	}
	patchManifestShardsForTest(t, dir, func(_ int, rec []byte) {
		if v := binary.LittleEndian.Uint16(rec[mfOffVersion:]); v != FormatVersion {
			t.Fatalf("record version after migration = %d, want %d", v, FormatVersion)
		}
		if rec[mfOffFlags]&manifestFlagMAC == 0 {
			t.Fatal("record after migration lacks the MAC flag")
		}
		if v := binary.LittleEndian.Uint16(rec[mfOffDataVersion:]); v != BackupDataVersion {
			t.Fatalf("record data version after migration = %d, want %d", v, BackupDataVersion)
		}
	})
	mac := newManifestMACForTest(t, opts...)
	defer mac.close()
	man, _, _, authenticated, err := openManifest(dir, true, 4096, 0.5, 0o600, true,
		manifestAuth{mac: mac})
	if err != nil {
		t.Fatalf("openManifest after migration: %v", err)
	}
	if !authenticated {
		t.Fatal("migrated manifest does not authenticate")
	}
	man.closeHandle()
}

// TestManifestFormatWindowV10 pins the version, window and boundary behavior. |
// TestManifestFormatWindowV10 固定版本、窗口与边界行为。
func TestManifestFormatWindowV10(t *testing.T) {
	if FormatVersion != 10 {
		t.Fatalf("FormatVersion = %d, want 10", FormatVersion)
	}
	if MinCompatibleFormatVersion != 7 {
		t.Fatalf("MinCompatibleFormatVersion = %d, want 7", MinCompatibleFormatVersion)
	}
	if FormatCompatibilityWindow != 3 {
		t.Fatalf("FormatCompatibilityWindow = %d, want 3", FormatCompatibilityWindow)
	}
	base := func() []byte {
		var raw [manifestHeaderSize]byte
		encodeManifestRecord(raw[:], manifestRecord{
			kind: manifestKindSegment, seq: 1, baseLSN: 1, lastLSN: 1, walID: [16]byte{1},
		})
		return append([]byte(nil), raw[:]...)
	}
	decodeWith := func(mutate func([]byte)) error {
		raw := base()
		mutate(raw)
		fixManifestRecordCRCForTest(raw)
		_, err := decodeManifestRecord(raw)
		return err
	}
	if err := decodeWith(func(raw []byte) {
		binary.LittleEndian.PutUint16(raw[mfOffVersion:], 7)
	}); err != nil {
		t.Fatalf("v7 record rejected: %v", err)
	}
	if err := decodeWith(func(raw []byte) {
		binary.LittleEndian.PutUint16(raw[mfOffVersion:], 6)
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("v6 record err = %v, want ErrUnsupported", err)
	}
	if err := decodeWith(func(raw []byte) {
		binary.LittleEndian.PutUint16(raw[mfOffVersion:], 11)
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("v11 record err = %v, want ErrUnsupported", err)
	}
	if err := decodeWith(func(raw []byte) {
		raw[mfOffFlags] |= 1 << 5
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unknown record flag err = %v, want ErrUnsupported", err)
	}
	if err := decodeWith(func(raw []byte) {
		binary.LittleEndian.PutUint16(raw[mfOffVersion:], 8)
		raw[mfOffFlags] |= manifestFlagMAC
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("MAC flag on v8 err = %v, want ErrUnsupported", err)
	}
}

// TestManifestMACUnknownHeaderFlags verifies unknown .mac header flags fail
// closed with ErrUnsupported. | TestManifestMACUnknownHeaderFlags 验证 .mac 头
// 未知标志以 ErrUnsupported 失败关闭。
func TestManifestMACUnknownHeaderFlags(t *testing.T) {
	dir := t.TempDir()
	key := metadataTestKey(0xE1)
	opts := []Option{WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20), WithMetadataKey(key)}
	writeManifestFixture(t, dir, opts...)
	path := filepath.Join(dir, manifestDirName, manifestMACName(0))
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := decodeManifestMACHeader(data[:manifestMACV10HeaderSize])
	if err != nil {
		t.Fatal(err)
	}
	for base := 0; base+manifestMACV10SlotSize <= len(data); base += manifestMACV10SlotSize {
		binary.LittleEndian.PutUint16(data[base+manifestMACOffFlags:], h.flags|1<<1)
	}
	fixManifestMACHeaderCRCForTest(data)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, opts...); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Open err = %v, want ErrUnsupported", err)
	}
}

// TestBackupCaptureUnderAuthenticatedManifest verifies a backup captured while
// the MANIFEST is authenticated still records the current backup data version. |
// TestBackupCaptureUnderAuthenticatedManifest 验证认证 MANIFEST 下捕获的备份仍记录
// 当前备份数据版本。
func TestBackupCaptureUnderAuthenticatedManifest(t *testing.T) {
	ctx := context.Background()
	key := metadataTestKey(0xE9)
	dir, backupDir := t.TempDir(), t.TempDir()
	w, err := Open(dir,
		WithMetadataKey(key),
		WithBackup(DirBackup(backupDir)),
		WithBackupWorkers(1),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("authenticated-backup")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Reopen so the MANIFEST written by the first run is loaded and verified. |
	// 重新打开，使第一次运行写出的 MANIFEST 被加载并校验。
	w, err = Open(dir,
		WithMetadataKey(key),
		WithBackup(DirBackup(backupDir)),
		WithBackupWorkers(1),
	)
	if err != nil {
		t.Fatal(err)
	}
	if !w.manifest.authenticated {
		t.Fatal("MANIFEST is not authenticated before backup capture")
	}
	if err := w.BackupNow(ctx); err != nil {
		t.Fatalf("BackupNow: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(backupDir, backupSnapshotName))
	if err != nil {
		t.Fatal(err)
	}
	set, err := DecodeBackupSetWithMetadataKey(data, key)
	if err != nil {
		t.Fatalf("DecodeBackupSetWithMetadataKey: %v", err)
	}
	if set.DataVersion != BackupDataVersion {
		t.Fatalf("backup data version = %d, want %d", set.DataVersion, BackupDataVersion)
	}
}

// TestManifestMACTruncatedTagsFailClosed verifies a shorter tag stream is a
// truncated authentication stream, not the crash window: version 10 appends
// tags before the header count advances, so a missing tail tag can only be
// tampering or damage and must fail closed. |
// TestManifestMACTruncatedTagsFailClosed 验证较短标签流是被截断的认证流而不是
// 崩溃窗口：版本 10 在头部计数推进前追加标签，因此缺失尾部标签只能是篡改或损坏，
// 必须失败关闭。
func TestManifestMACTruncatedTagsFailClosed(t *testing.T) {
	dir := t.TempDir()
	key := metadataTestKey(0xC5)
	opts := []Option{
		WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20), WithMetadataKey(key),
	}
	writeManifestFixture(t, dir, opts...)
	_, macs := manifestMACNames(t, dir)
	truncated := false
	for _, name := range macs {
		path := filepath.Join(dir, manifestDirName, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() < int64(manifestMACV10HeaderSize)+2*manifestMACSize {
			continue
		}
		if err := os.Truncate(path, info.Size()-manifestMACSize); err != nil {
			t.Fatal(err)
		}
		truncated = true
		break
	}
	if !truncated {
		t.Fatal("no .mac with at least two tags")
	}
	if _, err := Open(dir, opts...); !errors.Is(err, ErrAuth) {
		t.Fatalf("Open with a truncated tag stream err = %v, want ErrAuth", err)
	}
}

// TestManifestMACKeysRotate verifies SetActiveKey re-signs the .mac stream, so
// the previous metadata key can be retired immediately. |
// TestManifestMACKeysRotate 验证 SetActiveKey 会重签 .mac 标签流，使旧元数据密钥
// 可以立即退役。
func TestManifestMACKeysRotate(t *testing.T) {
	dir := t.TempDir()
	ring12, err := NewKeyRing(1,
		Key{ID: 1, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x11}, 32)},
		Key{ID: 2, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x22}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	opts := []Option{WithSegmentMaxBytes(240), WithEncryption(ring12), WithMetadataMAC(true)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 48)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.SetActiveKey(2); err != nil {
		t.Fatal(err)
	}
	_, macs := manifestMACNames(t, dir)
	for i := range macs {
		h, _ := readManifestMACForTest(t, dir, i)
		if h.activeKeyID != 2 {
			t.Fatalf(".mac %d activeKeyID = %d after rotation, want 2", i, h.activeKeyID)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	only2, err := NewKeyRing(2, Key{ID: 2, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x22}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir, WithSegmentMaxBytes(240), WithEncryption(only2), WithMetadataMAC(true))
	if err != nil {
		t.Fatalf("Open with only the new key after rotation: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
}
