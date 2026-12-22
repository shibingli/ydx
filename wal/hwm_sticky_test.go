package wal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestDurableHWMStickySurvivesOldMetaReplay verifies deleting TAIL and
// replaying authenticated pre-DWHM META cannot silently disable rollback
// detection: the authenticated anchor's sticky bit must fail the Open. |
// TestDurableHWMStickySurvivesOldMetaReplay 验证删除 TAIL 并重放启用 DWHM 之前的
// 已认证 META 不能静默关闭回滚检测：已认证锚点的粘性位必须使 Open 失败。
func TestDurableHWMStickySurvivesOldMetaReplay(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	macOpt := WithMetadataKey(key)

	w, err := Open(dir, macOpt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("before")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	oldMeta, err := os.ReadFile(filepath.Join(dir, metaFileName))
	if err != nil {
		t.Fatal(err)
	}
	oldMirror, err := os.ReadFile(filepath.Join(dir, metaMirrorName))
	if err != nil {
		t.Fatal(err)
	}

	w, err = Open(dir, macOpt, WithDurableHighWater(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("after")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, metaFileName), oldMeta, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, metaMirrorName), oldMirror, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(hwmPath(dir)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, macOpt); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Open err = %v, want ErrCorrupt from the sticky DWHM bit", err)
	}
}
