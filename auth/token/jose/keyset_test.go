package jose

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestKeySetOperations(t *testing.T) {
	k1, err := FromHMAC("k1", bytes.Repeat([]byte{0x01}, 32))
	if err != nil {
		t.Fatalf("FromHMAC failed: %v", err)
	}
	k2, err := FromHMAC("k2", bytes.Repeat([]byte{0x02}, 32))
	if err != nil {
		t.Fatalf("FromHMAC failed: %v", err)
	}
	set := &KeySet{}
	if err := set.Add(k1); err != nil {
		t.Fatalf("Add failed: %v", err)
	}
	if err := set.Add(k1); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("duplicate Add error = %v, want ErrDuplicateKey", err)
	}
	if err := set.Add(k2); err != nil {
		t.Fatalf("Add failed: %v", err)
	}
	if err := set.Add(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("nil Add error = %v, want ErrInvalidKey", err)
	}
	if err := set.Add(&Key{}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("no-kty Add error = %v, want ErrInvalidKey", err)
	}
	if k, ok := set.Key("k1"); !ok || k.Kid != "k1" {
		t.Fatalf("Key(k1) = %v, %v", k, ok)
	}
	if _, err := set.Lookup("missing"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("Lookup error = %v, want ErrKeyNotFound", err)
	}
	single := &KeySet{Keys: []*Key{k1}}
	if _, ok := single.Key(""); !ok {
		t.Fatal("empty kid did not select the only key")
	}
	if !set.Remove("k1") {
		t.Fatal("Remove(k1) = false, want true")
	}
	if set.Remove("k1") {
		t.Fatal("second Remove(k1) = true, want false")
	}

	empty, err := (&KeySet{}).Marshal()
	if err != nil {
		t.Fatalf("empty Marshal failed: %v", err)
	}
	if string(empty) != `{"keys":[]}` {
		t.Fatalf("empty Marshal = %s, want {\"keys\":[]}", empty)
	}

	full, err := (&KeySet{Keys: []*Key{k1, k2}}).Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	parsed, err := ParseKeySet(full)
	if err != nil {
		t.Fatalf("ParseKeySet failed: %v", err)
	}
	if len(parsed.Keys) != 2 {
		t.Fatalf("parsed %d keys, want 2", len(parsed.Keys))
	}

	if _, err := ParseKeySet([]byte(`{"keys":[{"kty":"oct","kid":"x","k":"AA"},{"kty":"oct","kid":"x","k":"AQ"}]}`)); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("duplicate kid error = %v, want ErrDuplicateKey", err)
	}
	if _, err := ParseKeySet([]byte(`{"keys":[{"kid":"x","k":"AA"}]}`)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("missing kty error = %v, want ErrInvalidKey", err)
	}
	if _, err := ParseKeySet([]byte(`{"keys":null}`)); err != nil {
		t.Fatalf("null keys error = %v", err)
	}

	clone := (&KeySet{Keys: []*Key{k1}}).Clone()
	clone.Keys[0].K = "mutated"
	if k1.K == "mutated" {
		t.Fatal("Clone shares key material")
	}
	if (&KeySet{}).Clone() == nil {
		t.Fatal("Clone of empty set is nil")
	}
	var nilSet *KeySet
	if nilSet.Clone() != nil || nilSet.Public() != nil {
		t.Fatal("nil set copy methods returned non-nil")
	}
	if nilSet.Remove("x") {
		t.Fatal("nil set Remove returned true")
	}
}

// TestKeySetPublishable proves that publication projects keys to an allow list: private material is
// removed, "oct" keys and unclassifiable keys are dropped unless symmetric publication is requested,
// and the caller's set is never mutated. | TestKeySetPublishable 证明发布使用白名单投影：私钥材料被
// 移除，"oct" 与无法分类的密钥默认丢弃（除非显式请求对称发布），且调用方集合不会被修改。
func TestKeySetPublishable(t *testing.T) {
	rsaKey := testRSAKey(t).Clone()
	ecKey := mustGenerate(t, "ES256")
	edKey := mustGenerate(t, "EdDSA")
	octKey := mustGenerate(t, "HS256")
	for _, k := range []*Key{rsaKey, ecKey, edKey, octKey} {
		k.Kid = "private-" + k.Kty
	}
	malformed := &Key{Kid: "no-kty", K: EncodeSegment(testSecretBytes())}
	set := &KeySet{Keys: []*Key{rsaKey, ecKey, edKey, octKey, malformed}}

	published := set.Publishable(false)
	if len(published.Keys) != 3 {
		t.Fatalf("published key count = %d, want 3: %+v", len(published.Keys), published.Keys)
	}
	for _, k := range published.Keys {
		if k.Kty == KeyTypeOct {
			t.Errorf("publication kept symmetric key %q", k.Kid)
		}
		if k.D != "" || k.P != "" || k.Q != "" || k.DP != "" || k.DQ != "" || k.QI != "" || len(k.Oth) != 0 {
			t.Errorf("published key %q still carries private material: %+v", k.Kid, k)
		}
	}
	if rsaKey.D == "" || ecKey.D == "" || edKey.D == "" || octKey.K == "" {
		t.Error("publication mutated the caller's keys")
	}

	symmetric := set.Publishable(true)
	if len(symmetric.Keys) != 4 {
		t.Fatalf("symmetric publication key count = %d, want 4", len(symmetric.Keys))
	}
	if octKey.K == "" {
		t.Error("symmetric publication mutated the caller's key")
	}

	body, etag, err := set.MarshalETag(false)
	if err != nil {
		t.Fatalf("MarshalETag failed: %v", err)
	}
	if !strings.HasPrefix(etag, `"`) || !strings.HasSuffix(etag, `"`) {
		t.Fatalf("ETag = %q, want a quoted strong ETag", etag)
	}
	parsed, err := ParseKeySet(body)
	if err != nil {
		t.Fatalf("ParseKeySet(MarshalETag) failed: %v", err)
	}
	if len(parsed.Keys) != 3 {
		t.Fatalf("MarshalETag published %d keys, want 3", len(parsed.Keys))
	}

	var nilSet *KeySet
	if nilSet.Publishable(false) != nil {
		t.Fatal("Publishable on a nil set returned a non-nil set")
	}
}

func TestCacheRotationAndRefresh(t *testing.T) {
	k1, _ := FromHMAC("k1", bytes.Repeat([]byte{0x01}, 32))
	k2, _ := FromHMAC("k2", bytes.Repeat([]byte{0x02}, 32))
	set1 := &KeySet{Keys: []*Key{k1}}
	set2 := &KeySet{Keys: []*Key{k2}}

	cache := NewCache(set1)
	if _, err := cache.Get("k1"); err != nil {
		t.Fatalf("Get(k1) failed: %v", err)
	}
	if _, err := cache.Get("k2"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("Get(k2) error = %v, want ErrKeyNotFound", err)
	}
	if cache.Snapshot() == nil {
		t.Fatal("Snapshot is nil after NewCache")
	}

	cache.Set(set2)
	if _, err := cache.Get("k1"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("Get(k1) after rotation error = %v, want ErrKeyNotFound", err)
	}
	if k, err := cache.Get("k2"); err != nil || k.Kid != "k2" {
		t.Fatalf("Get(k2) after rotation = %v, %v", k, err)
	}

	failing := KeySetSourceFunc(func(context.Context) (*KeySet, error) {
		return nil, ErrFetchFailed
	})
	if err := cache.Refresh(context.Background(), nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Refresh(nil) error = %v, want ErrInvalidConfig", err)
	}
	if err := cache.Refresh(context.Background(), failing); !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("Refresh(failing) error = %v, want ErrFetchFailed", err)
	}
	if _, err := cache.Get("k2"); err != nil {
		t.Fatalf("failed refresh changed the cache: %v", err)
	}
	if err := cache.Refresh(context.Background(), KeySetSourceFunc(func(context.Context) (*KeySet, error) {
		return set1, nil
	})); err != nil {
		t.Fatalf("Refresh failed: %v", err)
	}
	if _, err := cache.Get("k1"); err != nil {
		t.Fatalf("Get(k1) after refresh failed: %v", err)
	}

	empty := NewCache(nil)
	if empty.Snapshot() != nil {
		t.Fatal("NewCache(nil) is not empty")
	}
}

func TestCacheConcurrentRotation(t *testing.T) {
	k1, _ := FromHMAC("k1", bytes.Repeat([]byte{0x01}, 32))
	k2, _ := FromHMAC("k2", bytes.Repeat([]byte{0x02}, 32))
	sets := []*KeySet{{Keys: []*Key{k1}}, {Keys: []*Key{k2}}}
	cache := NewCache(sets[0])

	stop := make(chan struct{})
	var readers sync.WaitGroup
	for i := 0; i < 4; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = cache.Get("k1")
					_ = cache.Snapshot()
				}
			}
		}()
	}
	var writers sync.WaitGroup
	for i := 0; i < 4; i++ {
		writers.Add(1)
		go func(n int) {
			defer writers.Done()
			for j := 0; j < 200; j++ {
				cache.Set(sets[(n+j)%2])
				_, _ = cache.Get("k2")
			}
		}(i)
	}
	writers.Wait()
	close(stop)
	readers.Wait()
}
