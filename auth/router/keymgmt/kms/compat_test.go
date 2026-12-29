package kms

import (
	"context"
	"sync"
	"testing"
	"time"

	corekms "github.com/shibingli/ydx/auth/keymgmt/kms"
)

// The aliases below let the HTTP tests use the KMS domain types without repeating the core
// package qualifier. | 下列别名让 HTTP 测试无需重复核心包限定符即可使用 KMS 领域类型。
type Config = corekms.Config

type ExportPolicy = corekms.ExportPolicy

type ExportFormat = corekms.ExportFormat

type KeyType = corekms.KeyType

type Key = corekms.Key

type Service = corekms.Service

type ExportedKey = corekms.ExportedKey

type KeyState = corekms.KeyState

type CreateKeyRequest = corekms.CreateKeyRequest

type UpdateKeyRequest = corekms.UpdateKeyRequest

const (
	KeyTypeAES           = corekms.KeyTypeAES
	KeyTypeChaCha20      = corekms.KeyTypeChaCha20
	KeyTypeECDSA         = corekms.KeyTypeECDSA
	KeyTypeEd25519       = corekms.KeyTypeEd25519
	StatePreActive       = corekms.StatePreActive
	StateActive          = corekms.StateActive
	StateDestroyed       = corekms.StateDestroyed
	StatePendingDeletion = corekms.StatePendingDeletion
	ExportFormatPEM      = corekms.ExportFormatPEM
	ExportFormatRaw      = corekms.ExportFormatRaw
	OperationKeyCreate   = corekms.OperationKeyCreate
	OperationKeyActivate = corekms.OperationKeyActivate
	OperationEncrypt     = corekms.OperationEncrypt
	OperationDecrypt     = corekms.OperationDecrypt
	OperationKeyRotate   = corekms.OperationKeyRotate
)

// cipherMagic and wrappedMagic mirror the persisted envelope prefixes asserted by the HTTP tests. |
// cipherMagic 与 wrappedMagic 镜像 HTTP 测试断言的持久化信封前缀。
var (
	cipherMagic  = []byte("KMS1")
	wrappedMagic = []byte("KMSW")
)

var (
	ErrInvalidConfig  = corekms.ErrInvalidConfig
	ErrInvalidRequest = corekms.ErrInvalidRequest
	ErrForbidden      = corekms.ErrForbidden
	ErrUnauthorized   = corekms.ErrUnauthorized
)

// testClock is a concurrency-safe mutable clock. | testClock 是并发安全的可变时钟。
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

// newTestClock returns a clock fixed at a deterministic instant. | newTestClock 返回固定在确定时刻的时钟。
func newTestClock() *testClock {
	return &testClock{now: time.Unix(1700000000, 0).UTC()}
}

// Now returns the current test time. | Now 返回当前测试时间。
func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward. | Advance 把时钟向前推进。
func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// newServiceForTest builds a Service over a fresh store and test clock. | newServiceForTest 在全新存储
// 与测试时钟上构建 Service。
func newServiceForTest(t *testing.T, config corekms.Config) (*corekms.Service, *testClock) {
	t.Helper()
	clock := newTestClock()
	if config.Store == nil {
		config.Store = corekms.NewMemoryStore()
	}
	if config.Clock == nil {
		config.Clock = clock.Now
	}
	service, err := corekms.New(config)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return service, clock
}

// createKeyForTest creates and optionally activates a key. | createKeyForTest 创建密钥并可选择激活。
func createKeyForTest(t *testing.T, service *corekms.Service, request corekms.CreateKeyRequest, activate bool) *corekms.Key {
	t.Helper()
	ctx := context.Background()
	key, err := service.CreateKey(ctx, request)
	if err != nil {
		t.Fatalf("CreateKey(%+v): %v", request, err)
	}
	if !activate {
		return key
	}
	key, err = service.Activate(ctx, key.ID)
	if err != nil {
		t.Fatalf("Activate(%s): %v", key.ID, err)
	}
	return key
}
