//go:build !jsonx_std

package json

import "testing"

// TestBackendIsYDNative pins the backend name of the default build. | TestBackendIsYDNative
// 固定默认构建的后端名称。
func TestBackendIsYDNative(t *testing.T) {
	if got := Backend(); got != "ydx-native" {
		t.Fatalf("Backend() = %q, want ydx-native | Backend() = %q，期望 ydx-native", got, got)
	}
}
