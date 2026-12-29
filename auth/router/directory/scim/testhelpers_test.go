package scim

import (
	. "github.com/shibingli/ydx/auth/directory/scim"
	"testing"

	ydxjson "github.com/shibingli/ydx/json"
)

// bulkOperationResource decodes one bulk response body into T. | bulkOperationResource 把一个批量
// 响应体解码为 T。
func bulkOperationResource[T any](t *testing.T, operation BulkResponseOperation) T {
	t.Helper()
	raw, err := ydxjson.Marshal(operation.Response)
	if err != nil {
		t.Fatalf("marshal bulk response body: %v", err)
	}
	var out T
	if err := ydxjson.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode bulk response body: %v", err)
	}
	return out
}
