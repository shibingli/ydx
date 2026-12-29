package cas

import (
	"encoding/json"
	"testing"
)

// TestJSONAttributesUnmarshal covers the tolerant attribute decoder. | TestJSONAttributesUnmarshal
// 覆盖宽容的属性解码器。
func TestJSONAttributesUnmarshal(t *testing.T) {
	var attributes jsonAttributes
	if err := json.Unmarshal([]byte(`{"role":["admin","user"],"email":"a@example.com"}`), &attributes); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got := attributes["role"]; len(got) != 2 || got[0] != "admin" || got[1] != "user" {
		t.Fatalf("role = %#v", got)
	}
	if got := attributes["email"]; len(got) != 1 || got[0] != "a@example.com" {
		t.Fatalf("email = %#v", got)
	}
	attributes = jsonAttributes{"stale": {"value"}}
	if err := json.Unmarshal([]byte("null"), &attributes); err != nil {
		t.Fatalf("null Unmarshal: %v", err)
	}
	if attributes != nil {
		t.Fatalf("null attributes = %#v", attributes)
	}
	if err := json.Unmarshal([]byte(`{"role":123}`), &attributes); err == nil {
		t.Fatal("numeric attribute was accepted")
	}
	if err := json.Unmarshal([]byte(`["role"]`), &attributes); err == nil {
		t.Fatal("array attribute object was accepted")
	}
}
