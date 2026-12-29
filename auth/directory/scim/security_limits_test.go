package scim

import (
	"strings"
	"testing"
)

// TestSubstituteBulkIDsDeterministic verifies longest-first, stable replacement. |
// TestSubstituteBulkIDsDeterministic 校验最长优先且稳定的替换。
func TestSubstituteBulkIDsDeterministic(t *testing.T) {
	ids := map[string]string{"a": "1", "ab": "2"}
	for i := 0; i < 20; i++ {
		if got := substituteBulkIDs("/Users/bulkId:ab", ids); got != "/Users/2" {
			t.Fatalf("prefix collision = %q", got)
		}
		if got := substituteBulkIDs("/Users/bulkId:a", ids); got != "/Users/1" {
			t.Fatalf("short key = %q", got)
		}
	}
	if got := substituteBulkIDs("/Users/bulkId:missing", ids); got != "/Users/bulkId:missing" {
		t.Fatalf("unknown key = %q", got)
	}
	if got := substituteBulkIDs("", ids); got != "" {
		t.Fatalf("empty value = %q", got)
	}
	if got := substituteBulkIDs("/Users/bulkId:a", nil); got != "/Users/bulkId:a" {
		t.Fatalf("nil ids = %q", got)
	}
}

// TestDiscoveryAttributeMutability verifies RFC 7643 mutability and display flags. |
// TestDiscoveryAttributeMutability 校验 RFC 7643 可变性与 display 标记。
func TestDiscoveryAttributeMutability(t *testing.T) {
	attributes := map[string]Attribute{}
	for _, attribute := range userSchemaAttributes() {
		attributes[strings.ToLower(attribute.Name)] = attribute
	}
	for _, name := range []string{"entitlements", "roles"} {
		attribute, ok := attributes[name]
		if !ok {
			t.Fatalf("%s attribute missing", name)
		}
		if !attribute.MultiValued || attribute.Mutability != MutabilityReadWrite {
			t.Fatalf("%s attribute = %+v", name, attribute)
		}
	}
	emails, ok := attributes["emails"]
	if !ok {
		t.Fatalf("emails attribute missing")
	}
	var display *Attribute
	for i := range emails.SubAttributes {
		if strings.EqualFold(emails.SubAttributes[i].Name, "display") {
			display = &emails.SubAttributes[i]
		}
	}
	if display == nil || display.Mutability != MutabilityReadOnly {
		t.Fatalf("emails display = %+v", display)
	}
}
