package workflow_test

import (
	"errors"
	"testing"

	"github.com/shibingli/ydx/workflow"
)

// TestDefaultTablePrefix pins the new ydx_workflow_ default across every model. |
// TestDefaultTablePrefix 固定新的 ydx_workflow_ 默认前缀覆盖全部模型。
func TestDefaultTablePrefix(t *testing.T) {
	if got := workflow.DefaultTablePrefix; got != "ydx_workflow_" {
		t.Fatalf("DefaultTablePrefix = %q, want %q | DefaultTablePrefix = %q，期望 %q",
			got, "ydx_workflow_", got, "ydx_workflow_")
	}
	models := []struct {
		name  string
		model interface{ TableName() string }
		table string
	}{
		{"definition", workflow.Definition{}, "ydx_workflow_definitions"},
		{"version", workflow.Version{}, "ydx_workflow_versions"},
		{"instance", workflow.Instance{}, "ydx_workflow_instances"},
		{"token", workflow.Token{}, "ydx_workflow_tokens"},
		{"task", workflow.Task{}, "ydx_workflow_tasks"},
		{"task candidate", workflow.TaskCandidate{}, "ydx_workflow_task_candidates"},
		{"event", workflow.Event{}, "ydx_workflow_events"},
		{"comment", workflow.Comment{}, "ydx_workflow_comments"},
		{"notification", workflow.Notification{}, "ydx_workflow_notifications"},
		{"group", workflow.Group{}, "ydx_workflow_groups"},
		{"group member", workflow.GroupMember{}, "ydx_workflow_group_members"},
	}
	for _, tc := range models {
		if got := tc.model.TableName(); got != tc.table {
			t.Errorf("%s TableName() = %q, want %q | %s TableName() = %q，期望 %q",
				tc.name, got, tc.table, tc.name, got, tc.table)
		}
	}
}

// TestSetTablePrefix covers a custom prefix and rejection of invalid prefixes. |
// TestSetTablePrefix 覆盖自定义前缀与非法前缀拒绝。
func TestSetTablePrefix(t *testing.T) {
	t.Cleanup(func() {
		if err := workflow.SetTablePrefix(workflow.DefaultTablePrefix); err != nil {
			t.Fatalf("restore default prefix: %v", err)
		}
	})

	if err := workflow.SetTablePrefix("app_workflow_"); err != nil {
		t.Fatalf("SetTablePrefix() = %v, want nil | SetTablePrefix() = %v，期望 nil", err, err)
	}
	if got := (workflow.Definition{}).TableName(); got != "app_workflow_definitions" {
		t.Errorf("Definition TableName() = %q, want %q | Definition TableName() = %q，期望 %q",
			got, "app_workflow_definitions", got, "app_workflow_definitions")
	}
	if got := (workflow.GroupMember{}).TableName(); got != "app_workflow_group_members" {
		t.Errorf("GroupMember TableName() = %q, want %q | GroupMember TableName() = %q，期望 %q",
			got, "app_workflow_group_members", got, "app_workflow_group_members")
	}

	for _, prefix := range []string{"", "  ", "bad prefix", "x;drop", "1bad", "bad-prefix"} {
		if err := workflow.SetTablePrefix(prefix); !errors.Is(err, workflow.ErrInvalidTablePrefix) {
			t.Errorf("SetTablePrefix(%q) = %v, want ErrInvalidTablePrefix | SetTablePrefix(%q) = %v，期望 ErrInvalidTablePrefix",
				prefix, err, prefix, err)
		}
	}
	if got := workflow.TablePrefix(); got != "app_workflow_" {
		t.Errorf("TablePrefix() = %q after invalid updates, want %q | 非法更新后 TablePrefix() = %q，期望 %q",
			got, "app_workflow_", got, "app_workflow_")
	}
}