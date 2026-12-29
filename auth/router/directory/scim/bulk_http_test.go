package scim

import (
	"math"
	"net/http"
	"testing"

	. "github.com/shibingli/ydx/auth/directory/scim"
)

func TestBulkBulkIDStructuredReferences(t *testing.T) {
	env := newTestEnv(t, Options{}, "/scim")
	recorder := env.do(http.MethodPost, "/Bulk", BulkRequest{
		Schemas: []string{BulkRequestSchema},
		Operations: []BulkOperation{
			{
				BulkID: "a",
				Method: "POST",
				Path:   "/Users",
				Data: map[string]any{
					"userName":    "bulk-ref-a",
					"displayName": "literal bulkId:ab text",
					"name":        map[string]any{"givenName": "literal bulkId:a text"},
				},
			},
			{
				BulkID: "ab",
				Method: "POST",
				Path:   "/Users",
				Data:   map[string]any{"userName": "bulk-ref-ab"},
			},
			{
				BulkID: "group",
				Method: "POST",
				Path:   "/Groups",
				Data: map[string]any{
					"displayName": "literal bulkId:a text",
					"members": []any{
						map[string]any{"value": "bulkId:ab", "type": "User"},
						map[string]any{"value": "bulkId:a", "type": "User"},
					},
				},
			},
			{
				BulkID: "c",
				Method: "POST",
				Path:   "/Users",
				Data:   map[string]any{"userName": "bulk-ref-c"},
			},
			{
				Method: "PATCH",
				Path:   "/Groups/bulkId:group",
				Data: map[string]any{
					"schemas": []string{PatchOpSchema},
					"Operations": []any{
						map[string]any{
							"op":   "add",
							"path": "members",
							"value": []any{
								map[string]any{"value": "bulkId:c", "type": "User"},
							},
						},
					},
				},
			},
		},
	}, nil)
	requireStatus(t, recorder, http.StatusOK)
	response := decodeResponse[BulkResponse](t, recorder)
	wantStatuses := []string{"201", "201", "201", "201", "200"}
	if len(response.Operations) != len(wantStatuses) {
		t.Fatalf("operations = %+v", response.Operations)
	}
	for i, want := range wantStatuses {
		if response.Operations[i].Status != want {
			t.Fatalf("operation %d = %+v, want status %s", i, response.Operations[i], want)
		}
	}

	userA := bulkOperationResource[User](t, response.Operations[0])
	userAB := bulkOperationResource[User](t, response.Operations[1])
	group := bulkOperationResource[Group](t, response.Operations[2])
	userC := bulkOperationResource[User](t, response.Operations[3])
	if userA.DisplayName != "literal bulkId:ab text" {
		t.Fatalf("displayName was rewritten: %q", userA.DisplayName)
	}
	if userA.Name == nil || userA.Name.GivenName != "literal bulkId:a text" {
		t.Fatalf("nested name was rewritten: %+v", userA.Name)
	}
	if group.DisplayName != "literal bulkId:a text" {
		t.Fatalf("group displayName was rewritten: %q", group.DisplayName)
	}
	if len(group.Members) != 2 || group.Members[0].Value != userAB.ID || group.Members[1].Value != userA.ID {
		t.Fatalf("group members = %+v, user-a = %q, user-ab = %q", group.Members, userA.ID, userAB.ID)
	}
	stored, err := env.store.GetGroup(t.Context(), group.ID)
	if err != nil {
		t.Fatalf("GetGroup error = %v", err)
	}
	if len(stored.Members) != 3 || stored.Members[2].Value != userC.ID {
		t.Fatalf("patched members = %+v, user-c = %q", stored.Members, userC.ID)
	}
}

// TestBulkBulkIDUnresolved verifies missing, forward and failed references fail the operation
// without creating partial resources. | TestBulkBulkIDUnresolved 校验缺失、前向与失败引用使操作
// 失败且不创建部分资源。
func TestBulkBulkIDUnresolved(t *testing.T) {
	env := newTestEnv(t, Options{}, "/scim")
	recorder := env.do(http.MethodPost, "/Bulk", BulkRequest{
		Operations: []BulkOperation{
			{
				BulkID: "missing",
				Method: "POST",
				Path:   "/Groups",
				Data: map[string]any{
					"displayName": "missing-ref",
					"members":     []any{map[string]any{"value": "bulkId:absent"}},
				},
			},
			{
				Method: "PATCH",
				Path:   "/Users/bulkId:absent",
				Data: map[string]any{
					"schemas":    []string{PatchOpSchema},
					"Operations": []any{map[string]any{"op": "replace", "path": "displayName", "value": "x"}},
				},
			},
			{
				BulkID: "forward",
				Method: "POST",
				Path:   "/Groups",
				Data: map[string]any{
					"displayName": "forward-ref",
					"members":     []any{map[string]any{"value": "bulkId:later"}},
				},
			},
			{
				BulkID: "later",
				Method: "POST",
				Path:   "/Users",
				Data:   map[string]any{"userName": "forward-user"},
			},
		},
	}, nil)
	requireStatus(t, recorder, http.StatusOK)
	response := decodeResponse[BulkResponse](t, recorder)
	if len(response.Operations) != 4 {
		t.Fatalf("operations = %+v", response.Operations)
	}
	for i := 0; i < 3; i++ {
		if response.Operations[i].Status != "400" {
			t.Fatalf("operation %d = %+v, want 400", i, response.Operations[i])
		}
		failure, ok := response.Operations[i].Response.(map[string]any)
		if !ok || failure["scimType"] != "invalidValue" {
			t.Fatalf("operation %d failure = %#v", i, response.Operations[i].Response)
		}
	}
	if response.Operations[3].Status != "201" {
		t.Fatalf("forward definition = %+v", response.Operations[3])
	}
	if _, total, err := env.store.ListGroups(t.Context(), ListQuery{}); err != nil || total != 0 {
		t.Fatalf("unresolved references created groups: total = %d, %v", total, err)
	}

	existing := env.mustCreateUser(map[string]any{"userName": "failed-definition"})
	recorder = env.do(http.MethodPost, "/Bulk", BulkRequest{
		Operations: []BulkOperation{
			{
				BulkID: "failed",
				Method: "POST",
				Path:   "/Users",
				Data:   map[string]any{"userName": existing.UserName},
			},
			{
				BulkID: "group",
				Method: "POST",
				Path:   "/Groups",
				Data: map[string]any{
					"displayName": "failed-definition-ref",
					"members":     []any{map[string]any{"value": "bulkId:failed"}},
				},
			},
		},
	}, nil)
	requireStatus(t, recorder, http.StatusOK)
	response = decodeResponse[BulkResponse](t, recorder)
	if len(response.Operations) != 2 || response.Operations[0].Status != "409" || response.Operations[1].Status != "400" {
		t.Fatalf("failed definition response = %+v", response.Operations)
	}
	if _, total, err := env.store.ListGroups(t.Context(), ListQuery{}); err != nil || total != 0 {
		t.Fatalf("failed definition was referenced: total = %d, %v", total, err)
	}
}

// TestBulkPayloadLimitSaturation verifies the read limit does not overflow when configured as
// MaxInt64. | TestBulkPayloadLimitSaturation 校验读取上限配置为 MaxInt64 时不会溢出。
func TestBulkPayloadLimitSaturation(t *testing.T) {
	env := newTestEnv(t, Options{BulkMaxPayloadSize: math.MaxInt64}, "/scim")
	recorder := env.do(http.MethodPost, "/Bulk", BulkRequest{
		Operations: []BulkOperation{
			{Method: "POST", Path: "/Users", Data: map[string]any{"userName": "saturated"}},
		},
	}, nil)
	requireStatus(t, recorder, http.StatusOK)
	response := decodeResponse[BulkResponse](t, recorder)
	if len(response.Operations) != 1 || response.Operations[0].Status != "201" {
		t.Fatalf("operations = %+v", response.Operations)
	}
}

// TestBulkPatchPasswordWithoutHook verifies a missing password hook is rejected before the
// store write, so the bulk operation does not leave a partial update. |
// TestBulkPatchPasswordWithoutHook 校验缺少口令钩子时在存储写入前拒绝，避免批量操作留下部分更新。
func TestBulkPatchPasswordWithoutHook(t *testing.T) {
	env := newTestEnv(t, Options{}, "/scim")
	user := env.mustCreateUser(map[string]any{"userName": "bulk-password"})
	recorder := env.do(http.MethodPost, "/Bulk", BulkRequest{
		Operations: []BulkOperation{
			{
				Method: "PATCH",
				Path:   "/Users/" + user.ID,
				Data: map[string]any{
					"schemas": []string{PatchOpSchema},
					"Operations": []any{
						map[string]any{"op": "replace", "path": "displayName", "value": "partial"},
						map[string]any{"op": "replace", "path": "password", "value": "test-password"},
					},
				},
			},
		},
	}, nil)
	requireStatus(t, recorder, http.StatusOK)
	response := decodeResponse[BulkResponse](t, recorder)
	if len(response.Operations) != 1 || response.Operations[0].Status != "400" {
		t.Fatalf("operations = %+v", response.Operations)
	}
	failure, ok := response.Operations[0].Response.(map[string]any)
	if !ok || failure["scimType"] != "invalidValue" {
		t.Fatalf("failure = %#v", response.Operations[0].Response)
	}
	stored, err := env.store.GetUser(t.Context(), user.ID)
	if err != nil {
		t.Fatalf("GetUser error = %v", err)
	}
	if stored.DisplayName != "" {
		t.Fatalf("partial update was committed: displayName = %q", stored.DisplayName)
	}
}

// TestBulkFailOnErrorsBoundaries verifies validation and non-transactional stop semantics. |
// TestBulkFailOnErrorsBoundaries 校验校验规则与非事务性的停止语义。
func TestBulkFailOnErrorsBoundaries(t *testing.T) {
	env := newTestEnv(t, Options{}, "/scim")
	recorder := env.do(http.MethodPost, "/Bulk", BulkRequest{
		FailOnErrors: -1,
		Operations: []BulkOperation{
			{Method: "POST", Path: "/Users", Data: map[string]any{"userName": "negative"}},
		},
	}, nil)
	requireError(t, recorder, http.StatusBadRequest, "invalidValue")
	if _, total, err := env.store.ListUsers(t.Context(), ListQuery{}); err != nil || total != 0 {
		t.Fatalf("negative failOnErrors mutated store: total = %d, %v", total, err)
	}

	recorder = env.do(http.MethodPost, "/Bulk", BulkRequest{
		FailOnErrors: 1,
		Operations: []BulkOperation{
			{BulkID: "kept", Method: "POST", Path: "/Users", Data: map[string]any{"userName": "kept"}},
			{Method: "POST", Path: "/Users", Data: map[string]any{"userName": "kept"}},
			{BulkID: "skipped", Method: "POST", Path: "/Users", Data: map[string]any{"userName": "skipped"}},
		},
	}, nil)
	requireStatus(t, recorder, http.StatusOK)
	response := decodeResponse[BulkResponse](t, recorder)
	if len(response.Operations) != 2 || response.Operations[0].Status != "201" || response.Operations[1].Status != "409" {
		t.Fatalf("failOnErrors response = %+v", response.Operations)
	}
	users, total, err := env.store.ListUsers(t.Context(), ListQuery{Count: -1})
	if err != nil || total != 1 || len(users) != 1 || users[0].UserName != "kept" {
		t.Fatalf("partial success was rolled back or skipped operation ran: total = %d, users = %+v, %v", total, users, err)
	}

	before := total
	recorder = env.do(http.MethodPost, "/Bulk", BulkRequest{
		Operations: []BulkOperation{
			{BulkID: "dup", Method: "POST", Path: "/Users", Data: map[string]any{"userName": "dup-one"}},
			{BulkID: "dup", Method: "POST", Path: "/Users", Data: map[string]any{"userName": "dup-two"}},
		},
	}, nil)
	requireError(t, recorder, http.StatusBadRequest, "invalidValue")
	if _, after, err := env.store.ListUsers(t.Context(), ListQuery{}); err != nil || after != before {
		t.Fatalf("duplicate bulkIds mutated store: before = %d, after = %d, %v", before, after, err)
	}
}
