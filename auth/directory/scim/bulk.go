package scim

import (
	"github.com/shibingli/ydx/errs"
)

// BulkRequest is the RFC 7644 section 3.7 bulk request body. | BulkRequest 是 RFC 7644 第 3.7 节的
// 批量请求体。
//
// By default operations run sequentially and are not transactional: each operation commits
// independently, a failed operation is reported in place, and later failures never roll back
// resources created or changed by earlier operations. A single operation can also fail after the
// store committed a change, for example when a password hook rejects the write; the server
// compensates only that operation by restoring its own prior profile, while earlier operations stay
// committed. FailOnErrors only stops processing subsequent operations. When the HTTP adapter
// enables its atomic bulk option, the request becomes transactional instead: the first failure
// rolls back every applied operation in reverse order, removes their bulkId mappings, and
// FailOnErrors is ignored. | 默认情况下操作按顺序执行且不具备事务性：每个操作独立提交，失败的操作就地
// 报告，后续失败绝不会回滚先前操作创建或修改的资源。单个操作也可能在存储已提交变更后失败，例如口令
// 钩子拒绝写入；服务端只补偿该操作并恢复它自己的先前资料，更早的操作保持已提交。FailOnErrors 只会
// 停止处理后续操作。HTTP 适配层启用原子批量选项后请求转为事务性：首次失败会按逆序回滚所有已应用操作、
// 移除其 bulkId 映射，并忽略 FailOnErrors。
type BulkRequest struct {
	// Schemas is the message schema list; BulkRequestSchema is required by the RFC. | Schemas 是消息
	// Schema 列表；RFC 要求包含 BulkRequestSchema。
	Schemas []string `json:"schemas,omitempty"`
	// Operations is the ordered list of bulk operations. | Operations 是有序的批量操作列表。
	Operations []BulkOperation `json:"Operations"`
	// FailOnErrors stops processing after this many failed operations; zero never stops and
	// negative values are rejected. | FailOnErrors 在累计该数量失败操作后停止处理；零表示不停止，
	// 负数会被拒绝。
	FailOnErrors int `json:"failOnErrors,omitempty"`
}

// BulkOperation is one operation inside a BulkRequest. | BulkOperation 是 BulkRequest 中的一个操作。
type BulkOperation struct {
	// BulkID is an optional request-scoped identifier. Later operations may reference it with the
	// exact string value "bulkId:<id>"; substrings inside larger strings are never rewritten.
	// BulkIDs are unique per request and are only resolvable after the defining operation
	// succeeds. | BulkID 是可选的请求内标识。后续操作可用恰好等于 "bulkId:<id>" 的字符串值引用它；
	// 更长字符串中的子串绝不会被改写。BulkID 在单次请求内唯一，且只有在定义它的操作成功后才能解析。
	BulkID string `json:"bulkId,omitempty"`
	// Method is the HTTP method: POST, PUT, PATCH or DELETE. | Method 是 HTTP 方法：POST、PUT、PATCH
	// 或 DELETE。
	Method string `json:"method"`
	// Path is the resource endpoint, for example "/Users/1234". | Path 是资源端点，例如 "/Users/1234"。
	Path string `json:"path"`
	// Data is the operation payload for POST, PUT and PATCH. | Data 是 POST、PUT 与 PATCH 的操作
	// 负载。
	Data any `json:"data,omitempty"`
	// Version is an optional entity tag used as an If-Match precondition. | Version 是可选的实体
	// 标签，用作 If-Match 前置条件。
	Version string `json:"version,omitempty"`
}

// BulkResponse is the RFC 7644 section 3.7 bulk response body. | BulkResponse 是 RFC 7644 第 3.7 节
// 的批量响应体。
type BulkResponse struct {
	// Schemas is the message schema list. | Schemas 是消息 Schema 列表。
	Schemas []string `json:"schemas"`
	// Operations holds one result per processed operation. | Operations 保存每个已处理操作的结果。
	Operations []BulkResponseOperation `json:"Operations"`
}

// BulkResponseOperation is the result of one BulkOperation. | BulkResponseOperation 是一个
// BulkOperation 的结果。
type BulkResponseOperation struct {
	// BulkID echoes the request bulk identifier. | BulkID 回显请求的批量标识。
	BulkID string `json:"bulkId,omitempty"`
	// Method echoes the request method. | Method 回显请求方法。
	Method string `json:"method,omitempty"`
	// Version is the entity tag of a created or replaced resource. | Version 是创建或替换资源的实体
	// 标签。
	Version string `json:"version,omitempty"`
	// Location is the absolute URL of a created resource. | Location 是已创建资源的绝对 URL。
	Location string `json:"location,omitempty"`
	// Response is the resource body or an Error object. | Response 是资源体或 Error 对象。
	Response any `json:"response,omitempty"`
	// Status is the HTTP status code rendered as a string. | Status 是渲染为字符串的 HTTP 状态码。
	Status string `json:"status"`
}

// validateBulkIDs rejects duplicate non-empty bulkId definitions before any operation runs. |
// validateBulkIDs 在任何操作执行前拒绝重复的非空 bulkId 定义。
func validateBulkIDs(operations []BulkOperation) error {
	seen := make(map[string]struct{}, len(operations))
	for _, operation := range operations {
		if operation.BulkID == "" {
			continue
		}
		if _, exists := seen[operation.BulkID]; exists {
			return errs.Detail(ErrBulkIDDuplicate, "duplicate bulkId %q | 重复 bulkId %q",
				operation.BulkID, operation.BulkID)
		}
		seen[operation.BulkID] = struct{}{}
	}
	return nil
}
