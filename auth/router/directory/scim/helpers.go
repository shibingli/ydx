package scim

import (
	"errors"
	"strconv"

	. "github.com/shibingli/ydx/auth/directory/scim"
)

// intString formats an HTTP status code for SCIM response bodies. | intString 为 SCIM 响应体格式化
// HTTP 状态码。
func intString(value int) string { return strconv.Itoa(value) }

// containsFold reports whether list contains want under Unicode case folding. | containsFold 报告 list
// 是否在 Unicode 大小写折叠下包含 want。
func containsFold(list []string, want string) bool { return ContainsFold(list, want) }

// scimError describes the HTTP status and scimType for an error. | scimError 描述错误的 HTTP 状态
// 与 scimType。
type scimError struct {
	scimType string
	status   int
}

// classifyError maps an error to its HTTP status and scimType. | classifyError 把错误映射为 HTTP
// 状态与 scimType。
func classifyError(err error) scimError {
	switch {
	case err == nil:
		return scimError{status: 200}
	case errors.Is(err, ErrBulkRollbackFailed):
		return scimError{status: 500}
	case errors.Is(err, ErrBulkRollbackConflict):
		return scimError{status: 409}
	case errors.Is(err, ErrPasswordRollbackFailed):
		return scimError{status: 500}
	case errors.Is(err, ErrPasswordRollbackConflict):
		return scimError{status: 409}
	case errors.Is(err, ErrInvalidFilter):
		return scimError{status: 400, scimType: "invalidFilter"}
	case errors.Is(err, ErrInvalidPath):
		return scimError{status: 400, scimType: "invalidPath"}
	case errors.Is(err, ErrNoTarget):
		return scimError{status: 400, scimType: "noTarget"}
	case errors.Is(err, ErrMutability):
		return scimError{status: 400, scimType: "mutability"}
	case errors.Is(err, ErrUniqueness):
		return scimError{status: 409, scimType: "uniqueness"}
	case errors.Is(err, ErrConflict):
		return scimError{status: 409, scimType: "uniqueness"}
	case errors.Is(err, ErrTooMany), errors.Is(err, ErrBulkUndoLimit):
		return scimError{status: 400, scimType: "tooMany"}
	case errors.Is(err, ErrInvalidVersion), errors.Is(err, ErrPreconditionFailed):
		return scimError{status: 412, scimType: "invalidVers"}
	case errors.Is(err, ErrInvalidSyntax), errors.Is(err, ErrInvalidRequest):
		return scimError{status: 400, scimType: "invalidSyntax"}
	case errors.Is(err, ErrInvalidValue), errors.Is(err, ErrNotConfigured),
		errors.Is(err, ErrBulkIDUnresolved), errors.Is(err, ErrBulkIDDuplicate):
		return scimError{status: 400, scimType: "invalidValue"}
	case errors.Is(err, ErrNotFound):
		return scimError{status: 404}
	case errors.Is(err, ErrUnauthorized):
		return scimError{status: 401}
	case errors.Is(err, ErrForbidden):
		return scimError{status: 403}
	case errors.Is(err, ErrUnsupported):
		return scimError{status: 501}
	case errors.Is(err, ErrStoreUnavailable), errors.Is(err, ErrInternal), errors.Is(err, ErrInvalidConfig):
		return scimError{status: 500}
	default:
		return scimError{status: 500}
	}
}

// sentinelForStatus returns the sentinel that best matches an HTTP status and scimType. It backs
// errors.Is on client side *Error responses. | sentinelForStatus 返回最匹配 HTTP 状态与 scimType
// 的哨兵。它为客户端 *Error 响应上的 errors.Is 提供支持。
func sentinelForStatus(status int, scimType string) error {
	switch scimType {
	case "invalidFilter":
		return ErrInvalidFilter
	case "invalidPath":
		return ErrInvalidPath
	case "noTarget":
		return ErrNoTarget
	case "mutability":
		return ErrMutability
	case "uniqueness":
		return ErrUniqueness
	case "tooMany":
		return ErrTooMany
	case "invalidVers":
		return ErrInvalidVersion
	case "invalidSyntax":
		return ErrInvalidSyntax
	case "invalidValue":
		return ErrInvalidValue
	}
	switch status {
	case 400:
		return ErrInvalidRequest
	case 401:
		return ErrUnauthorized
	case 403:
		return ErrForbidden
	case 404:
		return ErrNotFound
	case 409:
		return ErrConflict
	case 412:
		return ErrPreconditionFailed
	case 304:
		return ErrNotModified
	case 501:
		return ErrUnsupported
	}
	if status >= 500 {
		return ErrInternal
	}
	return ErrInvalidRequest
}

// userVersion returns the entity tag of a User. | userVersion 返回 User 的实体标签。
func userVersion(user *User) string {
	if user == nil || user.Meta == nil {
		return ""
	}
	return user.Meta.Version
}

// groupVersion returns the entity tag of a Group. | groupVersion 返回 Group 的实体标签。
func groupVersion(group *Group) string {
	if group == nil || group.Meta == nil {
		return ""
	}
	return group.Meta.Version
}
