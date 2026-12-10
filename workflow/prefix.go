package workflow

import (
	"strings"
	"sync/atomic"

	"github.com/shibingli/ydx/errs"
)

// DefaultTablePrefix is the default prefix of every workflow table. | DefaultTablePrefix 是全部流程表的默认前缀。
const DefaultTablePrefix = "ydx_workflow_"

// ErrInvalidTablePrefix reports a table prefix that cannot form a SQL identifier. |
// ErrInvalidTablePrefix 表示无法组成 SQL 标识符的表前缀。
var ErrInvalidTablePrefix = errs.New("workflow: invalid table prefix | workflow：非法表前缀")

var tablePrefix atomic.Value

func init() {
	tablePrefix.Store(DefaultTablePrefix)
}

// TablePrefix returns the prefix currently used by every workflow TableName method. | TablePrefix 返回当前
// 全部流程 TableName 方法使用的前缀。
func TablePrefix() string {
	return tablePrefix.Load().(string)
}

// SetTablePrefix replaces the prefix used by workflow TableName methods. Call it during application
// assembly, before the store opens or migrates tables; the prefix is concatenated verbatim, so callers
// that need a separator must include it (the default ends with "_"). Empty, quoted, whitespace, or
// otherwise non-identifier prefixes are rejected and leave the current value unchanged. |
// SetTablePrefix 替换流程 TableName 方法使用的前缀。应在应用装配阶段、Store 打开或迁移表之前调用；
// 前缀按原样拼接，需要分隔符的调用方必须自行包含（默认以 "_" 结尾）。空值、引号、空白或其他无法构成
// 标识符的前缀会被拒绝，当前值保持不变。
func SetTablePrefix(prefix string) error {
	prefix = strings.TrimSpace(prefix)
	if !validTablePrefix(prefix) {
		return ErrInvalidTablePrefix
	}
	tablePrefix.Store(prefix)
	return nil
}

func validTablePrefix(prefix string) bool {
	if prefix == "" {
		return false
	}
	for index, char := range prefix {
		switch {
		case char >= 'a' && char <= 'z',
			char >= 'A' && char <= 'Z',
			char == '_':
		case char >= '0' && char <= '9' && index > 0:
		default:
			return false
		}
	}
	return true
}