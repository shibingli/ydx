package scim

// This file exposes the pure helpers that the HTTP adapter needs. They stay unexported in the core
// package so the transport-neutral API surface remains small. | 本文件导出 HTTP 适配层所需的纯函数
// 接缝。它们在核心包内保持非导出，以维持较小的传输无关 API 面。

// ContainsFold reports whether list contains want under Unicode case folding. | ContainsFold 报告
// list 是否在 Unicode 大小写折叠下包含 want。
func ContainsFold(list []string, want string) bool {
	return containsFold(list, want)
}

// ProjectResource applies attributes or excludedAttributes to resource. | ProjectResource 对资源
// 应用 attributes 或 excludedAttributes。
func ProjectResource(resource any, attributes, excluded []string) (any, error) {
	return projectResource(resource, attributes, excluded)
}

// ValidateBulkIDs rejects duplicate non-empty bulkId definitions. | ValidateBulkIDs 拒绝重复的非空
// bulkId 定义。
func ValidateBulkIDs(operations []BulkOperation) error {
	return validateBulkIDs(operations)
}

// ResolveBulkReferences rewrites bulkId references in a decoded bulk payload. | ResolveBulkReferences
// 改写已解码批量负载中的 bulkId 引用。
func ResolveBulkReferences(value any, ids map[string]string) (any, error) {
	return resolveBulkReferences(value, ids)
}

// ResolveBulkPathReferences rewrites bulkId references inside a bulk operation path. |
// ResolveBulkPathReferences 改写批量操作路径中的 bulkId 引用。
func ResolveBulkPathReferences(path string, ids map[string]string) (string, error) {
	return resolveBulkPathReferences(path, ids)
}

// DecodeBulkData converts a bulk operation payload into target with bulkId references resolved. |
// DecodeBulkData 把批量操作负载转换为 target，并解析 bulkId 引用。
func DecodeBulkData(data any, ids map[string]string, target any) error {
	return decodeBulkData(data, ids, target)
}

// SubstituteBulkIDs replaces every bulkId reference inside value. | SubstituteBulkIDs 替换 value 中
// 的所有 bulkId 引用。
func SubstituteBulkIDs(value string, ids map[string]string) string {
	return substituteBulkIDs(value, ids)
}

// UserSchemaAttributes returns the core User attributes from RFC 7643 section 4.1. |
// UserSchemaAttributes 返回 RFC 7643 第 4.1 节的核心 User 属性。
func UserSchemaAttributes() []Attribute {
	return userSchemaAttributes()
}

// EnterpriseUserSchemaAttributes returns the enterprise extension attributes from RFC 7643
// section 4.3. | EnterpriseUserSchemaAttributes 返回 RFC 7643 第 4.3 节的企业扩展属性。
func EnterpriseUserSchemaAttributes() []Attribute {
	return enterpriseUserSchemaAttributes()
}

// GroupSchemaAttributes returns the core Group attributes from RFC 7643 section 4.2. |
// GroupSchemaAttributes 返回 RFC 7643 第 4.2 节的核心 Group 属性。
func GroupSchemaAttributes() []Attribute {
	return groupSchemaAttributes()
}
