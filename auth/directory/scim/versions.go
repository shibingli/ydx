package scim

import "strings"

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

// normalizeETag removes the weak marker and quotes from an entity tag. | normalizeETag 移除实体标签
// 的弱标记与引号。
func normalizeETag(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "W/")
	value = strings.TrimPrefix(value, "w/")
	value = strings.TrimSpace(value)
	return strings.Trim(value, `"`)
}
