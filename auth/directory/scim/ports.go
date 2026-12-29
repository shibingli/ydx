package scim

import (
	"context"

	"github.com/shibingli/ydx/errs"
)

// PasswordSetter provisions a write-only SCIM password. The server never stores the plain value;
// it clears it before persistence and calls this hook with the stored user. | PasswordSetter 预配
// 只写的 SCIM 口令。服务端绝不存储明文；它在持久化前清空口令，并用已存储用户调用该钩子。
type PasswordSetter func(ctx context.Context, user *User, password string) error

// PasswordPrechecker validates a password before the server commits a profile write. A precheck
// failure rejects the request with a client error before any store mutation, so no compensation is
// needed. It is optional; when absent only the post-commit PasswordSetter runs. | PasswordPrechecker
// 在服务端提交资料写入前校验口令。预检失败会在任何存储变更前以客户端错误拒绝请求，因此无需补偿。
// 它可选；缺失时只运行提交后的 PasswordSetter。
type PasswordPrechecker interface {
	// PreparePassword validates password for user. user carries the identifier of an existing
	// resource on replace and patch, and no identifier on create. | PreparePassword 为 user 校验
	// password。替换与补丁时 user 带有既有资源标识，创建时没有标识。
	PreparePassword(ctx context.Context, user *User, password string) error
}

// PasswordValidator adapts an ordinary function to PasswordPrechecker. | PasswordValidator 把普通
// 函数适配为 PasswordPrechecker。
type PasswordValidator func(ctx context.Context, user *User, password string) error

// PreparePassword calls v(ctx, user, password). A nil validator accepts every password. |
// PreparePassword 调用 v(ctx, user, password)。nil 校验器接受所有口令。
func (v PasswordValidator) PreparePassword(ctx context.Context, user *User, password string) error {
	if v == nil {
		return nil
	}
	return v(ctx, user, password)
}

// Authorization actions passed to Authorizer. | 传给 Authorizer 的授权动作。
const (
	// ActionRead covers GET and search requests. | ActionRead 覆盖 GET 与搜索请求。
	ActionRead = "read"
	// ActionCreate covers POST resource creation. | ActionCreate 覆盖 POST 资源创建。
	ActionCreate = "create"
	// ActionUpdate covers PUT and PATCH. | ActionUpdate 覆盖 PUT 与 PATCH。
	ActionUpdate = "update"
	// ActionDelete covers DELETE. | ActionDelete 覆盖 DELETE。
	ActionDelete = "delete"
)

// Discovery route resources passed to Authorizer. | 传给 Authorizer 的发现路由资源。
const (
	// ResourceServiceProviderConfig authorizes ServiceProviderConfig discovery. |
	// ResourceServiceProviderConfig 授权 ServiceProviderConfig 发现端点。
	ResourceServiceProviderConfig = "ServiceProviderConfig"
	// ResourceResourceType authorizes ResourceTypes discovery. | ResourceResourceType 授权
	// ResourceTypes 发现端点。
	ResourceResourceType = "ResourceType"
	// ResourceSchemaDefinition authorizes Schemas discovery. | ResourceSchemaDefinition 授权
	// Schemas 发现端点。
	ResourceSchemaDefinition = "Schema"
	// ResourceBulk authorizes bulk requests. | ResourceBulk 授权批量请求。
	ResourceBulk = "Bulk"
)

// PasswordProvisioner starts a two-phase external password provisioning. The server calls
// BeginPassword before it writes the profile, CommitPassword after the profile is stored, and
// RollbackPassword when either step fails. BeginPassword must not publish the password; it only
// prepares an external transaction. On create the User has no identifier yet; on replace and patch
// it carries the existing identifier. When both PasswordProvisioner and PasswordSetter are
// configured the provisioner takes precedence and the setter is not called. PasswordPrecheck still
// runs before BeginPassword. | PasswordProvisioner 启动两阶段外部口令预配。服务端在写入资料前调用
// BeginPassword，在资料存储后调用 CommitPassword，任一步失败时调用 RollbackPassword。
// BeginPassword 不得发布口令，只准备外部事务。创建时 User 尚无标识；替换与补丁时携带既有标识。
// PasswordProvisioner 与 PasswordSetter 同时配置时预配器优先，不再调用 setter。PasswordPrecheck
// 仍在 BeginPassword 之前运行。
type PasswordProvisioner interface {
	// BeginPassword prepares an external password change and returns its transaction. An error
	// rejects the request before the profile is written. A nil transaction without an error is
	// reported as ErrInternal because the password would otherwise be lost. | BeginPassword 准备外部
	// 口令变更并返回其事务。返回错误会在写入资料前拒绝请求。返回 nil 事务且无错误会被报告为
	// ErrInternal，否则口令将丢失。
	BeginPassword(ctx context.Context, user *User, password string) (PasswordTransaction, error)
}

// PasswordTransaction is a prepared external password change. The server calls exactly one of
// Commit or Rollback: Commit after the profile write succeeds, Rollback when the profile write or
// Commit fails. Commit returning an error means the external change did not commit (or can still
// be rolled back); the server then calls Rollback. Both methods must be safe for a single call and
// should tolerate a cancelled request context because the server detaches compensation contexts. |
// PasswordTransaction 是已准备的外部口令变更。服务端恰好调用 Commit 或 Rollback 之一：资料写入
// 成功后调用 Commit，资料写入或 Commit 失败时调用 Rollback。Commit 返回错误表示外部变更未提交
// （或仍可回滚）；服务端随后调用 Rollback。两个方法都必须可安全调用一次，并应容忍已取消的请求
// 上下文，因为服务端会脱离取消执行补偿。
type PasswordTransaction interface {
	// Commit publishes the prepared password change. | Commit 发布已准备的口令变更。
	Commit(ctx context.Context) error
	// Rollback discards the prepared password change. | Rollback 丢弃已准备的口令变更。
	Rollback(ctx context.Context) error
}

// PasswordProvisionerFunc adapts an ordinary function to PasswordProvisioner. A nil function fails
// with ErrNotConfigured. | PasswordProvisionerFunc 把普通函数适配为 PasswordProvisioner。nil 函数
// 返回 ErrNotConfigured。
type PasswordProvisionerFunc func(ctx context.Context, user *User, password string) (PasswordTransaction, error)

// BeginPassword calls f(ctx, user, password). | BeginPassword 调用 f(ctx, user, password)。
func (f PasswordProvisionerFunc) BeginPassword(ctx context.Context, user *User, password string) (PasswordTransaction, error) {
	if f == nil {
		return nil, errs.Detail(ErrNotConfigured, "password provisioner is nil | 口令预配器为空")
	}
	return f(ctx, user, password)
}

// PasswordTransactionFuncs adapts functions to PasswordTransaction. A nil CommitFunc commits
// nothing and a nil RollbackFunc rolls back nothing. | PasswordTransactionFuncs 把函数适配为
// PasswordTransaction。nil CommitFunc 不提交任何内容，nil RollbackFunc 不回滚任何内容。
type PasswordTransactionFuncs struct {
	// CommitFunc publishes the prepared change. | CommitFunc 发布已准备变更。
	CommitFunc func(ctx context.Context) error
	// RollbackFunc discards the prepared change. | RollbackFunc 丢弃已准备变更。
	RollbackFunc func(ctx context.Context) error
}

// Commit calls CommitFunc. | Commit 调用 CommitFunc。
func (t PasswordTransactionFuncs) Commit(ctx context.Context) error {
	if t.CommitFunc == nil {
		return nil
	}
	return t.CommitFunc(ctx)
}

// Rollback calls RollbackFunc. | Rollback 调用 RollbackFunc。
func (t PasswordTransactionFuncs) Rollback(ctx context.Context) error {
	if t.RollbackFunc == nil {
		return nil
	}
	return t.RollbackFunc(ctx)
}
