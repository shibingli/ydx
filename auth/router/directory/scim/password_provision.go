package scim

import (
	"context"
	"errors"

	. "github.com/shibingli/ydx/auth/directory/scim"
	"github.com/shibingli/ydx/errs"
)

// passwordProvisioningConfigured reports whether any password hook is configured. |
// passwordProvisioningConfigured 报告是否配置了任一口令钩子。
func (s *Server) passwordProvisioningConfigured() bool {
	return s != nil && (s.passwordProvisioner != nil || s.passwordSetter != nil)
}

// beginPassword starts a two-phase provision when password is non-empty and a provisioner is
// configured. It returns a nil transaction for the empty-password and legacy-setter paths. |
// beginPassword 在 password 非空且配置了预配器时启动两阶段预配。空口令与旧版 setter 路径返回 nil
// 事务。
func (s *Server) beginPassword(ctx context.Context, user *User, password string) (PasswordTransaction, error) {
	if password == "" || s == nil || s.passwordProvisioner == nil {
		return nil, nil
	}
	tx, err := s.passwordProvisioner.BeginPassword(ctx, user, password)
	if err != nil {
		return nil, errs.WrapDetail(err, ErrInvalidValue, "password provisioning rejected | 口令预配被拒绝")
	}
	if tx == nil {
		return nil, errs.Detail(ErrInternal, "password provisioner returned no transaction | 口令预配器未返回事务")
	}
	return tx, nil
}

// commitPasswordTransaction commits tx. A failure is reported as an invalid value; callers
// compensate the profile and the transaction. | commitPasswordTransaction 提交 tx。失败报告为取值
// 非法；调用方补偿资料与事务。
func (s *Server) commitPasswordTransaction(ctx context.Context, tx PasswordTransaction) error {
	if tx == nil {
		return nil
	}
	if err := tx.Commit(ctx); err != nil {
		return errs.WrapDetail(err, ErrInvalidValue, "password provisioning rejected | 口令预配被拒绝")
	}
	return nil
}

// rollbackPasswordTransaction rolls back tx on a context detached from request cancellation. A
// failure is reported as ErrPasswordRollbackFailed. | rollbackPasswordTransaction 在脱离请求取消的
// 上下文上回滚 tx。失败报告为 ErrPasswordRollbackFailed。
func (s *Server) rollbackPasswordTransaction(ctx context.Context, tx PasswordTransaction) error {
	if tx == nil {
		return nil
	}
	if err := tx.Rollback(detachedCompensationContext(ctx)); err != nil {
		return errs.WrapDetail(err, ErrPasswordRollbackFailed,
			"external password transaction could not be rolled back | 无法回滚外部口令事务")
	}
	return nil
}

// abortPasswordProvisioning rolls back tx after the profile write did not commit and returns cause,
// or an explicit combined ErrPasswordRollbackFailed when the rollback also fails. |
// abortPasswordProvisioning 在资料写入未提交时回滚 tx 并返回 cause；回滚也失败时返回明确的组合
// ErrPasswordRollbackFailed。
func (s *Server) abortPasswordProvisioning(ctx context.Context, tx PasswordTransaction, cause error) error {
	if tx == nil {
		return cause
	}
	if err := s.rollbackPasswordTransaction(ctx, tx); err != nil {
		return errs.WrapDetail(errors.Join(cause, err), ErrPasswordRollbackFailed,
			"profile write failed and the external password transaction could not be rolled back | 资料写入失败且无法回滚外部口令事务")
	}
	return cause
}

// compensateCreatedUser deletes a newly created profile and rolls back tx after password
// provisioning failed. deleteProfile is false when an atomic bulk undo log owns the profile
// rollback. Any compensation failure is returned as ErrPasswordRollbackFailed joined with cause
// and every failed step. | compensateCreatedUser 在口令预配失败后删除新建资料并回滚 tx。原子批量
// 撤销日志负责资料回滚时 deleteProfile 为 false。任何补偿失败都会与 cause 及所有失败步骤合并为
// ErrPasswordRollbackFailed 返回。
func (s *Server) compensateCreatedUser(ctx context.Context, tx PasswordTransaction, created *User, cause error, deleteProfile bool) error {
	rollbackCtx := detachedCompensationContext(ctx)
	var compensation []error
	if tx != nil {
		if err := tx.Rollback(rollbackCtx); err != nil {
			compensation = append(compensation, errs.WrapDetail(err, ErrPasswordRollbackFailed,
				"external password transaction could not be rolled back | 无法回滚外部口令事务"))
		}
	}
	if deleteProfile && created != nil && created.ID != "" {
		if err := s.store.DeleteUser(rollbackCtx, created.ID); err != nil && !errors.Is(err, ErrNotFound) {
			compensation = append(compensation, err)
		}
	}
	if len(compensation) == 0 {
		return cause
	}
	joined := errors.Join(append([]error{cause}, compensation...)...)
	return errs.WrapDetail(joined, ErrPasswordRollbackFailed,
		"password provisioning failed and the created User could not be fully compensated | 口令预配失败且无法完全补偿已创建的 User")
}

// compensateReplacedUser restores the prior profile and rolls back tx after password provisioning
// failed. Profile compensation preserves a concurrent change as ErrPasswordRollbackConflict. An
// external rollback failure is reported as ErrPasswordRollbackFailed and takes precedence over a
// profile conflict because external state is then unknown. | compensateReplacedUser 在口令预配失败
// 后恢复先前资料并回滚 tx。资料补偿把并发修改保留为 ErrPasswordRollbackConflict。外部回滚失败报告
// 为 ErrPasswordRollbackFailed，并因外部状态未知而优先于资料冲突。
func (s *Server) compensateReplacedUser(ctx context.Context, tx PasswordTransaction, prior, applied *User, cause error) error {
	var externalErr error
	if tx != nil {
		if err := tx.Rollback(detachedCompensationContext(ctx)); err != nil {
			externalErr = errs.WrapDetail(err, ErrPasswordRollbackFailed,
				"external password transaction could not be rolled back | 无法回滚外部口令事务")
		}
	}
	profileErr := s.compensatePasswordFailure(ctx, prior, applied, cause)
	if externalErr == nil {
		return profileErr
	}
	return errs.WrapDetail(errors.Join(profileErr, externalErr), ErrPasswordRollbackFailed,
		"password provisioning failed and the external transaction could not be rolled back | 口令预配失败且无法回滚外部事务")
}

// detachedCompensationContext returns a context that keeps values but ignores request cancellation.
// | detachedCompensationContext 返回保留值但忽略请求取消的上下文。
func detachedCompensationContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return context.WithoutCancel(ctx)
}
