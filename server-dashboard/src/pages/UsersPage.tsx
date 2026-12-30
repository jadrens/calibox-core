import { useEffect, useMemo, useState } from 'react';

import { UserRuntimeSnapshot } from '~/api/client';
import { ConfirmDialog } from '~/components/ConfirmDialog';
import { UserModal } from '~/components/UserModal';
import { useI18n } from '~/i18n/messages';
import { describeEditError } from '~/utils/editError';
import { formatBytes } from '~/utils/format';
import { deleteUser, InboundView, UserConfigItem } from '~/yaml/document';

export function UsersPage({
  rawYaml,
  users,
  inbounds,
  runtimeUsers,
  writable,
  onStageYamlChange,
  onOpenShareForUser,
}: {
  rawYaml: string;
  users: UserConfigItem[];
  inbounds: InboundView[];
  runtimeUsers: Record<string, UserRuntimeSnapshot>;
  writable: boolean;
  onStageYamlChange: (nextYaml: string) => void;
  onOpenShareForUser: (userName: string, inboundName?: string) => void;
}) {
  const { t } = useI18n();
  const [editingUser, setEditingUser] = useState<{
    mode: 'create' | 'edit';
    user: UserConfigItem | null;
  } | null>(null);
  const [deletingName, setDeletingName] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  useEffect(() => setDeleteError(null), [rawYaml]);

  const membershipsByUser = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const ib of inbounds) {
      for (const uName of ib.boundUsers) {
        const cur = map.get(uName) ?? [];
        cur.push(ib.name);
        map.set(uName, cur);
      }
    }
    return map;
  }, [inbounds]);

  return (
    <div className="page-content">
      <div className="page-header">
        <h1 className="page-title">{t.users.title}</h1>
        <div className="page-actions">
          <button
            type="button"
            className="btn btn-primary"
            disabled={!writable}
            onClick={() => setEditingUser({ mode: 'create', user: null })}
          >
            {t.users.create}
          </button>
        </div>
      </div>

      <div className="notice">{t.users.quotaNotice}</div>
      {deleteError ? (
        <div className="notice notice-danger" role="alert">
          {deleteError}
        </div>
      ) : null}

      <div className="panel panel-cards">
        <div className="table-wrap">
          <table className="data-table data-table-cards">
            <thead>
              <tr>
                <th>{t.users.colName}</th>
                <th>{t.users.colCreds}</th>
                <th>{t.users.colInbounds}</th>
                <th>{t.users.colUsage}</th>
                <th>{t.users.colQuota}</th>
                <th>{t.users.colRemaining}</th>
                <th>{t.users.colActive}</th>
                <th>{t.users.colActions}</th>
              </tr>
            </thead>
            <tbody>
              {users.length === 0 ? (
                <tr>
                  <td colSpan={8} className="empty-cell">
                    {t.users.empty}
                  </td>
                </tr>
              ) : (
                users.map((u) => {
                  const snap = runtimeUsers[u.name];
                  const up = snap?.upload ?? 0;
                  const down = snap?.download ?? 0;
                  const used = up + down;
                  const limit = snap?.limit ?? null;
                  const remaining = snap?.remaining ?? null;
                  const pct =
                    limit && limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : null;
                  const memberInbounds = membershipsByUser.get(u.name) ?? [];

                  return (
                    <tr key={u.name}>
                      <td className="card-cell-title">
                        <div className="mono" style={{ fontWeight: 600 }}>
                          {u.name}
                        </div>
                        {u.id !== undefined ? (
                          <div className="form-hint mono">id: {u.id}</div>
                        ) : null}
                      </td>
                      <td data-label={t.users.colCreds}>
                        <div className="badge-list">
                          {u.uuid ? <span className="badge">uuid</span> : null}
                          {u.shortId ? <span className="badge">short-id</span> : null}
                          {u.password ? <span className="badge">password</span> : null}
                          {u.shortPassword ? <span className="badge">short-pw</span> : null}
                          {u.sudokuKey || u.sudokuCredential ? (
                            <span className="badge">sudoku</span>
                          ) : null}
                        </div>
                      </td>
                      <td data-label={t.users.colInbounds}>
                        <div className="badge-list">
                          {memberInbounds.length === 0 ? (
                            <span className="form-hint">—</span>
                          ) : (
                            memberInbounds.map((ibName) => (
                              <span key={ibName} className="badge">
                                {ibName}
                              </span>
                            ))
                          )}
                        </div>
                      </td>
                      <td className="mono" data-label={t.users.colUsage}>
                        <div>
                          <div>{formatBytes(used)}</div>
                          <div className="form-hint">
                            ↑ {formatBytes(up)} / ↓ {formatBytes(down)}
                          </div>
                        </div>
                      </td>
                      <td className="mono" data-label={t.users.colQuota}>
                        {limit !== null
                          ? formatBytes(limit)
                          : u.trafficLimit
                            ? u.trafficLimit
                            : t.users.unlimited}
                      </td>
                      <td data-label={t.users.colRemaining}>
                        {remaining !== null && limit !== null ? (
                          <div
                            className="quota-meter"
                            style={{
                              minWidth: 110,
                              display: 'flex',
                              flexDirection: 'column',
                              gap: 4,
                            }}
                          >
                            <div
                              style={{ display: 'flex', justifyContent: 'space-between', gap: 6 }}
                            >
                              <span className="mono">
                                {remaining === 0 ? (
                                  <span className="badge badge-danger">{t.users.exhausted}</span>
                                ) : (
                                  formatBytes(remaining)
                                )}
                              </span>
                              {pct !== null ? <span className="form-hint">{pct}%</span> : null}
                            </div>
                            <div className="bar-track">
                              <div
                                className={`bar-fill${remaining === 0 ? ' bar-fill-danger' : ''}`}
                                style={{ width: `${pct ?? 0}%` }}
                              />
                            </div>
                          </div>
                        ) : (
                          <span className="form-hint">{t.users.unlimited}</span>
                        )}
                      </td>
                      <td data-label={t.users.colActive}>{snap?.active ?? 0}</td>
                      <td className="card-cell-actions">
                        <div className="row-actions">
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={memberInbounds.length === 0}
                            onClick={() => onOpenShareForUser(u.name, memberInbounds[0])}
                          >
                            {t.users.share}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={!writable}
                            onClick={() => setEditingUser({ mode: 'edit', user: u })}
                          >
                            {t.users.edit}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            disabled={!writable}
                            onClick={() => setDeletingName(u.name)}
                          >
                            {t.users.delete}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {editingUser ? (
        <UserModal
          rawConfigYaml={rawYaml}
          existing={editingUser.user}
          inbounds={inbounds}
          onClose={() => setEditingUser(null)}
          onReviewDiff={(nextYaml) => {
            setEditingUser(null);
            onStageYamlChange(nextYaml);
          }}
        />
      ) : null}

      {deletingName ? (
        <ConfirmDialog
          title={`${t.users.confirmDeleteTitle}: ${deletingName}`}
          message={t.users.confirmDeleteBody}
          onCancel={() => setDeletingName(null)}
          onConfirm={() => {
            const target = deletingName;
            setDeletingName(null);
            try {
              onStageYamlChange(deleteUser(rawYaml, target));
              setDeleteError(null);
            } catch (err: unknown) {
              setDeleteError(describeEditError(err, t));
            }
          }}
        />
      ) : null}
    </div>
  );
}
