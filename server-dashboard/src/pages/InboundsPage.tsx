import { useMemo, useState } from 'react';

import { ConnectionsSnapshot, StatsResponse } from '~/api/client';
import { ConfirmDialog } from '~/components/ConfirmDialog';
import { InboundModal } from '~/components/InboundModal';
import { useI18n } from '~/i18n/messages';
import { formatBytes } from '~/utils/format';
import { deleteInbound, InboundView, UserConfigItem } from '~/yaml/document';

export function InboundsPage({
  rawYaml,
  inbounds,
  users,
  stats,
  connections,
  writable,
  onStageYamlChange,
  onOpenShare,
}: {
  rawYaml: string;
  inbounds: InboundView[];
  users: UserConfigItem[];
  stats: StatsResponse | null;
  connections: ConnectionsSnapshot | null;
  writable: boolean;
  onStageYamlChange: (nextYaml: string) => void;
  onOpenShare: (inboundName: string) => void;
}) {
  const { t } = useI18n();
  const [modalState, setModalState] = useState<{
    mode: 'create' | 'edit' | 'copy';
    inbound: InboundView | null;
  } | null>(null);
  const [deletingName, setDeletingName] = useState<string | null>(null);

  const inboundStatsMap = useMemo(() => {
    const map = new Map<string, { upload: number; download: number; active: number }>();
    if (stats?.inbounds) {
      for (const b of stats.inbounds) {
        map.set(b.key, { upload: b.upload, download: b.download, active: b.active });
      }
    }
    if (connections?.inbounds) {
      for (const [key, val] of Object.entries(connections.inbounds)) {
        const prev = map.get(key);
        map.set(key, {
          upload: Math.max(prev?.upload ?? 0, val.upload),
          download: Math.max(prev?.download ?? 0, val.download),
          active: prev?.active ?? 0,
        });
      }
    }
    if (connections?.connections) {
      const counts = new Map<string, number>();
      for (const c of connections.connections) {
        const ib = c.metadata.inboundName || c.metadata.type;
        counts.set(ib, (counts.get(ib) ?? 0) + 1);
      }
      for (const [ib, cnt] of counts.entries()) {
        const prev = map.get(ib) ?? { upload: 0, download: 0, active: 0 };
        map.set(ib, { ...prev, active: cnt });
      }
    }
    return map;
  }, [stats, connections]);

  return (
    <div className="page-content">
      <div className="page-header">
        <h1 className="page-title">{t.inbounds.title}</h1>
        <div className="page-actions">
          <button
            type="button"
            className="btn btn-primary"
            disabled={!writable}
            onClick={() => setModalState({ mode: 'create', inbound: null })}
          >
            {t.inbounds.create}
          </button>
        </div>
      </div>

      <div className="panel panel-cards">
        <div className="table-wrap">
          <table className="data-table data-table-cards">
            <thead>
              <tr>
                <th>{t.inbounds.colName}</th>
                <th>{t.inbounds.colProtocol}</th>
                <th>{t.inbounds.colListen}</th>
                <th>{t.inbounds.colUsers}</th>
                <th>{t.inbounds.colTraffic}</th>
                <th>{t.inbounds.colActive}</th>
                <th>{t.inbounds.colActions}</th>
              </tr>
            </thead>
            <tbody>
              {inbounds.length === 0 ? (
                <tr>
                  <td colSpan={7} className="empty-cell">
                    {t.inbounds.empty}
                  </td>
                </tr>
              ) : (
                inbounds.map((ib) => {
                  const st = inboundStatsMap.get(ib.name);
                  return (
                    <tr key={ib.name}>
                      <td className="mono card-cell-title" style={{ fontWeight: 600 }}>
                        {ib.name}
                      </td>
                      <td data-label={t.inbounds.colProtocol}>
                        <div className="badge-list">
                          <span className="badge">{ib.type}</span>
                          {ib.transportType && ib.transportType !== 'tcp' ? (
                            <span className="badge">{ib.transportType}</span>
                          ) : null}
                        </div>
                      </td>
                      <td className="mono" data-label={t.inbounds.colListen}>
                        {ib.listenDisplay}
                      </td>
                      <td data-label={t.inbounds.colUsers}>{ib.totalUserCount}</td>
                      <td className="mono" data-label={t.inbounds.colTraffic}>
                        <span>
                          ↑ {formatBytes(st?.upload ?? 0)} / ↓ {formatBytes(st?.download ?? 0)}
                        </span>
                      </td>
                      <td data-label={t.inbounds.colActive}>{st?.active ?? 0}</td>
                      <td className="card-cell-actions">
                        <div className="row-actions">
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => onOpenShare(ib.name)}
                          >
                            {t.inbounds.share}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={!writable}
                            onClick={() => setModalState({ mode: 'edit', inbound: ib })}
                          >
                            {t.inbounds.edit}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={!writable}
                            onClick={() => setModalState({ mode: 'copy', inbound: ib })}
                          >
                            {t.inbounds.copy}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            disabled={!writable}
                            onClick={() => setDeletingName(ib.name)}
                          >
                            {t.inbounds.delete}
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

      {modalState ? (
        <InboundModal
          mode={modalState.mode}
          rawConfigYaml={rawYaml}
          existing={modalState.inbound}
          users={users}
          onClose={() => setModalState(null)}
          onReviewDiff={(nextYaml) => {
            setModalState(null);
            onStageYamlChange(nextYaml);
          }}
        />
      ) : null}

      {deletingName ? (
        <ConfirmDialog
          title={`${t.inbounds.confirmDeleteTitle}: ${deletingName}`}
          message={t.inbounds.confirmDeleteBody}
          onCancel={() => setDeletingName(null)}
          onConfirm={() => {
            const target = deletingName;
            setDeletingName(null);
            const nextYaml = deleteInbound(rawYaml, target);
            onStageYamlChange(nextYaml);
          }}
        />
      ) : null}
    </div>
  );
}
