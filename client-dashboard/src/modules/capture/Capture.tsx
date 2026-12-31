import cx from 'clsx';
import * as React from 'react';

import type { CaptureSummary } from '~/api/capture';
import {
  AlertCircle,
  Download,
  RefreshCw,
  RotateCw,
  Search as SearchIcon,
  Shield,
  Trash2,
} from '~/components/shared/FeatherIcons';
import {
  HeaderActions,
  HeaderButton,
  HeaderSearch,
  HeaderTitle,
  PageHeader,
} from '~/components/shared/PageHeader';
import SwitchThemed from '~/components/shared/SwitchThemed';
import { t } from '~/misc/i18n';
import prettyBytes from '~/misc/pretty-bytes';
import { ClashAPIConfig } from '~/types';

import s from './Capture.module.scss';
import { CaptureDetail } from './CaptureDetail';
import { useCaptureController } from './hooks';
import { MitmRulesPanel } from './MitmRulesPanel';
import { RouteRulesPanel } from './RouteRulesPanel';
import {
  CAPTURE_PROTOCOLS,
  extractHostAndPath,
  formatCaDate,
  formatFingerprint,
  getExchangeProtocol,
  getStatusCategory,
} from './utils';

type WorkspaceTab = 'traffic' | 'mitm' | 'route';

type Props = {
  apiConfig: ClashAPIConfig;
};

const RequestRow = React.memo(function RequestRow({
  item,
  selected,
  onSelect,
}: {
  item: CaptureSummary;
  selected: boolean;
  onSelect: (id: number) => void;
}) {
  const { host, path } = React.useMemo(() => extractHostAndPath(item), [item]);
  const protocol = getExchangeProtocol(item);
  const statusCategory = getStatusCategory(item.status, item.error);
  const totalSize = item.request_size + item.response_size;
  const frameCount = item.frame_count ?? 0;

  return (
    <button
      type="button"
      className={cx(s.reqRow, { [s.reqRowSelected]: selected })}
      onClick={() => onSelect(item.id)}
      aria-current={selected ? 'true' : undefined}
    >
      <div className={s.reqTop}>
        <span className={s.protoBadge} data-proto={protocol}>
          {protocol.toUpperCase()}
        </span>
        <span className={s.methodBadge} data-method={item.method.toUpperCase()}>
          {item.method}
        </span>
        {item.status > 0 || item.error ? (
          <span className={s.statusBadge} data-status={statusCategory}>
            {item.error && item.status <= 0 ? 'ERR' : item.status}
          </span>
        ) : null}
        <span className={s.reqHost} title={host}>
          {host}
        </span>
        <span className={s.reqTags}>
          {item.mitm ? <span className={cx(s.tag, s.tagMitm)}>MITM</span> : null}
          {item.rewritten ? (
            <span className={cx(s.tag, s.tagRewritten)}>{t('capture_tag_rewritten')}</span>
          ) : null}
          {frameCount > 0 ? (
            <span className={cx(s.tag, s.tagFrames)}>
              {t('capture_frames_badge', { count: frameCount })}
            </span>
          ) : null}
        </span>
      </div>
      <div className={s.reqBottom}>
        <span className={s.reqPath} title={item.url}>
          {path || item.url}
        </span>
        <span className={s.reqMetrics}>
          <span>{item.duration_ms} ms</span>
          <span
            title={`Req ${prettyBytes(item.request_size)} / Res ${prettyBytes(item.response_size)}`}
          >
            {prettyBytes(totalSize)}
          </span>
        </span>
      </div>
    </button>
  );
});

export default function Capture({ apiConfig }: Props) {
  const ctrl = useCaptureController(apiConfig);
  const [workspaceTab, setWorkspaceTab] = React.useState<WorkspaceTab>('traffic');
  const [confirmRegen, setConfirmRegen] = React.useState(false);

  const countLabel = ctrl.status
    ? `${ctrl.status.captured_count} / ${ctrl.status.max_entries}`
    : `${ctrl.requests.length}`;

  const caSource = ctrl.caInfo?.source ?? ctrl.status?.ca_source ?? null;
  const caFingerprint = ctrl.caInfo?.fingerprint ?? ctrl.status?.ca_fingerprint ?? null;
  const caReady = ctrl.caInfo?.ready ?? ctrl.status?.ca_ready ?? false;
  const caExpiry = formatCaDate(ctrl.caInfo?.not_after);
  const canRegenerateCa = caSource === 'cert.db';

  const caTooltipParts = [
    caSource ? `Source: ${caSource}` : null,
    caFingerprint ? `SHA-256: ${caFingerprint}` : null,
    caExpiry ? t('capture_ca_expires', { date: caExpiry }) : null,
  ].filter(Boolean);
  const caTooltip = caTooltipParts.join('\n') || t('capture_ca_not_ready');

  const onConfirmRegenerate = async () => {
    setConfirmRegen(false);
    await ctrl.handleRegenerateCa();
  };

  return (
    <div className={s.page}>
      <PageHeader>
        <HeaderTitle>{t('Capture')}</HeaderTitle>

        {!ctrl.unsupported && ctrl.status ? (
          <div className={s.headerStatus}>
            <span
              className={cx(s.wsDot, { [s.wsDotLive]: ctrl.wsConnected })}
              title={ctrl.wsConnected ? t('capture_ws_live') : t('capture_ws_reconnecting')}
            />
            <span className={s.countPill} title={t('capture_count_tip')}>
              {countLabel}
            </span>
          </div>
        ) : null}

        <HeaderActions>
          <HeaderButton
            icon={<RefreshCw size={15} />}
            label={t('refresh')}
            onClick={ctrl.refresh}
            disabled={ctrl.loading}
          />
          {workspaceTab === 'traffic' && !ctrl.unsupported ? (
            <HeaderButton
              variant="danger"
              icon={<Trash2 size={15} />}
              label={t('Clear')}
              onClick={ctrl.handleClear}
              disabled={ctrl.clearing || !ctrl.status}
            />
          ) : null}
        </HeaderActions>
      </PageHeader>

      <div className={s.workspace}>
        {/* Workspace sub-tabs */}
        <div className={s.workspaceTabs} role="tablist" aria-label={t('Capture')}>
          <button
            type="button"
            role="tab"
            aria-selected={workspaceTab === 'traffic'}
            className={cx(s.workspaceTab, { [s.workspaceTabActive]: workspaceTab === 'traffic' })}
            onClick={() => setWorkspaceTab('traffic')}
          >
            {t('capture_ws_tab_traffic')}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={workspaceTab === 'mitm'}
            className={cx(s.workspaceTab, { [s.workspaceTabActive]: workspaceTab === 'mitm' })}
            onClick={() => setWorkspaceTab('mitm')}
          >
            {t('capture_ws_tab_mitm')}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={workspaceTab === 'route'}
            className={cx(s.workspaceTab, { [s.workspaceTabActive]: workspaceTab === 'route' })}
            onClick={() => setWorkspaceTab('route')}
          >
            {t('capture_ws_tab_route')}
          </button>
        </div>

        {workspaceTab === 'mitm' ? (
          <MitmRulesPanel
            apiConfig={apiConfig}
            active={workspaceTab === 'mitm'}
            onMutated={() => void ctrl.refreshStatusOnly()}
          />
        ) : workspaceTab === 'route' ? (
          <RouteRulesPanel apiConfig={apiConfig} active={workspaceTab === 'route'} />
        ) : ctrl.unsupported ? (
          <div className={s.fallbackArea}>
            <div className={s.fallbackCard}>
              <span className={s.emptyIcon} aria-hidden>
                <AlertCircle size={40} />
              </span>
              <h2 className={s.fallbackTitle}>{t('capture_unsupported_title')}</h2>
              <p className={s.fallbackHint}>{t('capture_unsupported_hint')}</p>
              <button type="button" className={s.actionBtn} onClick={ctrl.refresh}>
                <RefreshCw size={14} />
                <span>{t('refresh')}</span>
              </button>
            </div>
          </div>
        ) : ctrl.loadError && !ctrl.status ? (
          <div className={s.fallbackArea}>
            <div className={s.fallbackCard}>
              <span className={s.emptyIcon} aria-hidden>
                <AlertCircle size={40} />
              </span>
              <h2 className={s.fallbackTitle}>{t('capture_load_error')}</h2>
              <p className={s.fallbackHint}>{ctrl.loadError}</p>
              <button type="button" className={s.actionBtn} onClick={ctrl.refresh}>
                <RefreshCw size={14} />
                <span>{t('refresh')}</span>
              </button>
            </div>
          </div>
        ) : (
          <>
            {/* Top status & control bar */}
            <div className={s.controlBar}>
              <div className={s.controlGroup}>
                <label className={s.toggleItem}>
                  <span className={s.toggleLabel}>{t('capture_toggle_capture')}</span>
                  <SwitchThemed
                    size="mini"
                    checked={ctrl.status?.capture_enabled ?? false}
                    disabled={!ctrl.status || ctrl.updatingCapture}
                    onChange={ctrl.toggleCapture}
                    name="capture-enabled"
                    aria-label={t('capture_toggle_capture')}
                  />
                </label>

                <label className={s.toggleItem}>
                  <span className={s.toggleLabel}>{t('capture_toggle_mitm')}</span>
                  <SwitchThemed
                    size="mini"
                    checked={ctrl.status?.mitm_enabled ?? false}
                    disabled={!ctrl.status || ctrl.updatingMitm}
                    onChange={ctrl.toggleMitm}
                    name="mitm-enabled"
                    aria-label={t('capture_toggle_mitm')}
                  />
                </label>

                {ctrl.status ? (
                  <span className={s.metaSummary}>
                    {t('capture_hosts_rules', {
                      hosts: ctrl.status.hosts_count,
                      rules: ctrl.status.rules_count,
                    })}
                  </span>
                ) : null}
              </div>

              <div className={s.caGroup}>
                {caSource ? (
                  <span className={s.caSourceBadge} title={caTooltip}>
                    {caSource === 'cert.db'
                      ? t('capture_ca_source_db')
                      : caSource === 'file'
                        ? t('capture_ca_source_file')
                        : caSource}
                  </span>
                ) : null}

                <span className={cx(s.caBadge, { [s.caBadgeUnready]: !caReady })} title={caTooltip}>
                  <Shield size={13} aria-hidden />
                  <span>
                    {caReady && caFingerprint
                      ? formatFingerprint(caFingerprint)
                      : t('capture_ca_not_ready')}
                  </span>
                </span>

                {caExpiry ? (
                  <span className={s.caExpiryText} title={caTooltip}>
                    {t('capture_ca_expires', { date: caExpiry })}
                  </span>
                ) : null}

                <button
                  type="button"
                  className={s.actionBtn}
                  disabled={!ctrl.status || ctrl.downloadingCa}
                  onClick={ctrl.handleDownloadCa}
                >
                  <Download size={14} />
                  <span>{t('capture_download_ca')}</span>
                </button>

                {canRegenerateCa ? (
                  <button
                    type="button"
                    className={cx(s.actionBtn, s.actionBtnWarn)}
                    disabled={!ctrl.status || ctrl.regeneratingCa}
                    onClick={() => setConfirmRegen((v) => !v)}
                  >
                    <RotateCw size={14} />
                    <span>{t('capture_ca_regenerate')}</span>
                  </button>
                ) : null}
              </div>
            </div>

            {confirmRegen ? (
              <div className={s.confirmBar} role="alert">
                <div className={s.confirmText}>
                  <strong>{t('capture_ca_regenerate_confirm_title')}</strong>{' '}
                  <span>{t('capture_ca_regenerate_confirm_desc')}</span>
                </div>
                <div className={s.confirmActions}>
                  <button
                    type="button"
                    className={cx(s.actionBtn, s.actionBtnDanger)}
                    disabled={ctrl.regeneratingCa}
                    onClick={() => void onConfirmRegenerate()}
                  >
                    {t('capture_ca_regenerate_confirm_btn')}
                  </button>
                  <button
                    type="button"
                    className={s.actionBtn}
                    onClick={() => setConfirmRegen(false)}
                  >
                    {t('cancel')}
                  </button>
                </div>
              </div>
            ) : null}

            {/* Protocol filter pills */}
            <div className={s.protoBar}>
              {CAPTURE_PROTOCOLS.map((proto) => (
                <button
                  key={proto}
                  type="button"
                  className={cx(s.protoPill, { [s.protoPillActive]: ctrl.protocol === proto })}
                  aria-pressed={ctrl.protocol === proto}
                  onClick={() => ctrl.setProtocol(proto)}
                >
                  {proto === 'all' ? t('All') : proto.toUpperCase()}
                </button>
              ))}
            </div>

            {/* Search & structured filter bar */}
            <div className={s.filterBar}>
              <HeaderSearch
                className={s.filterSearch}
                value={ctrl.query}
                onChange={ctrl.setQuery}
                placeholder={t('capture_search_placeholder')}
              />

              <input
                type="text"
                className={s.compactFilterInput}
                value={ctrl.hostFilter}
                onChange={(e) => ctrl.setHostFilter(e.target.value)}
                placeholder={t('capture_filter_host_placeholder')}
                aria-label={t('capture_field_host')}
              />
              <input
                type="text"
                className={cx(s.compactFilterInput, s.compactFilterSmall)}
                value={ctrl.methodFilter}
                onChange={(e) => ctrl.setMethodFilter(e.target.value)}
                placeholder={t('capture_filter_method_placeholder')}
                aria-label={t('capture_field_method')}
              />
              <input
                type="text"
                className={cx(s.compactFilterInput, s.compactFilterSmall)}
                value={ctrl.statusFilter}
                onChange={(e) => ctrl.setStatusFilter(e.target.value)}
                placeholder={t('capture_filter_status_placeholder')}
                aria-label={t('capture_field_status')}
              />

              <div className={s.filterChips}>
                <button
                  type="button"
                  className={cx(s.filterChip, { [s.filterChipActive]: ctrl.mitmOnly })}
                  aria-pressed={ctrl.mitmOnly}
                  onClick={() => ctrl.setMitmOnly((v) => !v)}
                >
                  {t('capture_filter_mitm')}
                </button>
                <button
                  type="button"
                  className={cx(s.filterChip, { [s.filterChipActive]: ctrl.rewrittenOnly })}
                  aria-pressed={ctrl.rewrittenOnly}
                  onClick={() => ctrl.setRewrittenOnly((v) => !v)}
                >
                  {t('capture_filter_rewritten')}
                </button>
              </div>
            </div>

            {/* Split view: request list + detail inspector */}
            <div className={cx(s.splitView, { [s.splitHasDetail]: ctrl.selectedId !== null })}>
              <div className={s.listPane}>
                <div className={s.listScroll}>
                  {ctrl.filteredRequests.length === 0 ? (
                    <div className={s.empty}>
                      <span className={s.emptyIcon} aria-hidden>
                        <SearchIcon size={36} />
                      </span>
                      <span className={s.emptyTitle}>
                        {ctrl.requests.length === 0
                          ? t('capture_empty_title')
                          : t('capture_no_match_title')}
                      </span>
                      <span className={s.emptyHint}>
                        {ctrl.requests.length === 0
                          ? t('capture_empty_hint')
                          : t('capture_no_match_hint')}
                      </span>
                    </div>
                  ) : (
                    <>
                      {ctrl.filteredRequests.map((item) => (
                        <RequestRow
                          key={item.id}
                          item={item}
                          selected={ctrl.selectedId === item.id}
                          onSelect={ctrl.selectRequest}
                        />
                      ))}
                      {ctrl.hasMoreOlder ? (
                        <div className={s.loadMoreWrap}>
                          <button
                            type="button"
                            className={s.actionBtn}
                            disabled={ctrl.loadingOlder}
                            onClick={() => void ctrl.loadOlder()}
                          >
                            {t('capture_load_older')}
                          </button>
                        </div>
                      ) : null}
                    </>
                  )}
                </div>

                <div className={s.listFooter}>
                  <span>
                    {t('capture_shown_count', {
                      shown: ctrl.filteredRequests.length,
                      total: ctrl.requests.length,
                    })}
                  </span>
                  {ctrl.status && !ctrl.status.capture_enabled ? (
                    <span className={s.captureOffNote}>{t('capture_disabled_note')}</span>
                  ) : null}
                </div>
              </div>

              <div className={s.detailPane}>
                <CaptureDetail
                  apiConfig={apiConfig}
                  detail={ctrl.detail}
                  loading={ctrl.loadingDetail}
                  error={ctrl.detailError}
                  selectedId={ctrl.selectedId}
                  subscribeFrames={ctrl.subscribeFrames}
                  onClose={() => ctrl.selectRequest(null)}
                />
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
