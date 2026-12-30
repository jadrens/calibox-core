import cx from 'clsx';
import * as React from 'react';

import type { BodyEncoding, CapturedExchange, CapturedFrame, RewriteDiff } from '~/api/capture';
import { AlertCircle, FileText, X } from '~/components/shared/FeatherIcons';
import { t } from '~/misc/i18n';
import prettyBytes from '~/misc/pretty-bytes';
import type { ClashAPIConfig } from '~/types';

import s from './Capture.module.scss';
import { useExchangeFrames } from './hooks';
import {
  buildHexDumpRows,
  capTextForRender,
  decodeBase64Capped,
  formatBodyText,
  formatCaptureTime,
  formatFrameDirection,
  formatTimestampMs,
  getExchangeProtocol,
  getStatusCategory,
  hasRewriteDiff,
  isStreamingProtocol,
  MAX_HEX_DUMP_BYTES,
} from './utils';

type DetailTab = 'headers' | 'body' | 'diff' | 'frames';

type Props = {
  apiConfig: ClashAPIConfig;
  detail: CapturedExchange | null;
  loading: boolean;
  error: string | null;
  selectedId: number | null;
  subscribeFrames: (listener: (exchangeId: number, frame: CapturedFrame) => void) => () => void;
  onClose: () => void;
};

function HeadersTable({ headers }: { headers: [string, string][] }) {
  if (!headers || headers.length === 0) {
    return <div className={s.detailMuted}>{t('capture_no_headers')}</div>;
  }
  return (
    <div className={s.headersTable}>
      {headers.map(([name, value], idx) => (
        <div key={`${name}-${idx}`} className={s.headerRow}>
          <span className={s.headerName}>{name}</span>
          <span className={s.headerValue}>{value}</span>
        </div>
      ))}
    </div>
  );
}

function BodyViewer({
  body,
  encoding,
  truncated,
  headers,
}: {
  body: string | null;
  encoding: BodyEncoding;
  truncated: boolean;
  headers: [string, string][];
}) {
  const formatted = React.useMemo(
    () => formatBodyText(body, encoding, headers),
    [body, encoding, headers],
  );

  if (encoding === 'none' || !formatted.text) {
    return <div className={s.detailMuted}>{t('capture_no_body')}</div>;
  }

  return (
    <div className={s.bodyWrapper}>
      {encoding === 'base64' || truncated || formatted.isJson || formatted.previewTruncated ? (
        <div className={s.bodyNotices}>
          {formatted.isJson ? <span className={s.noticeTag}>JSON</span> : null}
          {encoding === 'base64' ? (
            <span className={cx(s.noticeTag, s.noticeWarn)}>{t('capture_body_base64')}</span>
          ) : null}
          {truncated ? (
            <span className={cx(s.noticeTag, s.noticeWarn)}>{t('capture_body_truncated')}</span>
          ) : null}
          {formatted.previewTruncated ? (
            <span className={cx(s.noticeTag, s.noticeWarn)}>
              {t('capture_body_preview_truncated')}
            </span>
          ) : null}
        </div>
      ) : null}
      <pre className={s.bodyPre}>{formatted.text}</pre>
    </div>
  );
}

function DiffPair({ title, before, after }: { title: string; before: string; after: string }) {
  const cappedBefore = React.useMemo(() => capTextForRender(before), [before]);
  const cappedAfter = React.useMemo(() => capTextForRender(after), [after]);

  return (
    <section className={s.detailSection}>
      <h3 className={s.detailSectionTitle}>{title}</h3>
      <div className={s.diffGrid}>
        <div className={s.diffCol}>
          <div className={cx(s.diffColHeader, s.diffBeforeHeader)}>{t('capture_diff_before')}</div>
          <pre className={cx(s.diffPre, s.diffBeforePre)}>{cappedBefore.text || '—'}</pre>
        </div>
        <div className={s.diffCol}>
          <div className={cx(s.diffColHeader, s.diffAfterHeader)}>{t('capture_diff_after')}</div>
          <pre className={cx(s.diffPre, s.diffAfterPre)}>{cappedAfter.text || '—'}</pre>
        </div>
      </div>
    </section>
  );
}

function formatHeaderLines(headers?: [string, string][]): string {
  if (!headers || headers.length === 0) return '';
  return headers.map(([k, v]) => `${k}: ${v}`).join('\n');
}

function RewriteDiffView({
  diff,
  matchedRules,
}: {
  diff: RewriteDiff | null | undefined;
  matchedRules: string[];
}) {
  const hasAny = hasRewriteDiff(diff);

  return (
    <div className={s.exchangeContent}>
      <section className={s.detailSection}>
        <h3 className={s.detailSectionTitle}>{t('capture_section_matched_rules')}</h3>
        {matchedRules.length === 0 ? (
          <div className={s.detailMuted}>{t('capture_no_matched_rules')}</div>
        ) : (
          <div className={s.ruleBadges}>
            {matchedRules.map((rule, idx) => (
              <span key={`${rule}-${idx}`} className={s.ruleBadge}>
                {rule}
              </span>
            ))}
          </div>
        )}
      </section>

      {!hasAny || !diff ? (
        <div className={s.detailMuted}>{t('capture_diff_empty')}</div>
      ) : (
        <>
          {diff.original_url !== undefined || diff.rewritten_url !== undefined ? (
            <DiffPair
              title={t('capture_diff_url')}
              before={diff.original_url ?? ''}
              after={diff.rewritten_url ?? ''}
            />
          ) : null}

          {diff.original_request_headers !== undefined ||
          diff.rewritten_request_headers !== undefined ? (
            <DiffPair
              title={t('capture_diff_req_headers')}
              before={formatHeaderLines(diff.original_request_headers)}
              after={formatHeaderLines(diff.rewritten_request_headers)}
            />
          ) : null}

          {diff.original_request_body !== undefined || diff.rewritten_request_body !== undefined ? (
            <DiffPair
              title={t('capture_diff_req_body')}
              before={diff.original_request_body ?? ''}
              after={diff.rewritten_request_body ?? ''}
            />
          ) : null}

          {diff.original_response_headers !== undefined ||
          diff.rewritten_response_headers !== undefined ? (
            <DiffPair
              title={t('capture_diff_res_headers')}
              before={formatHeaderLines(diff.original_response_headers)}
              after={formatHeaderLines(diff.rewritten_response_headers)}
            />
          ) : null}

          {diff.original_response_body !== undefined ||
          diff.rewritten_response_body !== undefined ? (
            <DiffPair
              title={t('capture_diff_res_body')}
              before={diff.original_response_body ?? ''}
              after={diff.rewritten_response_body ?? ''}
            />
          ) : null}
        </>
      )}
    </div>
  );
}

function FrameHexInspector({ frame }: { frame: CapturedFrame }) {
  const decoded = React.useMemo(
    () => decodeBase64Capped(frame.payload_base64, MAX_HEX_DUMP_BYTES),
    [frame.payload_base64],
  );
  const rows = React.useMemo(() => buildHexDumpRows(decoded.bytes), [decoded.bytes]);
  const dir = formatFrameDirection(frame.direction);

  return (
    <div className={s.frameInspector}>
      <div className={s.frameInspectorMeta}>
        <span className={s.mono}>#{frame.seq}</span>
        <span className={cx(s.dirBadge, dir.isC2S ? s.dirC2S : s.dirS2C)}>{dir.label}</span>
        <span className={s.protoTagBadge}>
          {frame.opcode ? `${frame.protocol_tag}:${frame.opcode}` : frame.protocol_tag}
        </span>
        {frame.fin !== undefined ? (
          <span className={s.noticeTag}>{frame.fin ? 'FIN' : 'CONT'}</span>
        ) : null}
        <span className={s.detailMeta}>
          {formatTimestampMs(frame.timestamp_ms)} · {prettyBytes(frame.length)}
        </span>
      </div>

      {frame.text_preview ? (
        <section className={s.detailSection}>
          <h4 className={s.detailSectionTitle}>{t('capture_frames_text_preview')}</h4>
          <pre className={s.framePreviewPre}>{frame.text_preview}</pre>
        </section>
      ) : null}

      <section className={s.detailSection}>
        <div className={s.sectionTitleRow}>
          <h4 className={s.detailSectionTitle}>{t('capture_frames_hex_dump')}</h4>
          {decoded.truncated ? (
            <span className={cx(s.noticeTag, s.noticeWarn)}>
              {t('capture_frames_hex_truncated', {
                shown: decoded.bytes.length,
                total: Math.max(frame.length, decoded.totalDecoded),
              })}
            </span>
          ) : null}
        </div>
        {rows.length === 0 ? (
          <div className={s.detailMuted}>{t('capture_no_body')}</div>
        ) : (
          <div className={s.hexDump}>
            {rows.map((row) => (
              <div key={row.offset} className={s.hexRow}>
                <span className={s.hexOffset}>{row.offset}</span>
                <span className={s.hexBytes}>
                  {row.hexLeft}
                  {'  '}
                  {row.hexRight}
                </span>
                <span className={s.hexAscii}>{row.ascii}</span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

function FramesTabContent({
  apiConfig,
  exchangeId,
  subscribeFrames,
}: {
  apiConfig: ClashAPIConfig;
  exchangeId: number;
  subscribeFrames: (listener: (exchangeId: number, frame: CapturedFrame) => void) => () => void;
}) {
  const { frames, total, loading, loadingMore, hasMore, error, loadMore } = useExchangeFrames(
    apiConfig,
    exchangeId,
    true,
    subscribeFrames,
  );
  const [selectedSeq, setSelectedSeq] = React.useState<number | null>(null);

  React.useEffect(() => {
    setSelectedSeq(null);
  }, [exchangeId]);

  const selectedFrame = React.useMemo(
    () => frames.find((f) => f.seq === selectedSeq) ?? frames[0] ?? null,
    [frames, selectedSeq],
  );

  if (loading && frames.length === 0) {
    return <div className={s.detailMuted}>{t('capture_frames_loading')}</div>;
  }

  if (error && frames.length === 0) {
    return (
      <div className={s.errorBanner}>
        <AlertCircle size={15} aria-hidden />
        <span>{error}</span>
      </div>
    );
  }

  if (frames.length === 0) {
    return <div className={s.detailMuted}>{t('capture_frames_empty')}</div>;
  }

  return (
    <div className={s.framesWorkspace}>
      <div className={s.framesToolbar}>
        <span className={s.detailMeta}>
          {t('capture_frames_showing', { shown: frames.length, total })}
        </span>
        {hasMore ? (
          <button
            type="button"
            className={s.actionBtn}
            disabled={loadingMore}
            onClick={() => void loadMore()}
          >
            {t('capture_frames_load_more')}
          </button>
        ) : null}
      </div>

      <div className={s.framesList}>
        {frames.map((frame) => {
          const dir = formatFrameDirection(frame.direction);
          const isSelected = selectedFrame?.seq === frame.seq;
          return (
            <button
              key={frame.seq}
              type="button"
              className={cx(s.frameRow, { [s.frameRowSelected]: isSelected })}
              onClick={() => setSelectedSeq(frame.seq)}
            >
              <span className={s.frameSeq}>#{frame.seq}</span>
              <span className={cx(s.dirBadge, dir.isC2S ? s.dirC2S : s.dirS2C)}>{dir.label}</span>
              <span className={s.protoTagBadge}>{frame.opcode || frame.protocol_tag}</span>
              <span className={s.frameSummary} title={frame.summary || frame.text_preview || ''}>
                {frame.summary || frame.text_preview || '—'}
              </span>
              <span className={s.frameMeta}>
                <span>{prettyBytes(frame.length)}</span>
                <span>{formatTimestampMs(frame.timestamp_ms)}</span>
              </span>
            </button>
          );
        })}
      </div>

      {selectedFrame ? (
        <FrameHexInspector frame={selectedFrame} />
      ) : (
        <div className={s.detailMuted}>{t('capture_frames_select_hint')}</div>
      )}
    </div>
  );
}

export function CaptureDetail({
  apiConfig,
  detail,
  loading,
  error,
  selectedId,
  subscribeFrames,
  onClose,
}: Props) {
  const [tab, setTab] = React.useState<DetailTab>('headers');

  React.useEffect(() => {
    setTab('headers');
  }, [selectedId]);

  const metadataJson = React.useMemo(() => {
    if (!detail?.metadata) return null;
    try {
      const serialized = JSON.stringify(detail.metadata, null, 2);
      return capTextForRender(serialized);
    } catch {
      return null;
    }
  }, [detail?.metadata]);

  if (selectedId === null) {
    return (
      <div className={s.detailEmpty}>
        <span className={s.emptyIcon} aria-hidden>
          <FileText size={36} />
        </span>
        <span className={s.emptyTitle}>{t('capture_select_hint_title')}</span>
        <span className={s.emptyHint}>{t('capture_select_hint')}</span>
      </div>
    );
  }

  if (loading) {
    return (
      <div className={s.detailEmpty}>
        <span className={s.emptyHint}>{t('capture_loading_detail')}</span>
      </div>
    );
  }

  if (error || !detail) {
    return (
      <div className={s.detailEmpty}>
        <span className={s.emptyIcon} aria-hidden>
          <AlertCircle size={36} />
        </span>
        <span className={s.emptyTitle}>{t('capture_detail_error')}</span>
        {error ? <span className={s.emptyHint}>{error}</span> : null}
        <button type="button" className={s.actionBtn} onClick={onClose}>
          <X size={14} />
          <span>{t('close')}</span>
        </button>
      </div>
    );
  }

  const protocol = getExchangeProtocol(detail);
  const statusCategory = getStatusCategory(detail.status, detail.error);
  const showDiffTab = detail.rewritten || hasRewriteDiff(detail.rewrite_diff);
  const frameCount = detail.frame_count ?? 0;
  const showFramesTab = frameCount > 0 || isStreamingProtocol(protocol);

  return (
    <div className={s.detailRoot}>
      <div className={s.detailHeader}>
        <div className={s.detailHeaderMain}>
          <div className={s.detailHeadline}>
            <span className={s.protoBadge} data-proto={protocol}>
              {protocol.toUpperCase()}
            </span>
            <span className={s.methodBadge} data-method={detail.method.toUpperCase()}>
              {detail.method}
            </span>
            {detail.status > 0 || detail.error ? (
              <span className={s.statusBadge} data-status={statusCategory}>
                {detail.error && detail.status <= 0 ? 'ERR' : detail.status}
              </span>
            ) : null}
            <span className={s.detailMeta}>
              {detail.duration_ms} ms · {formatCaptureTime(detail.timestamp)}
            </span>
            {detail.mitm ? <span className={cx(s.tag, s.tagMitm)}>MITM</span> : null}
            {detail.rewritten ? (
              <span className={cx(s.tag, s.tagRewritten)}>{t('capture_tag_rewritten')}</span>
            ) : null}
          </div>
          <div className={s.detailUrl} title={detail.url}>
            {detail.url}
          </div>
        </div>
        <button
          type="button"
          className={s.detailCloseBtn}
          onClick={onClose}
          aria-label={t('close')}
          title={t('close')}
        >
          <X size={16} />
        </button>
      </div>

      <div className={s.detailTabs} role="tablist" aria-label={t('capture_detail_tabs')}>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'headers'}
          className={cx(s.detailTab, { [s.detailTabActive]: tab === 'headers' })}
          onClick={() => setTab('headers')}
        >
          {t('capture_tab_headers_meta')}
          <span className={s.detailTabCount}>
            {detail.request_headers.length + detail.response_headers.length}
          </span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'body'}
          className={cx(s.detailTab, { [s.detailTabActive]: tab === 'body' })}
          onClick={() => setTab('body')}
        >
          {t('capture_tab_body')}
        </button>
        {showDiffTab ? (
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'diff'}
            className={cx(s.detailTab, { [s.detailTabActive]: tab === 'diff' })}
            onClick={() => setTab('diff')}
          >
            {t('capture_tab_diff')}
          </button>
        ) : null}
        {showFramesTab ? (
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'frames'}
            className={cx(s.detailTab, { [s.detailTabActive]: tab === 'frames' })}
            onClick={() => setTab('frames')}
          >
            {t('capture_tab_frames')}
            <span className={s.detailTabCount}>{frameCount}</span>
          </button>
        ) : null}
      </div>

      <div className={s.detailBody}>
        {tab === 'headers' ? (
          <div className={s.overviewContent}>
            {detail.error ? (
              <div className={s.errorBanner}>
                <AlertCircle size={15} aria-hidden />
                <span>{detail.error}</span>
              </div>
            ) : null}

            <section className={s.detailSection}>
              <h3 className={s.detailSectionTitle}>{t('capture_section_general')}</h3>
              <dl className={s.kvGrid}>
                <dt>{t('capture_field_id')}</dt>
                <dd className={s.mono}>#{detail.id}</dd>
                <dt>{t('capture_field_protocol')}</dt>
                <dd className={s.mono}>{protocol.toUpperCase()}</dd>
                <dt>{t('capture_field_url')}</dt>
                <dd className={s.mono}>{detail.url}</dd>
                <dt>{t('capture_field_method')}</dt>
                <dd className={s.mono}>{detail.method}</dd>
                <dt>{t('capture_field_host')}</dt>
                <dd className={s.mono}>{detail.host}</dd>
                <dt>{t('capture_field_status')}</dt>
                <dd className={s.mono}>{detail.status || '—'}</dd>
                <dt>{t('capture_field_duration')}</dt>
                <dd className={s.mono}>{detail.duration_ms} ms</dd>
                <dt>{t('capture_field_timestamp')}</dt>
                <dd className={s.mono}>{detail.timestamp}</dd>
                <dt>{t('capture_field_req_size')}</dt>
                <dd className={s.mono}>{prettyBytes(detail.request_size)}</dd>
                <dt>{t('capture_field_res_size')}</dt>
                <dd className={s.mono}>{prettyBytes(detail.response_size)}</dd>
                {frameCount > 0 ? (
                  <>
                    <dt>{t('capture_field_frames')}</dt>
                    <dd className={s.mono}>{frameCount}</dd>
                  </>
                ) : null}
              </dl>
            </section>

            {metadataJson && metadataJson.text ? (
              <section className={s.detailSection}>
                <h3 className={s.detailSectionTitle}>{t('capture_section_metadata')}</h3>
                <pre className={s.metaPre}>{metadataJson.text}</pre>
              </section>
            ) : null}

            <section className={s.detailSection}>
              <h3 className={s.detailSectionTitle}>{t('capture_section_matched_rules')}</h3>
              {detail.matched_rules.length === 0 ? (
                <div className={s.detailMuted}>{t('capture_no_matched_rules')}</div>
              ) : (
                <div className={s.ruleBadges}>
                  {detail.matched_rules.map((rule, idx) => (
                    <span key={`${rule}-${idx}`} className={s.ruleBadge}>
                      {rule}
                    </span>
                  ))}
                </div>
              )}
            </section>

            <section className={s.detailSection}>
              <h3 className={s.detailSectionTitle}>
                {t('capture_section_req_headers')} ({detail.request_headers.length})
              </h3>
              <HeadersTable headers={detail.request_headers} />
            </section>

            <section className={s.detailSection}>
              <h3 className={s.detailSectionTitle}>
                {t('capture_section_res_headers')} ({detail.response_headers.length})
              </h3>
              <HeadersTable headers={detail.response_headers} />
            </section>
          </div>
        ) : null}

        {tab === 'body' ? (
          <div className={s.exchangeContent}>
            <section className={s.detailSection}>
              <h3 className={s.detailSectionTitle}>
                {t('capture_section_req_body')} ({prettyBytes(detail.request_size)})
              </h3>
              <BodyViewer
                body={detail.request_body}
                encoding={detail.request_body_encoding}
                truncated={detail.request_body_truncated}
                headers={detail.request_headers}
              />
            </section>
            <section className={s.detailSection}>
              <h3 className={s.detailSectionTitle}>
                {t('capture_section_res_body')} ({prettyBytes(detail.response_size)})
              </h3>
              <BodyViewer
                body={detail.response_body}
                encoding={detail.response_body_encoding}
                truncated={detail.response_body_truncated}
                headers={detail.response_headers}
              />
            </section>
          </div>
        ) : null}

        {tab === 'diff' && showDiffTab ? (
          <RewriteDiffView diff={detail.rewrite_diff} matchedRules={detail.matched_rules} />
        ) : null}

        {tab === 'frames' && showFramesTab ? (
          <FramesTabContent
            apiConfig={apiConfig}
            exchangeId={detail.id}
            subscribeFrames={subscribeFrames}
          />
        ) : null}
      </div>
    </div>
  );
}
