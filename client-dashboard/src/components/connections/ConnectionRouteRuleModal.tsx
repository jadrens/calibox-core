import cx from 'clsx';
import * as React from 'react';

import Button from '~/components/shared/Button';
import { Plus, X } from '~/components/shared/FeatherIcons';
import Switch from '~/components/shared/SwitchThemed';
import { firstFocusable, useModalKeys } from '~/components/shared/useModalKeys';
import { t } from '~/misc/i18n';
import { useConnectionRouteRuleComposer } from '~/modules/connections/hooks';
import { CONNECTION_RULE_MATCH_TYPES } from '~/modules/connections/utils';
import { FormattedConn } from '~/store/connections';
import { ClashAPIConfig } from '~/types';

import s from './ConnectionRouteRuleModal.module.scss';

type Props = {
  apiConfig: ClashAPIConfig;
  conn: FormattedConn | null;
  activeConns: FormattedConn[];
  onRequestClose: () => void;
};

export default function ConnectionRouteRuleModal({
  apiConfig,
  conn,
  activeConns,
  onRequestClose,
}: Props) {
  const composer = useConnectionRouteRuleComposer(apiConfig, conn, activeConns);
  const panelRef = React.useRef<HTMLFormElement>(null);
  const isOpen = Boolean(conn);

  React.useEffect(() => {
    if (!isOpen) return;
    const prev = document.activeElement as HTMLElement | null;
    const panel = panelRef.current;
    if (panel && !panel.contains(prev)) firstFocusable(panel).focus();
    return () => {
      if (prev?.isConnected) prev.focus();
    };
  }, [isOpen]);

  useModalKeys(panelRef, isOpen, onRequestClose);

  if (!conn) return null;

  const quickTargets = Array.from(
    new Set(
      [
        'DIRECT',
        'REJECT',
        conn.chainGroup,
        ...composer.meta.groups.slice(0, 6),
        conn.chainNode,
      ].filter((x): x is string => Boolean(x)),
    ),
  );

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const ok = await composer.submit();
    if (ok) {
      onRequestClose();
    }
  };

  return (
    <div className={s.overlay}>
      <div className={s.backdrop} onClick={onRequestClose} aria-hidden />
      <form
        ref={panelRef}
        tabIndex={-1}
        className={s.panel}
        role="dialog"
        aria-modal="true"
        aria-label={t('conn_add_route_rule')}
        onSubmit={(e) => void handleSubmit(e)}
      >
        <div className={s.header}>
          <div style={{ minWidth: 0 }}>
            <div className={s.headerTitle}>{t('conn_add_route_rule')}</div>
            <div className={s.headerSub} title={conn.host}>
              {conn.host} ({conn.rule} › {conn.chainNode})
            </div>
          </div>
          <button
            type="button"
            className={s.headerClose}
            onClick={onRequestClose}
            aria-label={t('close')}
          >
            <X size={15} />
          </button>
        </div>

        <div className={s.body}>
          {composer.meta.unsupported ? (
            <div className={s.errorBox}>{t('route_rules_unsupported')}</div>
          ) : null}
          {composer.error ? <div className={s.errorBox}>{composer.error}</div> : null}

          <div className={s.field}>
            <span className={s.label}>{t('conn_rule_match_type')}</span>
            <div className={s.pills}>
              {CONNECTION_RULE_MATCH_TYPES.map((kind) => {
                const candidate = composer.suggestions?.byType[kind];
                return (
                  <button
                    key={kind}
                    type="button"
                    className={cx(s.pill, { [s.pillActive]: composer.matchType === kind })}
                    onClick={() => composer.selectMatchType(kind)}
                    title={candidate ? `${kind}: ${candidate}` : kind}
                  >
                    {kind}
                  </button>
                );
              })}
            </div>
          </div>

          <div className={s.field}>
            <label className={s.label} htmlFor="conn-rule-payload">
              {t('conn_rule_match_value')}
            </label>
            <input
              id="conn-rule-payload"
              type="text"
              className={cx(s.input, s.monoInput)}
              value={composer.payload}
              onChange={(e) => composer.setPayload(e.target.value)}
              placeholder="example.com"
              required
            />
          </div>

          <div className={s.field}>
            <label className={s.label} htmlFor="conn-rule-target">
              {t('conn_rule_target')}
            </label>
            <select
              id="conn-rule-target"
              className={s.select}
              value={composer.target}
              onChange={(e) => composer.setTarget(e.target.value)}
            >
              <optgroup label="Built-in">
                {composer.meta.builtins.map((b) => (
                  <option key={b} value={b}>
                    {b}
                  </option>
                ))}
              </optgroup>
              {composer.meta.groups.length > 0 ? (
                <optgroup label="Groups">
                  {composer.meta.groups.map((g) => (
                    <option key={g} value={g}>
                      {g}
                    </option>
                  ))}
                </optgroup>
              ) : null}
              {composer.meta.outbounds.length > 0 ? (
                <optgroup label="Outbounds">
                  {composer.meta.outbounds.map((o) => (
                    <option key={o} value={o}>
                      {o}
                    </option>
                  ))}
                </optgroup>
              ) : null}
            </select>
            <div className={s.quickTargets}>
              {quickTargets.map((item) => (
                <button
                  key={item}
                  type="button"
                  className={cx(s.quickChip, { [s.quickChipActive]: composer.target === item })}
                  onClick={() => composer.setTarget(item)}
                >
                  {item}
                </button>
              ))}
            </div>
          </div>

          <div className={s.row2}>
            <div className={s.field}>
              <label className={s.label} htmlFor="conn-rule-slot">
                {t('route_rules_slot_label')}
              </label>
              <select
                id="conn-rule-slot"
                className={s.select}
                value={composer.slot}
                onChange={(e) => composer.setSlot(e.target.value)}
              >
                {composer.meta.slots.map((sl) => (
                  <option key={sl} value={sl}>
                    SLOT: {sl}
                  </option>
                ))}
              </select>
            </div>

            <div className={s.field}>
              <label className={s.label} htmlFor="conn-rule-priority">
                {t('route_rules_priority_placeholder')}
              </label>
              <input
                id="conn-rule-priority"
                type="number"
                className={cx(s.input, s.monoInput)}
                value={composer.priority}
                onChange={(e) => composer.setPriority(e.target.value)}
              />
            </div>
          </div>

          <div className={s.field}>
            <label className={s.label} htmlFor="conn-rule-note">
              {t('route_rules_note_placeholder')}
            </label>
            <input
              id="conn-rule-note"
              type="text"
              className={s.input}
              value={composer.note}
              onChange={(e) => composer.setNote(e.target.value)}
              placeholder={t('route_rules_note_placeholder')}
            />
          </div>

          {composer.matchType === 'DST-IP-CIDR' ? (
            <div className={s.checkboxRow}>
              <Switch
                size="mini"
                name="conn-rule-no-resolve"
                checked={composer.noResolve}
                onChange={composer.setNoResolve}
                aria-label="Append no-resolve"
              />
              <span>Append no-resolve</span>
            </div>
          ) : null}

          <div className={s.checkboxRow}>
            <Switch
              size="mini"
              name="conn-rule-close-matching"
              checked={composer.closeMatching}
              onChange={composer.setCloseMatching}
              aria-label={t('conn_rule_close_matching')}
            />
            <span>{t('conn_rule_close_matching')}</span>
          </div>

          <div className={s.previewBox}>
            <span className={s.label}>{t('conn_rule_preview')}</span>
            <span className={s.previewCode}>{composer.previewRule || '—'}</span>
          </div>
        </div>

        <div className={s.footer}>
          <Button kind="minimal" label={t('cancel')} onClick={onRequestClose} />
          <Button
            start={<Plus size={15} />}
            label={t('route_rules_add_btn')}
            isLoading={composer.submitting}
            disabled={
              composer.meta.unsupported ||
              composer.submitting ||
              composer.loadingMeta ||
              !composer.previewRule
            }
            onClick={() => {
              void composer.submit().then((ok) => {
                if (ok) onRequestClose();
              });
            }}
          />
        </div>
      </form>
    </div>
  );
}
