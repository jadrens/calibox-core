import cx from 'clsx';
import * as React from 'react';

import type { DynamicMitmRule } from '~/api/capture';
import {
  AlertCircle,
  Check,
  Edit3,
  Plus,
  RefreshCw,
  Trash2,
  X,
} from '~/components/shared/FeatherIcons';
import SwitchThemed from '~/components/shared/SwitchThemed';
import { t } from '~/misc/i18n';
import type { ClashAPIConfig } from '~/types';

import s from './Capture.module.scss';
import { useMitmRulesController } from './hooks';
import { parseHostListInput } from './utils';

type Props = {
  apiConfig: ClashAPIConfig;
  active: boolean;
  onMutated?: () => void;
};

function describeMitmRule(rule: DynamicMitmRule): string {
  if (rule.rule) return rule.rule;
  const parts = [rule.kind, rule.pattern, rule.action, rule.target, rule.value].filter(Boolean);
  return parts.join(' ');
}

export function MitmRulesPanel({ apiConfig, active, onMutated }: Props) {
  const ctrl = useMitmRulesController(apiConfig, active, onMutated);

  const [includeText, setIncludeText] = React.useState('');
  const [excludeText, setExcludeText] = React.useState('');

  React.useEffect(() => {
    if (ctrl.hostsView) {
      setIncludeText(ctrl.hostsView.hosts.join('\n'));
      setExcludeText(ctrl.hostsView.excluded_hosts.join('\n'));
    }
  }, [ctrl.hostsView]);

  // Add rule form state
  const [newRule, setNewRule] = React.useState('');
  const [newName, setNewName] = React.useState('');
  const [newPriority, setNewPriority] = React.useState('0');
  const [newNote, setNewNote] = React.useState('');

  // Inline edit state
  const [editingId, setEditingId] = React.useState<number | null>(null);
  const [editRule, setEditRule] = React.useState('');
  const [editName, setEditName] = React.useState('');
  const [editPriority, setEditPriority] = React.useState('0');
  const [editNote, setEditNote] = React.useState('');

  const handleSaveHosts = async (e: React.FormEvent) => {
    e.preventDefault();
    await ctrl.saveHosts({
      hosts: parseHostListInput(includeText),
      excluded_hosts: parseHostListInput(excludeText),
    });
  };

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedRule = newRule.trim();
    if (!trimmedRule) return;
    const prio = Number.parseInt(newPriority, 10);
    const ok = await ctrl.addRule({
      name: newName.trim() || undefined,
      rule: trimmedRule,
      priority: Number.isNaN(prio) ? 0 : prio,
      note: newNote.trim() || undefined,
      enabled: true,
    });
    if (ok) {
      setNewRule('');
      setNewName('');
      setNewPriority('0');
      setNewNote('');
    }
  };

  const startEdit = (r: DynamicMitmRule) => {
    setEditingId(r.id);
    setEditRule(r.rule ?? '');
    setEditName(r.name);
    setEditPriority(String(r.priority));
    setEditNote(r.note ?? '');
  };

  const handleSaveEdit = async (id: number) => {
    const prio = Number.parseInt(editPriority, 10);
    const ok = await ctrl.editRule(id, {
      name: editName.trim() || undefined,
      rule: editRule.trim() || undefined,
      priority: Number.isNaN(prio) ? 0 : prio,
      note: editNote.trim(),
    });
    if (ok) {
      setEditingId(null);
    }
  };

  if (ctrl.unsupported) {
    return (
      <div className={s.fallbackArea}>
        <div className={s.fallbackCard}>
          <span className={s.emptyIcon} aria-hidden>
            <AlertCircle size={36} />
          </span>
          <p className={s.fallbackHint}>{t('mitm_rules_unsupported')}</p>
        </div>
      </div>
    );
  }

  return (
    <div className={s.managerScroll}>
      {ctrl.error ? (
        <div className={s.errorBanner}>
          <AlertCircle size={15} aria-hidden />
          <span>{ctrl.error}</span>
        </div>
      ) : null}

      {/* Dynamic & Static MITM Hosts */}
      <section className={s.managerCard}>
        <div className={s.managerCardHeader}>
          <div>
            <h2 className={s.managerCardTitle}>{t('mitm_hosts_title')}</h2>
            <p className={s.managerCardDesc}>{t('mitm_hosts_desc')}</p>
          </div>
          <button
            type="button"
            className={s.actionBtn}
            disabled={ctrl.loading}
            onClick={ctrl.reload}
          >
            <RefreshCw size={14} />
            <span>{t('refresh')}</span>
          </button>
        </div>

        <form className={s.hostsForm} onSubmit={(e) => void handleSaveHosts(e)}>
          <div className={s.hostsGrid}>
            <label className={s.fieldBlock}>
              <span className={s.fieldLabel}>{t('mitm_hosts_include')}</span>
              <textarea
                className={s.textarea}
                rows={4}
                value={includeText}
                onChange={(e) => setIncludeText(e.target.value)}
                placeholder="*.example.com&#10;api.service.io"
              />
            </label>
            <label className={s.fieldBlock}>
              <span className={s.fieldLabel}>{t('mitm_hosts_exclude')}</span>
              <textarea
                className={s.textarea}
                rows={4}
                value={excludeText}
                onChange={(e) => setExcludeText(e.target.value)}
                placeholder="auth.example.com"
              />
            </label>
          </div>

          <div className={s.hostsActions}>
            <button
              type="submit"
              className={cx(s.actionBtn, s.actionBtnPrimary)}
              disabled={ctrl.savingHosts}
            >
              <Check size={14} />
              <span>{t('mitm_hosts_save')}</span>
            </button>
          </div>
        </form>

        {ctrl.hostsView ? (
          <div className={s.staticHostsGrid}>
            <div className={s.staticHostBox}>
              <span className={s.fieldLabel}>{t('mitm_hosts_static_include')}</span>
              {ctrl.hostsView.static_hosts.length === 0 ? (
                <span className={s.detailMuted}>{t('mitm_hosts_none')}</span>
              ) : (
                <div className={s.ruleBadges}>
                  {ctrl.hostsView.static_hosts.map((h) => (
                    <span key={h} className={s.staticChip}>
                      {h}
                    </span>
                  ))}
                </div>
              )}
            </div>
            <div className={s.staticHostBox}>
              <span className={s.fieldLabel}>{t('mitm_hosts_static_exclude')}</span>
              {ctrl.hostsView.static_excluded_hosts.length === 0 ? (
                <span className={s.detailMuted}>{t('mitm_hosts_none')}</span>
              ) : (
                <div className={s.ruleBadges}>
                  {ctrl.hostsView.static_excluded_hosts.map((h) => (
                    <span key={h} className={s.staticChip}>
                      {h}
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : null}
      </section>

      {/* Dynamic Rewrite Rules */}
      <section className={s.managerCard}>
        <div className={s.managerCardHeader}>
          <h2 className={s.managerCardTitle}>
            {t('mitm_rules_title')} ({ctrl.rules.length})
          </h2>
        </div>

        <form className={s.ruleAddForm} onSubmit={(e) => void handleAddRule(e)}>
          <input
            type="text"
            className={cx(s.textInput, s.ruleInputMain)}
            value={newRule}
            onChange={(e) => setNewRule(e.target.value)}
            placeholder={t('mitm_rules_rule_placeholder')}
            aria-label={t('mitm_rules_rule_placeholder')}
            required
          />
          <input
            type="text"
            className={s.textInput}
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder={t('mitm_rules_name_placeholder')}
            aria-label={t('mitm_rules_name_placeholder')}
          />
          <input
            type="number"
            className={cx(s.textInput, s.priorityInput)}
            value={newPriority}
            onChange={(e) => setNewPriority(e.target.value)}
            placeholder={t('mitm_rules_priority_placeholder')}
            title={t('mitm_rules_priority_placeholder')}
            aria-label={t('mitm_rules_priority_placeholder')}
          />
          <input
            type="text"
            className={s.textInput}
            value={newNote}
            onChange={(e) => setNewNote(e.target.value)}
            placeholder={t('mitm_rules_note_placeholder')}
            aria-label={t('mitm_rules_note_placeholder')}
          />
          <button
            type="submit"
            className={cx(s.actionBtn, s.actionBtnPrimary)}
            disabled={ctrl.mutatingRule || !newRule.trim()}
          >
            <Plus size={14} />
            <span>{t('mitm_rules_add_btn')}</span>
          </button>
        </form>

        {ctrl.rules.length === 0 ? (
          <div className={s.detailMuted}>{t('mitm_rules_empty')}</div>
        ) : (
          <div className={s.rulesList}>
            {ctrl.rules.map((r) => {
              const isEditing = editingId === r.id;
              return (
                <div key={r.id} className={cx(s.ruleItem, { [s.ruleItemDisabled]: !r.enabled })}>
                  {isEditing ? (
                    <div className={s.ruleEditRow}>
                      <input
                        type="text"
                        className={cx(s.textInput, s.ruleInputMain)}
                        value={editRule}
                        onChange={(e) => setEditRule(e.target.value)}
                        placeholder={t('mitm_rules_rule_placeholder')}
                        aria-label={t('mitm_rules_rule_placeholder')}
                      />
                      <input
                        type="text"
                        className={s.textInput}
                        value={editName}
                        onChange={(e) => setEditName(e.target.value)}
                        placeholder={t('mitm_rules_name_placeholder')}
                        aria-label={t('mitm_rules_name_placeholder')}
                      />
                      <input
                        type="number"
                        className={cx(s.textInput, s.priorityInput)}
                        value={editPriority}
                        onChange={(e) => setEditPriority(e.target.value)}
                        aria-label={t('mitm_rules_priority_placeholder')}
                      />
                      <input
                        type="text"
                        className={s.textInput}
                        value={editNote}
                        onChange={(e) => setEditNote(e.target.value)}
                        placeholder={t('mitm_rules_note_placeholder')}
                        aria-label={t('mitm_rules_note_placeholder')}
                      />
                      <div className={s.ruleItemActions}>
                        <button
                          type="button"
                          className={cx(s.actionBtn, s.actionBtnPrimary)}
                          disabled={ctrl.mutatingRule}
                          onClick={() => void handleSaveEdit(r.id)}
                        >
                          <Check size={14} />
                          <span>{t('save')}</span>
                        </button>
                        <button
                          type="button"
                          className={s.actionBtn}
                          onClick={() => setEditingId(null)}
                        >
                          <X size={14} />
                          <span>{t('cancel')}</span>
                        </button>
                      </div>
                    </div>
                  ) : (
                    <>
                      <div className={s.ruleItemMain}>
                        <div className={s.ruleItemTop}>
                          <SwitchThemed
                            size="mini"
                            checked={r.enabled}
                            disabled={ctrl.mutatingRule}
                            onChange={(checked) => void ctrl.editRule(r.id, { enabled: checked })}
                            name={`mitm-rule-${r.id}`}
                            aria-label={r.name || describeMitmRule(r)}
                          />
                          <span className={s.ruleNameBadge}>{r.name}</span>
                          <span className={s.prioBadge}>P{r.priority}</span>
                          {r.note ? <span className={s.ruleNote}>{r.note}</span> : null}
                        </div>
                        <div className={s.ruleCode}>{describeMitmRule(r)}</div>
                      </div>
                      <div className={s.ruleItemActions}>
                        <button
                          type="button"
                          className={s.iconBtn}
                          title={t('edit')}
                          aria-label={t('edit')}
                          disabled={ctrl.mutatingRule}
                          onClick={() => startEdit(r)}
                        >
                          <Edit3 size={14} />
                        </button>
                        <button
                          type="button"
                          className={cx(s.iconBtn, s.iconBtnDanger)}
                          title={t('delete')}
                          aria-label={t('delete')}
                          disabled={ctrl.mutatingRule}
                          onClick={() => void ctrl.removeRule(r.id)}
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
