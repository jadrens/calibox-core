import cx from 'clsx';
import * as React from 'react';

import type { DynamicRouteRule } from '~/api/capture';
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
import { useRouteRulesController } from './hooks';

type Props = {
  apiConfig: ClashAPIConfig;
  active: boolean;
  embedded?: boolean;
};

export function RouteRulesPanel({ apiConfig, active, embedded = false }: Props) {
  const ctrl = useRouteRulesController(apiConfig, active);

  const [newRule, setNewRule] = React.useState('');
  const [newSlot, setNewSlot] = React.useState('default');
  const [newPriority, setNewPriority] = React.useState('100');
  const [newNote, setNewNote] = React.useState('');
  const [slotFilter, setSlotFilter] = React.useState<string>('__all__');

  const [editingId, setEditingId] = React.useState<number | null>(null);
  const [editRule, setEditRule] = React.useState('');
  const [editSlot, setEditSlot] = React.useState('default');
  const [editPriority, setEditPriority] = React.useState('100');
  const [editNote, setEditNote] = React.useState('');

  React.useEffect(() => {
    if (ctrl.slots.length > 0 && !ctrl.slots.includes(newSlot)) {
      setNewSlot(ctrl.slots.includes('default') ? 'default' : ctrl.slots[0]);
    }
  }, [ctrl.slots, newSlot]);

  const visibleRules = React.useMemo(() => {
    if (slotFilter === '__all__') return ctrl.rules;
    return ctrl.rules.filter((r) => r.slot === slotFilter);
  }, [ctrl.rules, slotFilter]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newRule.trim();
    if (!trimmed) return;
    const prio = Number.parseInt(newPriority, 10);
    const ok = await ctrl.addRule({
      rule: trimmed,
      slot: newSlot || 'default',
      enabled: true,
      priority: Number.isNaN(prio) ? 100 : prio,
      note: newNote.trim() || undefined,
    });
    if (ok) {
      setNewRule('');
      setNewPriority('100');
      setNewNote('');
    }
  };

  const startEdit = (r: DynamicRouteRule) => {
    setEditingId(r.id);
    setEditRule(r.rule);
    setEditSlot(r.slot);
    setEditPriority(String(r.priority));
    setEditNote(r.note ?? '');
  };

  const handleSaveEdit = async (id: number) => {
    const trimmed = editRule.trim();
    if (!trimmed) return;
    const prio = Number.parseInt(editPriority, 10);
    const ok = await ctrl.editRule(id, {
      rule: trimmed,
      slot: editSlot || 'default',
      priority: Number.isNaN(prio) ? 100 : prio,
      note: editNote.trim() ? editNote.trim() : null,
    });
    if (ok) {
      setEditingId(null);
    }
  };

  if (ctrl.unsupported) {
    if (embedded) return null;
    return (
      <div className={s.fallbackArea}>
        <div className={s.fallbackCard}>
          <span className={s.emptyIcon} aria-hidden>
            <AlertCircle size={36} />
          </span>
          <p className={s.fallbackHint}>{t('route_rules_unsupported')}</p>
        </div>
      </div>
    );
  }

  return (
    <div className={embedded ? undefined : s.managerScroll}>
      {ctrl.error ? (
        <div className={s.errorBanner}>
          <AlertCircle size={15} aria-hidden />
          <span>{ctrl.error}</span>
        </div>
      ) : null}

      <section className={s.managerCard}>
        <div className={s.managerCardHeader}>
          <div>
            <h2 className={s.managerCardTitle}>
              {t('route_rules_title')} ({ctrl.rules.length})
            </h2>
            <p className={s.managerCardDesc}>{t('route_rules_desc')}</p>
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

        <form className={s.ruleAddForm} onSubmit={(e) => void handleAdd(e)}>
          <input
            type="text"
            className={cx(s.textInput, s.ruleInputMain)}
            value={newRule}
            onChange={(e) => setNewRule(e.target.value)}
            placeholder={t('route_rules_rule_placeholder')}
            aria-label={t('route_rules_rule_placeholder')}
            required
          />
          <select
            className={s.selectInput}
            aria-label={t('route_rules_slot_label')}
            value={newSlot}
            onChange={(e) => setNewSlot(e.target.value)}
          >
            {ctrl.slots.map((slot) => (
              <option key={slot} value={slot}>
                SLOT: {slot}
              </option>
            ))}
          </select>
          <input
            type="number"
            className={cx(s.textInput, s.priorityInput)}
            value={newPriority}
            onChange={(e) => setNewPriority(e.target.value)}
            placeholder={t('route_rules_priority_placeholder')}
            title={t('route_rules_priority_placeholder')}
            aria-label={t('route_rules_priority_placeholder')}
          />
          <input
            type="text"
            className={s.textInput}
            value={newNote}
            onChange={(e) => setNewNote(e.target.value)}
            placeholder={t('route_rules_note_placeholder')}
            aria-label={t('route_rules_note_placeholder')}
          />
          <button
            type="submit"
            className={cx(s.actionBtn, s.actionBtnPrimary)}
            disabled={ctrl.mutating || !newRule.trim()}
          >
            <Plus size={14} />
            <span>{t('route_rules_add_btn')}</span>
          </button>
        </form>

        {/* Slot Filter Pills */}
        <div className={s.slotPills}>
          <button
            type="button"
            className={cx(s.protoPill, { [s.protoPillActive]: slotFilter === '__all__' })}
            onClick={() => setSlotFilter('__all__')}
          >
            {t('route_rules_all_slots')} ({ctrl.rules.length})
          </button>
          {ctrl.slots.map((slot) => {
            const count = ctrl.rules.filter((r) => r.slot === slot).length;
            return (
              <button
                key={slot}
                type="button"
                className={cx(s.protoPill, { [s.protoPillActive]: slotFilter === slot })}
                onClick={() => setSlotFilter(slot)}
              >
                {slot} ({count})
              </button>
            );
          })}
        </div>

        {visibleRules.length === 0 ? (
          <div className={s.detailMuted}>{t('route_rules_empty')}</div>
        ) : (
          <div className={s.rulesList}>
            {visibleRules.map((r) => {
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
                        aria-label={t('route_rules_rule_placeholder')}
                      />
                      <select
                        className={s.selectInput}
                        aria-label={t('route_rules_slot_label')}
                        value={editSlot}
                        onChange={(e) => setEditSlot(e.target.value)}
                      >
                        {ctrl.slots.map((slot) => (
                          <option key={slot} value={slot}>
                            SLOT: {slot}
                          </option>
                        ))}
                      </select>
                      <input
                        type="number"
                        className={cx(s.textInput, s.priorityInput)}
                        value={editPriority}
                        onChange={(e) => setEditPriority(e.target.value)}
                        aria-label={t('route_rules_priority_placeholder')}
                      />
                      <input
                        type="text"
                        className={s.textInput}
                        value={editNote}
                        onChange={(e) => setEditNote(e.target.value)}
                        placeholder={t('route_rules_note_placeholder')}
                        aria-label={t('route_rules_note_placeholder')}
                      />
                      <div className={s.ruleItemActions}>
                        <button
                          type="button"
                          className={cx(s.actionBtn, s.actionBtnPrimary)}
                          disabled={ctrl.mutating}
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
                            disabled={ctrl.mutating}
                            onChange={(checked) => void ctrl.editRule(r.id, { enabled: checked })}
                            name={`route-rule-${r.id}`}
                            aria-label={r.rule}
                          />
                          <span className={s.slotBadge}>{r.slot}</span>
                          <span className={s.prioBadge}>P{r.priority}</span>
                          {r.note ? <span className={s.ruleNote}>{r.note}</span> : null}
                        </div>
                        <div className={s.ruleCode}>{r.rule}</div>
                      </div>
                      <div className={s.ruleItemActions}>
                        <button
                          type="button"
                          className={s.iconBtn}
                          title={t('edit')}
                          aria-label={t('edit')}
                          disabled={ctrl.mutating}
                          onClick={() => startEdit(r)}
                        >
                          <Edit3 size={14} />
                        </button>
                        <button
                          type="button"
                          className={cx(s.iconBtn, s.iconBtnDanger)}
                          title={t('delete')}
                          aria-label={t('delete')}
                          disabled={ctrl.mutating}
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
