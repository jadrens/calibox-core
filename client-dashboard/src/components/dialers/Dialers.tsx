import cx from 'clsx';
import { useAtom } from 'jotai';
import * as React from 'react';
import { MdOutlineRestore } from 'react-icons/md';

import type { DialerInfo } from '~/api/dialers';
import { Check, ChevronDown, Lock, RefreshCw } from '~/components/shared/FeatherIcons';
import {
  HeaderActions,
  HeaderButton,
  HeaderSearch,
  HeaderTab,
  HeaderTabs,
  HeaderTitle,
  PageHeader,
} from '~/components/shared/PageHeader';
import { TextFilter } from '~/components/shared/TextFilter';
import { t } from '~/misc/i18n';
import {
  isDialerChained,
  resolveDialerCandidates,
  useDialersQuery,
  useDialerSummary,
  useFilteredDialers,
  useResetAllDialers,
  useResetDialer,
  useSetDialer,
} from '~/modules/dialers/hooks';
import { dialerFilterText, dialerViewFilterAtom } from '~/store/dialers';
import { ClashAPIConfig } from '~/types';

import s from './Dialers.module.scss';

type Props = {
  apiConfig: ClashAPIConfig;
};

const HopPicker = React.memo(function HopPicker({
  dialer,
  candidates,
  busy,
  onSelect,
}: {
  dialer: DialerInfo;
  candidates: string[];
  busy: boolean;
  onSelect: (name: string, choice: string) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [search, setSearch] = React.useState('');
  const wrapRef = React.useRef<HTMLDivElement>(null);
  const btnRef = React.useRef<HTMLButtonElement>(null);
  const inputRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    if (!open) return;
    setSearch('');
    const timer = setTimeout(() => inputRef.current?.focus(), 0);
    const onDocClick = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        setOpen(false);
        btnRef.current?.focus();
      }
    };
    document.addEventListener('mousedown', onDocClick);
    window.addEventListener('keydown', onKey);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('mousedown', onDocClick);
      window.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const q = search.trim().toLowerCase();
  const filteredGroups = React.useMemo(
    () =>
      dialer.groups.filter(
        (g) => !q || g.name.toLowerCase().includes(q) || g.now.toLowerCase().includes(q),
      ),
    [dialer.groups, q],
  );
  const filteredCandidates = React.useMemo(
    () => candidates.filter((c) => !q || c.toLowerCase().includes(q)),
    [candidates, q],
  );

  const pick = (choice: string) => {
    setOpen(false);
    btnRef.current?.focus();
    if (choice === dialer.selected && dialer.override !== null) return;
    onSelect(dialer.name, choice);
  };

  return (
    <div ref={wrapRef} style={{ position: 'relative' }}>
      <button
        ref={btnRef}
        type="button"
        className={s.pickerBtn}
        disabled={busy}
        aria-expanded={open}
        title={t('dialer_select_hop')}
        onClick={() => setOpen((v) => !v)}
      >
        <span className={s.pickerBtnText}>
          {dialer.selected !== dialer.now
            ? `${dialer.selected} (${dialer.now})`
            : dialer.selected || 'DIRECT'}
        </span>
        <ChevronDown size={15} />
      </button>

      {open ? (
        <div className={s.popover}>
          <div className={s.popoverSearchWrap}>
            <input
              ref={inputRef}
              type="text"
              className={s.popoverSearch}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t('dialer_filter_hops_placeholder')}
              aria-label={t('dialer_filter_hops_placeholder')}
            />
          </div>
          <div className={s.popoverList}>
            {filteredGroups.length > 0 ? (
              <>
                <div className={s.popoverSectionTitle}>{t('dialer_groups_section')}</div>
                {filteredGroups.map((g) => {
                  const active = dialer.selected === g.name;
                  return (
                    <button
                      key={`group:${g.name}`}
                      type="button"
                      className={cx(s.popoverItem, active && s.popoverItemActive)}
                      onClick={() => pick(g.name)}
                    >
                      <span>{g.name}</span>
                      <span className={s.popoverItemSub}>→ {g.now}</span>
                    </button>
                  );
                })}
              </>
            ) : null}

            {filteredCandidates.length > 0 ? (
              <>
                {filteredGroups.length > 0 ? (
                  <div className={s.popoverSectionTitle}>{t('dialer_outbounds_section')}</div>
                ) : null}
                {filteredCandidates.map((cand) => {
                  const active = dialer.selected === cand;
                  return (
                    <button
                      key={`node:${cand}`}
                      type="button"
                      className={cx(s.popoverItem, active && s.popoverItemActive)}
                      onClick={() => pick(cand)}
                    >
                      <span>{cand}</span>
                      {active ? <Check size={14} /> : null}
                    </button>
                  );
                })}
              </>
            ) : null}

            {filteredGroups.length === 0 && filteredCandidates.length === 0 ? (
              <div className={s.popoverEmpty}>{t('dialer_no_matching_hops')}</div>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
});

const DialerRow = React.memo(function DialerRow({
  dialer,
  allOutboundNames,
  busy,
  onSelect,
  onReset,
}: {
  dialer: DialerInfo;
  allOutboundNames: string[];
  busy: boolean;
  onSelect: (name: string, choice: string) => void;
  onReset: (name: string) => void;
}) {
  const isOverridden = dialer.override !== null;
  const isChained = isDialerChained(dialer);
  const candidates = React.useMemo(
    () => resolveDialerCandidates(dialer, allOutboundNames),
    [allOutboundNames, dialer],
  );
  const isLocked =
    Boolean(dialer.locked) || (dialer.groups.length === 0 && candidates.length === 0);

  const hopLabel =
    dialer.selected && dialer.selected !== dialer.now
      ? `${dialer.selected} (${dialer.now})`
      : dialer.now || 'DIRECT';

  return (
    <div className={cx(s.row, { [s.rowChained]: isChained || isOverridden })}>
      <div className={s.rowTop}>
        <div className={s.identity}>
          <span className={s.outboundName}>{dialer.name}</span>
          {isOverridden ? (
            <span className={cx(s.badge, s.badgeOverride)}>{t('dialer_overridden')}</span>
          ) : isChained ? (
            <span className={cx(s.badge, s.badgeChained)}>{t('dialer_chained_badge')}</span>
          ) : null}
          {isLocked ? (
            <span className={cx(s.badge, s.badgeLocked)} title={t('dialer_locked_hint')}>
              <Lock size={11} style={{ verticalAlign: -1, marginRight: 3 }} />
              {t('dialer_locked_badge')}
            </span>
          ) : null}

          <div className={s.chainBar}>
            <span className={s.chainOrigin}>Local</span>
            <span className={s.chainArrow}>➔</span>
            <span className={isChained ? s.chainHopActive : s.chainHopDirect}>{hopLabel}</span>
            <span className={s.chainArrow}>➔</span>
            <span className={s.chainTarget}>{dialer.name}</span>
            {isOverridden ? (
              <span className={s.defaultHint}>
                ({t('dialer_default')}: {dialer.default})
              </span>
            ) : null}
          </div>
        </div>

        <div className={s.controls}>
          {!isLocked ? (
            <HopPicker dialer={dialer} candidates={candidates} busy={busy} onSelect={onSelect} />
          ) : null}
          {isOverridden ? (
            <button
              type="button"
              className={s.resetBtn}
              disabled={busy}
              title={t('dialer_reset')}
              onClick={() => onReset(dialer.name)}
            >
              <MdOutlineRestore size={15} />
              <span>{t('dialer_reset')}</span>
            </button>
          ) : null}
        </div>
      </div>

      {dialer.groups.length > 0 ? (
        <div>
          {dialer.groups.map((group) => (
            <div key={group.name} className={s.groupRow}>
              <span className={s.groupLabel}>
                {group.name} ({group.now}):
              </span>
              <button
                type="button"
                disabled={busy}
                className={cx(s.memberChip, dialer.selected === group.name && s.memberChipActive)}
                onClick={() => onSelect(dialer.name, group.name)}
              >
                @{group.name}
              </button>
              {group.all.map((member) => (
                <button
                  key={member}
                  type="button"
                  disabled={busy}
                  className={cx(s.memberChip, dialer.selected === member && s.memberChipActive)}
                  onClick={() => onSelect(dialer.name, member)}
                >
                  {member}
                </button>
              ))}
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
});

export default function Dialers({ apiConfig }: Props) {
  const { data, refetch, isFetching } = useDialersQuery(apiConfig);
  const dialersMap = data.dialers ?? {};
  const summary = useDialerSummary(dialersMap);
  const dialers = useFilteredDialers(dialersMap);
  const [viewFilter, setViewFilter] = useAtom(dialerViewFilterAtom);

  const setDialerMutation = useSetDialer(apiConfig);
  const resetDialerMutation = useResetDialer(apiConfig);
  const resetAllMutation = useResetAllDialers(apiConfig);

  const busy =
    setDialerMutation.isPending || resetDialerMutation.isPending || resetAllMutation.isPending;

  const handleSelect = React.useCallback(
    (name: string, choice: string) => {
      setDialerMutation.mutate({ name, choice });
    },
    [setDialerMutation],
  );

  const handleReset = React.useCallback(
    (name: string) => {
      resetDialerMutation.mutate(name);
    },
    [resetDialerMutation],
  );

  return (
    <div className={s.page}>
      <PageHeader>
        <HeaderTitle>{t('Dialers')}</HeaderTitle>

        <HeaderTabs label={t('Dialers')}>
          <HeaderTab
            active={viewFilter === 'all'}
            label={t('All')}
            count={summary.total}
            onClick={() => setViewFilter('all')}
          />
          <HeaderTab
            active={viewFilter === 'chained'}
            label={t('dialer_tab_chained')}
            count={summary.chained}
            onClick={() => setViewFilter('chained')}
          />
          <HeaderTab
            active={viewFilter === 'overridden'}
            label={t('dialer_overridden')}
            count={summary.overridden}
            onClick={() => setViewFilter('overridden')}
          />
        </HeaderTabs>

        <HeaderSearch className={s.search}>
          <TextFilter textAtom={dialerFilterText} placeholder={t('search_dialers_placeholder')} />
        </HeaderSearch>

        <HeaderActions>
          {summary.overridden > 0 ? (
            <HeaderButton
              icon={<MdOutlineRestore size={17} />}
              label={t('dialer_reset_all')}
              onClick={() => resetAllMutation.mutate(summary.overriddenNames)}
              disabled={busy}
            />
          ) : null}
          <HeaderButton
            icon={<RefreshCw size={16} />}
            label={t('refresh')}
            onClick={() => void refetch()}
            disabled={isFetching}
          />
        </HeaderActions>
      </PageHeader>

      <div className={s.content}>
        {dialers.length === 0 ? (
          <div className={s.empty}>
            <h3>{t('dialers_empty_title')}</h3>
            <p>{t('dialers_empty_hint')}</p>
          </div>
        ) : (
          <div className={s.listCard}>
            {dialers.map((dialer) => (
              <DialerRow
                key={dialer.name}
                dialer={dialer}
                allOutboundNames={summary.allNames}
                busy={busy}
                onSelect={handleSelect}
                onReset={handleReset}
              />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
