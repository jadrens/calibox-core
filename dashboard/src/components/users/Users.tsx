import cx from 'clsx';
import * as React from 'react';

import { Pause, Play, RefreshCw } from '~/components/shared/FeatherIcons';
import {
  HeaderActions,
  HeaderButton,
  HeaderSearch,
  HeaderTitle,
  PageHeader,
} from '~/components/shared/PageHeader';
import { TextFilter } from '~/components/shared/TextFilter';
import { t } from '~/misc/i18n';
import prettyBytes from '~/misc/pretty-bytes';
import { useFilteredUsers, useUsersQuery } from '~/modules/users/hooks';
import { userFilterText } from '~/store/users';
import { ClashAPIConfig } from '~/types';

import s from './Users.module.scss';

type Props = {
  apiConfig: ClashAPIConfig;
};

export default function Users({ apiConfig }: Props) {
  const [autoRefresh, setAutoRefresh] = React.useState(true);
  const { data, refetch, isFetching } = useUsersQuery(apiConfig, autoRefresh);
  const users = useFilteredUsers(data.users ?? {});

  const totals = React.useMemo(() => {
    let active = 0;
    let upload = 0;
    let download = 0;
    for (const u of users) {
      active += u.active;
      upload += u.upload;
      download += u.download;
    }
    return { active, upload, download };
  }, [users]);

  return (
    <div className={s.page}>
      <PageHeader>
        <HeaderTitle>
          {t('Users')} ({users.length})
        </HeaderTitle>

        <HeaderSearch className={s.search}>
          <TextFilter textAtom={userFilterText} placeholder={t('search_users_placeholder')} />
        </HeaderSearch>

        <HeaderActions>
          <HeaderButton
            icon={autoRefresh ? <Pause size={16} /> : <Play size={16} />}
            label={autoRefresh ? t('Pause Refresh') : t('Resume Refresh')}
            onClick={() => setAutoRefresh((v) => !v)}
          />
          <HeaderButton
            icon={<RefreshCw size={16} />}
            label={t('refresh')}
            onClick={() => refetch()}
            disabled={isFetching}
          />
        </HeaderActions>
      </PageHeader>

      <div className={s.content}>
        {users.length > 0 ? (
          <div className={s.summaryRow}>
            <div className={s.summaryCard}>
              <span className={s.summaryLabel}>{t('user_active_sessions')}</span>
              <span className={s.summaryValue}>{totals.active}</span>
            </div>
            <div className={s.summaryCard}>
              <span className={s.summaryLabel}>{t('Upload Total')}</span>
              <span className={s.summaryValue}>{prettyBytes(totals.upload)}</span>
            </div>
            <div className={s.summaryCard}>
              <span className={s.summaryLabel}>{t('Download Total')}</span>
              <span className={s.summaryValue}>{prettyBytes(totals.download)}</span>
            </div>
          </div>
        ) : null}

        {users.length === 0 ? (
          <div className={s.empty}>
            <h3>{t('users_empty_title')}</h3>
            <p>{t('users_empty_hint')}</p>
          </div>
        ) : (
          <div className={s.grid}>
            {users.map((user) => {
              const used = user.upload + user.download;
              const pct =
                user.limit && user.limit > 0 ? Math.min(100, (used / user.limit) * 100) : 0;
              const nearLimit = pct >= 90;

              return (
                <div key={user.name} className={s.card}>
                  <div className={s.cardHeader}>
                    <div className={s.userInfo}>
                      <span className={s.userName}>{user.name}</span>
                      {user.id ? <span className={s.userId}>ID: {user.id}</span> : null}
                    </div>
                    <span className={s.activeBadge}>
                      {t('user_sessions_count', { count: String(user.active) })}
                    </span>
                  </div>

                  <div className={s.statsGrid}>
                    <div className={s.statItem}>
                      <span className={s.statLabel}>{t('Upload')}</span>
                      <span className={s.statValue}>{prettyBytes(user.upload)}</span>
                    </div>
                    <div className={s.statItem}>
                      <span className={s.statLabel}>{t('Download')}</span>
                      <span className={s.statValue}>{prettyBytes(user.download)}</span>
                    </div>
                  </div>

                  {user.limit !== null ? (
                    <div className={s.quotaSection}>
                      <div className={s.quotaHeader}>
                        <span>{t('user_quota')}</span>
                        <span className={s.quotaNumbers}>
                          {prettyBytes(used)} / {prettyBytes(user.limit)}
                          {user.remaining !== null
                            ? ` (${t('user_remaining', { value: prettyBytes(user.remaining) })})`
                            : ''}
                        </span>
                      </div>
                      <div className={s.progressTrack}>
                        <div
                          className={cx(s.progressFill, nearLimit && s.progressDanger)}
                          style={{ width: `${pct.toFixed(1)}%` }}
                        />
                      </div>
                    </div>
                  ) : (
                    <span className={s.unlimitedBadge}>{t('user_unlimited')}</span>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
