import cx from 'clsx';
import React from 'react';

import { ArrowDown, ArrowUp, Plus, X } from '~/components/shared/FeatherIcons';
import { getGeositeIcon } from '~/components/shared/GroupIcons';
import { t } from '~/misc/i18n';
import prettyBytes from '~/misc/pretty-bytes';
import { formatElapsed, getDateFnsLocale } from '~/modules/connections/utils';
import { FormattedConn } from '~/store/connections';

import s from './ConnectionCard.module.scss';

interface Props {
  conn: FormattedConn;
  isClosed?: boolean;
  onDisconnect: (id: string, e: React.MouseEvent) => void;
  onAddRule: (conn: FormattedConn, e: React.MouseEvent) => void;
  onClick: () => void;
}

const ConnectionCard = React.memo(function ConnectionCard({
  conn,
  isClosed,
  onDisconnect,
  onAddRule,
  onClick,
}: Props) {
  const timeAgo = formatElapsed(conn.start, getDateFnsLocale());
  const RuleIcon = getGeositeIcon(conn.geosite);
  const busy = (conn.downloadSpeedCurr ?? 0) + (conn.uploadSpeedCurr ?? 0) > 0;

  return (
    <div
      className={s.card}
      onClick={onClick}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onClick();
        }
      }}
    >
      <div className={s.row}>
        <span className={cx(s.dot, { [s.dotBusy]: busy })} aria-hidden />
        <div className={s.host}>{conn.host}</div>
        <div className={s.time}>{timeAgo}</div>
      </div>

      <div className={s.row}>
        <span className={cx(s.chip, conn.network === 'udp' ? s.chipUdp : s.chipTcp)}>
          {conn.type}
        </span>
        <div className={s.totals}>
          <span>
            <ArrowDown size={11} />
            {prettyBytes(conn.download)}
          </span>
          <span>
            <ArrowUp size={11} />
            {prettyBytes(conn.upload)}
          </span>
        </div>
      </div>

      <div className={s.row}>
        <div className={s.chain}>
          {RuleIcon && (
            <span className={s.ruleIcon} aria-hidden>
              <RuleIcon size={12} />
            </span>
          )}
          <span className={s.rule}>{conn.rule}</span>
          <span className={s.arrow} aria-hidden>
            ›
          </span>
          <span className={s.node}>{conn.chainNode}</span>
        </div>
        <div className={s.speedAndAction}>
          <span className={s.speed}>{prettyBytes(conn.downloadSpeedCurr)}/s</span>
          <button
            type="button"
            className={s.ruleBtn}
            title={t('conn_add_route_rule')}
            aria-label={t('conn_add_route_rule')}
            onClick={(e) => {
              e.stopPropagation();
              onAddRule(conn, e);
            }}
          >
            <Plus size={14} />
          </button>
          {!isClosed ? (
            <button
              type="button"
              className={s.closeBtn}
              onClick={(e) => {
                e.stopPropagation();
                onDisconnect(conn.id, e);
              }}
            >
              <X size={14} />
            </button>
          ) : null}
        </div>
      </div>
    </div>
  );
});

export default ConnectionCard;
