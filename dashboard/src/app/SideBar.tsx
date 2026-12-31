import cx from 'clsx';
import * as React from 'react';
import {
  MdAnalytics,
  MdArticle,
  MdBugReport,
  MdGroup,
  MdLink,
  MdOutlineAnalytics,
  MdOutlineArticle,
  MdOutlineBugReport,
  MdOutlineGroup,
  MdOutlinePublic,
  MdOutlineRule,
  MdOutlineSettings,
  MdPublic,
  MdRule,
  MdSettings,
} from 'react-icons/md';
import { Link, useLocation } from 'react-router-dom';

import { BackendSwitcher } from '~/components/backend/BackendSwitcher';
import SvgCalibox from '~/components/shared/SvgCalibox';
import { ThemeSwitcher } from '~/components/shared/ThemeSwitcher';
import { useVersion } from '~/hooks/useVersion';
import { t } from '~/misc/i18n';
import {
  getClashAPIConfig,
  getClashAPIConfigs,
  getLang,
  getSelectedClashAPIConfigIndex,
  selectClashAPIConfig,
} from '~/store/app';
import { openModal } from '~/store/modals';
import { connect } from '~/store/StateProvider';
import type { ClashAPIConfigWithAddedAt, DispatchFn, State } from '~/store/types';
import { ClashAPIConfig } from '~/types';

import s from './SideBar.module.scss';

type Props = {
  dispatch: DispatchFn;
  apiConfig: ClashAPIConfig;
  apiConfigs: ClashAPIConfigWithAddedAt[];
  selectedIndex: number;
  lang: string;
};

// M3：未选中用描边图标，选中换成实心
const icons = {
  globe: [MdOutlinePublic, MdPublic],
  rules: [MdOutlineRule, MdRule],
  link: [MdLink, MdLink],
  stats: [MdOutlineAnalytics, MdAnalytics],
  capture: [MdOutlineBugReport, MdBugReport],
  users: [MdOutlineGroup, MdGroup],
  file: [MdOutlineArticle, MdArticle],
  settings: [MdOutlineSettings, MdSettings],
};

const SideBarRow = React.memo(function SideBarRow({
  isActive,
  to,
  iconId,
  labelText,
}: SideBarRowProps) {
  const Comp = icons[iconId][isActive ? 1 : 0];
  const className = cx(s.row, isActive ? s.rowActive : null);
  return (
    <Link to={to} className={className} aria-current={isActive ? 'page' : undefined}>
      <span className={s.indicator}>
        <Comp />
      </span>
      <div className={s.label}>{labelText}</div>
    </Link>
  );
});

interface SideBarRowProps {
  isActive: boolean;
  to: string;
  iconId: keyof typeof icons;
  labelText: string;
}

const pages: Array<Omit<SideBarRowProps, 'isActive'>> = [
  { to: '/proxies', iconId: 'globe', labelText: 'Proxies' },
  { to: '/rules', iconId: 'rules', labelText: 'Rules' },
  { to: '/connections', iconId: 'link', labelText: 'Conns' },
  { to: '/stats', iconId: 'stats', labelText: 'Stats' },
  { to: '/capture', iconId: 'capture', labelText: 'Capture' },
  { to: '/users', iconId: 'users', labelText: 'Users' },
  { to: '/logs', iconId: 'file', labelText: 'Logs' },
  { to: '/configs', iconId: 'settings', labelText: 'Config' },
];

const mapState = (s: State) => ({
  apiConfig: getClashAPIConfig(s),
  apiConfigs: getClashAPIConfigs(s),
  selectedIndex: getSelectedClashAPIConfigIndex(s),
  lang: getLang(s),
});

export default connect(mapState)(SideBar);

function SideBar(props: Props) {
  const location = useLocation();
  const version = useVersion(props.apiConfig);

  return (
    <aside className={s.root} aria-label={t('sidebar_landmark')}>
      <div className={s.brand}>
        <SvgCalibox width={42} height={42} />
        <div className={s.brandText}>
          <span className={s.brandName}>Calibox</span>
          {version.version ? (
            <span className={s.brandVersion} title={version.version}>
              {version.version.replace(/^calibox-core\s+/i, 'v')}
            </span>
          ) : null}
        </div>
      </div>
      <BackendSwitcher
        apiConfigs={props.apiConfigs}
        selectedIndex={props.selectedIndex}
        onSelect={(config) => props.dispatch(selectClashAPIConfig(config))}
        onManage={() => props.dispatch(openModal('apiConfig'))}
      />
      <nav className={s.rows} data-lang={props.lang} aria-label={t('nav_landmark')}>
        {pages.map(({ to, iconId, labelText }) => (
          <SideBarRow
            key={to}
            to={to}
            isActive={location.pathname === to}
            iconId={iconId}
            labelText={t(labelText)}
          />
        ))}
      </nav>
      <div className={s.footer}>
        <ThemeSwitcher />
      </div>
    </aside>
  );
}
