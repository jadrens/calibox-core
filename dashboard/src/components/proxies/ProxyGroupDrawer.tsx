import * as React from 'react';

import type { DialerInfo } from '~/api/dialers';
import Collapsible from '~/components/shared/Collapsible';
import { Folder } from '~/components/shared/FeatherIcons';
import { t } from '~/misc/i18n';
import { useFilterAwareCollapse } from '~/modules/proxies/hooks';
import { parseDrawerName, ProxiesAppConfig } from '~/modules/proxies/utils';
import { useStoreActions } from '~/store/StateProvider';
import { DelayMapping, ProxiesMapping } from '~/store/types';
import { ClashAPIConfig } from '~/types';

import { ProxyCard, ProxyCardHeader } from './ProxyCard';
import s0 from './ProxyCard.module.scss';
import { ProxyGroup } from './ProxyGroup';

const { memo, useCallback, useMemo } = React;

type Props = {
  /** 抽屉名，即成员组名里方括号中的部分 */
  name: string;
  /** 完整的成员组名（xxx[abc]），按原有顺序 */
  members: string[];
  delay: DelayMapping;
  proxies: ProxiesMapping;
  collapsibleIsOpen: Record<string, boolean>;
  httpsLatencyTest: boolean;
  apiConfig: ClashAPIConfig;
  appConfig: ProxiesAppConfig;
  dialersMap?: Record<string, DialerInfo>;
  onOpenDialer?: (name: string) => void;
};

/** 组抽屉：把名为 xxx[abc] 的组收进一张名为 abc 的卡片，展开后逐个列出 */
export const ProxyGroupDrawer = memo(function ProxyGroupDrawer({
  name,
  members,
  collapsibleIsOpen,
  ...groupProps
}: Props) {
  const {
    app: { updateCollapsibleIsOpen },
  } = useStoreActions();

  const onToggle = useCallback(
    (next: boolean) => updateCollapsibleIsOpen('proxyGroupDrawer', name, next),
    [updateCollapsibleIsOpen, name],
  );
  // 搜索时留在抽屉里的都是命中的组，抽屉一律自动展开，不然命中结果藏在里面看不到
  const [isOpen, toggle] = useFilterAwareCollapse({
    isOpen: Boolean(collapsibleIsOpen[`proxyGroupDrawer:${name}`]),
    nameMatched: false,
    onToggle,
  });

  const labels = useMemo(
    () => members.map((member) => parseDrawerName(member)?.label ?? member),
    [members],
  );
  const summary = labels.join(' · ');

  return (
    <ProxyCard>
      <ProxyCardHeader
        name={name}
        icon={<Folder size={16} />}
        type={
          members.length === 1
            ? t('drawer_group_count_one')
            : t('drawer_group_count', { count: members.length })
        }
        isOpen={isOpen}
        toggle={toggle}
      />

      {isOpen ? null : (
        <div className={s0.statusRow}>
          <span className={s0.drawerSummary} title={summary}>
            {summary}
          </span>
        </div>
      )}

      <Collapsible isOpen={isOpen}>
        <div className={s0.drawerBody}>
          {members.map((member, i) => (
            <ProxyGroup
              key={member}
              name={member}
              label={labels[i]}
              isOpen={Boolean(collapsibleIsOpen[`proxyGroup:${member}`])}
              {...groupProps}
            />
          ))}
        </div>
      </Collapsible>
    </ProxyCard>
  );
});
