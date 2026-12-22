import cx from 'clsx';
import * as React from 'react';

import { NodeDialerModal } from '~/components/proxies/NodeDialerModal';
import { ProxiesHeader } from '~/components/proxies/ProxiesHeader';
import { ProxyGroup } from '~/components/proxies/ProxyGroup';
import { ProxyGroupDrawer } from '~/components/proxies/ProxyGroupDrawer';
import { useDialersQuery, useDialerSummary } from '~/modules/dialers/hooks';
import {
  useCollapseAll,
  useDelayMapping,
  useProxiesPage,
  useProxiesQuery,
  useTestAllGroupsLatency,
  useTestProxyLatency,
  useVisibleGroupNames,
} from '~/modules/proxies/hooks';
import { ProxiesAppConfig } from '~/modules/proxies/utils';
import { ClashAPIConfig } from '~/types';

import s0 from './Proxies.module.scss';

type Props = {
  collapsibleIsOpen: Record<string, boolean>;
  apiConfig: ClashAPIConfig;
  appConfig: ProxiesAppConfig;
};

export default function Proxies({ collapsibleIsOpen, apiConfig, appConfig }: Props) {
  const httpsLatencyTest = appConfig.latencyTestUrl.startsWith('https://');

  const { data, dataUpdatedAt } = useProxiesQuery(apiConfig);
  const { proxies, groupNames } = data;
  const delay = useDelayMapping(proxies, dataUpdatedAt);

  const { data: dialersData } = useDialersQuery(apiConfig);
  const dialersMap = dialersData.dialers;
  const dialerSummary = useDialerSummary(dialersMap);

  const [dialerModalNode, setDialerModalNode] = React.useState<string | null>(null);
  const openDialerModal = React.useCallback((name: string) => {
    setDialerModalNode(name);
  }, []);
  const closeDialerModal = React.useCallback(() => {
    setDialerModalNode(null);
  }, []);

  const visibleGroupNames = useVisibleGroupNames(groupNames, proxies);
  const [isTestingAll, onTestAllGroups] = useTestAllGroupsLatency(
    apiConfig,
    appConfig,
    visibleGroupNames,
    proxies,
  );
  const onTestLatency = useTestProxyLatency(apiConfig, appConfig);

  const { isSettingsOpen, toggleSettings, closeSettings, proxyGroups, drawerNames } =
    useProxiesPage({
      groupNames: visibleGroupNames,
      proxiesLayout: appConfig.proxiesLayout,
    });

  const collapseKeys = React.useMemo(
    () => [
      ...visibleGroupNames.map((name) => `proxyGroup:${name}`),
      ...drawerNames.map((name) => `proxyGroupDrawer:${name}`),
    ],
    [visibleGroupNames, drawerNames],
  );
  const [toggleCollapseAll, allCollapsed] = useCollapseAll({
    keys: collapseKeys,
    collapsibleIsOpen,
  });

  const { proxyNameLines, proxyCardMinWidth } = appConfig;
  React.useLayoutEffect(() => {
    const root = document.documentElement.style;
    root.setProperty('--proxy-name-lines', String(proxyNameLines));
    if (proxyCardMinWidth > 0) root.setProperty('--proxy-card-min-w', `${proxyCardMinWidth}px`);
    else root.removeProperty('--proxy-card-min-w');
    return () => {
      root.removeProperty('--proxy-name-lines');
      root.removeProperty('--proxy-card-min-w');
    };
  }, [proxyNameLines, proxyCardMinWidth]);

  const containerClassName = cx(s0.groupsContainer, {
    [s0.doubleColumn]: appConfig.proxiesLayout === 'double',
  });

  return (
    <div className={s0.page}>
      <ProxiesHeader
        groupCount={visibleGroupNames.length}
        appConfig={appConfig}
        apiConfig={apiConfig}
        isSettingsOpen={isSettingsOpen}
        toggleSettings={toggleSettings}
        closeSettings={closeSettings}
        onToggleCollapseAll={toggleCollapseAll}
        allCollapsed={allCollapsed}
        isTestingAll={isTestingAll}
        onTestAllGroups={onTestAllGroups}
        dialersMap={dialersMap}
        onOpenDialer={openDialerModal}
      />
      <div className={containerClassName}>
        {proxyGroups.map((column, i) => (
          <div key={i} className={s0.column}>
            {column.map(({ entry, i: originalIndex }) => (
              <div
                className={s0.group}
                key={`${entry.kind}:${entry.name}`}
                style={{ order: originalIndex }}
              >
                {entry.kind === 'drawer' ? (
                  <ProxyGroupDrawer
                    name={entry.name}
                    members={entry.members}
                    delay={delay}
                    apiConfig={apiConfig}
                    appConfig={appConfig}
                    proxies={proxies}
                    collapsibleIsOpen={collapsibleIsOpen}
                    httpsLatencyTest={httpsLatencyTest}
                    dialersMap={dialersMap}
                    onOpenDialer={openDialerModal}
                  />
                ) : (
                  <ProxyGroup
                    name={entry.name}
                    delay={delay}
                    apiConfig={apiConfig}
                    appConfig={appConfig}
                    proxies={proxies}
                    isOpen={Boolean(collapsibleIsOpen[`proxyGroup:${entry.name}`])}
                    httpsLatencyTest={httpsLatencyTest}
                    dialersMap={dialersMap}
                    onOpenDialer={openDialerModal}
                  />
                )}
              </div>
            ))}
          </div>
        ))}
      </div>

      <NodeDialerModal
        nodeName={dialerModalNode}
        dialerInfo={dialerModalNode ? dialersMap[dialerModalNode] : undefined}
        allOutboundNames={dialerSummary.allNames}
        proxies={proxies}
        delay={delay}
        httpsLatencyTest={httpsLatencyTest}
        apiConfig={apiConfig}
        onTestLatency={onTestLatency}
        onClose={closeDialerModal}
      />
    </div>
  );
}
