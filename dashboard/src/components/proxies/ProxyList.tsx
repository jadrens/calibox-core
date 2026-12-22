import cx from 'clsx';
import * as React from 'react';

import type { DialerInfo } from '~/api/dialers';
import { t } from '~/misc/i18n';
import { groupRelayVariants } from '~/modules/proxies/relay-names';
import { getProxyLatency } from '~/modules/proxies/utils';
import { DelayMapping, ProxiesMapping, ProxyItem } from '~/store/types';

import { Proxy } from './Proxy';
import s from './ProxyList.module.scss';
import { ProxyMenu } from './ProxyMenu';

type ProxyListProps = {
  all: string[];
  proxies: ProxiesMapping;
  delay: DelayMapping;
  httpsLatencyTest: boolean;
  onTestLatency: (name: string, providerName?: string) => void;
  now?: string;
  isSelectable?: boolean;
  itemOnTapCallback?: (x: string) => void;
  dialersMap?: Record<string, DialerInfo>;
  onOpenDialer?: (name: string) => void;
};

function proxyOrPlaceholder(proxies: ProxiesMapping, name: string): ProxyItem {
  return (
    proxies[name] || {
      name,
      type: 'Http' as const,
      udp: false,
      tfo: false,
      history: [],
    }
  );
}

/** 详细列表的格子：末尾带 {标记} 的变体收进基础节点，合成一个点开弹面板的菜单节点 */
function ProxyEntries({
  names,
  proxies,
  delay,
  httpsLatencyTest,
  onTestLatency,
  now,
  isSelectable,
  itemOnTapCallback,
  dialersMap,
  onOpenDialer,
}: Omit<ProxyListProps, 'all'> & { names: string[] }) {
  const entries = React.useMemo(() => groupRelayVariants(names), [names]);
  const getProxy = React.useCallback(
    (name: string) => proxyOrPlaceholder(proxies, name),
    [proxies],
  );

  return (
    <>
      {entries.map(({ name, variants, hasBase }) =>
        variants.length > 0 ? (
          <ProxyMenu
            key={name}
            name={name}
            variants={variants}
            hasBase={hasBase}
            proxies={proxies}
            delay={delay}
            httpsLatencyTest={httpsLatencyTest}
            onTestLatency={onTestLatency}
            now={now}
            isSelectable={isSelectable}
            onClick={itemOnTapCallback}
            getProxy={getProxy}
            dialersMap={dialersMap}
            onOpenDialer={onOpenDialer}
          />
        ) : (
          <Proxy
            proxy={getProxy(name)}
            onTestLatency={onTestLatency}
            latency={getProxyLatency(proxies, delay, name)}
            httpsLatencyTest={httpsLatencyTest}
            key={name}
            onClick={itemOnTapCallback}
            isSelectable={isSelectable}
            name={name}
            now={name === now}
            dialerInfo={dialersMap?.[name]}
            onOpenDialer={onOpenDialer}
          />
        ),
      )}
    </>
  );
}

export function ProxyList({ all, ...rest }: ProxyListProps) {
  return (
    <div className={cx(s.list, s.detail)}>
      <ProxyEntries names={all} {...rest} />
    </div>
  );
}

export function ProxyListGroupedByProvider({ all, ...rest }: ProxyListProps) {
  const { proxies } = rest;
  // Group proxy names by their providerName
  const groups: { label: string; names: string[] }[] = React.useMemo(() => {
    const map = new Map<string, string[]>();
    for (const proxyName of all) {
      const providerName = proxies[proxyName]?.providerName ?? '';
      if (!map.has(providerName)) map.set(providerName, []);
      map.get(providerName)!.push(proxyName);
    }
    return Array.from(map.entries()).map(([label, names]) => ({ label, names }));
  }, [all, proxies]);

  return (
    <div>
      {groups.map(({ label, names }) => (
        <div key={label} className={s.providerGroup}>
          {label ? (
            <div className={s.providerLabel}>
              <span>{label}</span>
              <span className={s.providerQty}>{t('node_qty', { n: names.length })}</span>
            </div>
          ) : null}
          <div className={cx(s.list, s.detail)}>
            <ProxyEntries names={names} {...rest} />
          </div>
        </div>
      ))}
    </div>
  );
}
