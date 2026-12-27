import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, renderHook, screen, waitFor } from '@testing-library/react';
import { createStore, getDefaultStore, Provider as JotaiProvider } from 'jotai';
import * as React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import * as connAPI from '~/api/connections';
import * as dialersAPI from '~/api/dialers';
import * as proxiesAPI from '~/api/proxies';
import { ProxyGroup } from '~/components/proxies/ProxyGroup';
import { useConnectionsStream } from '~/modules/connections/hooks';
import { arrayToIdKv, formatConnectionDataItem } from '~/modules/connections/utils';
import {
  DIALERS_QUERY_KEY,
  resolveDialerCandidates,
  useDialerSummary,
  useFilteredDialers,
  useResetAllDialers,
  useResetDialer,
  useSetDialer,
} from '~/modules/dialers/hooks';
import {
  PROXIES_QUERY_KEY,
  ProxiesData,
  useDelayMapping,
  useFilteredAndSorted,
  useProxiesQuery,
  useSwitchProxy,
  useTestAllGroupsLatency,
  useTestGroupLatency,
  useTestProxyLatency,
} from '~/modules/proxies/hooks';
import { groupRelayVariants, parseRelayName } from '~/modules/proxies/relay-names';
import {
  getProxyLatency,
  groupIntoDrawers,
  mergeDelayMapping,
  nextProxySortBy,
  ProxiesAppConfig,
  retrieveGroupNamesFrom,
} from '~/modules/proxies/utils';
import { actions, initialState } from '~/store';
import {
  delayPatchesAtom,
  proxyFilterText,
  setDelayPatch,
  testingGroupsAtom,
} from '~/store/proxies';
import StateProvider from '~/store/StateProvider';
import { toastsAtom } from '~/store/toast';
import type { ProxiesMapping } from '~/store/types';
import { ControllableWebSocket, installMockWebSocket } from '~/test/mockWebSocket';
import type { ClashAPIConfig } from '~/types';

const API_CONFIG: ClashAPIConfig = { baseURL: 'http://127.0.0.1:9090', secret: 'calibox-secret' };

const DEFAULT_PROXIES_APP_CONFIG: ProxiesAppConfig = {
  proxySortBy: 'Natural',
  hideUnavailableProxies: false,
  proxiesLayout: 'double',
  proxyGroupByProvider: false,
  latencyTestUrl: 'https://www.gstatic.com/generate_204',
  latencyTestTimeout: 5000,
  latencyTestExpectedStatus: '204',
  providerHealthcheckTimeout: 5000,
  proxyNameLines: 1,
  proxyCardMinWidth: 0,
};

function makeSampleProxies(): ProxiesMapping {
  return {
    GLOBAL: {
      name: 'GLOBAL',
      type: 'Selector',
      udp: true,
      tfo: false,
      now: 'Proxy',
      all: ['Proxy', 'Streaming', 'Auto', 'DIRECT'],
      history: [],
    },
    Proxy: {
      name: 'Proxy',
      type: 'Selector',
      udp: true,
      tfo: false,
      now: 'HK-01',
      all: ['Auto', 'HK-01', 'TW-02', 'JP-03'],
      'switch-behavior': 'trans-conn',
      history: [],
    },
    Streaming: {
      name: 'Streaming',
      type: 'Selector',
      udp: true,
      tfo: false,
      now: 'HK-01',
      all: ['HK-01', 'TW-02'],
      'switch-behavior': 'keep-conn',
      history: [],
    },
    Auto: {
      name: 'Auto',
      type: 'URLTest',
      udp: true,
      tfo: false,
      now: 'TW-02',
      all: ['HK-01', 'TW-02'],
      'switch-behavior': 'reset-conn',
      history: [],
    },
    'HK-01': {
      name: 'HK-01',
      type: 'ss2022',
      udp: true,
      tfo: true,
      history: [{ time: '2026-12-25T12:00:00Z', delay: 38 }],
    },
    'TW-02': {
      name: 'TW-02',
      type: 'vless',
      udp: true,
      xudp: true,
      tfo: false,
      history: [{ time: '2026-12-25T12:00:00Z', delay: 19 }],
    },
    'JP-03': {
      name: 'JP-03',
      type: 'hy2',
      udp: true,
      tfo: false,
      history: [{ time: '2026-12-25T12:00:00Z', delay: 0 }],
    },
    DIRECT: {
      name: 'DIRECT',
      type: 'Direct',
      udp: true,
      tfo: false,
      history: [],
    },
  };
}

function makeProxiesData(proxies = makeSampleProxies()): ProxiesData {
  const [groupNames, dangleProxyNames] = retrieveGroupNamesFrom(proxies);
  return { proxies, groupNames, dangleProxyNames };
}

function createTestQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: false,
        gcTime: Infinity,
      },
      mutations: {
        retry: false,
      },
    },
  });
}

describe('Proxy node hot-switching (useSwitchProxy + ProxyGroup UI synchronization)', () => {
  beforeEach(() => {
    getDefaultStore().set(delayPatchesAtom, {});
    getDefaultStore().set(testingGroupsAtom, {});
    getDefaultStore().set(toastsAtom, []);
  });

  it('optimistically updates group.now immediately on hot-switch, sends PUT /proxies/:group, and revalidates', async () => {
    const queryClient = createTestQueryClient();
    const currentBackendProxies = makeSampleProxies();
    queryClient.setQueryData(
      [PROXIES_QUERY_KEY, API_CONFIG],
      makeProxiesData(currentBackendProxies),
    );

    let resolvePut!: (res: Response) => void;
    const putSpy = vi.spyOn(proxiesAPI, 'requestToSwitchProxy').mockImplementation(
      (_cfg, groupName, itemName) =>
        new Promise<Response>((resolve) => {
          resolvePut = (res) => {
            if (res.ok) {
              currentBackendProxies[groupName] = {
                ...currentBackendProxies[groupName],
                now: itemName,
              };
            }
            resolve(res);
          };
        }),
    );
    const fetchSpy = vi
      .spyOn(proxiesAPI, 'fetchProxies')
      .mockImplementation(async () => ({ proxies: structuredClone(currentBackendProxies) }));

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={queryClient}>
        <React.Suspense fallback={null}>{children}</React.Suspense>
      </QueryClientProvider>
    );

    const { result } = renderHook(
      () => {
        const query = useProxiesQuery(API_CONFIG);
        const switchProxy = useSwitchProxy(API_CONFIG);
        return { query, switchProxy };
      },
      { wrapper },
    );

    act(() => {
      result.current.switchProxy('Proxy', 'TW-02');
    });

    // Optimistic cache update happens BEFORE PUT resolves
    await waitFor(() => {
      const cached = queryClient.getQueryData<ProxiesData>([PROXIES_QUERY_KEY, API_CONFIG]);
      expect(cached?.proxies.Proxy.now).toBe('TW-02');
    });
    expect(putSpy).toHaveBeenCalledWith(API_CONFIG, 'Proxy', 'TW-02');

    // Complete PUT 204 -> triggers query invalidation and refetch
    await act(async () => {
      resolvePut(new Response(null, { status: 204 }));
    });

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalled();
      const cached = queryClient.getQueryData<ProxiesData>([PROXIES_QUERY_KEY, API_CONFIG]);
      expect(cached?.proxies.Proxy.now).toBe('TW-02');
    });
  });

  it('rolls back optimistic group.now and emits an error toast when PUT /proxies/:group fails', async () => {
    const queryClient = createTestQueryClient();
    const initial = makeProxiesData();
    queryClient.setQueryData([PROXIES_QUERY_KEY, API_CONFIG], initial);

    vi.spyOn(proxiesAPI, 'requestToSwitchProxy').mockResolvedValue(
      new Response(JSON.stringify({ message: 'Proxy node offline' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    vi.spyOn(proxiesAPI, 'fetchProxies').mockResolvedValue({ proxies: initial.proxies });

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    );

    const { result } = renderHook(() => useSwitchProxy(API_CONFIG), { wrapper });

    act(() => {
      result.current('Proxy', 'JP-03');
    });

    await waitFor(() => {
      const cached = queryClient.getQueryData<ProxiesData>([PROXIES_QUERY_KEY, API_CONFIG]);
      expect(cached?.proxies.Proxy.now).toBe('HK-01');
      const toasts = getDefaultStore().get(toastsAtom);
      expect(toasts.some((item) => item.message.includes('Proxy node offline'))).toBe(true);
    });
  });

  it('renders ProxyGroup with switch-behavior badge, multi-hop nowChain, and switches node on card click', async () => {
    const queryClient = createTestQueryClient();
    const proxies = makeSampleProxies();
    // Make Proxy point to Auto -> TW-02 to verify multi-hop nowChain ("Auto › TW-02")
    proxies.Proxy.now = 'Auto';
    queryClient.setQueryData([PROXIES_QUERY_KEY, API_CONFIG], makeProxiesData(proxies));
    queryClient.setQueryData(['/version', API_CONFIG], {
      version: 'calibox-core 0.9.0',
      meta: true,
    });

    const putSpy = vi
      .spyOn(proxiesAPI, 'requestToSwitchProxy')
      .mockResolvedValue(new Response(null, { status: 204 }));
    vi.spyOn(proxiesAPI, 'fetchProxies').mockImplementation(async () => ({
      proxies: {
        ...proxies,
        Proxy: { ...proxies.Proxy, now: 'TW-02' },
      },
    }));

    function Harness() {
      const [, forceUpdate] = React.useReducer((x: number) => x + 1, 0);
      React.useEffect(() => {
        return queryClient.getQueryCache().subscribe(() => forceUpdate());
      }, []);
      const current = queryClient.getQueryData<ProxiesData>([PROXIES_QUERY_KEY, API_CONFIG])!;
      return (
        <QueryClientProvider client={queryClient}>
          <StateProvider initialState={initialState} actions={actions}>
            <ProxyGroup
              name="Proxy"
              delay={{ 'HK-01': { number: 38 }, 'TW-02': { number: 19 } }}
              proxies={current.proxies}
              isOpen={true}
              httpsLatencyTest={true}
              apiConfig={API_CONFIG}
              appConfig={DEFAULT_PROXIES_APP_CONFIG}
            />
          </StateProvider>
        </QueryClientProvider>
      );
    }

    render(<Harness />);

    // Renders trans-conn badge & multi-hop chain Auto › TW-02
    expect(screen.getByText('trans-conn')).toBeInTheDocument();
    expect(screen.getByText('Auto › TW-02')).toBeInTheDocument();

    // Click TW-02 node card -> triggers hot-switch & updates status row to TW-02
    const items = screen.getAllByRole('menuitem');
    const twCard = items.find((el) => el.textContent?.includes('TW-02'));
    expect(twCard).toBeDefined();
    fireEvent.click(twCard!);

    await waitFor(() => {
      expect(putSpy).toHaveBeenCalledWith(API_CONFIG, 'Proxy', 'TW-02');
      expect(twCard).toHaveAttribute('aria-current', 'true');
    });
  });
});

describe('trans-conn live active-connection chain synchronization (regression protection)', () => {
  let restoreWs: () => void;

  beforeEach(() => {
    restoreWs = installMockWebSocket();
  });

  afterEach(() => {
    restoreWs();
  });

  it('updates chains, chainNode, chainsFull, and outboundType in-place when calibox-core migrates an existing connection id', () => {
    const t0 = Date.parse('2026-12-25T12:00:05.000Z');
    const baseConn: connAPI.ConnectionItem = {
      id: 'trans-conn-uuid-1',
      upload: 1000,
      download: 5000,
      start: '2026-12-25T12:00:00.000Z',
      chains: ['HK-01', 'Proxy'],
      rule: 'GeoSite',
      rulePayload: 'openai',
      metadata: {
        network: 'tcp',
        type: 'Socks5',
        sourceIP: '127.0.0.1',
        destinationIP: '104.18.32.47',
        remoteDestination: '',
        sourcePort: '55100',
        destinationPort: '443',
        host: 'api.openai.com',
      },
    };

    const tick1 = formatConnectionDataItem(baseConn, {}, t0, []);
    expect(tick1.chainNode).toBe('HK-01');
    expect(tick1.chainGroup).toBe('Proxy');
    expect(tick1.chains).toBe('Proxy -> HK-01');
    expect(tick1.chainsFull).toBe('Proxy → HK-01');
    expect(tick1.outboundType).toBe('Proxy');

    // Tick 2: trans-conn Make-Before-Break switches exit from HK-01 -> TW-02 on the SAME connection id
    const tick2 = formatConnectionDataItem(
      {
        ...baseConn,
        upload: 2500,
        download: 15_000,
        chains: ['TW-02', 'Proxy'],
      },
      arrayToIdKv([tick1]),
      t0 + 1000,
      [],
    );

    expect(tick2.id).toBe('trans-conn-uuid-1');
    expect(tick2.startTime).toBe(tick1.startTime);
    expect(tick2.downloadSpeedCurr).toBe(10_000);
    expect(tick2.uploadSpeedCurr).toBe(1500);
    expect(tick2.chainNode).toBe('TW-02');
    expect(tick2.chainGroup).toBe('Proxy');
    expect(tick2.chains).toBe('Proxy -> TW-02');
    expect(tick2.chainsFull).toBe('Proxy → TW-02');

    // Tick 3: Release-Then-Reconnect switches intermediate dialer hop while exit TW-02 & group Proxy stay identical!
    const tick3 = formatConnectionDataItem(
      {
        ...baseConn,
        upload: 3000,
        download: 20_000,
        chains: ['TW-02', 'Transit-Relay', 'Proxy'],
      },
      arrayToIdKv([tick2]),
      t0 + 2000,
      [],
    );

    expect(tick3.chainNode).toBe('TW-02');
    expect(tick3.chainGroup).toBe('Proxy');
    expect(tick3.chainsFull).toBe('Proxy → Transit-Relay → TW-02');

    // Tick 4: Hot-switch to DIRECT updates outboundType -> 'Direct'
    const tick4 = formatConnectionDataItem(
      {
        ...baseConn,
        upload: 3500,
        download: 25_000,
        chains: ['DIRECT', 'Proxy'],
      },
      arrayToIdKv([tick3]),
      t0 + 3000,
      [],
    );
    expect(tick4.chainNode).toBe('DIRECT');
    expect(tick4.outboundType).toBe('Direct');
  });

  it('streams live trans-conn chain updates end-to-end through useConnectionsStream without false connection closure', () => {
    const store = createStore();
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <JotaiProvider store={store}>{children}</JotaiProvider>
    );

    const { result } = renderHook(() => useConnectionsStream(API_CONFIG, []), { wrapper });
    const ws = ControllableWebSocket.latest();
    ws.simulateOpen();

    act(() => {
      ws.simulateMessage({
        downloadTotal: 5000,
        uploadTotal: 1000,
        connections: [
          {
            id: 'live-conn-1',
            upload: 1000,
            download: 5000,
            start: '2026-12-25T12:00:00.000Z',
            chains: ['HK-01', 'Proxy'],
            rule: 'Match',
            metadata: {
              network: 'tcp',
              type: 'Socks5',
              sourceIP: '127.0.0.1',
              destinationIP: '1.1.1.1',
              remoteDestination: '',
              sourcePort: '50000',
              destinationPort: '443',
              host: 'cloudflare.com',
            },
          },
        ],
      });
    });

    expect(result.current.conns[0].chainNode).toBe('HK-01');

    act(() => {
      ws.simulateMessage({
        downloadTotal: 9000,
        uploadTotal: 1800,
        connections: [
          {
            id: 'live-conn-1',
            upload: 1800,
            download: 9000,
            start: '2026-12-25T12:00:00.000Z',
            chains: ['TW-02', 'Proxy'],
            rule: 'Match',
            metadata: {
              network: 'tcp',
              type: 'Socks5',
              sourceIP: '127.0.0.1',
              destinationIP: '1.1.1.1',
              remoteDestination: '',
              sourcePort: '50000',
              destinationPort: '443',
              host: 'cloudflare.com',
            },
          },
        ],
      });
    });

    expect(result.current.conns).toHaveLength(1);
    expect(result.current.closedConns).toHaveLength(0);
    expect(result.current.conns[0].chainNode).toBe('TW-02');
    expect(result.current.conns[0].chains).toBe('Proxy -> TW-02');
    expect(result.current.conns[0].downloadSpeedCurr).toBe(4000);
  });
});

describe('Latency batching, mergeDelayMapping, proxy filtering/drawers & dialers hot-switch', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    getDefaultStore().set(delayPatchesAtom, {});
    getDefaultStore().set(testingGroupsAtom, {});
    getDefaultStore().set(proxyFilterText, '');
    getDefaultStore().set(toastsAtom, []);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('coalesces burst setDelayPatch writes within 100ms window and merges by timestamp with object reuse', () => {
    vi.setSystemTime(new Date('2026-12-25T12:00:10.000Z'));

    setDelayPatch('HK-01', { testing: true });
    setDelayPatch('TW-02', { number: 15, testing: false });
    setDelayPatch('HK-01', { number: 31, testing: false });

    // Before 100ms flush window: atom not yet mutated
    expect(getDefaultStore().get(delayPatchesAtom)).toEqual({});

    act(() => {
      vi.advanceTimersByTime(100);
    });

    const patches = getDefaultStore().get(delayPatchesAtom);
    expect(patches['HK-01']?.number).toBe(31);
    expect(patches['TW-02']?.number).toBe(15);

    const proxies = makeSampleProxies();
    const olderFetchTime = Date.parse('2026-12-25T12:00:05.000Z');
    const merged1 = mergeDelayMapping({}, proxies, patches, olderFetchTime);
    expect(merged1['HK-01'].number).toBe(31);

    // Re-merging with identical data reuses previous entry references to preserve React.memo
    const merged2 = mergeDelayMapping(merged1, proxies, patches, olderFetchTime);
    expect(merged2['HK-01']).toBe(merged1['HK-01']);

    // Once backend refetch arrives AFTER patch timestamp, server history wins over stale patch
    const newerFetchTime = Date.parse('2026-12-25T12:00:20.000Z');
    const merged3 = mergeDelayMapping(merged2, proxies, patches, newerFetchTime);
    expect(merged3['HK-01'].number).toBe(38);
  });

  it('tests single proxy, single group, and all groups with concurrency capped at 3', async () => {
    vi.useRealTimers();
    const queryClient = createTestQueryClient();
    const proxies = makeSampleProxies();
    // Add extra groups to verify concurrency cap <= 3
    proxies.G1 = { ...proxies.Proxy, name: 'G1', all: ['HK-01'] };
    proxies.G2 = { ...proxies.Proxy, name: 'G2', all: ['TW-02'] };
    proxies.G3 = { ...proxies.Proxy, name: 'G3', all: ['HK-01'] };
    proxies.G4 = { ...proxies.Proxy, name: 'G4', all: ['TW-02'] };
    queryClient.setQueryData([PROXIES_QUERY_KEY, API_CONFIG], makeProxiesData(proxies));

    vi.spyOn(proxiesAPI, 'requestDelayForProxy').mockResolvedValue(
      new Response(JSON.stringify({ delay: 42 }), { status: 200 }),
    );

    let inFlight = 0;
    let maxInFlight = 0;
    vi.spyOn(proxiesAPI, 'requestDelayForGroup').mockImplementation(async () => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setTimeout(r, 15));
      inFlight -= 1;
      return new Response(JSON.stringify({ 'HK-01': 28, 'TW-02': 16 }), { status: 200 });
    });

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    );

    const { result: single } = renderHook(
      () => useTestProxyLatency(API_CONFIG, DEFAULT_PROXIES_APP_CONFIG),
      { wrapper },
    );
    await act(async () => {
      await single.current('HK-01');
    });

    const { result: groupHook } = renderHook(
      () =>
        useTestGroupLatency(API_CONFIG, DEFAULT_PROXIES_APP_CONFIG, 'Proxy', ['HK-01', 'TW-02']),
      { wrapper },
    );
    act(() => {
      groupHook.current[1]();
    });
    await waitFor(() => expect(groupHook.current[0]).toBe(false));

    const { result: allHook } = renderHook(
      () =>
        useTestAllGroupsLatency(
          API_CONFIG,
          DEFAULT_PROXIES_APP_CONFIG,
          ['Proxy', 'G1', 'G2', 'G3', 'G4'],
          proxies,
        ),
      { wrapper },
    );
    act(() => {
      allHook.current[1]();
    });
    await waitFor(() => expect(allHook.current[0]).toBe(false));
    expect(maxInFlight).toBeLessThanOrEqual(3);
    expect(maxInFlight).toBeGreaterThanOrEqual(2);
  });

  it('covers group drawers, relay variant folding, latency cycle guard, sorting, and dialer mutations', async () => {
    vi.useRealTimers();
    const proxies = makeSampleProxies();
    // Recursive cycle guard in getProxyLatency
    proxies.CycleA = { ...proxies.Proxy, name: 'CycleA', now: 'CycleB' };
    proxies.CycleB = { ...proxies.Proxy, name: 'CycleB', now: 'CycleA' };
    expect(getProxyLatency(proxies, {}, 'CycleA')).toBeUndefined();
    expect(getProxyLatency(proxies, {}, 'Proxy')).toEqual({ number: 38 });

    expect(groupIntoDrawers(['Proxy', 'Netflix[Media]', 'YouTube[Media]', 'Auto'])).toEqual([
      { kind: 'group', name: 'Proxy' },
      { kind: 'drawer', name: 'Media', members: ['Netflix[Media]', 'YouTube[Media]'] },
      { kind: 'group', name: 'Auto' },
    ]);

    expect(parseRelayName('TW-02{relay-hk}')).toEqual({ base: 'TW-02', tag: 'relay-hk' });
    expect(parseRelayName('TW-02{}')).toBeUndefined();
    expect(groupRelayVariants(['TW-02', 'TW-02{hk}', 'JP-03{sg}'])).toEqual([
      { name: 'TW-02', variants: ['TW-02{hk}'], hasBase: true },
      { name: 'JP-03', variants: ['JP-03{sg}'], hasBase: false },
    ]);

    expect(nextProxySortBy('Natural', 'Name')).toBe('NameAsc');
    expect(nextProxySortBy('NameAsc', 'Name')).toBe('NameDesc');
    expect(nextProxySortBy('NameDesc', 'Natural')).toBe('Natural');

    const { result: delayResult } = renderHook(() => useDelayMapping(proxies, 1000));
    expect(delayResult.current['HK-01']?.number).toBe(38);

    const { result: sortedResult } = renderHook(() =>
      useFilteredAndSorted(['HK-01', 'TW-02', 'JP-03'], delayResult.current, true, 'NameDesc'),
    );
    expect(sortedResult.current).toEqual(['TW-02', 'HK-01']);

    // Dialer summary, candidate resolution & mutations
    const dialersMap: Record<string, dialersAPI.DialerInfo> = {
      'TW-02': {
        name: 'TW-02',
        default: 'DIRECT',
        override: 'HK-01',
        selected: 'HK-01',
        now: 'HK-01',
        groups: [],
      },
      'JP-03': {
        name: 'JP-03',
        default: 'DIRECT',
        override: null,
        selected: 'DIRECT',
        now: 'DIRECT',
        groups: [{ name: 'Transit', all: ['HK-01', 'JP-03'], now: 'HK-01' }],
      },
      LockedNode: {
        name: 'LockedNode',
        default: 'DIRECT',
        override: null,
        selected: 'DIRECT',
        now: 'DIRECT',
        locked: true,
        groups: [],
      },
    };

    expect(resolveDialerCandidates(dialersMap.LockedNode, ['HK-01'])).toEqual([]);
    expect(resolveDialerCandidates(dialersMap['JP-03'], ['HK-01', 'TW-02'])).toEqual(['HK-01']);
    expect(resolveDialerCandidates(dialersMap['TW-02'], ['HK-01', 'TW-02'])).toEqual([
      'DIRECT',
      'HK-01',
    ]);

    const { result: summary } = renderHook(() => useDialerSummary(dialersMap));
    expect(summary.current.total).toBe(3);
    expect(summary.current.chained).toBe(1);
    expect(summary.current.overriddenNames).toEqual(['TW-02']);

    const { result: filteredDialers } = renderHook(() => useFilteredDialers(dialersMap));
    expect(filteredDialers.current[0].name).toBe('TW-02');

    const queryClient = createTestQueryClient();
    queryClient.setQueryData([DIALERS_QUERY_KEY, API_CONFIG], { dialers: dialersMap });
    vi.spyOn(dialersAPI, 'setDialer').mockResolvedValue(new Response(null, { status: 204 }));
    vi.spyOn(dialersAPI, 'resetDialer').mockResolvedValue(new Response(null, { status: 204 }));

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    );
    const { result: setDialerHook } = renderHook(() => useSetDialer(API_CONFIG), { wrapper });
    const { result: resetDialerHook } = renderHook(() => useResetDialer(API_CONFIG), { wrapper });
    const { result: resetAllHook } = renderHook(() => useResetAllDialers(API_CONFIG), { wrapper });

    await act(async () => {
      await setDialerHook.current.mutateAsync({ name: 'JP-03', choice: 'HK-01' });
      await resetDialerHook.current.mutateAsync('TW-02');
      await resetAllHook.current.mutateAsync(['TW-02', 'JP-03']);
    });
    expect(dialersAPI.setDialer).toHaveBeenCalledWith(API_CONFIG, 'JP-03', 'HK-01');
    expect(dialersAPI.resetDialer).toHaveBeenCalledTimes(3);
  });
});
