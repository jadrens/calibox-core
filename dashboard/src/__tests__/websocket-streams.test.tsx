import { act, renderHook } from '@testing-library/react';
import { createStore, Provider as JotaiProvider } from 'jotai';
import * as React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { connectCaptureWs } from '~/api/capture';
import * as connAPI from '~/api/connections';
import { fetchLogs, reconnect as reconnectLogs, stop as stopLogs } from '~/api/logs';
import { subscribeMemory, subscribeTraffic } from '~/api/stats';
import { buildLogsWebSocketURL, buildWebSocketURL } from '~/misc/request-helper';
import { useConnectionsStream } from '~/modules/connections/hooks';
import { useFilteredLogs, useLogsPage } from '~/modules/logs/hooks';
import { useMemoryStream, useTrafficHistory } from '~/modules/stats/hooks';
import {
  closedConnectionsState,
  connectionsBackendKeyAtom,
  connectionsState,
  connectionsTotalState,
  isRefreshPausedState,
} from '~/store/connections';
import { appendLogAtom, clearLogsAtom, logFilterText, logsForDisplayAtom } from '~/store/logs';
import { ControllableWebSocket, installMockWebSocket } from '~/test/mockWebSocket';
import type { ClashAPIConfig, Log } from '~/types';

const BACKEND_A: ClashAPIConfig = { baseURL: 'http://127.0.0.1:9090', secret: 'tok-a' };
const BACKEND_B: ClashAPIConfig = { baseURL: 'https://core.example.com:9443', secret: '' };

function makeConnItem(
  id: string,
  overrides: Partial<connAPI.ConnectionItem> = {},
): connAPI.ConnectionItem {
  return {
    id,
    upload: 1024,
    download: 4096,
    start: '2026-12-25T12:00:00.000Z',
    chains: ['HK-01', 'Proxy'],
    rule: 'GeoSite',
    rulePayload: 'github',
    ...overrides,
    metadata: {
      network: 'tcp',
      type: 'Socks5',
      sourceIP: '127.0.0.1',
      destinationIP: '140.82.114.4',
      remoteDestination: '',
      sourcePort: '51234',
      destinationPort: '443',
      host: 'api.github.com',
      ...overrides.metadata,
    },
  };
}

describe('WebSocket URL construction & auth token hygiene', () => {
  it('builds ws:// and wss:// URLs and omits token when secret is empty', () => {
    expect(buildWebSocketURL(BACKEND_A, '/connections')).toBe(
      'ws://127.0.0.1:9090/connections?token=tok-a',
    );
    expect(buildWebSocketURL(BACKEND_B, '/connections')).toBe(
      'wss://core.example.com:9443/connections',
    );
    expect(
      buildLogsWebSocketURL(
        { baseURL: 'http://127.0.0.1:9090/', secret: '', logLevel: 'debug' },
        '/logs',
      ),
    ).toBe('ws://127.0.0.1:9090/logs?level=debug');
    expect(
      buildLogsWebSocketURL(
        { baseURL: 'https://127.0.0.1:9443', secret: 's3cr3t', logLevel: 'warning' },
        '/logs',
      ),
    ).toBe('wss://127.0.0.1:9443/logs?token=s3cr3t&level=warning');
  });
});

describe('/connections WebSocket stream, disconnect recovery & backend isolation', () => {
  let restoreWs: () => void;

  beforeEach(() => {
    vi.useFakeTimers();
    restoreWs = installMockWebSocket();
  });

  afterEach(() => {
    stopLogs();
    restoreWs();
    vi.useRealTimers();
  });

  it('multiplexes subscribers onto one socket, parses processPath basenames, and closes on last unsubscribe', () => {
    const received1: connAPI.ConnectionsData[] = [];
    const received2: connAPI.ConnectionsData[] = [];

    const unsub1 = connAPI.fetchData(BACKEND_A, (d) => received1.push(d));
    const unsub2 = connAPI.fetchData(BACKEND_A, (d) => received2.push(d));

    expect(ControllableWebSocket.instances).toHaveLength(1);
    const ws = ControllableWebSocket.latest();
    ws.simulateOpen();

    // Malformed frame & non-string frame must be ignored without killing the stream
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    ws.simulateMessage('{broken-json');
    ws.simulateRawMessage(new Uint8Array([1, 2, 3]));
    errSpy.mockRestore();

    ws.simulateMessage({
      downloadTotal: 8192,
      uploadTotal: 2048,
      connections: [
        makeConnItem('c1', {
          metadata: {
            network: 'tcp',
            type: 'Socks5',
            sourceIP: '127.0.0.1',
            destinationIP: '1.1.1.1',
            remoteDestination: '',
            sourcePort: '40001',
            destinationPort: '443',
            host: 'one.one.one.one',
            processPath: '/usr/bin/curl',
          },
        }),
      ],
    });

    expect(received1).toHaveLength(1);
    expect(received2).toHaveLength(1);
    expect(received1[0].connections[0].metadata.process).toBe('curl');

    unsub1?.();
    expect(ws.readyState).toBe(ControllableWebSocket.OPEN);

    unsub2?.();
    expect(ws.readyState).toBe(ControllableWebSocket.CLOSED);
  });

  it('auto-reconnects useConnectionsStream after 1000ms across repeated socket drops and tracks closed connections', () => {
    const store = createStore();
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <JotaiProvider store={store}>{children}</JotaiProvider>
    );

    const { result, unmount } = renderHook(() => useConnectionsStream(BACKEND_A, []), { wrapper });

    expect(ControllableWebSocket.instances).toHaveLength(1);
    const ws1 = ControllableWebSocket.instances[0];
    ws1.simulateOpen();

    act(() => {
      ws1.simulateMessage({
        downloadTotal: 10_000,
        uploadTotal: 5_000,
        connections: [
          makeConnItem('c-keep', { download: 1000, upload: 500 }),
          makeConnItem('c-drop', { download: 2000, upload: 800 }),
        ],
      });
    });

    expect(result.current.conns).toHaveLength(2);
    expect(result.current.total).toEqual({ download: 10_000, upload: 5_000 });

    // 1st disconnect: abnormal close
    act(() => {
      ws1.simulateServerClose(1006, 'Network drop');
    });
    expect(ControllableWebSocket.instances).toHaveLength(1);

    // Advance 999ms: still waiting for 1000ms retry window
    act(() => {
      vi.advanceTimersByTime(999);
    });
    expect(ControllableWebSocket.instances).toHaveLength(1);

    // At 1000ms: reconnect socket #2 opens
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(ControllableWebSocket.instances).toHaveLength(2);
    const ws2 = ControllableWebSocket.instances[1];

    // 2nd consecutive failure: error event before recovery
    act(() => {
      ws2.simulateError();
    });
    expect(ws2.readyState).toBe(ControllableWebSocket.CLOSED);

    // Advance another 1000ms -> socket #3 opens and recovers
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(ControllableWebSocket.instances).toHaveLength(3);
    const ws3 = ControllableWebSocket.instances[2];
    ws3.simulateOpen();

    act(() => {
      ws3.simulateMessage({
        downloadTotal: 15_000,
        uploadTotal: 6_200,
        connections: [makeConnItem('c-keep', { download: 4500, upload: 1200 })],
      });
    });

    expect(result.current.conns).toHaveLength(1);
    expect(result.current.conns[0].id).toBe('c-keep');
    expect(result.current.conns[0].downloadSpeedCurr).toBe(3500);
    expect(result.current.conns[0].uploadSpeedCurr).toBe(700);
    expect(result.current.closedConns.map((c) => c.id)).toEqual(['c-drop']);

    // Unmount during a pending retry timer must cancel timer and never spawn zombie sockets
    act(() => {
      ws3.simulateServerClose(1006);
    });
    unmount();
    act(() => {
      vi.advanceTimersByTime(5000);
    });
    expect(ControllableWebSocket.instances).toHaveLength(3);
  });

  it('skips frame updates while paused and diffs closed connections against pre-pause snapshot on resume', () => {
    const store = createStore();
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <JotaiProvider store={store}>{children}</JotaiProvider>
    );

    const { result } = renderHook(() => useConnectionsStream(BACKEND_A, []), { wrapper });
    const ws = ControllableWebSocket.latest();
    ws.simulateOpen();

    act(() => {
      ws.simulateMessage({
        downloadTotal: 1000,
        uploadTotal: 500,
        connections: [makeConnItem('c1'), makeConnItem('c2')],
      });
    });
    expect(result.current.conns).toHaveLength(2);

    act(() => {
      result.current.toggleIsRefreshPaused();
    });
    expect(store.get(isRefreshPausedState)).toBe(true);

    // Frame arriving while paused is ignored
    act(() => {
      ws.simulateMessage({
        downloadTotal: 9999,
        uploadTotal: 9999,
        connections: [makeConnItem('c1')],
      });
    });
    expect(result.current.conns).toHaveLength(2);
    expect(result.current.closedConns).toHaveLength(0);

    // Resume and receive next tick: c2 is properly recorded as closed
    act(() => {
      result.current.toggleIsRefreshPaused();
    });
    act(() => {
      ws.simulateMessage({
        downloadTotal: 12_000,
        uploadTotal: 6_000,
        connections: [makeConnItem('c1', { download: 8192 })],
      });
    });
    expect(result.current.conns.map((c) => c.id)).toEqual(['c1']);
    expect(result.current.closedConns.map((c) => c.id)).toEqual(['c2']);
  });

  it('isolates connection & closed-connection state when switching to a different backend', () => {
    const store = createStore();
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <JotaiProvider store={store}>{children}</JotaiProvider>
    );

    const { result, rerender } = renderHook(
      ({ cfg }: { cfg: ClashAPIConfig }) => useConnectionsStream(cfg, []),
      { initialProps: { cfg: BACKEND_A }, wrapper },
    );

    const wsA = ControllableWebSocket.latest();
    wsA.simulateOpen();
    act(() => {
      wsA.simulateMessage({
        downloadTotal: 50_000,
        uploadTotal: 20_000,
        connections: [makeConnItem('backend-a-conn')],
      });
    });
    expect(result.current.conns.map((c) => c.id)).toEqual(['backend-a-conn']);

    // Switch to BACKEND_B: must reset state and NOT dump backend-a-conn into closedConns
    rerender({ cfg: BACKEND_B });
    expect(wsA.readyState).toBe(ControllableWebSocket.CLOSED);
    expect(store.get(connectionsBackendKeyAtom)).toBe(`${BACKEND_B.baseURL}|`);
    expect(store.get(connectionsState)).toEqual([]);
    expect(store.get(closedConnectionsState)).toEqual([]);
    expect(store.get(connectionsTotalState)).toEqual({ download: 0, upload: 0 });

    const wsB = ControllableWebSocket.latest();
    wsB.simulateOpen();
    act(() => {
      wsB.simulateMessage({
        downloadTotal: 300,
        uploadTotal: 100,
        connections: [makeConnItem('backend-b-conn')],
      });
    });
    expect(result.current.conns.map((c) => c.id)).toEqual(['backend-b-conn']);
    expect(result.current.closedConns).toEqual([]);
  });

  it('handles WebSocket constructor failure gracefully without crashing and triggers onClose retry callback', () => {
    ControllableWebSocket.throwOnConstruct = true;
    const onClose = vi.fn();

    expect(() => connAPI.fetchData(BACKEND_A, vi.fn(), onClose)).not.toThrow();
    expect(onClose).not.toHaveBeenCalled();

    vi.advanceTimersByTime(1);
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe('/traffic and /memory WebSocket streams & reconnect', () => {
  let restoreWs: () => void;

  beforeEach(() => {
    vi.useFakeTimers();
    restoreWs = installMockWebSocket();
  });

  afterEach(() => {
    restoreWs();
    vi.useRealTimers();
  });

  it('reconnects /traffic after 2000ms on disconnect, tracks peaks, caps sample window, and cleans up', () => {
    const { result, unmount } = renderHook(() => useTrafficHistory(BACKEND_A, true, 3));

    expect(ControllableWebSocket.instances).toHaveLength(1);
    const ws1 = ControllableWebSocket.instances[0];
    expect(ws1.url).toBe('ws://127.0.0.1:9090/traffic?token=tok-a');

    act(() => {
      ws1.simulateMessage({ up: 100, down: 500, upTotal: 1000, downTotal: 5000 });
      ws1.simulateMessage({ up: 400, down: 200 });
      ws1.simulateMessage('not-json');
      ws1.simulateMessage([1, 2, 3]);
    });

    expect(result.current.peakUp).toBe(400);
    expect(result.current.peakDown).toBe(500);
    expect(result.current.samples).toHaveLength(2);

    // Error triggers close -> 2000ms reconnect timer
    act(() => {
      ws1.simulateError();
    });
    expect(ws1.readyState).toBe(ControllableWebSocket.CLOSED);

    act(() => {
      vi.advanceTimersByTime(2000);
    });
    expect(ControllableWebSocket.instances).toHaveLength(2);
    const ws2 = ControllableWebSocket.instances[1];

    act(() => {
      ws2.simulateMessage({ up: 50, down: 900 });
      ws2.simulateMessage({ up: 60, down: 300 });
    });

    // Window capped at maxPoints = 3
    expect(result.current.samples).toEqual([
      { up: 400, down: 200 },
      { up: 50, down: 900 },
      { up: 60, down: 300 },
    ]);
    expect(result.current.peakDown).toBe(900);

    act(() => {
      result.current.clear();
    });
    expect(result.current.samples).toEqual([]);
    expect(result.current.peakDown).toBe(0);

    unmount();
    expect(ws2.readyState).toBe(ControllableWebSocket.CLOSED);
    act(() => {
      vi.advanceTimersByTime(5000);
    });
    expect(ControllableWebSocket.instances).toHaveLength(2);
  });

  it('streams /memory samples, sanitizes invalid numbers, and tracks peak memory', () => {
    const { result, unmount } = renderHook(() => useMemoryStream(BACKEND_A, true));
    const ws = ControllableWebSocket.latest();
    expect(ws.url).toBe('ws://127.0.0.1:9090/memory?token=tok-a');

    act(() => {
      ws.simulateMessage({ inuse: 24_000_000, oslimit: 0 });
      ws.simulateMessage({ inuse: 32_000_000, oslimit: 128_000_000 });
      ws.simulateMessage({ inuse: -5, oslimit: 'invalid' });
    });

    expect(result.current).toEqual({
      inuse: 0,
      oslimit: 0,
      peak: 32_000_000,
      hasData: true,
    });

    unmount();
  });

  it('supports direct subscribeTraffic / subscribeMemory unsubscribe before reconnect fires', () => {
    const samples: unknown[] = [];
    const unsubTraffic = subscribeTraffic(BACKEND_A, (s) => samples.push(s));
    const unsubMemory = subscribeMemory(BACKEND_A, (s) => samples.push(s));

    expect(ControllableWebSocket.instances).toHaveLength(2);
    ControllableWebSocket.instances[0].simulateServerClose(1006);
    unsubTraffic();
    unsubMemory();

    vi.advanceTimersByTime(5000);
    expect(ControllableWebSocket.instances).toHaveLength(2);
  });
});

describe('/logs WebSocket exponential backoff, fetch stream fallback & 300-entry ring buffer', () => {
  let restoreWs: () => void;

  beforeEach(() => {
    vi.useFakeTimers();
    restoreWs = installMockWebSocket();
  });

  afterEach(() => {
    stopLogs();
    restoreWs();
    vi.useRealTimers();
  });

  it('applies exponential backoff (1s -> 2s -> 4s -> 5s cap) and resets attempts on successful open', () => {
    const logs: Log[] = [];
    const cfg = { ...BACKEND_A, logLevel: 'info' };
    const unsub = fetchLogs(cfg, (l) => logs.push(l));

    expect(ControllableWebSocket.instances).toHaveLength(1);
    const ws1 = ControllableWebSocket.instances[0];
    ws1.simulateOpen();
    ws1.simulateMessage({ type: 'info', payload: 'hello-1' });
    expect(logs).toHaveLength(1);
    expect(logs[0].payload).toBe('hello-1');

    // Drop #1 -> 1000ms backoff
    ws1.simulateServerClose(1006);
    vi.advanceTimersByTime(999);
    expect(ControllableWebSocket.instances).toHaveLength(1);
    vi.advanceTimersByTime(1);
    expect(ControllableWebSocket.instances).toHaveLength(2);

    // Drop #2 (closes without opening) -> 2000ms backoff
    ControllableWebSocket.instances[1].simulateServerClose(1006);
    vi.advanceTimersByTime(1999);
    expect(ControllableWebSocket.instances).toHaveLength(2);
    vi.advanceTimersByTime(1);
    expect(ControllableWebSocket.instances).toHaveLength(3);

    // Drop #3 -> 4000ms backoff
    ControllableWebSocket.instances[2].simulateServerClose(1006);
    vi.advanceTimersByTime(3999);
    expect(ControllableWebSocket.instances).toHaveLength(3);
    vi.advanceTimersByTime(1);
    expect(ControllableWebSocket.instances).toHaveLength(4);

    // Drop #4 -> capped at 5000ms (min(1000 * 2^3, 5000) = 5000)
    ControllableWebSocket.instances[3].simulateServerClose(1006);
    vi.advanceTimersByTime(4999);
    expect(ControllableWebSocket.instances).toHaveLength(4);
    vi.advanceTimersByTime(1);
    expect(ControllableWebSocket.instances).toHaveLength(5);

    // Now ws5 opens successfully -> resets attempts back to 0!
    const ws5 = ControllableWebSocket.instances[4];
    ws5.simulateOpen();
    ws5.simulateServerClose(1006);

    vi.advanceTimersByTime(1000);
    expect(ControllableWebSocket.instances).toHaveLength(6);

    // stop() prevents any further reconnect
    stopLogs();
    ControllableWebSocket.instances[5].simulateServerClose(1006);
    vi.advanceTimersByTime(10_000);
    expect(ControllableWebSocket.instances).toHaveLength(6);

    // reconnect() forces fresh handshake
    reconnectLogs(cfg);
    expect(ControllableWebSocket.instances).toHaveLength(7);

    unsub?.();
  });

  it('falls back to chunked HTTP fetch streaming when WebSocket errors before open', async () => {
    const encoder = new TextEncoder();
    const chunks = [
      encoder.encode('{"type":"info","pay'),
      encoder.encode('load":"split-line-1"}\n{"type":"warning","payload":"line-2"}\n'),
    ];
    let idx = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (idx < chunks.length) {
          controller.enqueue(chunks[idx++]);
        } else {
          controller.close();
        }
      },
    });

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(stream, { status: 200 }));

    const logs: Log[] = [];
    const cfg = { ...BACKEND_A, logLevel: 'debug' };
    const unsub = fetchLogs(cfg, (l) => logs.push(l));

    const ws1 = ControllableWebSocket.latest();
    // Simulate pre-open WS error -> triggers fetchLogsWithFetch
    ws1.simulateError();

    await vi.waitFor(() => {
      expect(logs.map((l) => l.payload)).toEqual(['split-line-1', 'line-2']);
    });
    expect(fetchSpy).toHaveBeenCalledWith(
      'http://127.0.0.1:9090/logs?level=debug',
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer tok-a' }),
      }),
    );

    unsub?.();
  });

  it('maintains chronological order across 300-log ring buffer wraparound and supports filtering & pause toggle', () => {
    const store = createStore();
    for (let i = 1; i <= 350; i++) {
      store.set(appendLogAtom, {
        id: `id-${i}`,
        type: 'info',
        payload: `entry-${i}`,
        time: '26-12-25 21:00:00',
        even: i % 2 === 0,
      });
    }

    const display = store.get(logsForDisplayAtom);
    expect(display).toHaveLength(300);
    expect(display[0].payload).toBe('entry-51');
    expect(display[299].payload).toBe('entry-350');

    store.set(logFilterText, 'ENTRY-34');
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <JotaiProvider store={store}>{children}</JotaiProvider>
    );
    const { result: filteredResult } = renderHook(() => useFilteredLogs(display), { wrapper });
    expect(filteredResult.current.map((l) => l.payload)).toEqual([
      'entry-340',
      'entry-341',
      'entry-342',
      'entry-343',
      'entry-344',
      'entry-345',
      'entry-346',
      'entry-347',
      'entry-348',
      'entry-349',
    ]);

    const updateAppConfig = vi.fn();
    const { result: pageResult } = renderHook(
      () =>
        useLogsPage({
          logLevel: 'info',
          apiConfig: BACKEND_A,
          logs: display,
          logStreamingPaused: false,
          updateAppConfig,
        }),
      { wrapper },
    );
    act(() => {
      pageResult.current.toggleIsRefreshPaused();
    });
    expect(updateAppConfig).toHaveBeenCalledWith('logStreamingPaused', true);

    store.set(clearLogsAtom);
    expect(store.get(logsForDisplayAtom)).toEqual([]);
  });
});

describe('/capture/ws WebSocket typed envelopes & exponential backoff', () => {
  let restoreWs: () => void;

  beforeEach(() => {
    vi.useFakeTimers();
    restoreWs = installMockWebSocket();
  });

  afterEach(() => {
    restoreWs();
    vi.useRealTimers();
  });

  it('dispatches exchange and frame envelopes and reconnects with 1s -> 2s -> 4s -> 8s backoff', () => {
    const onExchange = vi.fn();
    const onFrame = vi.fn();
    const onOpen = vi.fn();
    const onClose = vi.fn();

    const disconnect = connectCaptureWs(BACKEND_A, { onExchange, onFrame, onOpen, onClose });
    const ws1 = ControllableWebSocket.latest();
    expect(ws1.url).toBe('ws://127.0.0.1:9090/capture/ws?token=tok-a');

    ws1.simulateOpen();
    expect(onOpen).toHaveBeenCalledTimes(1);

    ws1.simulateMessage({
      type: 'exchange',
      data: { id: 42, host: 'example.com', url: 'https://example.com/' },
    });
    ws1.simulateMessage({
      type: 'frame',
      exchange_id: 42,
      data: { exchange_id: 42, seq: 1, direction: 'out', length: 12 },
    });

    expect(onExchange).toHaveBeenCalledWith(expect.objectContaining({ id: 42 }));
    expect(onFrame).toHaveBeenCalledWith(42, expect.objectContaining({ seq: 1 }));

    ws1.simulateServerClose(1006);
    expect(onClose).toHaveBeenCalledTimes(1);

    vi.advanceTimersByTime(1000);
    expect(ControllableWebSocket.instances).toHaveLength(2);

    ControllableWebSocket.instances[1].simulateServerClose(1006);
    vi.advanceTimersByTime(2000);
    expect(ControllableWebSocket.instances).toHaveLength(3);

    disconnect();
    vi.advanceTimersByTime(10_000);
    expect(ControllableWebSocket.instances).toHaveLength(3);
  });
});
