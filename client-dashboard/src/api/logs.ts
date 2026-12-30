import { pad0 } from '~/misc/utils';
import { Log, LogsAPIConfig } from '~/types';

import { buildLogsWebSocketURL, getURLAndInit } from '../misc/request-helper';

type AppendLogFn = (x: Log) => void;
enum WebSocketReadyState {
  Connecting = 0,
  Open = 1,
  Closing = 2,
  Closed = 3,
}

const endpoint = '/logs';
const textDecoder = new TextDecoder('utf-8');
const RECONNECT_BASE_DELAY_MS = 1000;
const RECONNECT_MAX_DELAY_MS = 5000;

const getRandomStr = () => {
  return Math.floor((1 + Math.random()) * 0x10000).toString(16);
};

let even = false;
let decoded = '';
let ws: WebSocket | undefined;
let controller: AbortController | undefined;
let usingFetchFallback = false;
let currentConnStr = '';
let manuallyStopped = false;
let reconnectAttempts = 0;
let reconnectTimer: ReturnType<typeof setTimeout> | undefined;

type UnsubscribeFn = () => void;
// the WS/fetch stream is a module-level singleton so switching away from and
// back to the Logs page doesn't tear down and re-handshake the connection —
// only unsubscribe here, the connection itself outlives any single mount
const subscribers: AppendLogFn[] = [];

function broadcast(log: Log) {
  subscribers.forEach((listener) => listener(log));
}

function appendData(s: string) {
  if (!s) return;
  let o: Partial<Log>;
  try {
    o = JSON.parse(s);
  } catch (err) {
    console.log('JSON.parse error', s);
    return;
  }
  if (!o || typeof o !== 'object' || typeof o.payload !== 'string') {
    return;
  }

  const now = new Date();
  const time = formatDate(now);
  o.time = time;
  o.id = +now - 0 + getRandomStr();
  o.even = even = !even;
  broadcast(o as Log);
}

function formatDate(d: Date) {
  // 19-03-09 12:45
  const YY = d.getFullYear() % 100;
  const MM = pad0(d.getMonth() + 1, 2);
  const dd = pad0(d.getDate(), 2);
  const HH = pad0(d.getHours(), 2);
  const mm = pad0(d.getMinutes(), 2);
  const ss = pad0(d.getSeconds(), 2);
  return `${YY}-${MM}-${dd} ${HH}:${mm}:${ss}`;
}

function shouldReconnect() {
  return !manuallyStopped && subscribers.length > 0;
}

function clearReconnectTimer() {
  if (reconnectTimer !== undefined) {
    clearTimeout(reconnectTimer);
    reconnectTimer = undefined;
  }
}

function pump(
  reader: ReadableStreamDefaultReader,
  apiConfig: LogsAPIConfig,
  signal: AbortSignal,
): Promise<void> {
  return reader.read().then(({ done, value }) => {
    const str = textDecoder.decode(value, { stream: !done });
    decoded += str;

    const splits = decoded.split('\n');

    const lastSplit = splits[splits.length - 1];

    for (let i = 0; i < splits.length - 1; i++) {
      appendData(splits[i]);
    }

    if (done) {
      if (lastSplit) appendData(lastSplit);
      decoded = '';

      console.log('GET /logs streaming done');
      usingFetchFallback = false;
      if (!signal.aborted && shouldReconnect()) {
        scheduleReconnect(apiConfig);
      }
      return;
    } else {
      decoded = lastSplit;
    }
    return pump(reader, apiConfig, signal);
  });
}

/** loose hashing of the connection configuration */
function makeConnStr(c: LogsAPIConfig) {
  const keys = Object.keys(c);
  keys.sort();
  return keys.map((k) => c[k as keyof LogsAPIConfig]).join('|');
}

function isConnectionLive() {
  return (
    (ws !== undefined &&
      (ws.readyState === WebSocketReadyState.Connecting ||
        ws.readyState === WebSocketReadyState.Open)) ||
    usingFetchFallback
  );
}

function teardown() {
  clearReconnectTimer();
  if (ws) {
    const socket = ws;
    ws = undefined;
    try {
      socket.close();
    } catch {
      // ignore close errors
    }
  }
  if (controller) {
    const ctrl = controller;
    controller = undefined;
    ctrl.abort();
  }
  usingFetchFallback = false;
  decoded = '';
}

function subscribe(listener: AppendLogFn): UnsubscribeFn {
  subscribers.push(listener);
  return function unsubscribe() {
    const idx = subscribers.indexOf(listener);
    if (idx !== -1) subscribers.splice(idx, 1);
    if (subscribers.length === 0) {
      clearReconnectTimer();
    }
  };
}

function scheduleReconnect(apiConfig: LogsAPIConfig) {
  if (reconnectTimer !== undefined || !shouldReconnect()) return;
  const connStr = makeConnStr(apiConfig);
  if (connStr !== currentConnStr) return;

  const delay = Math.min(RECONNECT_BASE_DELAY_MS * 2 ** reconnectAttempts, RECONNECT_MAX_DELAY_MS);
  reconnectAttempts += 1;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = undefined;
    if (!shouldReconnect() || isConnectionLive() || makeConnStr(apiConfig) !== currentConnStr) {
      return;
    }
    openConnection(apiConfig);
  }, delay);
}

function openConnection(apiConfig: LogsAPIConfig) {
  clearReconnectTimer();
  const url = buildLogsWebSocketURL(apiConfig, endpoint);
  const socket = new WebSocket(url);
  ws = socket;
  let opened = false;

  socket.addEventListener('open', () => {
    if (ws !== socket) return;
    opened = true;
    reconnectAttempts = 0;
  });
  socket.addEventListener('error', () => {
    if (ws !== socket) return;
    if (!opened) {
      ws = undefined;
      fetchLogsWithFetch(apiConfig);
    }
  });
  socket.addEventListener('close', () => {
    if (ws !== socket) return;
    ws = undefined;
    if (shouldReconnect() && !usingFetchFallback) {
      scheduleReconnect(apiConfig);
    }
  });
  socket.addEventListener('message', (event) => {
    if (ws !== socket) return;
    if (typeof event.data === 'string') {
      appendData(event.data);
    }
  });
}

export function fetchLogs(
  apiConfig: LogsAPIConfig,
  appendLog: AppendLogFn,
): UnsubscribeFn | undefined {
  if (apiConfig.logLevel === 'uninit') return undefined;

  manuallyStopped = false;
  const connStr = makeConnStr(apiConfig);
  if (isConnectionLive() && connStr === currentConnStr) {
    return subscribe(appendLog);
  }

  teardown();
  reconnectAttempts = 0;
  currentConnStr = connStr;
  openConnection(apiConfig);
  return subscribe(appendLog);
}

/** explicitly stop streaming, e.g. when the user hits "pause" */
export function stop() {
  manuallyStopped = true;
  reconnectAttempts = 0;
  teardown();
}

/** explicitly force a fresh connection, e.g. after changing log level or hitting "resume" */
export function reconnect(apiConfig: LogsAPIConfig) {
  manuallyStopped = false;
  reconnectAttempts = 0;
  teardown();
  currentConnStr = makeConnStr(apiConfig);
  openConnection(apiConfig);
}

function fetchLogsWithFetch(apiConfig: LogsAPIConfig) {
  if (usingFetchFallback) return;
  usingFetchFallback = true;

  const ctrl = new AbortController();
  controller = ctrl;
  const signal = ctrl.signal;

  const { url, init } = getURLAndInit(apiConfig);
  fetch(url + endpoint + '?level=' + encodeURIComponent(apiConfig.logLevel), {
    ...init,
    signal,
  }).then(
    (response) => {
      if (!response.ok || !response.body) {
        usingFetchFallback = false;
        if (!signal.aborted && response.status >= 500 && shouldReconnect()) {
          scheduleReconnect(apiConfig);
        }
        return;
      }
      reconnectAttempts = 0;
      pump(response.body.getReader(), apiConfig, signal).catch((err) => {
        usingFetchFallback = false;
        decoded = '';
        if (signal.aborted) return;
        console.log('GET /logs stream error:', err);
        if (shouldReconnect()) {
          scheduleReconnect(apiConfig);
        }
      });
    },
    (err) => {
      usingFetchFallback = false;
      if (signal.aborted) return;

      console.log('GET /logs error:', err.message);
      if (shouldReconnect()) {
        scheduleReconnect(apiConfig);
      }
    },
  );
}
