import { ClashAPIConfig } from '~/types';

import { buildWebSocketURL, getURLAndInit } from '../misc/request-helper';

const endpoint = '/connections';

interface Subscriber {
  listener: ConnectionsListener; // on data received, listener will be called with data
  onClose?: () => void; // on stream closed, onClose will be called
}

const subscribers: Subscriber[] = [];

// see also https://github.com/Dreamacro/clash/blob/dev/constant/metadata.go#L41
type UUID = string;
type ConnNetwork = 'tcp' | 'udp';
type ConnType = 'HTTP' | 'HTTP Connect' | 'Socks5' | 'Redir' | 'Unknown';
export type ConnectionItem = {
  id: UUID;
  metadata: {
    network: ConnNetwork;
    type: ConnType;
    sourceIP: string;
    destinationIP: string;
    remoteDestination: string;
    sourcePort: string;
    destinationPort: string;
    host: string;
    process?: string;
    processPath?: string;
    sniffHost?: string;
  };
  upload: number;
  download: number;
  // e.g. "2019-11-30T22:48:13.416668+08:00",
  start: string;
  chains: string[];
  // e.g. 'Match', 'DomainKeyword'
  rule: string;
  rulePayload?: string;
};
export type ConnectionsData = {
  downloadTotal: number;
  uploadTotal: number;
  connections: Array<ConnectionItem>;
};
type ConnectionsListener = (data: ConnectionsData) => void;

function appendData(s: string) {
  let o: ConnectionsData;
  try {
    o = JSON.parse(s);
  } catch (err) {
    console.error('Failed to parse /connections payload', err);
    return;
  }
  if (!o || typeof o !== 'object') return;

  o.connections?.forEach((conn) => {
    const m = conn.metadata;
    if (m && m.process == null && m.processPath != null) {
      m.process = m.processPath.replace(/^.*[/\\](.*)$/, '$1');
    }
  });
  [...subscribers].forEach((sub) => sub.listener(o));
}

type UnsubscribeFn = () => void;

let activeWs: WebSocket | undefined;
let activeBaseURL: string | undefined;
let activeSecret: string | undefined;

function closeActiveSocket() {
  const socket = activeWs;
  activeWs = undefined;
  activeBaseURL = undefined;
  activeSecret = undefined;
  if (socket) {
    try {
      socket.close();
    } catch {
      // ignore close errors
    }
  }
}

export function fetchData(
  apiConfig: ClashAPIConfig,
  listener?: ConnectionsListener,
  onClose?: () => void,
): UnsubscribeFn | void {
  const nextBaseURL = apiConfig.baseURL;
  const nextSecret = apiConfig.secret ?? '';
  const isLive =
    activeWs !== undefined &&
    (activeWs.readyState === WebSocket.CONNECTING || activeWs.readyState === WebSocket.OPEN);
  const sameBackend = activeBaseURL === nextBaseURL && activeSecret === nextSecret;

  if (isLive && sameBackend) {
    if (listener) {
      return subscribe({
        listener,
        onClose,
      });
    }
    return;
  }

  if (!sameBackend && subscribers.length > 0) {
    subscribers.splice(0, subscribers.length);
  }
  closeActiveSocket();

  let ws: WebSocket;
  try {
    const url = buildWebSocketURL(apiConfig, endpoint);
    ws = new WebSocket(url);
  } catch {
    if (onClose) {
      setTimeout(onClose, 0);
    }
    return;
  }
  activeWs = ws;
  activeBaseURL = nextBaseURL;
  activeSecret = nextSecret;

  const handleDisconnect = () => {
    if (activeWs !== ws) return;
    activeWs = undefined;
    activeBaseURL = undefined;
    activeSecret = undefined;
    const currentSubscribers = subscribers.splice(0, subscribers.length);
    currentSubscribers.forEach((sub) => sub.onClose?.());
  };

  ws.addEventListener('error', () => {
    try {
      ws.close();
    } catch {
      // ignore close errors
    }
    handleDisconnect();
  });
  ws.addEventListener('close', handleDisconnect);
  ws.addEventListener('message', (event) => {
    if (activeWs !== ws) return;
    if (typeof event.data === 'string') {
      appendData(event.data);
    }
  });

  if (listener) {
    return subscribe({
      listener,
      onClose,
    });
  }
}

function subscribe(subscriber: Subscriber): UnsubscribeFn {
  subscribers.push(subscriber);
  let subscribed = true;
  return function unsubscribe() {
    if (!subscribed) return;
    subscribed = false;
    const idx = subscribers.indexOf(subscriber);
    if (idx >= 0) {
      subscribers.splice(idx, 1);
    }
    if (subscribers.length === 0) {
      closeActiveSocket();
    }
  };
}

export async function closeAllConnections(apiConfig: ClashAPIConfig) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(url + endpoint, { ...init, method: 'DELETE' });
}

export async function fetchConns(apiConfig: ClashAPIConfig) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(url + endpoint, { ...init });
}

export async function closeConnById(apiConfig: ClashAPIConfig, id: string) {
  const { url: baseURL, init } = getURLAndInit(apiConfig);
  const url = `${baseURL}${endpoint}/${id}`;
  return await fetch(url, { ...init, method: 'DELETE' });
}
