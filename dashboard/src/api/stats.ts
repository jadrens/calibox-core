import { buildWebSocketURL, getURLAndInit, readErrorMessage } from '~/misc/request-helper';
import { ClashAPIConfig } from '~/types';

const statsEndpoint = '/stats';
const trafficEndpoint = '/traffic';
const memoryEndpoint = '/memory';

/** all 含 stat.db 中保存的流量，runtime 只算内核本次启动以来 */
export type StatsScope = 'all' | 'runtime';

export type StatsConfigFlags = {
  persist: boolean;
  history: boolean;
  users: boolean;
  connections: boolean;
  apps: boolean;
};

export type StatsBucket = {
  key: string;
  upload: number;
  download: number;
  connections: number;
  active: number;
  uid?: number | null;
  process?: string;
};

export type StatsResponse = {
  config: StatsConfigFlags;
  startedAt?: string;
  uploadTotal: number;
  downloadTotal: number;
  up: number;
  down: number;
  activeConnections: number;
  closedConnections: number;
  totalConnections: number;
  outbounds: StatsBucket[];
  inbounds: StatsBucket[];
  apps: StatsBucket[];
  users: StatsBucket[];
  domains: StatsBucket[];
};

export type StatsFetchResult =
  | { supported: true; data: StatsResponse }
  | { supported: false; data: null };

export type TrafficSample = {
  up: number;
  down: number;
  upTotal?: number;
  downTotal?: number;
};

export type MemorySample = {
  inuse: number;
  oslimit: number;
};

function toFiniteNumber(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) ? Math.max(0, value) : 0;
}

function normalizeBuckets(raw: unknown): StatsBucket[] {
  if (!Array.isArray(raw)) return [];
  const list: StatsBucket[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const key = typeof obj.key === 'string' ? obj.key : '';
    if (!key) continue;
    const bucket: StatsBucket = {
      key,
      upload: toFiniteNumber(obj.upload),
      download: toFiniteNumber(obj.download),
      connections: toFiniteNumber(obj.connections),
      active: toFiniteNumber(obj.active),
    };
    if (typeof obj.uid === 'number' && Number.isFinite(obj.uid)) {
      bucket.uid = obj.uid;
    } else if (obj.uid === null) {
      bucket.uid = null;
    }
    if (typeof obj.process === 'string') {
      bucket.process = obj.process;
    }
    list.push(bucket);
  }
  return list;
}

function normalizeStats(raw: unknown): StatsResponse {
  const obj = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const cfgRaw =
    obj.config && typeof obj.config === 'object' ? (obj.config as Record<string, unknown>) : {};
  return {
    config: {
      persist: Boolean(cfgRaw.persist),
      history: Boolean(cfgRaw.history),
      users: Boolean(cfgRaw.users),
      connections: Boolean(cfgRaw.connections),
      apps: Boolean(cfgRaw.apps),
    },
    startedAt: typeof obj.startedAt === 'string' ? obj.startedAt : undefined,
    uploadTotal: toFiniteNumber(obj.uploadTotal),
    downloadTotal: toFiniteNumber(obj.downloadTotal),
    up: toFiniteNumber(obj.up),
    down: toFiniteNumber(obj.down),
    activeConnections: toFiniteNumber(obj.activeConnections),
    closedConnections: toFiniteNumber(obj.closedConnections),
    totalConnections: toFiniteNumber(obj.totalConnections),
    outbounds: normalizeBuckets(obj.outbounds),
    inbounds: normalizeBuckets(obj.inbounds),
    apps: normalizeBuckets(obj.apps),
    users: normalizeBuckets(obj.users),
    domains: normalizeBuckets(obj.domains),
  };
}

export async function fetchStats(
  apiConfig: ClashAPIConfig,
  scope: StatsScope,
  signal?: AbortSignal,
): Promise<StatsFetchResult> {
  const { url, init } = getURLAndInit(apiConfig);
  const res = await fetch(`${url}${statsEndpoint}?scope=${scope}`, { ...init, signal });
  if (res.status === 404 || res.status === 501) {
    return { supported: false, data: null };
  }
  if (!res.ok) {
    throw new Error(await readErrorMessage(res));
  }
  const payload: unknown = await res.json();
  return { supported: true, data: normalizeStats(payload) };
}

export async function resetStats(apiConfig: ClashAPIConfig): Promise<void> {
  const { url, init } = getURLAndInit(apiConfig);
  const res = await fetch(url + statsEndpoint, { ...init, method: 'DELETE' });
  if (!res.ok) {
    throw new Error(await readErrorMessage(res));
  }
}

function subscribeJsonStream<T>(
  apiConfig: ClashAPIConfig,
  endpoint: string,
  parse: (raw: Record<string, unknown>) => T | null,
  onData: (sample: T) => void,
): () => void {
  let closed = false;
  let socket: WebSocket | undefined;
  let reconnectTimer: ReturnType<typeof setTimeout> | undefined;

  const connect = () => {
    reconnectTimer = undefined;
    if (closed) return;
    let ws: WebSocket;
    try {
      const wsUrl = buildWebSocketURL(apiConfig, endpoint);
      ws = new WebSocket(wsUrl);
    } catch {
      return;
    }
    socket = ws;

    ws.addEventListener('message', (event) => {
      if (closed || socket !== ws || typeof event.data !== 'string') return;
      try {
        const parsed: unknown = JSON.parse(event.data);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return;
        const sample = parse(parsed as Record<string, unknown>);
        if (sample !== null) onData(sample);
      } catch {
        // Ignore malformed stream frames.
      }
    });

    ws.addEventListener('close', () => {
      if (socket !== ws) return;
      socket = undefined;
      if (!closed && reconnectTimer === undefined) {
        reconnectTimer = setTimeout(connect, 2000);
      }
    });

    ws.addEventListener('error', () => {
      try {
        ws.close();
      } catch {
        // ignore close errors
      }
    });
  };

  connect();

  return () => {
    closed = true;
    if (reconnectTimer !== undefined) {
      clearTimeout(reconnectTimer);
      reconnectTimer = undefined;
    }
    if (socket) {
      try {
        socket.close();
      } catch {
        // ignore close errors
      }
      socket = undefined;
    }
  };
}

export function subscribeTraffic(
  apiConfig: ClashAPIConfig,
  onData: (sample: TrafficSample) => void,
): () => void {
  return subscribeJsonStream<TrafficSample>(
    apiConfig,
    trafficEndpoint,
    (raw) => {
      const sample: TrafficSample = {
        up: toFiniteNumber(raw.up),
        down: toFiniteNumber(raw.down),
      };
      if (typeof raw.upTotal === 'number' && Number.isFinite(raw.upTotal)) {
        sample.upTotal = Math.max(0, raw.upTotal);
      }
      if (typeof raw.downTotal === 'number' && Number.isFinite(raw.downTotal)) {
        sample.downTotal = Math.max(0, raw.downTotal);
      }
      return sample;
    },
    onData,
  );
}

export function subscribeMemory(
  apiConfig: ClashAPIConfig,
  onData: (sample: MemorySample) => void,
): () => void {
  return subscribeJsonStream<MemorySample>(
    apiConfig,
    memoryEndpoint,
    (raw) => ({
      inuse: toFiniteNumber(raw.inuse),
      oslimit: toFiniteNumber(raw.oslimit),
    }),
    onData,
  );
}
