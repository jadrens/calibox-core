export class ApiHttpError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiHttpError';
    this.status = status;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  get isConflict(): boolean {
    return this.status === 409;
  }
}

export interface VersionResponse {
  version: string;
  premium?: boolean;
  meta?: boolean;
}

export interface RuntimeWarningItem {
  code: string;
  severity: string;
  feature: string;
  target: string;
  'required-caps': string[];
  action: string;
  from?: string;
  to?: string;
  message: string;
}

export interface WarningsResponse {
  warnings: RuntimeWarningItem[];
  capabilities?: Record<string, boolean>;
}

export interface UserRuntimeSnapshot {
  name: string;
  id: string | null;
  upload: number;
  download: number;
  limit: number | null;
  remaining: number | null;
  active: number;
}

export interface UsersResponse {
  users: Record<string, UserRuntimeSnapshot>;
}

export interface StatsBucket {
  key: string;
  upload: number;
  download: number;
  connections: number;
  active: number;
}

export interface StatsResponse {
  startedAt: string;
  config: {
    persist: boolean;
    history: boolean;
    users: boolean;
    connections: boolean;
    apps: boolean;
  };
  uploadTotal: number;
  downloadTotal: number;
  up: number;
  down: number;
  activeConnections: number;
  closedConnections: number;
  totalConnections: number;
  inbounds: StatsBucket[];
  outbounds: StatsBucket[];
  users: StatsBucket[];
  domains: StatsBucket[];
}

export interface StatsHistoryPoint {
  start: string;
  upload: number;
  download: number;
  connections: number;
}

export interface StatsHistoryKeyTotal {
  key: string;
  upload: number;
  download: number;
  connections: number;
}

export interface StatsHistoryResponse {
  enabled: boolean;
  persist: boolean;
  step: '5m' | '1h' | '1d';
  from: string;
  to: string;
  first: string | null;
  startedAt: string;
  upload: number;
  download: number;
  connections: number;
  points: StatsHistoryPoint[];
  keys?: StatsHistoryKeyTotal[];
}

export interface ConnectionMetadata {
  network: string;
  type: string;
  inboundName?: string;
  user: string | null;
  protocol: string | null;
  host: string;
  sniffHost?: string;
  destinationIP: string;
  destinationPort: string;
  sourceIP: string;
  sourcePort: string;
  process?: string;
}

export interface ConnectionItem {
  id: string;
  start: string;
  metadata: ConnectionMetadata;
  chains: string[];
  rule: string;
  rulePayload: string;
  upload: number;
  download: number;
}

export interface ConnectionsSnapshot {
  uploadTotal: number;
  downloadTotal: number;
  inbounds?: Record<string, { upload: number; download: number }>;
  outbounds?: Record<string, { upload: number; download: number }>;
  connections: ConnectionItem[];
}

export interface TrafficTick {
  up: number;
  down: number;
  upTotal?: number;
  downTotal?: number;
}

export interface MemoryTick {
  inuse: number;
  oslimit: number;
}

export interface LogMessage {
  type: 'debug' | 'info' | 'warning' | 'error';
  payload: string;
}

export interface ConfigFileSnapshot {
  content: string;
  revision: string;
  writable: boolean;
}

export interface PutConfigFilePayload {
  content: string;
  revision: string;
  apply: boolean;
}

export interface PutConfigFileResult {
  revision: string;
}

export interface StatsHistoryQuery {
  scope?: 'all' | 'runtime';
  step?: '5m' | '1h' | '1d';
  by?: 'users' | 'inbounds' | 'outbounds' | 'domains';
  key?: string;
  from?: string;
  to?: string;
  limit?: number;
}

/**
 * Builds an HTTP REST URL. Secrets are strictly forbidden in HTTP URLs.
 */
export function buildHttpUrl(
  baseUrl: string,
  path: string,
  params?: Record<string, string | number | undefined>,
): string {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const cleanPath = path.startsWith('/') ? path : `/${path}`;
  const url = new URL(`${cleanBase}${cleanPath}`);
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (k === 'token' || k === 'secret') {
        throw new Error('Refusing to place credentials in HTTP query parameters');
      }
      if (v !== undefined && v !== '') {
        url.searchParams.set(k, String(v));
      }
    }
  }
  return url.toString();
}

/**
 * Builds a WebSocket URL, passing `?token=<secret>` exclusively for the WebSocket handshake.
 */
export function buildWsUrl(
  baseUrl: string,
  path: string,
  secret: string,
  params?: Record<string, string | number | undefined>,
): string {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const cleanPath = path.startsWith('/') ? path : `/${path}`;
  const url = new URL(`${cleanBase}${cleanPath}`);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== '') {
        url.searchParams.set(k, String(v));
      }
    }
  }
  if (secret) {
    url.searchParams.set('token', secret);
  }
  return url.toString();
}

export class ServerApiClient {
  readonly baseUrl: string;
  readonly secret: string;

  constructor(baseUrl: string, secret: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.secret = secret;
  }

  private async request<T>(
    method: string,
    path: string,
    options?: {
      params?: Record<string, string | number | undefined>;
      body?: unknown;
    },
  ): Promise<T> {
    const url = buildHttpUrl(this.baseUrl, path, options?.params);
    const headers: Record<string, string> = {};
    if (this.secret) {
      headers.Authorization = `Bearer ${this.secret}`;
    }
    let bodyText: string | undefined;
    if (options?.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      bodyText = JSON.stringify(options.body);
    }

    const res = await globalThis.fetch(url, {
      method,
      headers,
      body: bodyText,
    });

    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const text = await res.text();
        if (text) {
          try {
            const parsed = JSON.parse(text) as { message?: unknown };
            if (typeof parsed?.message === 'string' && parsed.message.trim()) {
              msg = parsed.message.trim();
            } else {
              msg = text.slice(0, 300);
            }
          } catch {
            msg = text.slice(0, 300);
          }
        }
      } catch {}
      throw new ApiHttpError(res.status, msg);
    }

    if (res.status === 204) {
      return undefined as T;
    }
    return (await res.json()) as T;
  }

  getVersion(): Promise<VersionResponse> {
    return this.request<VersionResponse>('GET', '/version');
  }

  getWarnings(): Promise<WarningsResponse> {
    return this.request<WarningsResponse>('GET', '/warnings');
  }

  getUsers(): Promise<UsersResponse> {
    return this.request<UsersResponse>('GET', '/users');
  }

  getStats(scope: 'all' | 'runtime' = 'all'): Promise<StatsResponse> {
    return this.request<StatsResponse>('GET', '/stats', { params: { scope } });
  }

  resetStats(): Promise<void> {
    return this.request<void>('DELETE', '/stats');
  }

  getStatsHistory(query: StatsHistoryQuery): Promise<StatsHistoryResponse> {
    return this.request<StatsHistoryResponse>('GET', '/stats/history', {
      params: {
        scope: query.scope,
        step: query.step,
        by: query.by,
        key: query.key,
        from: query.from,
        to: query.to,
        limit: query.limit,
      },
    });
  }

  clearStatsHistory(): Promise<void> {
    return this.request<void>('DELETE', '/stats/history');
  }

  getConnectionsSnapshot(): Promise<ConnectionsSnapshot> {
    return this.request<ConnectionsSnapshot>('GET', '/connections');
  }

  closeConnection(id: string): Promise<void> {
    return this.request<void>('DELETE', `/connections/${encodeURIComponent(id)}`);
  }

  closeAllConnections(): Promise<void> {
    return this.request<void>('DELETE', '/connections');
  }

  getConfigFile(): Promise<ConfigFileSnapshot> {
    return this.request<ConfigFileSnapshot>('GET', '/config/file');
  }

  checkConfigFile(content: string): Promise<void> {
    return this.request<void>('POST', '/config/file/check', {
      body: { content },
    });
  }

  putConfigFile(payload: PutConfigFilePayload): Promise<PutConfigFileResult> {
    return this.request<PutConfigFileResult>('PUT', '/config/file', {
      body: payload,
    });
  }

  subscribeWebSocket<T>(
    path: string,
    params: Record<string, string | number | undefined>,
    onMessage: (data: T) => void,
    onStateChange?: (connected: boolean) => void,
  ): () => void {
    let closed = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

    const connect = () => {
      if (closed || typeof WebSocket === 'undefined') return;
      const url = buildWsUrl(this.baseUrl, path, this.secret, params);
      try {
        ws = new WebSocket(url);
      } catch {
        onStateChange?.(false);
        reconnectTimer = setTimeout(connect, 2000);
        return;
      }

      ws.addEventListener('open', () => {
        if (!closed) onStateChange?.(true);
      });

      ws.addEventListener('message', (event) => {
        if (closed || typeof event.data !== 'string') return;
        try {
          const parsed = JSON.parse(event.data) as T;
          onMessage(parsed);
        } catch {}
      });

      const scheduleReconnect = () => {
        if (closed) return;
        onStateChange?.(false);
        if (reconnectTimer === null) {
          reconnectTimer = setTimeout(() => {
            reconnectTimer = null;
            connect();
          }, 2000);
        }
      };

      ws.addEventListener('close', scheduleReconnect);
      ws.addEventListener('error', () => {
        try {
          ws?.close();
        } catch {}
      });
    };

    connect();

    return () => {
      closed = true;
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
      }
      try {
        ws?.close();
      } catch {}
    };
  }
}
