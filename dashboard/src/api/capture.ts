import { buildWebSocketURL, getURLAndInit, readErrorMessage } from '~/misc/request-helper';
import { trimTrailingSlash } from '~/misc/utils';
import { ClashAPIConfig } from '~/types';

export type CaptureStatus = {
  capture_enabled: boolean;
  mitm_enabled: boolean;
  ca_fingerprint: string | null;
  ca_ready: boolean;
  ca_source?: 'cert.db' | 'file' | string;
  hosts_count: number;
  rules_count: number;
  captured_count: number;
  max_entries: number;
};

export type CaptureStatusPatch = {
  capture_enabled?: boolean;
  mitm_enabled?: boolean;
};

export type CaInfo = {
  source: 'cert.db' | 'file' | string;
  common_name: string;
  fingerprint: string | null;
  not_before: string | null;
  not_after: string | null;
  ready: boolean;
};

export type RewriteDiff = {
  original_url?: string;
  rewritten_url?: string;
  original_request_headers?: [string, string][];
  rewritten_request_headers?: [string, string][];
  original_request_body?: string;
  rewritten_request_body?: string;
  original_response_headers?: [string, string][];
  rewritten_response_headers?: [string, string][];
  original_response_body?: string;
  rewritten_response_body?: string;
};

export type CapturedFrame = {
  exchange_id: number;
  seq: number;
  direction: string;
  timestamp_ms: number;
  protocol_tag: string;
  opcode?: string;
  fin?: boolean;
  summary: string;
  length: number;
  payload_base64: string;
  text_preview: string | null;
};

export type CaptureFramesPage = {
  exchange_id: number;
  total: number;
  offset: number;
  limit: number;
  frames: CapturedFrame[];
};

export type CaptureSummary = {
  id: number;
  timestamp: string;
  protocol?: string;
  method: string;
  scheme: string;
  host: string;
  url: string;
  status: number;
  duration_ms: number;
  mitm: boolean;
  rewritten: boolean;
  matched_rules: string[];
  request_size: number;
  response_size: number;
  frame_count?: number;
  metadata?: Record<string, unknown> | null;
  error: string | null;
};

export type BodyEncoding = 'utf8' | 'base64' | 'none';

export type CapturedExchange = CaptureSummary & {
  request_headers: [string, string][];
  response_headers: [string, string][];
  request_body: string | null;
  request_body_encoding: BodyEncoding;
  request_body_truncated: boolean;
  response_body: string | null;
  response_body_encoding: BodyEncoding;
  response_body_truncated: boolean;
  rewrite_diff?: RewriteDiff | null;
};

export type CaptureRequestsQuery = {
  q?: string;
  protocol?: string;
  host?: string;
  method?: string;
  status?: number;
  mitm?: boolean;
  rewritten?: boolean;
  before_id?: number;
  limit?: number;
};

export type CaptureRequestsResponse = {
  requests: CaptureSummary[];
};

export type DynamicMitmHosts = {
  hosts: string[];
  excluded_hosts: string[];
};

export type MitmHostsView = {
  hosts: string[];
  excluded_hosts: string[];
  static_hosts: string[];
  static_excluded_hosts: string[];
};

export type DynamicMitmRule = {
  id: number;
  name: string;
  rule: string | null;
  kind: string | null;
  pattern: string | null;
  action: string | null;
  target: string | null;
  value: string | null;
  enabled: boolean;
  priority: number;
  note: string | null;
  created_at: number;
  updated_at: number;
};

export type CreateMitmRule = {
  name?: string;
  rule?: string;
  kind?: string;
  pattern?: string;
  action?: string;
  target?: string;
  value?: string;
  enabled?: boolean;
  priority?: number;
  note?: string;
};

export type UpdateMitmRule = {
  name?: string;
  rule?: string;
  kind?: string;
  pattern?: string;
  action?: string;
  target?: string;
  value?: string;
  enabled?: boolean;
  priority?: number;
  note?: string;
};

export type MitmRulesResponse = {
  rules: DynamicMitmRule[];
};

export type DynamicRouteRule = {
  id: number;
  rule: string;
  enabled: boolean;
  priority: number;
  slot: string;
  note: string | null;
  created_at: number;
  updated_at: number;
};

export type RouteRulesView = {
  slots: string[];
  rules: DynamicRouteRule[];
};

export type RouteSlotsResponse = {
  slots: string[];
};

export type CreateRouteRule = {
  rule: string;
  slot?: string;
  enabled?: boolean;
  priority?: number;
  note?: string;
};

export type UpdateRouteRule = {
  rule?: string;
  slot?: string;
  enabled?: boolean;
  priority?: number;
  note?: string | null;
};

export class CaptureApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'CaptureApiError';
    this.status = status;
  }
}

export function isCaptureUnsupportedError(err: unknown): boolean {
  return err instanceof CaptureApiError && (err.status === 404 || err.status === 501);
}

function endpointURL(apiConfig: ClashAPIConfig, path: string): string {
  return `${trimTrailingSlash(apiConfig.baseURL)}${path}`;
}

async function fetchJson<T>(
  apiConfig: ClashAPIConfig,
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const { init } = getURLAndInit(apiConfig);
  const res = await fetch(endpointURL(apiConfig, path), {
    ...init,
    ...options,
    headers: {
      ...init.headers,
      ...options.headers,
    },
  });
  if (!res.ok) {
    throw new CaptureApiError(res.status, await readErrorMessage(res));
  }
  return (await res.json()) as T;
}

async function fetchVoid(
  apiConfig: ClashAPIConfig,
  path: string,
  options: RequestInit = {},
): Promise<void> {
  const { init } = getURLAndInit(apiConfig);
  const res = await fetch(endpointURL(apiConfig, path), {
    ...init,
    ...options,
    headers: {
      ...init.headers,
      ...options.headers,
    },
  });
  if (!res.ok) {
    throw new CaptureApiError(res.status, await readErrorMessage(res));
  }
}

/* ---------- Capture & Frames ---------- */

export async function fetchCaptureStatus(
  apiConfig: ClashAPIConfig,
  signal?: AbortSignal,
): Promise<CaptureStatus> {
  return fetchJson<CaptureStatus>(apiConfig, '/capture/status', { signal });
}

export async function patchCaptureStatus(
  apiConfig: ClashAPIConfig,
  patch: CaptureStatusPatch,
): Promise<CaptureStatus> {
  return fetchJson<CaptureStatus>(apiConfig, '/capture/status', {
    method: 'PATCH',
    body: JSON.stringify(patch),
  });
}

export async function fetchCaptureRequests(
  apiConfig: ClashAPIConfig,
  query: CaptureRequestsQuery = {},
  signal?: AbortSignal,
): Promise<CaptureRequestsResponse> {
  const params = new URLSearchParams();
  if (query.q) params.set('q', query.q);
  if (query.protocol) params.set('protocol', query.protocol);
  if (query.host) params.set('host', query.host);
  if (query.method) params.set('method', query.method);
  if (query.status !== undefined) params.set('status', String(query.status));
  if (query.mitm !== undefined) params.set('mitm', String(query.mitm));
  if (query.rewritten !== undefined) params.set('rewritten', String(query.rewritten));
  if (query.before_id !== undefined) params.set('before_id', String(query.before_id));
  if (query.limit !== undefined) params.set('limit', String(query.limit));

  const qs = params.toString();
  return fetchJson<CaptureRequestsResponse>(apiConfig, `/capture/requests${qs ? `?${qs}` : ''}`, {
    signal,
  });
}

export async function fetchCaptureRequestDetail(
  apiConfig: ClashAPIConfig,
  id: number,
  signal?: AbortSignal,
): Promise<CapturedExchange> {
  return fetchJson<CapturedExchange>(apiConfig, `/capture/requests/${encodeURIComponent(id)}`, {
    signal,
  });
}

export async function fetchCaptureRequestFrames(
  apiConfig: ClashAPIConfig,
  id: number,
  params: { offset?: number; limit?: number } = {},
  signal?: AbortSignal,
): Promise<CaptureFramesPage> {
  const sp = new URLSearchParams();
  if (params.offset !== undefined) sp.set('offset', String(params.offset));
  if (params.limit !== undefined) sp.set('limit', String(params.limit));
  const qs = sp.toString();
  return fetchJson<CaptureFramesPage>(
    apiConfig,
    `/capture/requests/${encodeURIComponent(id)}/frames${qs ? `?${qs}` : ''}`,
    { signal },
  );
}

export async function clearCaptureRequests(apiConfig: ClashAPIConfig): Promise<void> {
  return fetchVoid(apiConfig, '/capture/requests', { method: 'DELETE' });
}

/* ---------- CA Cert Management ---------- */

export async function fetchMitmCaInfo(
  apiConfig: ClashAPIConfig,
  signal?: AbortSignal,
): Promise<CaInfo> {
  return fetchJson<CaInfo>(apiConfig, '/mitm/ca', { signal });
}

export async function regenerateMitmCa(apiConfig: ClashAPIConfig): Promise<CaInfo> {
  return fetchJson<CaInfo>(apiConfig, '/mitm/ca/regenerate', { method: 'POST' });
}

export async function downloadMitmCa(apiConfig: ClashAPIConfig): Promise<void> {
  const headers: Record<string, string> = {};
  if (apiConfig.secret) {
    headers['Authorization'] = `Bearer ${apiConfig.secret}`;
  }
  const res = await fetch(endpointURL(apiConfig, '/mitm/ca.crt'), { headers });
  if (!res.ok) {
    throw new CaptureApiError(res.status, await readErrorMessage(res));
  }
  const blob = await res.blob();
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = 'calibox-mitm-ca.crt';
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  try {
    anchor.click();
  } finally {
    document.body.removeChild(anchor);
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  }
}

/* ---------- Dynamic MITM Hosts & Rewrite Rules (mitm.db) ---------- */

export async function fetchMitmHosts(
  apiConfig: ClashAPIConfig,
  signal?: AbortSignal,
): Promise<MitmHostsView> {
  return fetchJson<MitmHostsView>(apiConfig, '/mitm/hosts', { signal });
}

export async function putMitmHosts(
  apiConfig: ClashAPIConfig,
  body: DynamicMitmHosts,
): Promise<MitmHostsView> {
  return fetchJson<MitmHostsView>(apiConfig, '/mitm/hosts', {
    method: 'PUT',
    body: JSON.stringify(body),
  });
}

export async function fetchMitmRules(
  apiConfig: ClashAPIConfig,
  signal?: AbortSignal,
): Promise<MitmRulesResponse> {
  return fetchJson<MitmRulesResponse>(apiConfig, '/mitm/rules', { signal });
}

export async function createMitmRule(
  apiConfig: ClashAPIConfig,
  body: CreateMitmRule,
): Promise<DynamicMitmRule> {
  return fetchJson<DynamicMitmRule>(apiConfig, '/mitm/rules', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export async function updateMitmRule(
  apiConfig: ClashAPIConfig,
  id: number,
  body: UpdateMitmRule,
): Promise<DynamicMitmRule> {
  return fetchJson<DynamicMitmRule>(apiConfig, `/mitm/rules/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify(body),
  });
}

export async function deleteMitmRule(apiConfig: ClashAPIConfig, id: number): Promise<void> {
  return fetchVoid(apiConfig, `/mitm/rules/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

/* ---------- Dynamic Route Rules with Named SLOTs (route.db) ---------- */

export async function fetchRouteSlots(
  apiConfig: ClashAPIConfig,
  signal?: AbortSignal,
): Promise<RouteSlotsResponse> {
  return fetchJson<RouteSlotsResponse>(apiConfig, '/route/slots', { signal });
}

export async function fetchRouteRules(
  apiConfig: ClashAPIConfig,
  signal?: AbortSignal,
): Promise<RouteRulesView> {
  return fetchJson<RouteRulesView>(apiConfig, '/route/rules', { signal });
}

export async function createRouteRule(
  apiConfig: ClashAPIConfig,
  body: CreateRouteRule,
): Promise<DynamicRouteRule> {
  return fetchJson<DynamicRouteRule>(apiConfig, '/route/rules', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export async function updateRouteRule(
  apiConfig: ClashAPIConfig,
  id: number,
  body: UpdateRouteRule,
): Promise<DynamicRouteRule> {
  return fetchJson<DynamicRouteRule>(apiConfig, `/route/rules/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify(body),
  });
}

export async function deleteRouteRule(apiConfig: ClashAPIConfig, id: number): Promise<void> {
  return fetchVoid(apiConfig, `/route/rules/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

/* ---------- Capture WebSocket Stream ---------- */

export type CaptureWsHandlers = {
  onExchange?: (item: CaptureSummary) => void;
  onFrame?: (exchangeId: number, frame: CapturedFrame) => void;
  onMessage?: (item: CaptureSummary) => void;
  onOpen?: () => void;
  onClose?: () => void;
  onError?: () => void;
};

const RECONNECT_BASE_DELAY_MS = 1000;
const RECONNECT_MAX_DELAY_MS = 8000;

export function connectCaptureWs(
  apiConfig: ClashAPIConfig,
  handlers: CaptureWsHandlers,
): () => void {
  let disposed = false;
  let ws: WebSocket | undefined;
  let reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  let attempts = 0;

  const clearTimer = () => {
    if (reconnectTimer !== undefined) {
      clearTimeout(reconnectTimer);
      reconnectTimer = undefined;
    }
  };

  const emitExchange = (item: CaptureSummary) => {
    handlers.onExchange?.(item);
    handlers.onMessage?.(item);
  };

  const open = () => {
    if (disposed) return;
    clearTimer();

    let url: string;
    try {
      url = buildWebSocketURL(apiConfig, '/capture/ws');
    } catch {
      handlers.onError?.();
      return;
    }

    const socket = new WebSocket(url);
    ws = socket;

    socket.addEventListener('open', () => {
      if (disposed || ws !== socket) return;
      attempts = 0;
      handlers.onOpen?.();
    });

    socket.addEventListener('message', (event) => {
      if (disposed || ws !== socket) return;
      if (typeof event.data !== 'string') return;
      try {
        const parsed = JSON.parse(event.data) as Record<string, unknown>;
        if (!parsed || typeof parsed !== 'object') return;

        // Typed envelope: { type: "exchange", data: CaptureSummary }
        if (parsed.type === 'exchange' && parsed.data && typeof parsed.data === 'object') {
          const data = parsed.data as CaptureSummary;
          if (typeof data.id === 'number') {
            emitExchange(data);
          }
          return;
        }

        // Typed envelope: { type: "frame", exchange_id: number, data: CapturedFrame }
        if (parsed.type === 'frame' && parsed.data && typeof parsed.data === 'object') {
          const frame = parsed.data as CapturedFrame;
          const exchangeId =
            typeof parsed.exchange_id === 'number'
              ? parsed.exchange_id
              : typeof frame.exchange_id === 'number'
                ? frame.exchange_id
                : null;
          if (exchangeId !== null && typeof frame.seq === 'number') {
            handlers.onFrame?.(exchangeId, frame);
          }
          return;
        }

        // Legacy untyped CaptureSummary fallback
        if (typeof parsed.id === 'number') {
          emitExchange(parsed as unknown as CaptureSummary);
        }
      } catch (err) {
        console.error('Failed to parse /capture/ws payload', err);
      }
    });

    socket.addEventListener('error', () => {
      if (disposed || ws !== socket) return;
      handlers.onError?.();
    });

    socket.addEventListener('close', () => {
      if (ws === socket) {
        ws = undefined;
      }
      if (disposed) return;
      handlers.onClose?.();
      if (reconnectTimer === undefined) {
        const delay = Math.min(RECONNECT_BASE_DELAY_MS * 2 ** attempts, RECONNECT_MAX_DELAY_MS);
        attempts += 1;
        reconnectTimer = setTimeout(() => {
          reconnectTimer = undefined;
          if (!disposed) open();
        }, delay);
      }
    });
  };

  open();

  return function disconnect() {
    disposed = true;
    clearTimer();
    const socket = ws;
    ws = undefined;
    if (socket) {
      try {
        socket.close();
      } catch {
        // ignore close errors
      }
    }
  };
}
