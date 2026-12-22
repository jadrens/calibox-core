import type { BodyEncoding, CaptureSummary, RewriteDiff } from '~/api/capture';
import { pad0 } from '~/misc/utils';

export const DEFAULT_MAX_ENTRIES = 500;
export const CLIENT_MAX_ENTRIES = 1000;
export const MAX_JSON_FORMAT_CHARS = 256 * 1024;
export const MAX_RENDER_BODY_CHARS = 256 * 1024;
export const MAX_HEX_DUMP_BYTES = 16 * 1024;
export const MAX_INMEM_FRAMES_UI = 1000;

export const CAPTURE_PROTOCOLS = [
  'all',
  'http',
  'https',
  'ws',
  'wss',
  'ssh',
  'tls',
  'tcp',
] as const;

export type CaptureProtocolFilter = (typeof CAPTURE_PROTOCOLS)[number];

export type StatusCategory = '2xx' | '3xx' | '4xx' | '5xx' | 'err' | 'other';

export function getExchangeProtocol(item: Pick<CaptureSummary, 'protocol' | 'scheme'>): string {
  const raw = (item.protocol || item.scheme || 'http').trim().toLowerCase();
  return raw || 'http';
}

export function isStreamingProtocol(protocol: string): boolean {
  const p = protocol.toLowerCase();
  return p === 'ws' || p === 'wss' || p === 'ssh' || p === 'tls' || p === 'tcp';
}

export function getStatusCategory(status: number, error: string | null): StatusCategory {
  if (error) return 'err';
  if (status >= 200 && status < 300) return '2xx';
  if (status >= 300 && status < 400) return '3xx';
  if (status >= 400 && status < 500) return '4xx';
  if (status >= 500) return '5xx';
  return 'other';
}

export function extractHostAndPath(item: CaptureSummary): { host: string; path: string } {
  try {
    const parsed = new URL(item.url);
    const path = `${parsed.pathname}${parsed.search}` || '/';
    return {
      host: item.host || parsed.host,
      path,
    };
  } catch {
    return {
      host: item.host || item.url,
      path: item.url.startsWith('/') ? item.url : '',
    };
  }
}

export function formatCaptureTime(timestamp: string): string {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return timestamp;
  const hh = pad0(date.getHours(), 2);
  const mm = pad0(date.getMinutes(), 2);
  const ss = pad0(date.getSeconds(), 2);
  const ms = pad0(date.getMilliseconds(), 3);
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function formatTimestampMs(ms: number): string {
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return String(ms);
  const hh = pad0(date.getHours(), 2);
  const mm = pad0(date.getMinutes(), 2);
  const ss = pad0(date.getSeconds(), 2);
  const milli = pad0(date.getMilliseconds(), 3);
  return `${hh}:${mm}:${ss}.${milli}`;
}

export function formatCaDate(rfc3339: string | null | undefined): string {
  if (!rfc3339) return '';
  const date = new Date(rfc3339);
  if (Number.isNaN(date.getTime())) return rfc3339;
  const y = date.getFullYear();
  const m = pad0(date.getMonth() + 1, 2);
  const d = pad0(date.getDate(), 2);
  return `${y}-${m}-${d}`;
}

export function formatFingerprint(fingerprint: string | null): string {
  if (!fingerprint) return '';
  if (fingerprint.length <= 20) return fingerprint;
  return `${fingerprint.slice(0, 12)}…${fingerprint.slice(-6)}`;
}

function hasJsonContentType(headers: [string, string][]): boolean {
  for (const [name, value] of headers) {
    if (name.toLowerCase() === 'content-type' && value.toLowerCase().includes('json')) {
      return true;
    }
  }
  return false;
}

export function formatBodyText(
  body: string | null,
  encoding: BodyEncoding,
  headers: [string, string][],
): { text: string; isJson: boolean; previewTruncated: boolean } {
  if (encoding === 'none' || body === null || body === '') {
    return { text: '', isJson: false, previewTruncated: false };
  }
  if (encoding === 'base64') {
    if (body.length > MAX_RENDER_BODY_CHARS) {
      return {
        text: `${body.slice(0, MAX_RENDER_BODY_CHARS)}\n…`,
        isJson: false,
        previewTruncated: true,
      };
    }
    return { text: body, isJson: false, previewTruncated: false };
  }

  let output = body;
  let isJson = false;
  if (body.length <= MAX_JSON_FORMAT_CHARS) {
    const trimmed = body.trim();
    const looksJson =
      hasJsonContentType(headers) ||
      (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']'));

    if (looksJson) {
      try {
        const parsed = JSON.parse(trimmed);
        output = JSON.stringify(parsed, null, 2);
        isJson = true;
      } catch {
        // Fall back to plain UTF-8 text when JSON is truncated or malformed
      }
    }
  }

  if (output.length > MAX_RENDER_BODY_CHARS) {
    return {
      text: `${output.slice(0, MAX_RENDER_BODY_CHARS)}\n…`,
      isJson,
      previewTruncated: true,
    };
  }

  return { text: output, isJson, previewTruncated: false };
}

export function capTextForRender(text: string | null | undefined): {
  text: string;
  truncated: boolean;
} {
  if (!text) return { text: '', truncated: false };
  if (text.length <= MAX_RENDER_BODY_CHARS) {
    return { text, truncated: false };
  }
  return {
    text: `${text.slice(0, MAX_RENDER_BODY_CHARS)}\n…`,
    truncated: true,
  };
}

export function hasRewriteDiff(diff: RewriteDiff | null | undefined): boolean {
  if (!diff) return false;
  return Boolean(
    diff.original_url !== undefined ||
    diff.rewritten_url !== undefined ||
    diff.original_request_headers !== undefined ||
    diff.rewritten_request_headers !== undefined ||
    diff.original_request_body !== undefined ||
    diff.rewritten_request_body !== undefined ||
    diff.original_response_headers !== undefined ||
    diff.rewritten_response_headers !== undefined ||
    diff.original_response_body !== undefined ||
    diff.rewritten_response_body !== undefined,
  );
}

export type HexDumpRow = {
  offset: string;
  hexLeft: string;
  hexRight: string;
  ascii: string;
};

export function decodeBase64Capped(
  b64: string,
  maxBytes = MAX_HEX_DUMP_BYTES,
): { bytes: Uint8Array; truncated: boolean; totalDecoded: number } {
  if (!b64) {
    return { bytes: new Uint8Array(0), truncated: false, totalDecoded: 0 };
  }
  try {
    // 4 base64 chars decode to 3 bytes; slice slightly above cap on a 4-char boundary
    const maxB64Chars = Math.ceil((maxBytes + 3) / 3) * 4;
    const isSliceCapped = b64.length > maxB64Chars;
    const slice = isSliceCapped ? b64.slice(0, maxB64Chars) : b64;
    const bin = atob(slice);
    const totalDecoded = isSliceCapped ? Math.floor((b64.length * 3) / 4) : bin.length;
    const len = Math.min(bin.length, maxBytes);
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    return {
      bytes,
      truncated: isSliceCapped || bin.length > maxBytes,
      totalDecoded,
    };
  } catch {
    return { bytes: new Uint8Array(0), truncated: false, totalDecoded: 0 };
  }
}

export function buildHexDumpRows(bytes: Uint8Array): HexDumpRow[] {
  const rows: HexDumpRow[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const leftParts: string[] = [];
    const rightParts: string[] = [];
    let ascii = '';
    for (let i = 0; i < 16; i += 1) {
      const idx = offset + i;
      if (idx < bytes.length) {
        const b = bytes[idx];
        const hex = b.toString(16).padStart(2, '0');
        if (i < 8) leftParts.push(hex);
        else rightParts.push(hex);
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
      } else {
        if (i < 8) leftParts.push('  ');
        else rightParts.push('  ');
        ascii += ' ';
      }
    }
    rows.push({
      offset: offset.toString(16).padStart(8, '0'),
      hexLeft: leftParts.join(' '),
      hexRight: rightParts.join(' '),
      ascii,
    });
  }
  return rows;
}

export function formatFrameDirection(dir: string): { label: string; isC2S: boolean } {
  const norm = dir.trim().toLowerCase();
  if (norm === 'c2s' || norm === 'client_to_server' || norm === 'out' || norm === 'tx') {
    return { label: 'C→S', isC2S: true };
  }
  return { label: 'S→C', isC2S: false };
}

export function mergeCaptureList(
  existing: CaptureSummary[],
  incoming: CaptureSummary[],
  maxEntries: number,
): CaptureSummary[] {
  const cap = maxEntries > 0 ? maxEntries : DEFAULT_MAX_ENTRIES;
  const byId = new Map<number, CaptureSummary>();
  for (const item of existing) {
    byId.set(item.id, item);
  }
  for (const item of incoming) {
    byId.set(item.id, item);
  }
  return Array.from(byId.values())
    .sort((a, b) => b.id - a.id)
    .slice(0, cap);
}

export type CaptureClientFilters = {
  protocol: CaptureProtocolFilter;
  query: string;
  host: string;
  method: string;
  status: string;
  mitmOnly: boolean;
  rewrittenOnly: boolean;
};

export function filterCaptureSummaries(
  list: CaptureSummary[],
  filters: CaptureClientFilters,
): CaptureSummary[] {
  const q = filters.query.trim().toLowerCase();
  const host = filters.host.trim().toLowerCase();
  const method = filters.method.trim().toLowerCase();
  const statusStr = filters.status.trim();
  const statusNum = statusStr ? Number.parseInt(statusStr, 10) : Number.NaN;
  const proto = filters.protocol;

  if (
    proto === 'all' &&
    !q &&
    !host &&
    !method &&
    !statusStr &&
    !filters.mitmOnly &&
    !filters.rewrittenOnly
  ) {
    return list;
  }

  return list.filter((item) => {
    if (proto !== 'all' && getExchangeProtocol(item) !== proto) return false;
    if (filters.mitmOnly && !item.mitm) return false;
    if (filters.rewrittenOnly && !item.rewritten) return false;
    if (host && !item.host.toLowerCase().includes(host)) return false;
    if (method && item.method.toLowerCase() !== method) return false;
    if (statusStr) {
      if (!Number.isNaN(statusNum)) {
        if (item.status !== statusNum) return false;
      } else if (!String(item.status).includes(statusStr)) {
        return false;
      }
    }
    if (!q) return true;

    if (item.url.toLowerCase().includes(q)) return true;
    if (item.host.toLowerCase().includes(q)) return true;
    if (item.method.toLowerCase().includes(q)) return true;
    if (getExchangeProtocol(item).includes(q)) return true;
    if (String(item.status).includes(q)) return true;
    if (item.error && item.error.toLowerCase().includes(q)) return true;
    if (item.matched_rules.some((rule) => rule.toLowerCase().includes(q))) return true;
    return false;
  });
}

export function parseHostListInput(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[\n,]+/)) {
    const trimmed = part.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}
