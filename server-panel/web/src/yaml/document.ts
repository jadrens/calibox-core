import { Document, isMap, isPair, isScalar, isSeq, parseDocument, YAMLMap, YAMLSeq } from 'yaml';

export const GUIDED_PROTOCOLS = [
  'vless',
  'hy2',
  'tuic',
  'anytls',
  'ss',
  'ss2022',
  'tsubasa',
  'lfp',
] as const;

export type GuidedProtocol = (typeof GUIDED_PROTOCOLS)[number];

export const MULTI_USER_PROTOCOLS = new Set([
  'vless',
  'hy2',
  'tuic',
  'anytls',
  'lfp',
  'sudoku',
  'naive',
  'http',
  'https',
  'socks5',
  'mixed',
]);

export const OPTIONAL_USERS_LOCAL_PROTOCOLS = new Set(['http', 'https', 'socks5', 'mixed']);
export const SINGLE_USER_PROTOCOLS = new Set(['ss', 'ss2022']);

export const ADTP_CARRIERS = [
  'adtp-udp',
  'adtp-udp-obfs',
  'adtp-udp-quic',
  'adtp-ftcp',
  'adtp-ftcp-tls',
] as const;

export type AdtpCarrier = (typeof ADTP_CARRIERS)[number];

export function isAdtpCarrier(transportType: string): transportType is AdtpCarrier {
  return (ADTP_CARRIERS as readonly string[]).includes(transportType);
}

export function isGuidedProtocol(kind: string): kind is GuidedProtocol {
  return (GUIDED_PROTOCOLS as readonly string[]).includes(kind);
}

export function supportsGlobalUsers(kind: string): 'multi' | 'single' | 'none' {
  if (MULTI_USER_PROTOCOLS.has(kind)) return 'multi';
  if (SINGLE_USER_PROTOCOLS.has(kind)) return 'single';
  return 'none';
}

export interface UserConfigItem {
  name: string;
  id?: string;
  trafficLimit?: string;
  username?: string;
  password?: string;
  shortPassword?: string;
  uuid?: string;
  shortId?: string;
  sudokuKey?: string;
  sudokuCredential?: string;
}

export interface AdtpGuidedFields {
  cipher: string;
  psks: string[];
  obfsPassword: string;
  ftcpMode: string;
  coverMode: 'none' | 'target' | 'http-target';
  target: string;
  httpDest: string;
  httpCertFile: string;
  httpKeyFile: string;
  httpHost: string;
  mode: 'fec' | 'retransmit';
  startup: 'conservative' | 'normal' | 'aggressive' | 'insane';
}

export interface InboundGuidedFields {
  name: string;
  type: GuidedProtocol;
  listen: string;
  allowUdp: boolean;
  globalUsers: string[];
  singleUser: string;

  // TLS certs (hy2, tuic, anytls, vless-tls/wss/xhttp, lfp-tls/wss/xhttp)
  tlsEnabled: boolean;
  certFile: string;
  keyFile: string;
  alpn: string;

  // VLESS / LFP transport
  transportType: string;
  realityPrivateKey: string;
  realityServerNames: string;
  realityCoverMode: 'target' | 'http-target';
  realityTarget: string;
  realityHttpDest: string;
  realityHttpCertFile: string;
  realityHttpKeyFile: string;
  realityHttpHost: string;
  realityShortIds: string;
  realityFlow: string;
  dirtlsEnable: boolean;
  dirtlsSecret: string;
  wsPath: string;
  wsHost: string;
  xhttpMode: string;

  // ADTP carrier settings (for vless, ss, ss2022, lfp)
  adtp: AdtpGuidedFields;

  // HY2
  hy2SecurityType: 'none' | 'obfs' | 'masque';
  hy2ObfsPassword: string;
  hy2MasqueType: '404' | 'proxy' | 'file' | 'string';
  hy2MasqueUrl: string;
  hy2MasqueDir: string;
  hy2MasqueContent: string;
  hy2HopPorts: string;
  hy2Congestion: string;

  // TUIC
  tuicCongestion: 'cubic' | 'bbr' | 'new_reno';
  tuicZeroRtt: boolean;
  tuicAuthTimeout: string;
  tuicHeartbeat: string;

  // AnyTLS
  anytlsFallback: string;

  // SS / SS2022
  ssCipher: string;
  ssAuthMode: 'user' | 'password';
  ssPassword: string;
  ssPluginMode: 'http' | 'tls';
  ssPluginHost: string;
  ssPluginPath: string;
  ssPluginTls: boolean;

  // Tsubasa
  tsubasaPassword: string;
  tsubasaInlineUsers: Array<{ name: string; password: string }>;
  tsubasaTransport: 'udp' | 'faketcp' | 'auto';
  tsubasaPorts: string;
  tsubasaPq: boolean;
  tsubasaLook: 'none' | 'quic' | 'tls';
  tsubasaLookSite: string;
  tsubasaObfs: boolean;
  tsubasaObfsPrefix: 'auto' | 'none' | 'tls';
  tsubasaMaxRate: string;

  // LFP
  lfpPool: string;
  lfpAllowPrivate: boolean;
}

export interface InboundView {
  name: string;
  type: string;
  transportType: string;
  listenDisplay: string;
  listenList: string[];
  primaryPort: number | null;
  primaryHost: string;
  boundUsers: string[];
  inlineUserCount: number;
  totalUserCount: number;
  rawYaml: string;
  rawObject: Record<string, unknown>;
  guided: InboundGuidedFields | null;
}

export interface InspectedConfig {
  parseError: string | null;
  users: UserConfigItem[];
  inbounds: InboundView[];
  statsHistoryEnabled: boolean;
}

export function defaultAdtpFields(): AdtpGuidedFields {
  return {
    cipher: 'auto',
    psks: [],
    obfsPassword: '',
    ftcpMode: 'auto',
    coverMode: 'none',
    target: 'example.com:443',
    httpDest: '127.0.0.1:8080',
    httpCertFile: './certs/fullchain.pem',
    httpKeyFile: './certs/key.pem',
    httpHost: '',
    mode: 'fec',
    startup: 'normal',
  };
}

export function defaultInboundGuidedFields(type: GuidedProtocol = 'vless'): InboundGuidedFields {
  return {
    name: `${type}-in`,
    type,
    listen: '0.0.0.0:443',
    allowUdp: true,
    globalUsers: [],
    singleUser: '',
    tlsEnabled: type === 'hy2' || type === 'tuic' || type === 'anytls',
    certFile: './certs/fullchain.pem',
    keyFile: './certs/key.pem',
    alpn: type === 'hy2' || type === 'tuic' ? 'h3' : '',
    transportType: type === 'vless' || type === 'lfp' ? 'reality' : 'tcp',
    realityPrivateKey: '',
    realityServerNames: 'example.com',
    realityCoverMode: 'target',
    realityTarget: 'example.com:443',
    realityHttpDest: '127.0.0.1:8080',
    realityHttpCertFile: './certs/fullchain.pem',
    realityHttpKeyFile: './certs/key.pem',
    realityHttpHost: '',
    realityShortIds: '',
    realityFlow: type === 'vless' ? 'xtls-rprx-vision' : '',
    dirtlsEnable: false,
    dirtlsSecret: '',
    wsPath: '/ws',
    wsHost: '',
    xhttpMode: 'auto',
    adtp: defaultAdtpFields(),
    hy2SecurityType: 'none',
    hy2ObfsPassword: '',
    hy2MasqueType: '404',
    hy2MasqueUrl: 'https://example.com',
    hy2MasqueDir: './site',
    hy2MasqueContent: '',
    hy2HopPorts: '',
    hy2Congestion: 'bbr',
    tuicCongestion: 'bbr',
    tuicZeroRtt: false,
    tuicAuthTimeout: '3s',
    tuicHeartbeat: '10s',
    anytlsFallback: '',
    ssCipher: type === 'ss2022' ? '2022-blake3-aes-128-gcm' : 'aes-128-gcm',
    ssAuthMode: 'password',
    ssPassword: '',
    ssPluginMode: 'http',
    ssPluginHost: 'example.com',
    ssPluginPath: '/ws',
    ssPluginTls: false,
    tsubasaPassword: '',
    tsubasaInlineUsers: [],
    tsubasaTransport: 'udp',
    tsubasaPorts: '',
    tsubasaPq: true,
    tsubasaLook: 'none',
    tsubasaLookSite: 'example.com:443',
    tsubasaObfs: false,
    tsubasaObfsPrefix: 'auto',
    tsubasaMaxRate: '',
    lfpPool: '10.213.0.0/16',
    lfpAllowPrivate: false,
  };
}

function docToString(doc: Document): string {
  const out = doc.toString({ lineWidth: 0 });
  return out.endsWith('\n') ? out : `${out}\n`;
}

function parseCheckedDoc(rawYaml: string): Document {
  const doc = parseDocument(rawYaml);
  if (doc.errors.length > 0) {
    throw new Error(doc.errors[0].message);
  }
  if (!doc.contents) {
    doc.contents = new YAMLMap() as any;
  }
  if (!isMap(doc.contents)) {
    throw new Error('Top-level YAML configuration must be a mapping');
  }
  return doc;
}

function ensureRootSeq(doc: Document, key: string): YAMLSeq {
  const root = doc.contents as YAMLMap;
  const existing = root.get(key, true);
  if (isSeq(existing)) {
    return existing;
  }
  const created = doc.createNode([]) as YAMLSeq;
  created.flow = false;
  // Insert before `route` if possible so top-level ordering stays natural.
  const routeIdx = root.items.findIndex(
    (pair) => isPair(pair) && isScalar(pair.key) && String(pair.key.value) === 'route',
  );
  const pair = doc.createPair(key, created);
  if (routeIdx >= 0) {
    root.items.splice(routeIdx, 0, pair);
  } else {
    root.items.push(pair);
  }
  return created;
}

function ensureChildMap(doc: Document, parent: YAMLMap, key: string): YAMLMap {
  const cur = parent.get(key, true);
  if (isMap(cur)) {
    cur.flow = false;
    return cur;
  }
  const created = doc.createNode({}) as YAMLMap;
  created.flow = false;
  parent.set(key, created);
  return created;
}

function setOrDelete(parent: YAMLMap, key: string, value: unknown): void {
  if (
    value === undefined ||
    value === null ||
    value === '' ||
    (Array.isArray(value) && value.length === 0)
  ) {
    parent.delete(key);
  } else {
    parent.set(key, value);
  }
}

// "007" and "7" are different ids to the core, so only canonical integers become numbers.
const CANONICAL_INT = /^(0|[1-9]\d*)$/;

/**
 * Without `users`, http/https/socks5/mixed inbounds accept everyone, so removing the last user
 * must never happen as a side effect of a user edit.
 */
export class LastInboundUserError extends Error {
  readonly inboundName: string;

  constructor(inboundName: string) {
    super(`Inbound "${inboundName}" would accept connections without authentication`);
    this.name = 'LastInboundUserError';
    this.inboundName = inboundName;
  }
}

function splitList(raw: string): string[] {
  return raw
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function parseListenSpec(listenVal: unknown): {
  list: string[];
  display: string;
  primaryHost: string;
  primaryPort: number | null;
} {
  const list: string[] = [];
  if (typeof listenVal === 'string') {
    list.push(listenVal);
  } else if (Array.isArray(listenVal)) {
    for (const item of listenVal) {
      if (typeof item === 'string') list.push(item);
    }
  }
  const first = list[0] ?? '';
  let primaryHost = '';
  let primaryPort: number | null = null;
  const colonIdx = first.lastIndexOf(':');
  if (colonIdx > 0) {
    primaryHost = first.slice(0, colonIdx).replace(/^\[|\]$/g, '');
    const portPart =
      first
        .slice(colonIdx + 1)
        .split(/[/-]/)[0]
        ?.trim() ?? '';
    const parsed = Number(portPart);
    if (Number.isInteger(parsed) && parsed > 0 && parsed <= 65535) {
      primaryPort = parsed;
    }
  }
  return {
    list,
    display: list.join(', '),
    primaryHost,
    primaryPort,
  };
}

/**
 * Resolves a `user` reference (`"alice"`, `{ name: "alice" }`, or `{ id: 7 }`) against global `users`.
 */
export function resolveUserReference(
  refValue: unknown,
  usersByName: Map<string, UserConfigItem>,
  usersById: Map<string, UserConfigItem>,
): string | null {
  if (typeof refValue === 'string') {
    return refValue;
  }
  if (refValue && typeof refValue === 'object' && !Array.isArray(refValue)) {
    const obj = refValue as Record<string, unknown>;
    if (typeof obj.name === 'string') {
      return obj.name;
    }
    if (obj.id !== undefined && obj.id !== null) {
      const idStr = String(obj.id);
      return usersById.get(idStr)?.name ?? idStr;
    }
  }
  return null;
}

function refMatchesUser(refNode: unknown, userName: string, userId?: string): boolean {
  if (isScalar(refNode)) {
    return String(refNode.value) === userName;
  }
  if (typeof refNode === 'string') {
    return refNode === userName;
  }
  if (isMap(refNode)) {
    const n = refNode.get('name');
    if (n !== undefined && n !== null && String(n) === userName) return true;
    const idVal = refNode.get('id');
    if (userId !== undefined && idVal !== undefined && idVal !== null && String(idVal) === userId) {
      return true;
    }
    return false;
  }
  return false;
}

function extractGuidedFields(
  raw: Record<string, unknown>,
  boundUsers: string[],
): InboundGuidedFields | null {
  const kind = typeof raw.type === 'string' ? raw.type : '';
  if (!isGuidedProtocol(kind)) return null;

  const base = defaultInboundGuidedFields(kind);
  base.name = typeof raw.name === 'string' ? raw.name : base.name;
  if (typeof raw.listen === 'string') {
    base.listen = raw.listen;
  } else if (Array.isArray(raw.listen)) {
    base.listen = raw.listen.map(String).join(', ');
  }
  base.allowUdp = raw['allow-udp'] === undefined ? true : Boolean(raw['allow-udp']);
  base.globalUsers = [...boundUsers];
  base.singleUser = boundUsers[0] ?? '';

  const readTls = (tlsObj: unknown) => {
    if (tlsObj && typeof tlsObj === 'object' && !Array.isArray(tlsObj)) {
      const t = tlsObj as Record<string, unknown>;
      base.tlsEnabled = true;
      if (Array.isArray(t.alpn)) {
        base.alpn = t.alpn.map(String).join(', ');
      }
      if (Array.isArray(t.certs) && t.certs.length > 0 && typeof t.certs[0] === 'object') {
        const c0 = t.certs[0] as Record<string, unknown>;
        if (typeof c0['cert-file'] === 'string') base.certFile = c0['cert-file'];
        if (typeof c0['key-file'] === 'string') base.keyFile = c0['key-file'];
      }
    } else {
      base.tlsEnabled = false;
    }
  };

  const readAdtp = (tcfg: Record<string, unknown>) => {
    base.adtp.cipher = typeof tcfg.cipher === 'string' ? tcfg.cipher : 'none';
    base.adtp.psks = Array.isArray(tcfg.psks) ? tcfg.psks.map(String) : [];
    base.adtp.obfsPassword = typeof tcfg['obfs-password'] === 'string' ? tcfg['obfs-password'] : '';
    base.adtp.ftcpMode = typeof tcfg['ftcp-mode'] === 'string' ? tcfg['ftcp-mode'] : 'auto';
    if (tcfg['http-target'] && typeof tcfg['http-target'] === 'object') {
      const ht = tcfg['http-target'] as Record<string, unknown>;
      base.adtp.coverMode = 'http-target';
      base.adtp.httpDest = ht.dest !== undefined ? String(ht.dest) : '127.0.0.1:8080';
      base.adtp.httpCertFile = typeof ht['cert-file'] === 'string' ? ht['cert-file'] : '';
      base.adtp.httpKeyFile = typeof ht['key-file'] === 'string' ? ht['key-file'] : '';
      base.adtp.httpHost = typeof ht.host === 'string' ? ht.host : '';
    } else if (typeof tcfg.target === 'string' && tcfg.target) {
      base.adtp.coverMode = 'target';
      base.adtp.target = tcfg.target;
    } else {
      base.adtp.coverMode = 'none';
    }
    base.adtp.mode = tcfg.mode === 'retransmit' ? 'retransmit' : 'fec';
    const st = tcfg.startup;
    if (st === 'conservative' || st === 'normal' || st === 'aggressive' || st === 'insane') {
      base.adtp.startup = st;
    }
  };

  if (kind === 'vless' || kind === 'lfp') {
    if (kind === 'lfp') {
      if (Array.isArray(raw.pool)) base.lfpPool = raw.pool.map(String).join(', ');
      base.lfpAllowPrivate = Boolean(raw['allow-private']);
    }
    const tr =
      raw.transport && typeof raw.transport === 'object'
        ? (raw.transport as Record<string, unknown>)
        : { type: kind === 'lfp' ? 'reality' : 'tcp' };
    base.transportType = typeof tr.type === 'string' ? tr.type : 'tcp';
    const tcfg =
      tr.config && typeof tr.config === 'object' ? (tr.config as Record<string, unknown>) : {};

    if (base.transportType === 'reality') {
      base.realityPrivateKey = typeof tcfg['private-key'] === 'string' ? tcfg['private-key'] : '';
      if (typeof tcfg['server-name'] === 'string') {
        base.realityServerNames = tcfg['server-name'];
      } else if (Array.isArray(tcfg['server-names'])) {
        base.realityServerNames = tcfg['server-names'].map(String).join(', ');
      }
      if (typeof tcfg['short-id'] === 'string') {
        base.realityShortIds = tcfg['short-id'];
      } else if (Array.isArray(tcfg['short-ids'])) {
        base.realityShortIds = tcfg['short-ids'].map(String).filter(Boolean).join(', ');
      }
      base.realityFlow = typeof tcfg.flow === 'string' ? tcfg.flow : '';
      const ext =
        tcfg.ext && typeof tcfg.ext === 'object' ? (tcfg.ext as Record<string, unknown>) : {};
      if (ext['http-target'] && typeof ext['http-target'] === 'object') {
        const ht = ext['http-target'] as Record<string, unknown>;
        base.realityCoverMode = 'http-target';
        base.realityHttpDest = ht.dest !== undefined ? String(ht.dest) : '127.0.0.1:8080';
        base.realityHttpCertFile = typeof ht['cert-file'] === 'string' ? ht['cert-file'] : '';
        base.realityHttpKeyFile = typeof ht['key-file'] === 'string' ? ht['key-file'] : '';
        base.realityHttpHost = typeof ht.host === 'string' ? ht.host : '';
      } else {
        base.realityCoverMode = 'target';
        base.realityTarget = typeof tcfg.target === 'string' ? tcfg.target : 'example.com:443';
      }
      if (ext.dirtls && typeof ext.dirtls === 'object') {
        const dt = ext.dirtls as Record<string, unknown>;
        base.dirtlsEnable = Boolean(dt.enable);
        base.dirtlsSecret = typeof dt.secret === 'string' ? dt.secret : '';
      }
    } else if (base.transportType === 'tls') {
      readTls(tcfg);
    } else if (base.transportType === 'ws' || base.transportType === 'wss') {
      base.wsPath = typeof tcfg.path === 'string' ? tcfg.path : '/';
      const hdrs =
        tcfg.headers && typeof tcfg.headers === 'object'
          ? (tcfg.headers as Record<string, unknown>)
          : {};
      base.wsHost = typeof hdrs.Host === 'string' ? hdrs.Host : '';
      if (base.transportType === 'wss') readTls(tcfg.tls);
    } else if (base.transportType === 'xhttp') {
      base.wsPath = typeof tcfg.path === 'string' ? tcfg.path : '/';
      base.wsHost = typeof tcfg.host === 'string' ? tcfg.host : '';
      base.xhttpMode = typeof tcfg.mode === 'string' ? tcfg.mode : 'auto';
      readTls(tcfg.tls);
    } else if (isAdtpCarrier(base.transportType)) {
      readAdtp(tcfg);
    }
  } else if (kind === 'hy2') {
    readTls(raw.tls);
    const sec =
      raw.security && typeof raw.security === 'object'
        ? (raw.security as Record<string, unknown>)
        : { type: 'none' };
    const stype = sec.type;
    const scfg =
      sec.config && typeof sec.config === 'object' ? (sec.config as Record<string, unknown>) : {};
    if (stype === 'obfs') {
      base.hy2SecurityType = 'obfs';
      base.hy2ObfsPassword = typeof scfg.password === 'string' ? scfg.password : '';
    } else if (stype === 'masque') {
      base.hy2SecurityType = 'masque';
      const mt = scfg.type;
      base.hy2MasqueType =
        mt === 'proxy' || mt === 'file' || mt === 'string' || mt === '404' ? mt : '404';
      base.hy2MasqueUrl = typeof scfg.url === 'string' ? scfg.url : '';
      base.hy2MasqueDir = typeof scfg.dir === 'string' ? scfg.dir : '';
      base.hy2MasqueContent = typeof scfg.content === 'string' ? scfg.content : '';
    } else {
      base.hy2SecurityType = 'none';
    }
    const ext = raw.ext && typeof raw.ext === 'object' ? (raw.ext as Record<string, unknown>) : {};
    base.hy2HopPorts = typeof ext['hop-ports'] === 'string' ? ext['hop-ports'] : '';
    const quic =
      raw.quic && typeof raw.quic === 'object' ? (raw.quic as Record<string, unknown>) : {};
    base.hy2Congestion = typeof quic.congestion === 'string' ? quic.congestion : 'bbr';
  } else if (kind === 'tuic') {
    readTls(raw.tls);
    const cc = raw['congestion-control'];
    base.tuicCongestion = cc === 'bbr' || cc === 'new_reno' || cc === 'cubic' ? cc : 'cubic';
    base.tuicZeroRtt = Boolean(raw['zero-rtt-handshake']);
    base.tuicAuthTimeout = raw['auth-timeout'] !== undefined ? String(raw['auth-timeout']) : '3s';
    base.tuicHeartbeat = raw.heartbeat !== undefined ? String(raw.heartbeat) : '10s';
  } else if (kind === 'anytls') {
    readTls(raw.tls);
    if (typeof raw.fallback === 'string') {
      base.anytlsFallback = raw.fallback;
    } else if (raw.fallback && typeof raw.fallback === 'object') {
      const fb = raw.fallback as Record<string, unknown>;
      if (fb.server && fb.port) base.anytlsFallback = `${fb.server}:${fb.port}`;
    }
  } else if (kind === 'ss' || kind === 'ss2022') {
    base.ssCipher = typeof raw.cipher === 'string' ? raw.cipher : base.ssCipher;
    if (boundUsers.length > 0 && raw.user !== undefined) {
      base.ssAuthMode = 'user';
      base.singleUser = boundUsers[0];
    } else {
      base.ssAuthMode = 'password';
      base.ssPassword = typeof raw.password === 'string' ? raw.password : '';
    }
    const tr =
      raw.transport && typeof raw.transport === 'object'
        ? (raw.transport as Record<string, unknown>)
        : { type: 'tcp' };
    base.transportType = typeof tr.type === 'string' ? tr.type : 'tcp';
    const tcfg =
      tr.config && typeof tr.config === 'object' ? (tr.config as Record<string, unknown>) : {};
    if (base.transportType === 'tcp-plug-obfs') {
      base.ssPluginMode = tcfg.mode === 'tls' ? 'tls' : 'http';
      base.ssPluginHost = typeof tcfg.host === 'string' ? tcfg.host : '';
      base.ssPluginPath = typeof tcfg.uri === 'string' ? tcfg.uri : '/';
    } else if (base.transportType === 'ws-plug-v2ray') {
      base.ssPluginHost = typeof tcfg.host === 'string' ? tcfg.host : '';
      base.ssPluginPath = typeof tcfg.path === 'string' ? tcfg.path : '/ws';
      base.ssPluginTls = Boolean(tcfg.tls);
      if (typeof tcfg.certificate === 'string') base.certFile = tcfg.certificate;
      if (typeof tcfg['private-key'] === 'string') base.keyFile = tcfg['private-key'];
    } else if (isAdtpCarrier(base.transportType)) {
      readAdtp(tcfg);
    }
  } else if (kind === 'tsubasa') {
    base.tsubasaPassword = typeof raw.password === 'string' ? raw.password : '';
    if (Array.isArray(raw.users)) {
      base.tsubasaInlineUsers = raw.users
        .filter((u): u is Record<string, unknown> => Boolean(u && typeof u === 'object'))
        .map((u) => ({
          name: typeof u.name === 'string' ? u.name : '',
          password: typeof u.password === 'string' ? u.password : '',
        }))
        .filter((u) => u.password.length > 0);
    }
    const tr = raw.transport;
    base.tsubasaTransport = tr === 'faketcp' || tr === 'auto' || tr === 'udp' ? tr : 'udp';
    base.tsubasaPorts = typeof raw.ports === 'string' ? raw.ports : '';
    base.tsubasaPq = raw.pq === undefined ? true : Boolean(raw.pq);
    const look = raw.look;
    base.tsubasaLook = look === 'quic' || look === 'tls' || look === 'none' ? look : 'none';
    base.tsubasaLookSite = typeof raw['look-site'] === 'string' ? raw['look-site'] : '';
    base.tsubasaObfs = Boolean(raw.obfs);
    const pref = raw['obfs-prefix'];
    base.tsubasaObfsPrefix = pref === 'none' || pref === 'tls' || pref === 'auto' ? pref : 'auto';
    base.tsubasaMaxRate = typeof raw['max-rate'] === 'string' ? raw['max-rate'] : '';
  }

  return base;
}

export function inspectConfig(rawYaml: string): InspectedConfig {
  const doc = parseDocument(rawYaml);
  if (doc.errors.length > 0) {
    return {
      parseError: doc.errors[0].message,
      users: [],
      inbounds: [],
      statsHistoryEnabled: false,
    };
  }
  if (!doc.contents || !isMap(doc.contents)) {
    return {
      parseError: 'Top-level YAML must be a mapping',
      users: [],
      inbounds: [],
      statsHistoryEnabled: false,
    };
  }

  const rootJs = (doc.toJS() ?? {}) as Record<string, unknown>;
  const statsObj =
    rootJs.stats && typeof rootJs.stats === 'object'
      ? (rootJs.stats as Record<string, unknown>)
      : {};
  const statsHistoryEnabled = Boolean(statsObj.history);

  const users: UserConfigItem[] = [];
  const usersByName = new Map<string, UserConfigItem>();
  const usersById = new Map<string, UserConfigItem>();

  if (Array.isArray(rootJs.users)) {
    for (const item of rootJs.users) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      const u = item as Record<string, unknown>;
      if (typeof u.name !== 'string' || !u.name.trim()) continue;
      const record: UserConfigItem = {
        name: u.name,
        id: u.id !== undefined && u.id !== null ? String(u.id) : undefined,
        trafficLimit:
          u['traffic-limit'] !== undefined && u['traffic-limit'] !== null
            ? String(u['traffic-limit'])
            : undefined,
        username: typeof u.username === 'string' ? u.username : undefined,
        password: typeof u.password === 'string' ? u.password : undefined,
        shortPassword: typeof u['short-password'] === 'string' ? u['short-password'] : undefined,
        uuid: typeof u.uuid === 'string' ? u.uuid : undefined,
        shortId: typeof u['short-id'] === 'string' ? u['short-id'] : undefined,
        sudokuKey: typeof u['sudoku-key'] === 'string' ? u['sudoku-key'] : undefined,
        sudokuCredential:
          typeof u['sudoku-credential'] === 'string' ? u['sudoku-credential'] : undefined,
      };
      users.push(record);
      usersByName.set(record.name, record);
      if (record.id !== undefined) {
        usersById.set(record.id, record);
      }
    }
  }

  const inbounds: InboundView[] = [];
  const rootMap = doc.contents as YAMLMap;
  const inboundsSeq = rootMap.get('inbounds', true);
  if (isSeq(inboundsSeq)) {
    for (const node of inboundsSeq.items) {
      if (!isMap(node)) continue;
      const raw = (node.toJS(doc) ?? {}) as Record<string, unknown>;
      const name = typeof raw.name === 'string' ? raw.name : '';
      const type = typeof raw.type === 'string' ? raw.type : '';
      if (!name || !type) continue;

      const listenInfo = parseListenSpec(raw.listen);
      const boundUsers: string[] = [];
      let inlineUserCount = 0;

      if (SINGLE_USER_PROTOCOLS.has(type)) {
        if (raw.user !== undefined && raw.user !== null) {
          const resolved = resolveUserReference(raw.user, usersByName, usersById);
          if (resolved) boundUsers.push(resolved);
        } else if (typeof raw.password === 'string' && raw.password.length > 0) {
          inlineUserCount = 1;
        }
      } else if (MULTI_USER_PROTOCOLS.has(type)) {
        if (Array.isArray(raw.users)) {
          for (const entry of raw.users) {
            if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
              const eObj = entry as Record<string, unknown>;
              if (eObj.user !== undefined) {
                const resolved = resolveUserReference(eObj.user, usersByName, usersById);
                if (resolved && !boundUsers.includes(resolved)) {
                  boundUsers.push(resolved);
                }
              } else {
                inlineUserCount += 1;
              }
            }
          }
        }
      } else if (type === 'tsubasa') {
        if (typeof raw.password === 'string' && raw.password.length > 0) {
          inlineUserCount += 1;
        }
        if (Array.isArray(raw.users)) {
          inlineUserCount += raw.users.length;
        }
      } else if (type === 'wireguard') {
        if (Array.isArray(raw.peers)) {
          inlineUserCount = raw.peers.length;
        }
      }

      let transportType = '';
      if (raw.transport && typeof raw.transport === 'object' && !Array.isArray(raw.transport)) {
        const t = (raw.transport as Record<string, unknown>).type;
        if (typeof t === 'string') transportType = t;
      } else if (typeof raw.transport === 'string') {
        transportType = raw.transport;
      }

      const snippetDoc = new Document(node.clone());
      const rawSnippet = snippetDoc.toString({ lineWidth: 0 }).trim();

      inbounds.push({
        name,
        type,
        transportType,
        listenDisplay: listenInfo.display,
        listenList: listenInfo.list,
        primaryPort: listenInfo.primaryPort,
        primaryHost: listenInfo.primaryHost,
        boundUsers,
        inlineUserCount,
        totalUserCount: boundUsers.length + inlineUserCount,
        rawYaml: rawSnippet,
        rawObject: raw,
        guided: extractGuidedFields(raw, boundUsers),
      });
    }
  }

  return {
    parseError: null,
    users,
    inbounds,
    statsHistoryEnabled,
  };
}

function applyServerTlsToMap(
  doc: Document,
  targetMap: YAMLMap,
  certFile: string,
  keyFile: string,
  alpnRaw: string,
): void {
  const curCerts: unknown = targetMap.get('certs', true);
  if (!isSeq(curCerts) || curCerts.items.length === 0) {
    const created = doc.createNode([
      { 'cert-file': certFile.trim(), 'key-file': keyFile.trim() },
    ]) as YAMLSeq;
    created.flow = false;
    targetMap.set('certs', created);
  } else {
    const first = curCerts.items[0];
    if (isMap(first)) {
      first.delete('cert');
      first.delete('key');
      first.set('cert-file', certFile.trim());
      first.set('key-file', keyFile.trim());
    } else {
      curCerts.items[0] = doc.createNode({
        'cert-file': certFile.trim(),
        'key-file': keyFile.trim(),
      });
    }
  }
  const alpnList = splitList(alpnRaw);
  setOrDelete(targetMap, 'alpn', alpnList.length > 0 ? alpnList : undefined);
}

function applyAdtpToTransportConfig(
  doc: Document,
  carrier: AdtpCarrier,
  tcfg: YAMLMap,
  adtp: AdtpGuidedFields,
): void {
  // Remove non-ADTP transport keys if protocol transport was switched.
  for (const stale of [
    'private-key',
    'server-name',
    'server-names',
    'short-id',
    'short-ids',
    'flow',
    'ext',
    'certs',
    'tls',
    'path',
    'host',
    'headers',
    'uri',
    'certificate',
  ]) {
    tcfg.delete(stale);
  }

  tcfg.set('cipher', adtp.cipher || 'auto');
  const cleanPsks = adtp.psks.map((p) => p.trim()).filter(Boolean);
  if (adtp.cipher !== 'none' && cleanPsks.length > 0) {
    tcfg.set('psks', cleanPsks);
  } else if (adtp.cipher === 'none') {
    tcfg.delete('psks');
  }

  if (carrier === 'adtp-udp-obfs') {
    tcfg.set('obfs-password', adtp.obfsPassword.trim());
  } else {
    tcfg.delete('obfs-password');
  }

  if (carrier === 'adtp-ftcp') {
    setOrDelete(
      tcfg,
      'ftcp-mode',
      adtp.ftcpMode && adtp.ftcpMode !== 'auto' ? adtp.ftcpMode : undefined,
    );
  } else {
    tcfg.delete('ftcp-mode');
  }

  if (carrier === 'adtp-udp-quic' || carrier === 'adtp-ftcp-tls') {
    if (adtp.coverMode === 'http-target') {
      tcfg.delete('target');
      const ht = ensureChildMap(doc, tcfg, 'http-target');
      ht.set('dest', adtp.httpDest.trim());
      ht.set('cert-file', adtp.httpCertFile.trim());
      ht.set('key-file', adtp.httpKeyFile.trim());
      setOrDelete(ht, 'host', adtp.httpHost.trim());
    } else if (adtp.coverMode === 'target' && adtp.target.trim()) {
      tcfg.delete('http-target');
      tcfg.set('target', adtp.target.trim());
    } else {
      tcfg.delete('target');
      tcfg.delete('http-target');
    }
  } else {
    tcfg.delete('target');
    tcfg.delete('http-target');
  }

  setOrDelete(tcfg, 'mode', adtp.mode !== 'fec' ? adtp.mode : undefined);
  setOrDelete(tcfg, 'startup', adtp.startup !== 'normal' ? adtp.startup : undefined);
}

function syncMultiUserBindingsOnInbound(
  doc: Document,
  inboundMap: YAMLMap,
  selectedUsers: string[],
  usersByName: Map<string, UserConfigItem>,
  usersById: Map<string, UserConfigItem>,
): void {
  const curUsers: unknown = inboundMap.get('users', true);
  let seq: YAMLSeq;
  if (isSeq(curUsers)) {
    seq = curUsers;
  } else {
    seq = doc.createNode([]) as YAMLSeq;
    inboundMap.set('users', seq);
  }
  seq.flow = false;

  const existingByUser = new Map<string, unknown[]>();
  const inlineItems: unknown[] = [];

  for (const item of seq.items) {
    if (isMap(item) && item.has('user')) {
      const refJs = item.get('user', true);
      const plain =
        isMap(refJs) || isSeq(refJs) ? refJs.toJS(doc) : isScalar(refJs) ? refJs.value : refJs;
      const resolved = resolveUserReference(plain, usersByName, usersById);
      if (resolved) {
        const list = existingByUser.get(resolved) ?? [];
        list.push(item);
        existingByUser.set(resolved, list);
        continue;
      }
    }
    inlineItems.push(item);
  }

  const nextItems: unknown[] = [];
  for (const uName of selectedUsers) {
    const existing = existingByUser.get(uName);
    if (existing && existing.length > 0) {
      nextItems.push(...existing);
    } else {
      nextItems.push(doc.createNode({ user: uName }));
    }
  }
  nextItems.push(...inlineItems);
  seq.items = nextItems as any;
}

export function upsertInboundGuided(
  rawYaml: string,
  prevName: string | null,
  form: InboundGuidedFields,
): string {
  const nextName = form.name.trim();
  if (!nextName) {
    throw new Error('Inbound name is required');
  }
  const listens = splitList(form.listen);
  if (listens.length === 0) {
    throw new Error('Listen address is required');
  }

  const doc = parseCheckedDoc(rawYaml);
  const inspected = inspectConfig(rawYaml);
  const usersByName = new Map(inspected.users.map((u) => [u.name, u]));
  const usersById = new Map(
    inspected.users.filter((u) => u.id !== undefined).map((u) => [u.id as string, u]),
  );

  const inboundsSeq = ensureRootSeq(doc, 'inbounds');
  inboundsSeq.flow = false;

  let targetMap: YAMLMap | null = null;
  for (const item of inboundsSeq.items) {
    if (!isMap(item)) continue;
    const itemName = String(item.get('name') ?? '');
    if (itemName === nextName && itemName !== prevName) {
      throw new Error(`Inbound "${nextName}" already exists`);
    }
    if (prevName !== null && itemName === prevName) {
      targetMap = item;
    }
  }

  if (prevName !== null && !targetMap) {
    throw new Error(`Inbound "${prevName}" was not found`);
  }

  const prevType = targetMap ? String(targetMap.get('type') ?? '') : '';
  if (!targetMap) {
    targetMap = doc.createNode({}) as YAMLMap;
    targetMap.flow = false;
    inboundsSeq.items.push(targetMap);
  } else if (prevType && prevType !== form.type) {
    // Switching protocol on an existing inbound: keep commentBefore and common fields, clear old protocol fields.
    const commentBefore = targetMap.commentBefore;
    for (const pair of [...targetMap.items]) {
      if (isPair(pair) && isScalar(pair.key)) {
        const k = String(pair.key.value);
        if (k !== 'name' && k !== 'type' && k !== 'listen' && k !== 'interface-name') {
          targetMap.delete(k);
        }
      }
    }
    targetMap.commentBefore = commentBefore;
  }

  targetMap.set('name', nextName);
  targetMap.set('type', form.type);
  targetMap.set('listen', listens.length === 1 ? listens[0] : listens);
  if (!form.allowUdp) {
    targetMap.set('allow-udp', false);
  } else if (targetMap.has('allow-udp')) {
    targetMap.set('allow-udp', true);
  }

  if (form.type === 'vless' || form.type === 'lfp') {
    syncMultiUserBindingsOnInbound(doc, targetMap, form.globalUsers, usersByName, usersById);
    if (form.type === 'lfp') {
      const pools = splitList(form.lfpPool);
      setOrDelete(targetMap, 'pool', pools.length > 0 ? pools : undefined);
      setOrDelete(targetMap, 'allow-private', form.lfpAllowPrivate ? true : undefined);
    }

    const transportMap = ensureChildMap(doc, targetMap, 'transport');
    const prevTrType = String(transportMap.get('type') ?? '');
    transportMap.set('type', form.transportType);
    if (prevTrType && prevTrType !== form.transportType) {
      transportMap.delete('config');
    }

    if (form.transportType === 'tcp' && form.type === 'vless') {
      if (!transportMap.has('config')) {
        transportMap.delete('config');
      }
    } else if (form.transportType === 'reality') {
      const tcfg = ensureChildMap(doc, transportMap, 'config');
      tcfg.set('private-key', form.realityPrivateKey.trim());
      const snis = splitList(form.realityServerNames);
      tcfg.delete('server-name');
      tcfg.set('server-names', snis);
      const sids = splitList(form.realityShortIds);
      tcfg.delete('short-id');
      if (sids.length > 0) {
        tcfg.set('short-ids', sids);
      } else {
        tcfg.delete('short-ids');
      }

      if (form.type === 'vless') {
        setOrDelete(tcfg, 'flow', form.realityFlow.trim() || undefined);
      } else {
        tcfg.delete('flow');
      }

      if (form.realityCoverMode === 'http-target') {
        tcfg.delete('target');
        const ext = ensureChildMap(doc, tcfg, 'ext');
        const ht = ensureChildMap(doc, ext, 'http-target');
        ht.set('dest', form.realityHttpDest.trim());
        ht.set('cert-file', form.realityHttpCertFile.trim());
        ht.set('key-file', form.realityHttpKeyFile.trim());
        setOrDelete(ht, 'host', form.realityHttpHost.trim());
      } else {
        tcfg.set('target', form.realityTarget.trim());
        const ext = tcfg.get('ext', true);
        if (isMap(ext)) {
          ext.delete('http-target');
          if (ext.items.length === 0) tcfg.delete('ext');
        }
      }

      if (form.type === 'vless' && form.dirtlsEnable) {
        const ext = ensureChildMap(doc, tcfg, 'ext');
        const dt = ensureChildMap(doc, ext, 'dirtls');
        dt.set('enable', true);
        dt.set('secret', form.dirtlsSecret.trim());
      } else {
        const ext = tcfg.get('ext', true);
        if (isMap(ext)) {
          ext.delete('dirtls');
          if (ext.items.length === 0) tcfg.delete('ext');
        }
      }
    } else if (form.transportType === 'tls') {
      const tcfg = ensureChildMap(doc, transportMap, 'config');
      applyServerTlsToMap(doc, tcfg, form.certFile, form.keyFile, form.alpn);
    } else if (form.transportType === 'ws' || form.transportType === 'wss') {
      const tcfg = ensureChildMap(doc, transportMap, 'config');
      tcfg.set('path', form.wsPath.trim() || '/');
      if (form.wsHost.trim()) {
        const hdrs = ensureChildMap(doc, tcfg, 'headers');
        hdrs.set('Host', form.wsHost.trim());
      } else {
        tcfg.delete('headers');
      }
      if (form.transportType === 'wss') {
        const tlsMap = ensureChildMap(doc, tcfg, 'tls');
        applyServerTlsToMap(doc, tlsMap, form.certFile, form.keyFile, form.alpn);
      } else {
        tcfg.delete('tls');
      }
    } else if (form.transportType === 'xhttp') {
      const tcfg = ensureChildMap(doc, transportMap, 'config');
      tcfg.set('path', form.wsPath.trim() || '/');
      setOrDelete(tcfg, 'host', form.wsHost.trim() || undefined);
      setOrDelete(tcfg, 'mode', form.xhttpMode !== 'auto' ? form.xhttpMode : undefined);
      if (form.tlsEnabled) {
        const tlsMap = ensureChildMap(doc, tcfg, 'tls');
        applyServerTlsToMap(doc, tlsMap, form.certFile, form.keyFile, form.alpn);
      } else {
        tcfg.delete('tls');
      }
    } else if (isAdtpCarrier(form.transportType)) {
      const tcfg = ensureChildMap(doc, transportMap, 'config');
      applyAdtpToTransportConfig(doc, form.transportType, tcfg, form.adtp);
    }
  } else if (form.type === 'hy2') {
    syncMultiUserBindingsOnInbound(doc, targetMap, form.globalUsers, usersByName, usersById);
    const tlsMap = ensureChildMap(doc, targetMap, 'tls');
    applyServerTlsToMap(doc, tlsMap, form.certFile, form.keyFile, form.alpn);

    if (form.hy2SecurityType === 'obfs') {
      const sec = ensureChildMap(doc, targetMap, 'security');
      sec.set('type', 'obfs');
      const scfg = ensureChildMap(doc, sec, 'config');
      for (const k of ['url', 'dir', 'content', 'status-code', 'headers']) scfg.delete(k);
      scfg.set('type', 'salamander');
      scfg.set('password', form.hy2ObfsPassword.trim());
    } else if (form.hy2SecurityType === 'masque') {
      const sec = ensureChildMap(doc, targetMap, 'security');
      sec.set('type', 'masque');
      const scfg = ensureChildMap(doc, sec, 'config');
      scfg.delete('password');
      scfg.delete('max-packet-size');
      scfg.set('type', form.hy2MasqueType);
      setOrDelete(
        scfg,
        'url',
        form.hy2MasqueType === 'proxy' ? form.hy2MasqueUrl.trim() : undefined,
      );
      setOrDelete(
        scfg,
        'dir',
        form.hy2MasqueType === 'file' ? form.hy2MasqueDir.trim() : undefined,
      );
      setOrDelete(
        scfg,
        'content',
        form.hy2MasqueType === 'string' ? form.hy2MasqueContent : undefined,
      );
    } else {
      targetMap.delete('security');
    }

    if (form.hy2HopPorts.trim()) {
      const ext = ensureChildMap(doc, targetMap, 'ext');
      ext.set('hop-ports', form.hy2HopPorts.trim());
    } else {
      const ext = targetMap.get('ext', true);
      if (isMap(ext)) {
        ext.delete('hop-ports');
        if (ext.items.length === 0) targetMap.delete('ext');
      }
    }

    if (form.hy2Congestion && form.hy2Congestion !== 'bbr') {
      const quic = ensureChildMap(doc, targetMap, 'quic');
      quic.set('congestion', form.hy2Congestion);
    } else {
      const quic = targetMap.get('quic', true);
      if (isMap(quic)) {
        quic.delete('congestion');
        if (quic.items.length === 0) targetMap.delete('quic');
      }
    }
  } else if (form.type === 'tuic') {
    syncMultiUserBindingsOnInbound(doc, targetMap, form.globalUsers, usersByName, usersById);
    const tlsMap = ensureChildMap(doc, targetMap, 'tls');
    applyServerTlsToMap(doc, tlsMap, form.certFile, form.keyFile, form.alpn);
    setOrDelete(
      targetMap,
      'congestion-control',
      form.tuicCongestion !== 'cubic' ? form.tuicCongestion : undefined,
    );
    setOrDelete(targetMap, 'zero-rtt-handshake', form.tuicZeroRtt ? true : undefined);
    setOrDelete(
      targetMap,
      'auth-timeout',
      form.tuicAuthTimeout.trim() && form.tuicAuthTimeout.trim() !== '3s'
        ? form.tuicAuthTimeout.trim()
        : undefined,
    );
    setOrDelete(
      targetMap,
      'heartbeat',
      form.tuicHeartbeat.trim() && form.tuicHeartbeat.trim() !== '10s'
        ? form.tuicHeartbeat.trim()
        : undefined,
    );
  } else if (form.type === 'anytls') {
    syncMultiUserBindingsOnInbound(doc, targetMap, form.globalUsers, usersByName, usersById);
    if (form.tlsEnabled) {
      const tlsMap = ensureChildMap(doc, targetMap, 'tls');
      applyServerTlsToMap(doc, tlsMap, form.certFile, form.keyFile, form.alpn);
    } else {
      targetMap.delete('tls');
    }
    setOrDelete(targetMap, 'fallback', form.anytlsFallback.trim() || undefined);
  } else if (form.type === 'ss' || form.type === 'ss2022') {
    targetMap.delete('users');
    targetMap.set('cipher', form.ssCipher.trim());
    if (form.ssAuthMode === 'user' && form.singleUser.trim()) {
      targetMap.delete('password');
      targetMap.set('user', form.singleUser.trim());
    } else {
      targetMap.delete('user');
      targetMap.set('password', form.ssPassword.trim());
    }

    if (!form.transportType || form.transportType === 'tcp') {
      targetMap.delete('transport');
    } else {
      const transportMap = ensureChildMap(doc, targetMap, 'transport');
      const prevTrType = String(transportMap.get('type') ?? '');
      transportMap.set('type', form.transportType);
      if (prevTrType && prevTrType !== form.transportType) {
        transportMap.delete('config');
      }
      const tcfg = ensureChildMap(doc, transportMap, 'config');
      if (form.transportType === 'tcp-plug-obfs') {
        tcfg.set('mode', form.ssPluginMode);
        setOrDelete(tcfg, 'host', form.ssPluginHost.trim() || undefined);
        setOrDelete(tcfg, 'uri', form.ssPluginPath.trim() || undefined);
      } else if (form.transportType === 'ws-plug-v2ray') {
        tcfg.set('mode', 'websocket');
        setOrDelete(tcfg, 'host', form.ssPluginHost.trim() || undefined);
        tcfg.set('path', form.ssPluginPath.trim() || '/ws');
        if (form.ssPluginTls) {
          tcfg.set('tls', true);
          tcfg.set('certificate', form.certFile.trim());
          tcfg.set('private-key', form.keyFile.trim());
        } else {
          tcfg.delete('tls');
          tcfg.delete('certificate');
          tcfg.delete('private-key');
        }
      } else if (isAdtpCarrier(form.transportType)) {
        applyAdtpToTransportConfig(doc, form.transportType, tcfg, form.adtp);
      }
    }
  } else if (form.type === 'tsubasa') {
    setOrDelete(targetMap, 'password', form.tsubasaPassword.trim() || undefined);
    const cleanInline = form.tsubasaInlineUsers
      .map((u) => ({ name: u.name.trim(), password: u.password.trim() }))
      .filter((u) => u.password.length > 0)
      .map((u) => (u.name ? { name: u.name, password: u.password } : { password: u.password }));
    setOrDelete(targetMap, 'users', cleanInline.length > 0 ? cleanInline : undefined);
    setOrDelete(
      targetMap,
      'transport',
      form.tsubasaTransport !== 'udp' ? form.tsubasaTransport : undefined,
    );
    setOrDelete(targetMap, 'ports', form.tsubasaPorts.trim() || undefined);
    if (!form.tsubasaPq) {
      targetMap.set('pq', false);
    } else {
      targetMap.delete('pq');
    }
    if (form.tsubasaLook !== 'none') {
      targetMap.delete('obfs');
      targetMap.delete('obfs-prefix');
      targetMap.set('look', form.tsubasaLook);
      setOrDelete(targetMap, 'look-site', form.tsubasaLookSite.trim() || undefined);
    } else {
      targetMap.delete('look');
      targetMap.delete('look-site');
      if (form.tsubasaObfs) {
        targetMap.set('obfs', true);
        setOrDelete(
          targetMap,
          'obfs-prefix',
          form.tsubasaObfsPrefix !== 'auto' ? form.tsubasaObfsPrefix : undefined,
        );
      } else {
        targetMap.delete('obfs');
        targetMap.delete('obfs-prefix');
      }
    }
    setOrDelete(targetMap, 'max-rate', form.tsubasaMaxRate.trim() || undefined);
  }

  // Keep `proxy.tun.inbound` / `proxy.system-proxy.inbound` in sync if the inbound was renamed.
  if (prevName !== null && prevName !== nextName) {
    const rootMap = doc.contents as YAMLMap;
    const proxyNode = rootMap.get('proxy', true);
    if (isMap(proxyNode)) {
      for (const sub of ['tun', 'system-proxy']) {
        const subMap = proxyNode.get(sub, true);
        if (isMap(subMap) && String(subMap.get('inbound') ?? '') === prevName) {
          subMap.set('inbound', nextName);
        }
      }
    }
  }

  return docToString(doc);
}

export function upsertInboundYaml(
  rawYaml: string,
  prevName: string | null,
  inboundYamlSnippet: string,
): string {
  const snippetDoc = parseDocument(inboundYamlSnippet);
  if (snippetDoc.errors.length > 0) {
    throw new Error(snippetDoc.errors[0].message);
  }
  let parsedNode = snippetDoc.contents;
  if (isSeq(parsedNode) && parsedNode.items.length === 1 && isMap(parsedNode.items[0])) {
    parsedNode = parsedNode.items[0] as any;
  }
  if (!parsedNode || !isMap(parsedNode)) {
    throw new Error('Inbound YAML must be a single YAML mapping object');
  }
  const nextName = String(parsedNode.get('name') ?? '').trim();
  const nextType = String(parsedNode.get('type') ?? '').trim();
  const nextListen = parsedNode.get('listen');
  if (!nextName || !nextType || !nextListen) {
    throw new Error('Inbound YAML requires name, type, and listen');
  }

  const doc = parseCheckedDoc(rawYaml);
  const inboundsSeq = ensureRootSeq(doc, 'inbounds');
  inboundsSeq.flow = false;

  let replaceIdx = -1;
  for (let i = 0; i < inboundsSeq.items.length; i += 1) {
    const item = inboundsSeq.items[i];
    if (!isMap(item)) continue;
    const itemName = String(item.get('name') ?? '');
    if (itemName === nextName && itemName !== prevName) {
      throw new Error(`Inbound "${nextName}" already exists`);
    }
    if (prevName !== null && itemName === prevName) {
      replaceIdx = i;
    }
  }

  if (prevName !== null && replaceIdx === -1) {
    throw new Error(`Inbound "${prevName}" was not found`);
  }

  if (replaceIdx >= 0) {
    const existing = inboundsSeq.items[replaceIdx] as YAMLMap;
    if (!parsedNode.commentBefore && existing.commentBefore) {
      parsedNode.commentBefore = existing.commentBefore;
    }
    inboundsSeq.items[replaceIdx] = parsedNode;
  } else {
    inboundsSeq.items.push(parsedNode);
  }

  return docToString(doc);
}

export function deleteInbound(rawYaml: string, name: string): string {
  const doc = parseCheckedDoc(rawYaml);
  const root = doc.contents as YAMLMap;
  const inboundsSeq = root.get('inbounds', true);
  if (!isSeq(inboundsSeq)) {
    throw new Error(`Inbound "${name}" was not found`);
  }
  const idx = inboundsSeq.items.findIndex(
    (item) => isMap(item) && String(item.get('name') ?? '') === name,
  );
  if (idx === -1) {
    throw new Error(`Inbound "${name}" was not found`);
  }
  inboundsSeq.items.splice(idx, 1);
  return docToString(doc);
}

export function upsertUser(
  rawYaml: string,
  prevName: string | null,
  draft: UserConfigItem,
  selectedInboundNames: string[],
): string {
  const nextName = draft.name.trim();
  if (!nextName) {
    throw new Error('User name is required');
  }
  const hasCred = Boolean(
    draft.password?.trim() ||
    draft.shortPassword?.trim() ||
    draft.uuid?.trim() ||
    draft.sudokuKey?.trim() ||
    draft.sudokuCredential?.trim(),
  );
  if (!hasCred) {
    throw new Error('User requires at least one credential (UUID, password, or Sudoku key)');
  }

  const doc = parseCheckedDoc(rawYaml);
  const usersSeq = ensureRootSeq(doc, 'users');
  usersSeq.flow = false;

  let userMap: YAMLMap | null = null;
  let prevId: string | undefined;

  for (const item of usersSeq.items) {
    if (!isMap(item)) continue;
    const itemName = String(item.get('name') ?? '');
    if (itemName === nextName && itemName !== prevName) {
      throw new Error(`User "${nextName}" already exists`);
    }
    if (prevName !== null && itemName === prevName) {
      userMap = item;
      const rawId = item.get('id');
      if (rawId !== undefined && rawId !== null) prevId = String(rawId);
    }
  }

  if (prevName !== null && !userMap) {
    throw new Error(`User "${prevName}" was not found`);
  }

  if (!userMap) {
    userMap = doc.createNode({}) as YAMLMap;
    userMap.flow = false;
    usersSeq.items.push(userMap);
  }

  userMap.set('name', nextName);
  const cleanId = draft.id?.trim();
  if (cleanId) {
    const asInt = CANONICAL_INT.test(cleanId) ? Number(cleanId) : cleanId;
    userMap.set('id', Number.isSafeInteger(asInt) ? asInt : cleanId);
  } else {
    userMap.delete('id');
  }

  const cleanLimit = draft.trafficLimit?.trim();
  if (cleanLimit) {
    const asBytes = /^\d+$/.test(cleanLimit) ? Number(cleanLimit) : cleanLimit;
    userMap.set('traffic-limit', Number.isSafeInteger(asBytes) ? asBytes : cleanLimit);
  } else {
    userMap.delete('traffic-limit');
  }

  setOrDelete(userMap, 'username', draft.username?.trim());
  setOrDelete(userMap, 'password', draft.password?.trim());
  setOrDelete(userMap, 'short-password', draft.shortPassword?.trim());
  setOrDelete(userMap, 'uuid', draft.uuid?.trim());
  setOrDelete(userMap, 'short-id', draft.uuid?.trim() ? draft.shortId?.trim() : undefined);
  setOrDelete(userMap, 'sudoku-key', draft.sudokuKey?.trim());
  setOrDelete(userMap, 'sudoku-credential', draft.sudokuCredential?.trim());

  const selectedSet = new Set(selectedInboundNames);
  const matchName = prevName ?? nextName;
  const root = doc.contents as YAMLMap;
  const inboundsSeq = root.get('inbounds', true);

  if (isSeq(inboundsSeq)) {
    for (const item of inboundsSeq.items) {
      if (!isMap(item)) continue;
      const ibName = String(item.get('name') ?? '');
      const ibType = String(item.get('type') ?? '');
      const mode = supportsGlobalUsers(ibType);
      const shouldBelong = selectedSet.has(ibName);

      if (mode === 'single') {
        const curRef = item.get('user', true);
        const currentlyMatches = curRef !== undefined && refMatchesUser(curRef, matchName, prevId);
        if (shouldBelong) {
          item.delete('password');
          item.set('user', nextName);
        } else if (currentlyMatches) {
          item.delete('user');
        }
      } else if (mode === 'multi') {
        const curSeq: unknown = item.get('users', true);
        let seq: YAMLSeq;
        if (isSeq(curSeq)) {
          seq = curSeq;
        } else {
          if (!shouldBelong) continue;
          seq = doc.createNode([]) as YAMLSeq;
          item.set('users', seq);
        }
        seq.flow = false;

        let foundIdx = -1;
        for (let i = 0; i < seq.items.length; i += 1) {
          const entry = seq.items[i];
          if (isMap(entry) && entry.has('user')) {
            const ref = entry.get('user', true);
            if (refMatchesUser(ref, matchName, prevId)) {
              foundIdx = i;
              break;
            }
          }
        }

        if (shouldBelong) {
          if (foundIdx >= 0) {
            const existingEntry = seq.items[foundIdx] as YAMLMap;
            const ref = existingEntry.get('user', true);
            if (isMap(ref)) {
              if (ref.has('name')) ref.set('name', nextName);
              else if (ref.has('id') && cleanId) {
                const asInt = CANONICAL_INT.test(cleanId) ? Number(cleanId) : cleanId;
                ref.set('id', Number.isSafeInteger(asInt) ? asInt : cleanId);
              } else {
                existingEntry.set('user', nextName);
              }
            } else {
              existingEntry.set('user', nextName);
            }
          } else {
            seq.items.push(doc.createNode({ user: nextName }));
          }
        } else if (foundIdx >= 0) {
          seq.items.splice(foundIdx, 1);
          if (seq.items.length === 0 && OPTIONAL_USERS_LOCAL_PROTOCOLS.has(ibType)) {
            throw new LastInboundUserError(ibName);
          }
        }
      }
    }
  }

  // If user was renamed, update any outbound `user` references too.
  if (prevName !== null && prevName !== nextName) {
    const outboundsSeq = root.get('outbounds', true);
    if (isSeq(outboundsSeq)) {
      for (const ob of outboundsSeq.items) {
        if (!isMap(ob) || !ob.has('user')) continue;
        const ref = ob.get('user', true);
        if (refMatchesUser(ref, prevName, prevId)) {
          if (isMap(ref) && ref.has('name')) {
            ref.set('name', nextName);
          } else if (!isMap(ref)) {
            ob.set('user', nextName);
          }
        }
      }
    }
  }

  return docToString(doc);
}

/**
 * Deletes a user from `users` and removes all references to that user across `inbounds` and `outbounds`.
 */
export function deleteUser(rawYaml: string, name: string): string {
  const doc = parseCheckedDoc(rawYaml);
  const root = doc.contents as YAMLMap;
  const usersSeq = root.get('users', true);
  if (!isSeq(usersSeq)) {
    throw new Error(`User "${name}" was not found`);
  }

  let removedId: string | undefined;
  let foundIdx = -1;
  for (let i = 0; i < usersSeq.items.length; i += 1) {
    const item = usersSeq.items[i];
    if (isMap(item) && String(item.get('name') ?? '') === name) {
      foundIdx = i;
      const rawId = item.get('id');
      if (rawId !== undefined && rawId !== null) removedId = String(rawId);
      break;
    }
  }

  if (foundIdx === -1) {
    throw new Error(`User "${name}" was not found`);
  }
  usersSeq.items.splice(foundIdx, 1);

  const inboundsSeq = root.get('inbounds', true);
  if (isSeq(inboundsSeq)) {
    for (const ib of inboundsSeq.items) {
      if (!isMap(ib)) continue;
      const ibType = String(ib.get('type') ?? '');
      if (ib.has('user')) {
        const ref = ib.get('user', true);
        if (refMatchesUser(ref, name, removedId)) {
          ib.delete('user');
        }
      }
      const ibUsers = ib.get('users', true);
      if (isSeq(ibUsers)) {
        const before = ibUsers.items.length;
        for (let i = ibUsers.items.length - 1; i >= 0; i -= 1) {
          const entry = ibUsers.items[i];
          if (isMap(entry) && entry.has('user')) {
            const ref = entry.get('user', true);
            if (refMatchesUser(ref, name, removedId)) {
              ibUsers.items.splice(i, 1);
            }
          }
        }
        if (
          before > 0 &&
          ibUsers.items.length === 0 &&
          OPTIONAL_USERS_LOCAL_PROTOCOLS.has(ibType)
        ) {
          throw new LastInboundUserError(String(ib.get('name') ?? ''));
        }
      }
    }
  }

  const outboundsSeq = root.get('outbounds', true);
  if (isSeq(outboundsSeq)) {
    for (const ob of outboundsSeq.items) {
      if (!isMap(ob) || !ob.has('user')) continue;
      const ref = ob.get('user', true);
      if (refMatchesUser(ref, name, removedId)) {
        ob.delete('user');
      }
    }
  }

  return docToString(doc);
}

/** Turns on the web API of the core, which the panel reads traffic and connections from. */
export function enableApi(rawYaml: string, secret: string): string {
  const doc = parseCheckedDoc(rawYaml);
  const api = ensureChildMap(doc, doc.contents as YAMLMap, 'api');
  api.set('enable', true);
  if (!String(api.get('secret') ?? '').trim()) {
    api.set('secret', secret);
  }
  return docToString(doc);
}
