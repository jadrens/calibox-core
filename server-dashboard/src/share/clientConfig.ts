import QRCode from 'qrcode';
import { stringify } from 'yaml';

import { base64UrlNoPadEncode, deriveRealityPublicKey } from '~/crypto/keys';
import { InboundView, isAdtpCarrier, UserConfigItem } from '~/yaml/document';

const STANDARD_SS_CIPHERS = new Set(['aes-128-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305']);

const STANDARD_SS2022_CIPHERS = new Set([
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
]);

export interface GeneratedClientConfig {
  outboundName: string;
  outboundYaml: string;
  shareUri: string | null;
  noUriReason:
    | null
    | 'adtp-transport'
    | 'dirtls-extension'
    | 'custom-cipher'
    | 'missing-tls'
    | 'protocol-unsupported'
    | 'missing-credentials';
}

function formatHostForUri(host: string): string {
  const clean = host.trim().replace(/^\[|\]$/g, '');
  return clean.includes(':') ? `[${clean}]` : clean;
}

function utf8Bytes(str: string): Uint8Array {
  return new TextEncoder().encode(str);
}

function pickFirstSni(
  tlsOrReality: Record<string, unknown> | undefined,
  fallbackHost: string,
): string {
  if (!tlsOrReality) return fallbackHost;
  if (typeof tlsOrReality['server-name'] === 'string' && tlsOrReality['server-name'].trim()) {
    return tlsOrReality['server-name'].trim();
  }
  if (Array.isArray(tlsOrReality['server-names']) && tlsOrReality['server-names'].length > 0) {
    const first = String(tlsOrReality['server-names'][0] ?? '').trim();
    if (first) return first;
  }
  if (Array.isArray(tlsOrReality.certs) && tlsOrReality.certs.length > 0) {
    const c0 = tlsOrReality.certs[0];
    if (
      c0 &&
      typeof c0 === 'object' &&
      Array.isArray((c0 as Record<string, unknown>)['server-names'])
    ) {
      const sn = ((c0 as Record<string, unknown>)['server-names'] as unknown[])[0];
      if (typeof sn === 'string' && sn.trim() && !sn.startsWith('*.')) {
        return sn.trim();
      }
    }
  }
  return fallbackHost;
}

function buildClientAdtpConfig(
  carrier: string,
  tcfg: Record<string, unknown>,
  fallbackHost: string,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const cipher = typeof tcfg.cipher === 'string' ? tcfg.cipher : 'none';
  if (cipher !== 'none') {
    out.cipher = cipher;
    if (Array.isArray(tcfg.psks) && tcfg.psks.length > 0) {
      out.psk = String(tcfg.psks[0]);
    }
  }
  if (carrier === 'adtp-udp-obfs' && typeof tcfg['obfs-password'] === 'string') {
    out['obfs-password'] = tcfg['obfs-password'];
  }
  if (carrier === 'adtp-udp-quic' || carrier === 'adtp-ftcp-tls') {
    let sni = fallbackHost;
    if (typeof tcfg.target === 'string' && tcfg.target.includes(':')) {
      const h = tcfg.target.slice(0, tcfg.target.lastIndexOf(':')).trim();
      if (h && !/^\d+\.\d+\.\d+\.\d+$/.test(h) && h !== 'localhost') sni = h;
    } else if (tcfg['http-target'] && typeof tcfg['http-target'] === 'object') {
      const ht = tcfg['http-target'] as Record<string, unknown>;
      if (typeof ht.host === 'string' && ht.host.trim()) sni = ht.host.trim();
    }
    out.sni = sni;
  }
  if (typeof tcfg.mode === 'string' && tcfg.mode !== 'fec') out.mode = tcfg.mode;
  if (typeof tcfg.startup === 'string' && tcfg.startup !== 'normal') out.startup = tcfg.startup;
  return out;
}

function percentEncodeUserInfo(value: string): string {
  return encodeURIComponent(value);
}

/**
 * Generates both a native Calibox `outbounds` YAML snippet and (only when an established
 * ecosystem URI format exists) a standard share URI for a given `(inbound, user, publicHost)`.
 */
export function generateClientConfig(
  inbound: InboundView,
  user: UserConfigItem | null,
  publicHostRaw: string,
): GeneratedClientConfig {
  const server = publicHostRaw.trim().replace(/^\[|\]$/g, '') || 'example.com';
  const uriHost = formatHostForUri(server);
  const port = inbound.primaryPort ?? 443;
  const raw = inbound.rawObject;
  const remark = user ? `${inbound.name}-${user.name}` : inbound.name;
  const outboundObj: Record<string, unknown> = {
    name: remark,
    type: inbound.type === 'mixed' ? 'socks5' : inbound.type,
    server,
    port,
  };

  let shareUri: string | null = null;
  let noUriReason: GeneratedClientConfig['noUriReason'] = null;

  if (inbound.type === 'vless' || inbound.type === 'lfp') {
    const uuid = user?.uuid ?? '';
    if (!uuid) {
      return {
        outboundName: remark,
        outboundYaml: stringify({ outbounds: [{ ...outboundObj, uuid: '<missing-user-uuid>' }] }),
        shareUri: null,
        noUriReason: 'missing-credentials',
      };
    }
    outboundObj.uuid = uuid;
    if (raw['allow-udp'] === false) outboundObj['allow-udp'] = false;

    const tr =
      raw.transport && typeof raw.transport === 'object'
        ? (raw.transport as Record<string, unknown>)
        : { type: inbound.type === 'lfp' ? 'reality' : 'tcp' };
    const trType = typeof tr.type === 'string' ? tr.type : 'tcp';
    const tcfg =
      tr.config && typeof tr.config === 'object' ? (tr.config as Record<string, unknown>) : {};

    if (trType === 'reality') {
      const privKey = typeof tcfg['private-key'] === 'string' ? tcfg['private-key'] : '';
      const pubKey = deriveRealityPublicKey(privKey) ?? '<derive-public-key-from-private-key>';
      const sni = pickFirstSni(tcfg, server);
      let shortId = user?.shortId ?? '';
      if (!shortId) {
        if (typeof tcfg['short-id'] === 'string') {
          shortId = tcfg['short-id'];
        } else if (Array.isArray(tcfg['short-ids']) && tcfg['short-ids'].length > 0) {
          shortId = String(tcfg['short-ids'][0] ?? '');
        }
      }
      const flow = inbound.type === 'vless' && typeof tcfg.flow === 'string' ? tcfg.flow : '';

      const clientRealityCfg: Record<string, unknown> = {
        'server-name': sni,
        'public-key': pubKey,
      };
      if (shortId) clientRealityCfg['short-id'] = shortId;
      if (flow) clientRealityCfg.flow = flow;

      const ext =
        tcfg.ext && typeof tcfg.ext === 'object' ? (tcfg.ext as Record<string, unknown>) : {};
      const dirtls =
        ext.dirtls && typeof ext.dirtls === 'object'
          ? (ext.dirtls as Record<string, unknown>)
          : null;
      const dirtlsEnabled = inbound.type === 'vless' && Boolean(dirtls?.enable);
      if (dirtlsEnabled && dirtls) {
        clientRealityCfg.ext = {
          dirtls: {
            enable: true,
            secret: typeof dirtls.secret === 'string' ? dirtls.secret : '',
          },
        };
      }

      outboundObj.transport = {
        type: 'reality',
        config: clientRealityCfg,
      };

      if (inbound.type === 'lfp') {
        noUriReason = 'protocol-unsupported';
      } else if (dirtlsEnabled) {
        noUriReason = 'dirtls-extension';
      } else if (pubKey.startsWith('<')) {
        noUriReason = 'missing-credentials';
      } else {
        const params = new URLSearchParams();
        params.set('encryption', 'none');
        params.set('security', 'reality');
        params.set('type', 'tcp');
        params.set('sni', sni);
        params.set('fp', 'chrome');
        params.set('pbk', pubKey);
        if (shortId) params.set('sid', shortId);
        if (flow) params.set('flow', flow);
        shareUri = `vless://${percentEncodeUserInfo(uuid)}@${uriHost}:${port}?${params.toString()}#${encodeURIComponent(remark)}`;
      }
    } else if (trType === 'tls') {
      const sni = pickFirstSni(tcfg, server);
      const clientTls: Record<string, unknown> = { 'server-name': sni };
      if (Array.isArray(tcfg.alpn) && tcfg.alpn.length > 0) {
        clientTls.alpn = tcfg.alpn.map(String);
      }
      outboundObj.transport = { type: 'tls', config: clientTls };
      if (inbound.type === 'vless') {
        const params = new URLSearchParams();
        params.set('encryption', 'none');
        params.set('security', 'tls');
        params.set('type', 'tcp');
        params.set('sni', sni);
        if (Array.isArray(tcfg.alpn) && tcfg.alpn.length > 0) {
          params.set('alpn', tcfg.alpn.map(String).join(','));
        }
        shareUri = `vless://${percentEncodeUserInfo(uuid)}@${uriHost}:${port}?${params.toString()}#${encodeURIComponent(remark)}`;
      } else {
        noUriReason = 'protocol-unsupported';
      }
    } else if (trType === 'ws' || trType === 'wss') {
      const path = typeof tcfg.path === 'string' ? tcfg.path : '/';
      const hdrs =
        tcfg.headers && typeof tcfg.headers === 'object'
          ? (tcfg.headers as Record<string, unknown>)
          : {};
      const wsHost = typeof hdrs.Host === 'string' ? hdrs.Host : '';
      const clientCfg: Record<string, unknown> = { path };
      if (wsHost) clientCfg.headers = { Host: wsHost };
      const tlsSub =
        tcfg.tls && typeof tcfg.tls === 'object'
          ? (tcfg.tls as Record<string, unknown>)
          : undefined;
      const sni = pickFirstSni(tlsSub, wsHost || server);
      if (trType === 'wss') {
        clientCfg.tls = { 'server-name': sni };
      }
      outboundObj.transport = { type: trType, config: clientCfg };

      if (inbound.type === 'vless') {
        const params = new URLSearchParams();
        params.set('encryption', 'none');
        params.set('security', trType === 'wss' ? 'tls' : 'none');
        params.set('type', 'ws');
        params.set('path', path);
        if (wsHost) params.set('host', wsHost);
        if (trType === 'wss') params.set('sni', sni);
        shareUri = `vless://${percentEncodeUserInfo(uuid)}@${uriHost}:${port}?${params.toString()}#${encodeURIComponent(remark)}`;
      } else {
        noUriReason = 'protocol-unsupported';
      }
    } else if (trType === 'xhttp') {
      const path = typeof tcfg.path === 'string' ? tcfg.path : '/';
      const xHost = typeof tcfg.host === 'string' ? tcfg.host : '';
      const mode = typeof tcfg.mode === 'string' ? tcfg.mode : 'auto';
      const tlsSub =
        tcfg.tls && typeof tcfg.tls === 'object'
          ? (tcfg.tls as Record<string, unknown>)
          : undefined;
      const clientCfg: Record<string, unknown> = { path };
      if (xHost) clientCfg.host = xHost;
      if (mode !== 'auto') clientCfg.mode = mode;
      if (tlsSub) {
        clientCfg.tls = { 'server-name': pickFirstSni(tlsSub, xHost || server) };
      }
      outboundObj.transport = { type: 'xhttp', config: clientCfg };

      if (inbound.type === 'vless') {
        const params = new URLSearchParams();
        params.set('encryption', 'none');
        params.set('security', tlsSub ? 'tls' : 'none');
        params.set('type', 'xhttp');
        params.set('path', path);
        if (xHost) params.set('host', xHost);
        if (mode !== 'auto') params.set('mode', mode);
        if (tlsSub) params.set('sni', pickFirstSni(tlsSub, xHost || server));
        shareUri = `vless://${percentEncodeUserInfo(uuid)}@${uriHost}:${port}?${params.toString()}#${encodeURIComponent(remark)}`;
      } else {
        noUriReason = 'protocol-unsupported';
      }
    } else if (isAdtpCarrier(trType)) {
      outboundObj.transport = {
        type: trType,
        config: buildClientAdtpConfig(trType, tcfg, server),
      };
      noUriReason = 'adtp-transport';
    } else {
      if (inbound.type === 'lfp') {
        outboundObj.transport = { type: 'tcp' };
        noUriReason = 'protocol-unsupported';
      } else {
        const params = new URLSearchParams();
        params.set('encryption', 'none');
        params.set('security', 'none');
        params.set('type', 'tcp');
        shareUri = `vless://${percentEncodeUserInfo(uuid)}@${uriHost}:${port}?${params.toString()}#${encodeURIComponent(remark)}`;
      }
    }
  } else if (inbound.type === 'hy2') {
    const password = user?.password ?? '';
    if (!password) {
      return {
        outboundName: remark,
        outboundYaml: stringify({
          outbounds: [{ ...outboundObj, password: '<missing-password>' }],
        }),
        shareUri: null,
        noUriReason: 'missing-credentials',
      };
    }
    outboundObj.password = password;
    const tlsSub =
      raw.tls && typeof raw.tls === 'object' ? (raw.tls as Record<string, unknown>) : undefined;
    const sni = pickFirstSni(tlsSub, server);
    outboundObj.tls = { 'server-name': sni };

    const params = new URLSearchParams();
    params.set('sni', sni);

    const sec =
      raw.security && typeof raw.security === 'object'
        ? (raw.security as Record<string, unknown>)
        : undefined;
    if (sec?.type === 'obfs' && sec.config && typeof sec.config === 'object') {
      const scfg = sec.config as Record<string, unknown>;
      const obfsPw = typeof scfg.password === 'string' ? scfg.password : '';
      if (obfsPw) {
        outboundObj.security = {
          type: 'obfs',
          config: { type: 'salamander', password: obfsPw },
        };
        params.set('obfs', 'salamander');
        params.set('obfs-password', obfsPw);
      }
    }

    const ext =
      raw.ext && typeof raw.ext === 'object' ? (raw.ext as Record<string, unknown>) : undefined;
    if (typeof ext?.['hop-ports'] === 'string' && ext['hop-ports'].trim()) {
      const hp = ext['hop-ports'].trim();
      outboundObj.ext = { 'hop-ports': `${port},${hp}` };
      params.set('mport', `${port},${hp}`);
    }

    shareUri = `hysteria2://${percentEncodeUserInfo(password)}@${uriHost}:${port}/?${params.toString()}#${encodeURIComponent(remark)}`;
  } else if (inbound.type === 'tuic') {
    const uuid = user?.uuid ?? '';
    const password = user?.password;
    if (!uuid) {
      return {
        outboundName: remark,
        outboundYaml: stringify({ outbounds: [{ ...outboundObj, uuid: '<missing-uuid>' }] }),
        shareUri: null,
        noUriReason: 'missing-credentials',
      };
    }
    outboundObj.uuid = uuid;
    if (password) outboundObj.password = password;
    const tlsSub =
      raw.tls && typeof raw.tls === 'object' ? (raw.tls as Record<string, unknown>) : undefined;
    const sni = pickFirstSni(tlsSub, server);
    const alpn =
      Array.isArray(tlsSub?.alpn) && tlsSub.alpn.length > 0 ? tlsSub.alpn.map(String) : ['h3'];
    outboundObj.tls = { 'server-name': sni, alpn };
    const cc = typeof raw['congestion-control'] === 'string' ? raw['congestion-control'] : 'cubic';
    if (cc !== 'cubic') outboundObj['congestion-control'] = cc;

    const params = new URLSearchParams();
    params.set('congestion_control', cc);
    params.set('alpn', alpn.join(','));
    params.set('sni', sni);
    params.set('udp_relay_mode', 'native');
    const authPart = `${percentEncodeUserInfo(uuid)}:${percentEncodeUserInfo(password ?? '')}`;
    shareUri = `tuic://${authPart}@${uriHost}:${port}?${params.toString()}#${encodeURIComponent(remark)}`;
  } else if (inbound.type === 'anytls') {
    const password = user?.password ?? '';
    if (!password) {
      return {
        outboundName: remark,
        outboundYaml: stringify({
          outbounds: [{ ...outboundObj, password: '<missing-password>' }],
        }),
        shareUri: null,
        noUriReason: 'missing-credentials',
      };
    }
    outboundObj.password = password;
    const tlsSub =
      raw.tls && typeof raw.tls === 'object' ? (raw.tls as Record<string, unknown>) : undefined;
    const sni = pickFirstSni(tlsSub, server);
    outboundObj.tls = { 'server-name': sni };

    if (!tlsSub) {
      noUriReason = 'missing-tls';
    } else {
      const params = new URLSearchParams();
      params.set('sni', sni);
      if (Array.isArray(tlsSub.alpn) && tlsSub.alpn.length > 0) {
        params.set('alpn', tlsSub.alpn.map(String).join(','));
      }
      shareUri = `anytls://${percentEncodeUserInfo(password)}@${uriHost}:${port}?${params.toString()}#${encodeURIComponent(remark)}`;
    }
  } else if (inbound.type === 'ss' || inbound.type === 'ss2022') {
    const cipher = typeof raw.cipher === 'string' ? raw.cipher : 'aes-128-gcm';
    const password = user?.password ?? (typeof raw.password === 'string' ? raw.password : '');
    if (!password && cipher !== 'none' && cipher !== 'plain') {
      return {
        outboundName: remark,
        outboundYaml: stringify({
          outbounds: [{ ...outboundObj, cipher, password: '<missing-password>' }],
        }),
        shareUri: null,
        noUriReason: 'missing-credentials',
      };
    }
    outboundObj.cipher = cipher;
    outboundObj.password = password;

    const tr =
      raw.transport && typeof raw.transport === 'object'
        ? (raw.transport as Record<string, unknown>)
        : undefined;
    const trType = typeof tr?.type === 'string' ? tr.type : 'tcp';
    const tcfg =
      tr?.config && typeof tr.config === 'object' ? (tr.config as Record<string, unknown>) : {};

    if (isAdtpCarrier(trType)) {
      outboundObj.transport = {
        type: trType,
        config: buildClientAdtpConfig(trType, tcfg, server),
      };
      noUriReason = 'adtp-transport';
    } else if (trType === 'tcp-plug-obfs') {
      outboundObj.transport = {
        type: 'tcp-plug-obfs',
        config: {
          mode: tcfg.mode === 'tls' ? 'tls' : 'http',
          ...(typeof tcfg.host === 'string' ? { host: tcfg.host } : {}),
          ...(typeof tcfg.uri === 'string' ? { uri: tcfg.uri } : {}),
        },
      };
      noUriReason = 'protocol-unsupported';
    } else if (trType === 'ws-plug-v2ray') {
      outboundObj.transport = {
        type: 'ws-plug-v2ray',
        config: {
          mode: 'websocket',
          path: typeof tcfg.path === 'string' ? tcfg.path : '/ws',
          ...(typeof tcfg.host === 'string' ? { host: tcfg.host } : {}),
          ...(tcfg.tls ? { tls: true } : {}),
        },
      };
      noUriReason = 'protocol-unsupported';
    } else if (trType === 'tcp') {
      if (inbound.type === 'ss' && STANDARD_SS_CIPHERS.has(cipher)) {
        const userInfo = base64UrlNoPadEncode(utf8Bytes(`${cipher}:${password}`));
        shareUri = `ss://${userInfo}@${uriHost}:${port}#${encodeURIComponent(remark)}`;
      } else if (inbound.type === 'ss2022' && STANDARD_SS2022_CIPHERS.has(cipher)) {
        const userInfo = `${encodeURIComponent(cipher)}:${encodeURIComponent(password)}`;
        shareUri = `ss://${userInfo}@${uriHost}:${port}#${encodeURIComponent(remark)}`;
      } else {
        noUriReason = 'custom-cipher';
      }
    } else {
      noUriReason = 'protocol-unsupported';
    }
  } else if (inbound.type === 'tsubasa') {
    let password = typeof raw.password === 'string' ? raw.password : '';
    if (!password && Array.isArray(raw.users) && raw.users.length > 0) {
      const first = raw.users[0];
      if (first && typeof first === 'object') {
        password = String((first as Record<string, unknown>).password ?? '');
      }
    }
    if (!password) {
      return {
        outboundName: remark,
        outboundYaml: stringify({
          outbounds: [{ ...outboundObj, password: '<missing-password>' }],
        }),
        shareUri: null,
        noUriReason: 'missing-credentials',
      };
    }
    outboundObj.password = password;
    const tr = typeof raw.transport === 'string' ? raw.transport : 'udp';
    const look = typeof raw.look === 'string' ? raw.look : 'none';
    const clientTr = look === 'tls' && tr === 'auto' ? 'faketcp' : tr;
    if (clientTr !== 'udp') outboundObj.transport = clientTr;
    let sni = '';
    if (look === 'quic' || look === 'tls') {
      outboundObj.look = look;
      if (typeof raw['look-site'] === 'string' && raw['look-site'].includes(':')) {
        sni = raw['look-site'].slice(0, raw['look-site'].lastIndexOf(':')).trim();
      }
      if (!sni) sni = server;
      outboundObj['look-name'] = sni;
    } else if (raw.obfs) {
      outboundObj.obfs = true;
      if (typeof raw['obfs-prefix'] === 'string' && raw['obfs-prefix'] !== 'auto') {
        outboundObj['obfs-prefix'] = raw['obfs-prefix'];
      }
    }
    const pq = raw.pq === undefined ? true : Boolean(raw.pq);
    if (!pq) outboundObj.pq = false;

    const params = new URLSearchParams();
    if (clientTr !== 'udp') params.set('transport', clientTr);
    if (look === 'quic' || look === 'tls') {
      params.set('look', look);
      params.set('sni', sni);
    } else if (raw.obfs) {
      const pref =
        typeof raw['obfs-prefix'] === 'string' && raw['obfs-prefix'] !== 'none'
          ? raw['obfs-prefix']
          : 'tls';
      params.set('obfs', pref);
    }
    if (typeof raw.ports === 'string' && raw.ports.trim()) {
      params.set('ports', raw.ports.trim());
    }
    if (pq) params.set('pq', '1');
    const qs = params.toString();
    shareUri = `tsubasa://${percentEncodeUserInfo(password)}@${uriHost}:${port}${qs ? `?${qs}` : ''}`;
  } else if (inbound.type === 'sudoku') {
    const serverPriv = typeof raw['private-key'] === 'string' ? raw['private-key'] : '';
    const serverPub = deriveRealityPublicKey(serverPriv);
    const userPriv = user?.sudokuKey ?? '';
    if (!serverPub || !userPriv) {
      outboundObj['server-key'] = serverPub ?? '<server-public-key>';
      outboundObj['private-key'] = userPriv || '<user-sudoku-private-key>';
      noUriReason = 'missing-credentials';
    } else {
      outboundObj['server-key'] = serverPub;
      outboundObj['private-key'] = userPriv;
      const udpMode = typeof raw['udp-mode'] === 'string' ? raw['udp-mode'] : 'on';
      if (udpMode !== 'on') outboundObj['udp-mode'] = udpMode;
      const params = new URLSearchParams();
      if (udpMode !== 'on') params.set('udp', udpMode);
      const qs = params.toString();
      shareUri = `sudoku://${percentEncodeUserInfo(serverPub)}:${percentEncodeUserInfo(userPriv)}@${uriHost}:${port}${qs ? `?${qs}` : ''}#${encodeURIComponent(remark)}`;
    }
  } else if (inbound.type === 'naive') {
    const username = user?.username ?? user?.name ?? '';
    const password = user?.shortPassword ?? user?.password ?? '';
    if (!username || !password) {
      outboundObj.auth = { username: username || '<username>', password: password || '<password>' };
      noUriReason = 'missing-credentials';
    } else {
      outboundObj.auth = { username, password };
      const tlsSub =
        raw.tls && typeof raw.tls === 'object' ? (raw.tls as Record<string, unknown>) : undefined;
      if (!tlsSub) {
        noUriReason = 'missing-tls';
      } else {
        const sni = pickFirstSni(tlsSub, server);
        outboundObj.tls = { 'server-name': sni };
        shareUri = `naive+https://${percentEncodeUserInfo(username)}:${percentEncodeUserInfo(password)}@${uriHost}:${port}#${encodeURIComponent(remark)}`;
      }
    }
  } else if (
    inbound.type === 'http' ||
    inbound.type === 'https' ||
    inbound.type === 'socks5' ||
    inbound.type === 'mixed'
  ) {
    const username = user?.username ?? user?.name;
    const password = user?.shortPassword ?? user?.password;
    if (username && password) {
      outboundObj.auth = { username, password };
    }
    if (inbound.type === 'https') {
      const tlsSub =
        raw.tls && typeof raw.tls === 'object' ? (raw.tls as Record<string, unknown>) : undefined;
      outboundObj.tls = { 'server-name': pickFirstSni(tlsSub, server) };
    }
    noUriReason = 'protocol-unsupported';
  } else {
    noUriReason = 'protocol-unsupported';
  }

  return {
    outboundName: remark,
    outboundYaml: stringify({ outbounds: [outboundObj] }, { lineWidth: 0 }),
    shareUri,
    noUriReason,
  };
}

export interface QrSvgData {
  size: number;
  pathD: string;
}

/**
 * Generates an SVG `<path d="...">` string for a QR code without raw HTML injection or `<canvas>`.
 */
export function buildQrSvgData(text: string): QrSvgData {
  const qr = QRCode.create(text, { errorCorrectionLevel: 'M' });
  const size = qr.modules.size;
  const data = qr.modules.data;
  const margin = 2;
  const parts: string[] = [];
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      if (data[y * size + x]) {
        parts.push(`M${x + margin},${y + margin}h1v1h-1z`);
      }
    }
  }
  return {
    size: size + margin * 2,
    pathD: parts.join(''),
  };
}
