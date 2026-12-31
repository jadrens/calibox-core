import { describe, expect, it } from 'vitest';

import {
  deriveRealityPublicKey,
  generateAdtpPsk,
  generatePassword,
  generateRealityKeyPair,
  generateShortId,
  generateSs2022Key,
  generateUuidV4,
} from '~/crypto/keys';
import { buildQrSvgData, generateClientConfig } from '~/share/clientConfig';
import { inspectConfig } from '~/yaml/document';

describe('Plain-HTTP crypto & share URI / Calibox outbound generation', () => {
  it('generates X25519 REALITY keys, UUIDs, and passwords without crypto.subtle or crypto.randomUUID', () => {
    const origSubtle = globalThis.crypto.subtle;
    const origRandomUuid = globalThis.crypto.randomUUID;

    Object.defineProperty(globalThis.crypto, 'subtle', {
      value: undefined,
      configurable: true,
    });
    Object.defineProperty(globalThis.crypto, 'randomUUID', {
      value: undefined,
      configurable: true,
    });

    try {
      const kp = generateRealityKeyPair();
      expect(kp.privateKey).toHaveLength(43);
      expect(kp.publicKey).toHaveLength(43);
      expect(kp.privateKey).not.toContain('=');
      expect(deriveRealityPublicKey(kp.privateKey)).toBe(kp.publicKey);
      expect(deriveRealityPublicKey('invalid-key')).toBeNull();

      const uuid = generateUuidV4();
      expect(uuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
      expect(generatePassword(28)).toHaveLength(28);
      expect(generateShortId(4)).toMatch(/^[0-9a-f]{8}$/);
      expect(generateSs2022Key('2022-blake3-aes-128-gcm')).toHaveLength(24);
      expect(generateSs2022Key('2022-blake3-aes-256-gcm')).toHaveLength(44);
      expect(generateAdtpPsk()).toHaveLength(44);
    } finally {
      Object.defineProperty(globalThis.crypto, 'subtle', {
        value: origSubtle,
        configurable: true,
      });
      Object.defineProperty(globalThis.crypto, 'randomUUID', {
        value: origRandomUuid,
        configurable: true,
      });
    }
  });

  it('generates established share URIs and omits URIs for protocols/transports without a standard URI format', () => {
    const kp = generateRealityKeyPair();
    const yaml = `version: 2
users:
  - name: alice
    uuid: '11111111-2222-4333-8444-555555555555'
    short-id: 'a1b2c3d4'
    password: 'alice-secret-pw'

inbounds:
  - name: vless-reality
    type: vless
    listen: '0.0.0.0:443'
    users: [{ user: alice }]
    transport:
      type: reality
      config:
        private-key: '${kp.privateKey}'
        server-names: [cover.example.com]
        target: 'cover.example.com:443'
        flow: xtls-rprx-vision

  - name: vless-dirtls
    type: vless
    listen: '0.0.0.0:1443'
    users: [{ user: alice }]
    transport:
      type: reality
      config:
        private-key: '${kp.privateKey}'
        server-names: [cover.example.com]
        target: 'cover.example.com:443'
        flow: xtls-rprx-vision
        ext:
          dirtls:
            enable: true
            secret: 'dirtls-token'

  - name: vless-adtp
    type: vless
    listen: '0.0.0.0:2443'
    users: [{ user: alice }]
    transport:
      type: adtp-udp-quic
      config:
        cipher: auto
        psks: ['AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=']
        target: 'cover.example.com:443'

  - name: hy2-in
    type: hy2
    listen: '0.0.0.0:8443'
    users: [{ user: alice }]
    tls:
      certs: [{ cert-file: a.pem, key-file: a.key }]
    security:
      type: obfs
      config:
        type: salamander
        password: 'obfs-token'
    ext:
      hop-ports: '20000-20005'

  - name: tuic-in
    type: tuic
    listen: '0.0.0.0:9443'
    users: [{ user: alice }]
    congestion-control: bbr
    tls:
      alpn: [h3]
      certs: [{ cert-file: a.pem, key-file: a.key }]

  - name: anytls-tls
    type: anytls
    listen: '0.0.0.0:7443'
    users: [{ user: alice }]
    tls:
      certs: [{ cert-file: a.pem, key-file: a.key }]

  - name: anytls-plain
    type: anytls
    listen: '127.0.0.1:7080'
    users: [{ user: alice }]

  - name: ss-std
    type: ss
    listen: '0.0.0.0:8388'
    cipher: aes-128-gcm
    user: alice

  - name: ss2022-std
    type: ss2022
    listen: '0.0.0.0:8389'
    cipher: 2022-blake3-aes-128-gcm
    password: 'AAECAwQFBgcICQoLDA0ODw=='

  - name: ss-custom
    type: ss
    listen: '0.0.0.0:8390'
    cipher: chacha8-lite
    user: alice

  - name: tsubasa-in
    type: tsubasa
    listen: '0.0.0.0:6443'
    password: 'tsubasa-token'
    transport: faketcp
    look: tls
    look-site: 'cover.example.com:443'

  - name: lfp-in
    type: lfp
    listen: '0.0.0.0:5443'
    users: [{ user: alice }]
    transport:
      type: reality
      config:
        private-key: '${kp.privateKey}'
        server-names: [cover.example.com]
        target: 'cover.example.com:443'

route:
  - 'MATCH,DIRECT'
`;

    const inspected = inspectConfig(yaml);
    const alice = inspected.users[0];
    const byName = new Map(inspected.inbounds.map((i) => [i.name, i]));

    // 1. VLESS + REALITY (including IPv6 public host bracketing & QR SVG)
    const vlessOut = generateClientConfig(byName.get('vless-reality')!, alice, '2001:db8::10');
    expect(vlessOut.outboundYaml).toContain(`public-key: ${kp.publicKey}`);
    expect(vlessOut.outboundYaml).toContain('short-id: a1b2c3d4');
    expect(vlessOut.shareUri).toContain(
      'vless://11111111-2222-4333-8444-555555555555@[2001:db8::10]:443?',
    );
    expect(vlessOut.shareUri).toContain(`pbk=${encodeURIComponent(kp.publicKey)}`);
    expect(vlessOut.shareUri).toContain('sid=a1b2c3d4');
    expect(vlessOut.shareUri).toContain('flow=xtls-rprx-vision');

    const qr = buildQrSvgData(vlessOut.shareUri!);
    expect(qr.size).toBeGreaterThan(20);
    expect(qr.pathD).toMatch(/^M\d+,\d+h1v1h-1z/);

    // 2. VLESS + DirTLS & VLESS + ADTP -> YAML generated, NO invented URI
    const dirtlsOut = generateClientConfig(byName.get('vless-dirtls')!, alice, 'edge.example.com');
    expect(dirtlsOut.shareUri).toBeNull();
    expect(dirtlsOut.noUriReason).toBe('dirtls-extension');
    expect(dirtlsOut.outboundYaml).toContain('dirtls:');

    const adtpOut = generateClientConfig(byName.get('vless-adtp')!, alice, 'edge.example.com');
    expect(adtpOut.shareUri).toBeNull();
    expect(adtpOut.noUriReason).toBe('adtp-transport');
    expect(adtpOut.outboundYaml).toContain('type: adtp-udp-quic');

    // 3. Hysteria 2
    const hy2Out = generateClientConfig(byName.get('hy2-in')!, alice, 'edge.example.com');
    expect(hy2Out.outboundYaml).toContain('type: hy2');
    expect(hy2Out.outboundYaml).toContain('password: alice-secret-pw');
    expect(hy2Out.shareUri).toContain('hysteria2://alice-secret-pw@edge.example.com:8443/?');
    expect(hy2Out.shareUri).toContain('obfs=salamander');
    expect(hy2Out.shareUri).toContain('mport=8443%2C20000-20005');

    // 4. TUIC
    const tuicOut = generateClientConfig(byName.get('tuic-in')!, alice, 'edge.example.com');
    expect(tuicOut.shareUri).toContain(
      'tuic://11111111-2222-4333-8444-555555555555:alice-secret-pw@edge.example.com:9443?',
    );
    expect(tuicOut.shareUri).toContain('congestion_control=bbr');

    // 5. AnyTLS with TLS vs plaintext backend
    const anyTls = generateClientConfig(byName.get('anytls-tls')!, alice, 'edge.example.com');
    expect(anyTls.shareUri).toContain('anytls://alice-secret-pw@edge.example.com:7443?');
    const anyPlain = generateClientConfig(byName.get('anytls-plain')!, alice, 'edge.example.com');
    expect(anyPlain.shareUri).toBeNull();
    expect(anyPlain.noUriReason).toBe('missing-tls');

    // 6. Shadowsocks SIP002, SIP022, and custom cipher
    const ssStd = generateClientConfig(byName.get('ss-std')!, alice, 'edge.example.com');
    expect(ssStd.shareUri).toMatch(/^ss:\/\/[A-Za-z0-9_-]+@edge\.example\.com:8388#/);

    const ss2022Std = generateClientConfig(byName.get('ss2022-std')!, null, 'edge.example.com');
    expect(ss2022Std.shareUri).toContain('ss://2022-blake3-aes-128-gcm:');

    const ssCustom = generateClientConfig(byName.get('ss-custom')!, alice, 'edge.example.com');
    expect(ssCustom.shareUri).toBeNull();
    expect(ssCustom.noUriReason).toBe('custom-cipher');

    // 7. Tsubasa & LFP
    const tsOut = generateClientConfig(byName.get('tsubasa-in')!, null, 'edge.example.com');
    expect(tsOut.shareUri).toContain('tsubasa://tsubasa-token@edge.example.com:6443?');
    expect(tsOut.shareUri).toContain('transport=faketcp');

    const lfpOut = generateClientConfig(byName.get('lfp-in')!, alice, 'edge.example.com');
    expect(lfpOut.shareUri).toBeNull();
    expect(lfpOut.noUriReason).toBe('protocol-unsupported');
    expect(lfpOut.outboundYaml).toContain('type: lfp');

    // 8. VLESS TLS / WS / WSS / XHTTP / TCP, Sudoku, Naive, HTTP/HTTPS/SOCKS5, SS plugins, and missing-credential fallbacks
    const moreYaml = `version: 2
users:
  - name: full
    username: full-login
    password: 'pw1'
    short-password: 'spw'
    uuid: '11111111-2222-4333-8444-555555555555'
    sudoku-key: '${kp.privateKey}'
  - name: pwonly
    password: 'pw2'

inbounds:
  - name: v-tls
    type: vless
    listen: '0.0.0.0:443'
    allow-udp: false
    users: [{ user: full }]
    transport:
      type: tls
      config:
        alpn: [h2, http/1.1]
        certs: [{ cert-file: c.pem, key-file: c.key, server-names: [tls.example.com] }]
  - name: v-wss
    type: vless
    listen: '0.0.0.0:444'
    users: [{ user: full }]
    transport:
      type: wss
      config:
        path: /ws
        headers: { Host: ws.example.com }
        tls:
          certs: [{ cert-file: c.pem, key-file: c.key }]
  - name: v-xhttp
    type: vless
    listen: '0.0.0.0:445'
    users: [{ user: full }]
    transport:
      type: xhttp
      config:
        path: /xh
        host: xh.example.com
        mode: packet-up
        tls:
          certs: [{ cert-file: c.pem, key-file: c.key }]
  - name: v-tcp
    type: vless
    listen: '0.0.0.0:446'
    users: [{ user: full }]
    transport: { type: tcp }
  - name: ss-obfs
    type: ss
    listen: '0.0.0.0:8391'
    cipher: aes-128-gcm
    user: full
    transport:
      type: tcp-plug-obfs
      config: { mode: tls, host: obfs.example.com, uri: / }
  - name: ss-v2ray
    type: ss
    listen: '0.0.0.0:8392'
    cipher: aes-128-gcm
    user: full
    transport:
      type: ws-plug-v2ray
      config: { mode: websocket, host: v2.example.com, path: /v2, tls: true }
  - name: sudoku-in
    type: sudoku
    listen: '0.0.0.0:7444'
    private-key: '${kp.privateKey}'
    udp-mode: force
    users: [{ user: full }]
  - name: naive-in
    type: naive
    listen: '0.0.0.0:7445'
    users: [{ user: full }]
    tls:
      certs: [{ cert-file: c.pem, key-file: c.key }]
  - name: https-in
    type: https
    listen: '0.0.0.0:7446'
    users: [{ user: full }]
    tls:
      certs: [{ cert-file: c.pem, key-file: c.key }]
route: [MATCH,DIRECT]
`;
    const ins2 = inspectConfig(moreYaml);
    const fullUser = ins2.users[0];
    const pwOnlyUser = ins2.users[1];
    const map2 = new Map(ins2.inbounds.map((i) => [i.name, i]));

    expect(
      generateClientConfig(map2.get('v-tls')!, fullUser, 'edge.example.com').shareUri,
    ).toContain('security=tls');
    expect(
      generateClientConfig(map2.get('v-tls')!, pwOnlyUser, 'edge.example.com').noUriReason,
    ).toBe('missing-credentials');
    expect(
      generateClientConfig(map2.get('v-wss')!, fullUser, 'edge.example.com').shareUri,
    ).toContain('type=ws');
    expect(
      generateClientConfig(map2.get('v-xhttp')!, fullUser, 'edge.example.com').shareUri,
    ).toContain('type=xhttp');
    expect(
      generateClientConfig(map2.get('v-tcp')!, fullUser, 'edge.example.com').shareUri,
    ).toContain('security=none');
    expect(
      generateClientConfig(map2.get('ss-obfs')!, fullUser, 'edge.example.com').shareUri,
    ).toBeNull();
    expect(
      generateClientConfig(map2.get('ss-v2ray')!, fullUser, 'edge.example.com').shareUri,
    ).toBeNull();
    expect(
      generateClientConfig(map2.get('sudoku-in')!, fullUser, 'edge.example.com').shareUri,
    ).toContain('sudoku://');
    expect(
      generateClientConfig(map2.get('naive-in')!, fullUser, 'edge.example.com').shareUri,
    ).toContain('naive+https://full-login:spw@edge.example.com:7445#');
    expect(
      generateClientConfig(map2.get('https-in')!, fullUser, 'edge.example.com').outboundYaml,
    ).toContain('type: https');
  });
});
