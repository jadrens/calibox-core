import { describe, expect, it } from 'vitest';

import { generateRealityKeyPair } from '~/crypto/keys';
import { computeUnifiedDiff } from '~/yaml/diff';
import {
  defaultInboundGuidedFields,
  deleteInbound,
  deleteUser,
  inspectConfig,
  upsertInboundGuided,
  upsertInboundYaml,
  upsertUser,
} from '~/yaml/document';

const BASE_YAML = `version: 2
# Primary server configuration comment
config:
  mode: direct # keep inline mode comment
  unknown-future-option: keep-me

api:
  enable: true
  listen: '127.0.0.1:29090'
  secret: 'test-token'
  manage: true

users:
  # Operator Alice comment
  - name: alice
    id: 101
    traffic-limit: 100GiB
    uuid: '11111111-2222-4333-8444-555555555555'
    short-id: '01020304'
    password: 'alice-password'
  - name: bob
    uuid: '22222222-3333-4444-8555-666666666666'
    password: 'bob-password'

inbounds:
  # VLESS listener comment
  - name: vless-main
    type: vless
    listen: '0.0.0.0:443'
    custom-unknown-inbound-field: 42
    users:
      - user: alice
        transconf-override:
          flow: xtls-rprx-vision
      - user: { id: 101 }
      - user: bob
      - uuid: '99999999-8888-4777-8666-555555555555'
    transport:
      type: reality
      config:
        private-key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
        server-names: [cover.example.com]
        target: 'cover.example.com:443'
        fallbacks:
          - dest: '127.0.0.1:8080'

  - name: ss-single
    type: ss
    listen: '0.0.0.0:8388'
    cipher: aes-128-gcm
    user: alice

  - name: local-socks
    type: socks5
    listen: '127.0.0.1:1080'
    users:
      - user: { name: alice }

outbounds:
  - name: upstream-hop
    type: socks5
    server: 192.0.2.10
    port: 1080
    user: alice

route:
  # Final route comment
  - 'MATCH,DIRECT'
`;

describe('YAML Document config editing', () => {
  it('preserves version header on line 1, comments, key order, and unknown fields across edits', () => {
    const kp = generateRealityKeyPair();
    const hy2Form = defaultInboundGuidedFields('hy2');
    hy2Form.name = 'hy2-edge';
    hy2Form.listen = '0.0.0.0:8443';
    hy2Form.globalUsers = ['alice', 'bob'];
    hy2Form.hy2SecurityType = 'obfs';
    hy2Form.hy2ObfsPassword = 'salamander-demo-token';
    hy2Form.hy2HopPorts = '20000-20010';
    hy2Form.hy2Congestion = 'cubic';

    let edited = upsertInboundGuided(BASE_YAML, null, hy2Form);

    // Edit existing VLESS inbound without losing unknown fields or nested fallbacks/transconf-override
    const inspected1 = inspectConfig(edited);
    const vless = inspected1.inbounds.find((i) => i.name === 'vless-main')!;
    expect(vless.guided).not.toBeNull();
    const vlessPatch = {
      ...vless.guided!,
      realityPrivateKey: kp.privateKey,
      dirtlsEnable: true,
      dirtlsSecret: 'dirtls-demo-secret',
    };
    edited = upsertInboundGuided(edited, 'vless-main', vlessPatch);

    expect(edited.startsWith('version: 2\n')).toBe(true);
    expect(edited).toContain('# Primary server configuration comment');
    expect(edited).toContain('# keep inline mode comment');
    expect(edited).toContain('unknown-future-option: keep-me');
    expect(edited).toContain('# Operator Alice comment');
    expect(edited).toContain('# VLESS listener comment');
    expect(edited).toContain('custom-unknown-inbound-field: 42');
    expect(edited).toContain('fallbacks:');
    expect(edited).toContain('transconf-override:');
    expect(edited).toContain('# Final route comment');

    // Verify top-level block order stayed config -> api -> users -> inbounds -> outbounds -> route
    const idxConfig = edited.indexOf('\nconfig:');
    const idxApi = edited.indexOf('\napi:');
    const idxUsers = edited.indexOf('\nusers:');
    const idxInbounds = edited.indexOf('\ninbounds:');
    const idxOutbounds = edited.indexOf('\noutbounds:');
    const idxRoute = edited.indexOf('\nroute:');
    expect(idxConfig).toBeLessThan(idxApi);
    expect(idxApi).toBeLessThan(idxUsers);
    expect(idxUsers).toBeLessThan(idxInbounds);
    expect(idxInbounds).toBeLessThan(idxOutbounds);
    expect(idxOutbounds).toBeLessThan(idxRoute);

    const diff = computeUnifiedDiff(BASE_YAML, edited);
    expect(diff.length).toBeGreaterThan(0);
  });

  it('removes all user references across multi-user, single-user, optional-user inbounds and outbounds on delete', () => {
    const shared = BASE_YAML.replace(
      '      - user: { name: alice }\n',
      '      - user: { name: alice }\n      - user: bob\n',
    );
    const afterDelete = deleteUser(shared, 'alice');
    const inspected = inspectConfig(afterDelete);

    expect(inspected.users.map((u) => u.name)).toEqual(['bob']);

    const vless = inspected.inbounds.find((i) => i.name === 'vless-main')!;
    expect(vless.boundUsers).toEqual(['bob']);
    expect(vless.inlineUserCount).toBe(1);

    const ss = inspected.inbounds.find((i) => i.name === 'ss-single')!;
    expect(ss.boundUsers).toEqual([]);
    expect(ss.rawObject.user).toBeUndefined();

    const localSocks = inspected.inbounds.find((i) => i.name === 'local-socks')!;
    expect(localSocks.boundUsers).toEqual(['bob']);

    expect(afterDelete).not.toContain('user: alice');
    expect(afterDelete).toContain('# Operator Alice comment');
  });

  it('handles special characters in user names and inbound names safely without YAML injection', () => {
    const specialUser = `ops: "alpha" #1 / 测试@example.com's`;
    const specialInbound = `edge: [vless #1] / 节点`;

    let yaml = upsertUser(
      BASE_YAML,
      null,
      {
        name: specialUser,
        trafficLimit: '50GiB',
        uuid: '33333333-4444-4555-8666-777777777777',
        password: 'pw: #special "quote"',
      },
      ['vless-main', 'ss-single'],
    );

    const tuicForm = defaultInboundGuidedFields('tuic');
    tuicForm.name = specialInbound;
    tuicForm.listen = '[::]:9443';
    tuicForm.globalUsers = [specialUser];
    yaml = upsertInboundGuided(yaml, null, tuicForm);

    const inspected = inspectConfig(yaml);
    expect(inspected.parseError).toBeNull();
    const foundUser = inspected.users.find((u) => u.name === specialUser);
    expect(foundUser).toBeDefined();
    expect(foundUser?.password).toBe('pw: #special "quote"');

    const foundIb = inspected.inbounds.find((i) => i.name === specialInbound);
    expect(foundIb).toBeDefined();
    expect(foundIb?.boundUsers).toEqual([specialUser]);

    const ss = inspected.inbounds.find((i) => i.name === 'ss-single')!;
    expect(ss.boundUsers).toEqual([specialUser]);

    // Rename user with special characters -> updates inbound references cleanly
    const renamedUser = 'true';
    yaml = upsertUser(
      yaml,
      specialUser,
      {
        ...foundUser!,
        name: renamedUser,
      },
      ['vless-main', specialInbound],
    );
    const afterRename = inspectConfig(yaml);
    expect(afterRename.users.some((u) => u.name === 'true')).toBe(true);
    expect(afterRename.inbounds.find((i) => i.name === specialInbound)?.boundUsers).toEqual([
      'true',
    ]);

    // Delete inbound with special characters
    yaml = deleteInbound(yaml, specialInbound);
    expect(inspectConfig(yaml).inbounds.some((i) => i.name === specialInbound)).toBe(false);
  });

  it('supports guided forms for anytls, ss2022, tsubasa, lfp, adtp carriers, and raw YAML inbound editing', () => {
    let yaml = BASE_YAML;

    // AnyTLS
    const anytls = defaultInboundGuidedFields('anytls');
    anytls.name = 'anytls-in';
    anytls.globalUsers = ['alice'];
    anytls.anytlsFallback = '127.0.0.1:8080';
    yaml = upsertInboundGuided(yaml, null, anytls);

    // SS2022 with ADTP carrier
    const ss2022 = defaultInboundGuidedFields('ss2022');
    ss2022.name = 'ss2022-adtp';
    ss2022.ssAuthMode = 'password';
    ss2022.ssPassword = 'AAECAwQFBgcICQoLDA0ODw==';
    ss2022.transportType = 'adtp-udp-quic';
    ss2022.adtp.cipher = 'chacha20-poly1305';
    ss2022.adtp.psks = ['AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA='];
    ss2022.adtp.coverMode = 'target';
    ss2022.adtp.target = 'example.com:443';
    yaml = upsertInboundGuided(yaml, null, ss2022);

    // Tsubasa
    const tsubasa = defaultInboundGuidedFields('tsubasa');
    tsubasa.name = 'tsubasa-in';
    tsubasa.tsubasaPassword = 'tsubasa-demo-password';
    tsubasa.tsubasaTransport = 'faketcp';
    tsubasa.tsubasaLook = 'tls';
    tsubasa.tsubasaLookSite = 'example.com:443';
    yaml = upsertInboundGuided(yaml, null, tsubasa);

    // LFP with http-target REALITY
    const lfp = defaultInboundGuidedFields('lfp');
    lfp.name = 'lfp-in';
    lfp.globalUsers = ['bob'];
    lfp.realityPrivateKey = generateRealityKeyPair().privateKey;
    lfp.realityCoverMode = 'http-target';
    yaml = upsertInboundGuided(yaml, null, lfp);

    // Raw YAML inbound upsert
    yaml = upsertInboundYaml(
      yaml,
      null,
      `name: wireguard-in\ntype: wireguard\nlisten: '0.0.0.0:51820'\nprivate-key: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8='\npeers:\n  - public-key: 'AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE='\n    allowed-ips: ['192.0.2.2/32']\n`,
    );

    const inspected = inspectConfig(yaml);
    expect(inspected.parseError).toBeNull();
    expect(inspected.inbounds.map((i) => i.name)).toEqual([
      'vless-main',
      'ss-single',
      'local-socks',
      'anytls-in',
      'ss2022-adtp',
      'tsubasa-in',
      'lfp-in',
      'wireguard-in',
    ]);
    expect(inspected.inbounds.find((i) => i.name === 'ss2022-adtp')?.transportType).toBe(
      'adtp-udp-quic',
    );
    expect(inspected.inbounds.find((i) => i.name === 'wireguard-in')?.guided).toBeNull();

    // Additional transport variants: VLESS ws/wss/xhttp/tls/adtp-udp-obfs/adtp-ftcp, HY2 masque, SS obfs/v2ray
    const vlessTls = defaultInboundGuidedFields('vless');
    vlessTls.name = 'v-tls';
    vlessTls.transportType = 'tls';
    vlessTls.globalUsers = ['alice'];
    yaml = upsertInboundGuided(yaml, null, vlessTls);

    const vlessWss = defaultInboundGuidedFields('vless');
    vlessWss.name = 'v-wss';
    vlessWss.transportType = 'wss';
    vlessWss.wsHost = 'ws.example.com';
    vlessWss.globalUsers = ['alice'];
    yaml = upsertInboundGuided(yaml, null, vlessWss);

    const vlessXhttp = defaultInboundGuidedFields('vless');
    vlessXhttp.name = 'v-xhttp';
    vlessXhttp.transportType = 'xhttp';
    vlessXhttp.tlsEnabled = true;
    vlessXhttp.xhttpMode = 'packet-up';
    vlessXhttp.globalUsers = ['alice'];
    yaml = upsertInboundGuided(yaml, null, vlessXhttp);

    const vlessAdtpObfs = defaultInboundGuidedFields('vless');
    vlessAdtpObfs.name = 'v-adtp-obfs';
    vlessAdtpObfs.transportType = 'adtp-udp-obfs';
    vlessAdtpObfs.adtp.cipher = 'none';
    vlessAdtpObfs.adtp.obfsPassword = 'obfs-demo-password';
    vlessAdtpObfs.globalUsers = ['alice'];
    yaml = upsertInboundGuided(yaml, null, vlessAdtpObfs);

    const hy2Masque = defaultInboundGuidedFields('hy2');
    hy2Masque.name = 'hy2-masque';
    hy2Masque.hy2SecurityType = 'masque';
    hy2Masque.hy2MasqueType = 'proxy';
    hy2Masque.hy2MasqueUrl = 'https://example.com';
    hy2Masque.globalUsers = ['alice'];
    yaml = upsertInboundGuided(yaml, null, hy2Masque);

    const ssPlug = defaultInboundGuidedFields('ss');
    ssPlug.name = 'ss-v2ray';
    ssPlug.ssAuthMode = 'user';
    ssPlug.singleUser = 'alice';
    ssPlug.transportType = 'ws-plug-v2ray';
    ssPlug.ssPluginTls = true;
    yaml = upsertInboundGuided(yaml, null, ssPlug);

    // Protocol switch on existing inbound + validation errors
    const switched = defaultInboundGuidedFields('ss');
    switched.name = 'hy2-masque-renamed';
    switched.ssPassword = 'pw';
    yaml = upsertInboundGuided(yaml, 'hy2-masque', switched);
    expect(inspectConfig(yaml).inbounds.some((i) => i.name === 'hy2-masque-renamed')).toBe(true);

    expect(() => upsertInboundGuided(yaml, null, { ...switched, name: '' })).toThrow();
    expect(() => upsertInboundYaml(yaml, null, 'not: valid: inbound')).toThrow();
    expect(() => deleteInbound(yaml, 'nonexistent')).toThrow();
    expect(() => deleteUser(yaml, 'nonexistent')).toThrow();
    expect(inspectConfig('invalid: [yaml').parseError).not.toBeNull();
  });
});
