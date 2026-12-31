import { FormEvent, useId, useMemo, useState } from 'react';

import {
  deriveRealityPublicKey,
  generateAdtpPsk,
  generatePassword,
  generateRealityKeyPair,
  generateShortId,
  generateSs2022Key,
} from '~/crypto/keys';
import { useI18n } from '~/i18n/messages';
import {
  ADTP_CARRIERS,
  defaultInboundGuidedFields,
  GUIDED_PROTOCOLS,
  GuidedProtocol,
  InboundGuidedFields,
  InboundView,
  isAdtpCarrier,
  upsertInboundGuided,
  upsertInboundYaml,
  UserConfigItem,
} from '~/yaml/document';

import { Modal } from './Modal';

const SS_CIPHERS = [
  'aes-128-gcm',
  'aes-256-gcm',
  'chacha20-ietf-poly1305',
  'chacha8-ietf-poly1305',
  'chacha12-ietf-poly1305',
  'chacha8-lite',
  'none',
];

const SS2022_CIPHERS = [
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
  '2022-blake3-chacha8-poly1305',
  '2022-blake3-chacha12-poly1305',
  '2022-blake3-chacha8-lite',
];

export function InboundModal({
  mode,
  rawConfigYaml,
  existing,
  users,
  onReviewDiff,
  onClose,
}: {
  mode: 'create' | 'edit' | 'copy';
  rawConfigYaml: string;
  existing: InboundView | null;
  users: UserConfigItem[];
  onReviewDiff: (nextYaml: string) => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const baseId = useId();

  const initialGuided = useMemo<InboundGuidedFields>(() => {
    if (existing?.guided) {
      const cloned: InboundGuidedFields = {
        ...existing.guided,
        globalUsers: [...existing.guided.globalUsers],
        adtp: { ...existing.guided.adtp, psks: [...existing.guided.adtp.psks] },
        tsubasaInlineUsers: existing.guided.tsubasaInlineUsers.map((u) => ({ ...u })),
      };
      if (mode === 'copy') {
        cloned.name = `${cloned.name}-copy`;
      }
      return cloned;
    }
    const created = defaultInboundGuidedFields('vless');
    const kp = generateRealityKeyPair();
    created.realityPrivateKey = kp.privateKey;
    if (users.length > 0) {
      created.globalUsers = [users[0].name];
      created.singleUser = users[0].name;
    }
    return created;
  }, [existing, mode, users]);

  const canUseGuided = existing === null || existing.guided !== null;
  const [editorTab, setEditorTab] = useState<'guided' | 'yaml'>(canUseGuided ? 'guided' : 'yaml');
  const [form, setForm] = useState<InboundGuidedFields>(initialGuided);
  const [rawSnippet, setRawSnippet] = useState<string>(() => {
    if (existing) {
      return mode === 'copy'
        ? existing.rawYaml.replace(/^(\s*name:\s*).+$/m, `$1${existing.name}-copy`)
        : existing.rawYaml;
    }
    return `name: custom-in\ntype: socks5\nlisten: '127.0.0.1:1080'\n`;
  });
  const [formError, setFormError] = useState<string | null>(null);

  const derivedRealityPub = useMemo(
    () => deriveRealityPublicKey(form.realityPrivateKey),
    [form.realityPrivateKey],
  );

  const handleProtocolChange = (nextProto: GuidedProtocol) => {
    const template = defaultInboundGuidedFields(nextProto);
    setForm((prev) => ({
      ...template,
      name: mode === 'edit' ? prev.name : `${nextProto}-in`,
      listen: prev.listen,
      globalUsers: prev.globalUsers,
      singleUser: prev.singleUser || users[0]?.name || '',
      realityPrivateKey: prev.realityPrivateKey || generateRealityKeyPair().privateKey,
      ssPassword:
        nextProto === 'ss2022'
          ? generateSs2022Key('2022-blake3-aes-128-gcm')
          : prev.ssPassword || generatePassword(24),
      tsubasaPassword: prev.tsubasaPassword || generatePassword(24),
    }));
  };

  const toggleUserInList = (userName: string) => {
    setForm((prev) => {
      const exists = prev.globalUsers.includes(userName);
      return {
        ...prev,
        globalUsers: exists
          ? prev.globalUsers.filter((u) => u !== userName)
          : [...prev.globalUsers, userName],
      };
    });
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const prevName = mode === 'edit' && existing ? existing.name : null;
    try {
      const nextYaml =
        editorTab === 'guided'
          ? upsertInboundGuided(rawConfigYaml, prevName, form)
          : upsertInboundYaml(rawConfigYaml, prevName, rawSnippet);
      onReviewDiff(nextYaml);
    } catch (err: unknown) {
      setFormError(err instanceof Error ? err.message : String(err));
    }
  };

  const title =
    mode === 'create'
      ? t.inbounds.modalCreateTitle
      : mode === 'copy'
        ? t.inbounds.modalCopyTitle
        : t.inbounds.modalEditTitle;

  const vlessTransportOptions = ['reality', 'tls', 'ws', 'wss', 'xhttp', 'tcp', ...ADTP_CARRIERS];

  const ssTransportOptions = ['tcp', 'tcp-plug-obfs', 'ws-plug-v2ray', ...ADTP_CARRIERS];

  const renderAdtpFields = () => {
    const carrier = form.transportType;
    if (!isAdtpCarrier(carrier)) return null;
    const forceEncrypted = carrier === 'adtp-udp-quic' || carrier === 'adtp-ftcp-tls';
    const ciphers = forceEncrypted
      ? [
          'auto',
          'auto-fast',
          'chacha20-poly1305',
          'aes-128-gcm',
          'chacha8-poly1305',
          'chacha12-poly1305',
          'chacha8-lite',
        ]
      : [
          'none',
          'auto',
          'auto-fast',
          'chacha20-poly1305',
          'aes-128-gcm',
          'chacha8-poly1305',
          'chacha12-poly1305',
          'chacha8-lite',
        ];

    return (
      <>
        <div className="form-field">
          <label htmlFor={`${baseId}-adtp-cipher`} className="form-label">
            {t.inbounds.fieldAdtpCipher}
          </label>
          <select
            id={`${baseId}-adtp-cipher`}
            className="select"
            value={forceEncrypted && form.adtp.cipher === 'none' ? 'auto' : form.adtp.cipher}
            onChange={(e) =>
              setForm((p) => ({ ...p, adtp: { ...p.adtp, cipher: e.target.value } }))
            }
          >
            {ciphers.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        </div>

        {(forceEncrypted || form.adtp.cipher !== 'none') && (
          <div className="form-field form-field-full">
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: 8,
                flexWrap: 'wrap',
              }}
            >
              <label htmlFor={`${baseId}-adtp-psks`} className="form-label">
                {t.inbounds.fieldAdtpPsks}
              </label>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  setForm((p) => ({
                    ...p,
                    adtp: { ...p.adtp, psks: [...p.adtp.psks, generateAdtpPsk()] },
                  }))
                }
              >
                {t.inbounds.fieldGenerate}
              </button>
            </div>
            <textarea
              id={`${baseId}-adtp-psks`}
              className="textarea"
              rows={2}
              value={form.adtp.psks.join('\n')}
              onChange={(e) =>
                setForm((p) => ({
                  ...p,
                  adtp: {
                    ...p.adtp,
                    psks: e.target.value
                      .split(/[,\n]/)
                      .map((s) => s.trim())
                      .filter(Boolean),
                  },
                }))
              }
            />
          </div>
        )}

        {carrier === 'adtp-udp-obfs' && (
          <div className="form-field form-field-full">
            <label htmlFor={`${baseId}-adtp-obfs`} className="form-label">
              {t.inbounds.fieldAdtpObfsPw}
            </label>
            <div className="input-group">
              <input
                id={`${baseId}-adtp-obfs`}
                type="text"
                className="input mono"
                value={form.adtp.obfsPassword}
                onChange={(e) =>
                  setForm((p) => ({ ...p, adtp: { ...p.adtp, obfsPassword: e.target.value } }))
                }
              />
              <button
                type="button"
                className="btn"
                onClick={() =>
                  setForm((p) => ({
                    ...p,
                    adtp: { ...p.adtp, obfsPassword: generatePassword(24) },
                  }))
                }
              >
                {t.inbounds.fieldGenerate}
              </button>
            </div>
          </div>
        )}

        {carrier === 'adtp-ftcp' && (
          <div className="form-field">
            <label htmlFor={`${baseId}-adtp-ftcp`} className="form-label">
              {t.inbounds.fieldAdtpFtcpMode}
            </label>
            <select
              id={`${baseId}-adtp-ftcp`}
              className="select"
              value={form.adtp.ftcpMode}
              onChange={(e) =>
                setForm((p) => ({ ...p, adtp: { ...p.adtp, ftcpMode: e.target.value } }))
              }
            >
              {['auto', 'raw', 'driver', 'tun'].map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </div>
        )}

        {(carrier === 'adtp-udp-quic' || carrier === 'adtp-ftcp-tls') && (
          <>
            <div className="form-field">
              <label htmlFor={`${baseId}-adtp-cover`} className="form-label">
                {t.inbounds.fieldRealityCoverMode}
              </label>
              <select
                id={`${baseId}-adtp-cover`}
                className="select"
                value={
                  carrier === 'adtp-ftcp-tls' && form.adtp.coverMode === 'none'
                    ? 'target'
                    : form.adtp.coverMode
                }
                onChange={(e) =>
                  setForm((p) => ({
                    ...p,
                    adtp: {
                      ...p.adtp,
                      coverMode: e.target.value as 'none' | 'target' | 'http-target',
                    },
                  }))
                }
              >
                {carrier === 'adtp-udp-quic' ? <option value="none">none</option> : null}
                <option value="target">target (remote host:port)</option>
                <option value="http-target">http-target (local reverse proxy)</option>
              </select>
            </div>

            {(form.adtp.coverMode === 'target' ||
              (carrier === 'adtp-ftcp-tls' && form.adtp.coverMode === 'none')) && (
              <div className="form-field">
                <label htmlFor={`${baseId}-adtp-target`} className="form-label">
                  {t.inbounds.fieldRealityTarget}
                </label>
                <input
                  id={`${baseId}-adtp-target`}
                  type="text"
                  className="input mono"
                  value={form.adtp.target}
                  onChange={(e) =>
                    setForm((p) => ({ ...p, adtp: { ...p.adtp, target: e.target.value } }))
                  }
                />
              </div>
            )}
          </>
        )}

        <div className="form-field">
          <label htmlFor={`${baseId}-adtp-mode`} className="form-label">
            {t.inbounds.fieldAdtpMode}
          </label>
          <select
            id={`${baseId}-adtp-mode`}
            className="select"
            value={form.adtp.mode}
            onChange={(e) =>
              setForm((p) => ({
                ...p,
                adtp: { ...p.adtp, mode: e.target.value as 'fec' | 'retransmit' },
              }))
            }
          >
            <option value="fec">fec</option>
            <option value="retransmit">retransmit</option>
          </select>
        </div>

        <div className="form-field">
          <label htmlFor={`${baseId}-adtp-startup`} className="form-label">
            {t.inbounds.fieldAdtpStartup}
          </label>
          <select
            id={`${baseId}-adtp-startup`}
            className="select"
            value={form.adtp.startup}
            onChange={(e) =>
              setForm((p) => ({
                ...p,
                adtp: { ...p.adtp, startup: e.target.value as any },
              }))
            }
          >
            {['conservative', 'normal', 'aggressive', 'insane'].map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
      </>
    );
  };

  const renderTlsCertFields = () => (
    <>
      <div className="form-field">
        <label htmlFor={`${baseId}-cert`} className="form-label">
          {t.inbounds.fieldCertFile}
        </label>
        <input
          id={`${baseId}-cert`}
          type="text"
          className="input mono"
          value={form.certFile}
          onChange={(e) => setForm((p) => ({ ...p, certFile: e.target.value }))}
        />
      </div>
      <div className="form-field">
        <label htmlFor={`${baseId}-key`} className="form-label">
          {t.inbounds.fieldKeyFile}
        </label>
        <input
          id={`${baseId}-key`}
          type="text"
          className="input mono"
          value={form.keyFile}
          onChange={(e) => setForm((p) => ({ ...p, keyFile: e.target.value }))}
        />
      </div>
      <div className="form-field form-field-full">
        <label htmlFor={`${baseId}-alpn`} className="form-label">
          {t.inbounds.fieldAlpn}
        </label>
        <input
          id={`${baseId}-alpn`}
          type="text"
          className="input mono"
          value={form.alpn}
          onChange={(e) => setForm((p) => ({ ...p, alpn: e.target.value }))}
          placeholder="h3"
        />
      </div>
    </>
  );

  return (
    <Modal
      title={title}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            {t.confirm.cancel}
          </button>
          <button type="submit" form={`${baseId}-form`} className="btn btn-primary">
            {t.inbounds.reviewDiff}
          </button>
        </>
      }
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div className="segmented" role="group" aria-label="Inbound editor mode">
          <button
            type="button"
            aria-pressed={editorTab === 'guided'}
            disabled={!canUseGuided}
            onClick={() => setEditorTab('guided')}
          >
            {t.inbounds.modeGuided}
          </button>
          <button
            type="button"
            aria-pressed={editorTab === 'yaml'}
            onClick={() => {
              if (editorTab === 'guided') {
                try {
                  const prevName = mode === 'edit' && existing ? existing.name : null;
                  const tempDoc = upsertInboundGuided(rawConfigYaml, prevName, form);
                  // Keep current raw snippet or regenerated snippet
                  if (!existing) {
                    setRawSnippet(
                      `name: ${form.name}\ntype: ${form.type}\nlisten: '${form.listen}'\n`,
                    );
                  } else {
                    void tempDoc;
                  }
                } catch {}
              }
              setEditorTab('yaml');
            }}
          >
            {t.inbounds.modeYaml}
          </button>
        </div>
      </div>

      {formError ? (
        <div className="notice notice-danger" role="alert">
          {formError}
        </div>
      ) : null}

      <form id={`${baseId}-form`} onSubmit={handleSubmit}>
        {editorTab === 'yaml' ? (
          <div className="form-field">
            <label htmlFor={`${baseId}-raw-yaml`} className="form-label">
              {t.inbounds.fieldRawYaml}
            </label>
            <textarea
              id={`${baseId}-raw-yaml`}
              className="textarea"
              rows={16}
              value={rawSnippet}
              onChange={(e) => setRawSnippet(e.target.value)}
              spellCheck={false}
            />
          </div>
        ) : (
          <div className="form-grid">
            <div className="form-field">
              <label htmlFor={`${baseId}-name`} className="form-label">
                {t.inbounds.fieldName}
              </label>
              <input
                id={`${baseId}-name`}
                type="text"
                className="input mono"
                value={form.name}
                onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))}
                required
              />
            </div>

            <div className="form-field">
              <label htmlFor={`${baseId}-proto`} className="form-label">
                {t.inbounds.fieldProtocol}
              </label>
              <select
                id={`${baseId}-proto`}
                className="select"
                value={form.type}
                onChange={(e) => handleProtocolChange(e.target.value as GuidedProtocol)}
              >
                {GUIDED_PROTOCOLS.map((p) => (
                  <option key={p} value={p}>
                    {p === 'hy2' ? 'hy2 (Hysteria 2)' : p}
                  </option>
                ))}
              </select>
            </div>

            <div className="form-field form-field-full">
              <label htmlFor={`${baseId}-listen`} className="form-label">
                {t.inbounds.fieldListen}
              </label>
              <input
                id={`${baseId}-listen`}
                type="text"
                className="input mono"
                value={form.listen}
                onChange={(e) => setForm((p) => ({ ...p, listen: e.target.value }))}
                required
              />
              <span className="form-hint">{t.inbounds.fieldListenHint}</span>
            </div>

            {form.type !== 'lfp' && (
              <div className="form-field form-field-full">
                <label htmlFor={`${baseId}-udp`} className="checkbox-row">
                  <input
                    id={`${baseId}-udp`}
                    type="checkbox"
                    checked={form.allowUdp}
                    onChange={(e) => setForm((p) => ({ ...p, allowUdp: e.target.checked }))}
                  />
                  <span>{t.inbounds.fieldAllowUdp}</span>
                </label>
              </div>
            )}

            {/* Multi-user global users picker */}
            {['vless', 'hy2', 'tuic', 'anytls', 'lfp'].includes(form.type) && (
              <div className="form-field form-field-full">
                <span className="form-label">{t.inbounds.fieldUsers}</span>
                <div className="check-grid">
                  {users.map((u) => {
                    const cid = `${baseId}-u-${u.name}`;
                    return (
                      <label key={u.name} htmlFor={cid} className="checkbox-row">
                        <input
                          id={cid}
                          type="checkbox"
                          checked={form.globalUsers.includes(u.name)}
                          onChange={() => toggleUserInList(u.name)}
                        />
                        <span className="mono">{u.name}</span>
                      </label>
                    );
                  })}
                </div>
              </div>
            )}

            {/* LFP pool */}
            {form.type === 'lfp' && (
              <>
                <div className="form-field">
                  <label htmlFor={`${baseId}-lfp-pool`} className="form-label">
                    {t.inbounds.fieldLfpPool}
                  </label>
                  <input
                    id={`${baseId}-lfp-pool`}
                    type="text"
                    className="input mono"
                    value={form.lfpPool}
                    onChange={(e) => setForm((p) => ({ ...p, lfpPool: e.target.value }))}
                  />
                </div>
                <div className="form-field" style={{ justifyContent: 'flex-end' }}>
                  <label htmlFor={`${baseId}-lfp-priv`} className="checkbox-row">
                    <input
                      id={`${baseId}-lfp-priv`}
                      type="checkbox"
                      checked={form.lfpAllowPrivate}
                      onChange={(e) =>
                        setForm((p) => ({ ...p, lfpAllowPrivate: e.target.checked }))
                      }
                    />
                    <span>{t.inbounds.fieldLfpAllowPrivate}</span>
                  </label>
                </div>
              </>
            )}

            {/* VLESS & LFP transports */}
            {(form.type === 'vless' || form.type === 'lfp') && (
              <>
                <div className="form-field form-field-full">
                  <label htmlFor={`${baseId}-tr`} className="form-label">
                    {t.inbounds.fieldTransport}
                  </label>
                  <select
                    id={`${baseId}-tr`}
                    className="select"
                    value={form.transportType}
                    onChange={(e) => {
                      const tr = e.target.value;
                      setForm((p) => ({
                        ...p,
                        transportType: tr,
                        adtp:
                          (tr === 'adtp-udp-quic' || tr === 'adtp-ftcp-tls') &&
                          p.adtp.psks.length === 0
                            ? {
                                ...p.adtp,
                                cipher: p.adtp.cipher === 'none' ? 'auto' : p.adtp.cipher,
                                psks: [generateAdtpPsk()],
                                coverMode:
                                  tr === 'adtp-ftcp-tls' && p.adtp.coverMode === 'none'
                                    ? 'target'
                                    : p.adtp.coverMode,
                              }
                            : p.adtp,
                      }));
                    }}
                  >
                    {vlessTransportOptions.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>

                {form.transportType === 'reality' && (
                  <>
                    <div className="form-field form-field-full">
                      <label htmlFor={`${baseId}-rpriv`} className="form-label">
                        {t.inbounds.fieldRealityPriv}
                      </label>
                      <div className="input-group">
                        <input
                          id={`${baseId}-rpriv`}
                          type="text"
                          className="input mono"
                          value={form.realityPrivateKey}
                          onChange={(e) =>
                            setForm((p) => ({ ...p, realityPrivateKey: e.target.value }))
                          }
                          required
                        />
                        <button
                          type="button"
                          className="btn"
                          onClick={() => {
                            const kp = generateRealityKeyPair();
                            setForm((p) => ({ ...p, realityPrivateKey: kp.privateKey }));
                          }}
                        >
                          {t.inbounds.fieldGenerate}
                        </button>
                      </div>
                      {derivedRealityPub ? (
                        <span className="form-hint mono">
                          {t.inbounds.fieldRealityPubDerived}: {derivedRealityPub}
                        </span>
                      ) : null}
                    </div>

                    <div className="form-field">
                      <label htmlFor={`${baseId}-rsnis`} className="form-label">
                        {t.inbounds.fieldRealitySnis}
                      </label>
                      <input
                        id={`${baseId}-rsnis`}
                        type="text"
                        className="input mono"
                        value={form.realityServerNames}
                        onChange={(e) =>
                          setForm((p) => ({ ...p, realityServerNames: e.target.value }))
                        }
                        required
                      />
                    </div>

                    <div className="form-field">
                      <label htmlFor={`${baseId}-rcover`} className="form-label">
                        {t.inbounds.fieldRealityCoverMode}
                      </label>
                      <select
                        id={`${baseId}-rcover`}
                        className="select"
                        value={form.realityCoverMode}
                        onChange={(e) =>
                          setForm((p) => ({
                            ...p,
                            realityCoverMode: e.target.value as 'target' | 'http-target',
                          }))
                        }
                      >
                        <option value="target">target (remote host:port)</option>
                        <option value="http-target">ext.http-target (local reverse proxy)</option>
                      </select>
                    </div>

                    {form.realityCoverMode === 'target' ? (
                      <div className="form-field">
                        <label htmlFor={`${baseId}-rtarget`} className="form-label">
                          {t.inbounds.fieldRealityTarget}
                        </label>
                        <input
                          id={`${baseId}-rtarget`}
                          type="text"
                          className="input mono"
                          value={form.realityTarget}
                          onChange={(e) =>
                            setForm((p) => ({ ...p, realityTarget: e.target.value }))
                          }
                          required
                        />
                      </div>
                    ) : (
                      <>
                        <div className="form-field">
                          <label htmlFor={`${baseId}-rhttp-dest`} className="form-label">
                            http-target.dest
                          </label>
                          <input
                            id={`${baseId}-rhttp-dest`}
                            type="text"
                            className="input mono"
                            value={form.realityHttpDest}
                            onChange={(e) =>
                              setForm((p) => ({ ...p, realityHttpDest: e.target.value }))
                            }
                          />
                        </div>
                        <div className="form-field">
                          <label htmlFor={`${baseId}-rhttp-cert`} className="form-label">
                            {t.inbounds.fieldCertFile}
                          </label>
                          <input
                            id={`${baseId}-rhttp-cert`}
                            type="text"
                            className="input mono"
                            value={form.realityHttpCertFile}
                            onChange={(e) =>
                              setForm((p) => ({ ...p, realityHttpCertFile: e.target.value }))
                            }
                          />
                        </div>
                        <div className="form-field">
                          <label htmlFor={`${baseId}-rhttp-key`} className="form-label">
                            {t.inbounds.fieldKeyFile}
                          </label>
                          <input
                            id={`${baseId}-rhttp-key`}
                            type="text"
                            className="input mono"
                            value={form.realityHttpKeyFile}
                            onChange={(e) =>
                              setForm((p) => ({ ...p, realityHttpKeyFile: e.target.value }))
                            }
                          />
                        </div>
                      </>
                    )}

                    <div className="form-field">
                      <label htmlFor={`${baseId}-rsids`} className="form-label">
                        {t.inbounds.fieldRealityShortIds}
                      </label>
                      <div className="input-group">
                        <input
                          id={`${baseId}-rsids`}
                          type="text"
                          className="input mono"
                          value={form.realityShortIds}
                          onChange={(e) =>
                            setForm((p) => ({ ...p, realityShortIds: e.target.value }))
                          }
                        />
                        <button
                          type="button"
                          className="btn"
                          onClick={() =>
                            setForm((p) => ({
                              ...p,
                              realityShortIds: p.realityShortIds
                                ? `${p.realityShortIds}, ${generateShortId(4)}`
                                : generateShortId(4),
                            }))
                          }
                        >
                          {t.inbounds.fieldGenerate}
                        </button>
                      </div>
                    </div>

                    {form.type === 'vless' && (
                      <>
                        <div className="form-field">
                          <label htmlFor={`${baseId}-rflow`} className="form-label">
                            {t.inbounds.fieldRealityFlow}
                          </label>
                          <select
                            id={`${baseId}-rflow`}
                            className="select"
                            value={form.realityFlow}
                            onChange={(e) =>
                              setForm((p) => ({ ...p, realityFlow: e.target.value }))
                            }
                          >
                            <option value="xtls-rprx-vision">xtls-rprx-vision</option>
                            <option value="">(none)</option>
                          </select>
                        </div>

                        <div className="form-field form-field-full">
                          <label htmlFor={`${baseId}-dirtls`} className="checkbox-row">
                            <input
                              id={`${baseId}-dirtls`}
                              type="checkbox"
                              checked={form.dirtlsEnable}
                              onChange={(e) =>
                                setForm((p) => ({
                                  ...p,
                                  dirtlsEnable: e.target.checked,
                                  realityFlow: e.target.checked
                                    ? 'xtls-rprx-vision'
                                    : p.realityFlow,
                                  dirtlsSecret:
                                    e.target.checked && !p.dirtlsSecret
                                      ? generatePassword(24)
                                      : p.dirtlsSecret,
                                }))
                              }
                            />
                            <span>{t.inbounds.fieldDirtlsEnable}</span>
                          </label>
                        </div>

                        {form.dirtlsEnable && (
                          <div className="form-field form-field-full">
                            <label htmlFor={`${baseId}-dirtls-sec`} className="form-label">
                              {t.inbounds.fieldDirtlsSecret}
                            </label>
                            <div className="input-group">
                              <input
                                id={`${baseId}-dirtls-sec`}
                                type="text"
                                className="input mono"
                                value={form.dirtlsSecret}
                                onChange={(e) =>
                                  setForm((p) => ({ ...p, dirtlsSecret: e.target.value }))
                                }
                              />
                              <button
                                type="button"
                                className="btn"
                                onClick={() =>
                                  setForm((p) => ({ ...p, dirtlsSecret: generatePassword(24) }))
                                }
                              >
                                {t.inbounds.fieldGenerate}
                              </button>
                            </div>
                          </div>
                        )}
                      </>
                    )}
                  </>
                )}

                {form.transportType === 'tls' && renderTlsCertFields()}

                {(form.transportType === 'ws' ||
                  form.transportType === 'wss' ||
                  form.transportType === 'xhttp') && (
                  <>
                    <div className="form-field">
                      <label htmlFor={`${baseId}-wspath`} className="form-label">
                        {t.inbounds.fieldWsPath}
                      </label>
                      <input
                        id={`${baseId}-wspath`}
                        type="text"
                        className="input mono"
                        value={form.wsPath}
                        onChange={(e) => setForm((p) => ({ ...p, wsPath: e.target.value }))}
                      />
                    </div>
                    <div className="form-field">
                      <label htmlFor={`${baseId}-wshost`} className="form-label">
                        {t.inbounds.fieldWsHost}
                      </label>
                      <input
                        id={`${baseId}-wshost`}
                        type="text"
                        className="input mono"
                        value={form.wsHost}
                        onChange={(e) => setForm((p) => ({ ...p, wsHost: e.target.value }))}
                      />
                    </div>
                    {form.transportType === 'xhttp' && (
                      <>
                        <div className="form-field">
                          <label htmlFor={`${baseId}-xmode`} className="form-label">
                            {t.inbounds.fieldXhttpMode}
                          </label>
                          <select
                            id={`${baseId}-xmode`}
                            className="select"
                            value={form.xhttpMode}
                            onChange={(e) => setForm((p) => ({ ...p, xhttpMode: e.target.value }))}
                          >
                            {['auto', 'packet-up', 'stream-up', 'stream-one'].map((m) => (
                              <option key={m} value={m}>
                                {m}
                              </option>
                            ))}
                          </select>
                        </div>
                        <div className="form-field" style={{ justifyContent: 'flex-end' }}>
                          <label htmlFor={`${baseId}-xtls`} className="checkbox-row">
                            <input
                              id={`${baseId}-xtls`}
                              type="checkbox"
                              checked={form.tlsEnabled}
                              onChange={(e) =>
                                setForm((p) => ({ ...p, tlsEnabled: e.target.checked }))
                              }
                            />
                            <span>{t.inbounds.fieldTlsEnable}</span>
                          </label>
                        </div>
                      </>
                    )}
                    {(form.transportType === 'wss' ||
                      (form.transportType === 'xhttp' && form.tlsEnabled)) &&
                      renderTlsCertFields()}
                  </>
                )}

                {renderAdtpFields()}
              </>
            )}

            {/* Hysteria 2 */}
            {form.type === 'hy2' && (
              <>
                {renderTlsCertFields()}
                <div className="form-field">
                  <label htmlFor={`${baseId}-hy2-sec`} className="form-label">
                    {t.inbounds.fieldHy2Security}
                  </label>
                  <select
                    id={`${baseId}-hy2-sec`}
                    className="select"
                    value={form.hy2SecurityType}
                    onChange={(e) =>
                      setForm((p) => ({
                        ...p,
                        hy2SecurityType: e.target.value as 'none' | 'obfs' | 'masque',
                      }))
                    }
                  >
                    <option value="none">none</option>
                    <option value="obfs">obfs (salamander)</option>
                    <option value="masque">masque (HTTP/3 masquerade)</option>
                  </select>
                </div>

                <div className="form-field">
                  <label htmlFor={`${baseId}-hy2-cc`} className="form-label">
                    {t.inbounds.fieldHy2Congestion}
                  </label>
                  <select
                    id={`${baseId}-hy2-cc`}
                    className="select"
                    value={form.hy2Congestion}
                    onChange={(e) => setForm((p) => ({ ...p, hy2Congestion: e.target.value }))}
                  >
                    {['bbr', 'cubic', 'reno'].map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                </div>

                {form.hy2SecurityType === 'obfs' && (
                  <div className="form-field form-field-full">
                    <label htmlFor={`${baseId}-hy2-obfs`} className="form-label">
                      {t.inbounds.fieldHy2ObfsPw}
                    </label>
                    <div className="input-group">
                      <input
                        id={`${baseId}-hy2-obfs`}
                        type="text"
                        className="input mono"
                        value={form.hy2ObfsPassword}
                        onChange={(e) =>
                          setForm((p) => ({ ...p, hy2ObfsPassword: e.target.value }))
                        }
                      />
                      <button
                        type="button"
                        className="btn"
                        onClick={() =>
                          setForm((p) => ({ ...p, hy2ObfsPassword: generatePassword(24) }))
                        }
                      >
                        {t.inbounds.fieldGenerate}
                      </button>
                    </div>
                  </div>
                )}

                {form.hy2SecurityType === 'masque' && (
                  <>
                    <div className="form-field">
                      <label htmlFor={`${baseId}-hy2-mtype`} className="form-label">
                        {t.inbounds.fieldHy2MasqueType}
                      </label>
                      <select
                        id={`${baseId}-hy2-mtype`}
                        className="select"
                        value={form.hy2MasqueType}
                        onChange={(e) =>
                          setForm((p) => ({ ...p, hy2MasqueType: e.target.value as any }))
                        }
                      >
                        <option value="404">404</option>
                        <option value="proxy">proxy</option>
                        <option value="file">file</option>
                        <option value="string">string</option>
                      </select>
                    </div>
                    {form.hy2MasqueType === 'proxy' && (
                      <div className="form-field">
                        <label htmlFor={`${baseId}-hy2-murl`} className="form-label">
                          {t.inbounds.fieldHy2MasqueUrl}
                        </label>
                        <input
                          id={`${baseId}-hy2-murl`}
                          type="text"
                          className="input mono"
                          value={form.hy2MasqueUrl}
                          onChange={(e) => setForm((p) => ({ ...p, hy2MasqueUrl: e.target.value }))}
                        />
                      </div>
                    )}
                    {form.hy2MasqueType === 'file' && (
                      <div className="form-field">
                        <label htmlFor={`${baseId}-hy2-mdir`} className="form-label">
                          {t.inbounds.fieldHy2MasqueDir}
                        </label>
                        <input
                          id={`${baseId}-hy2-mdir`}
                          type="text"
                          className="input mono"
                          value={form.hy2MasqueDir}
                          onChange={(e) => setForm((p) => ({ ...p, hy2MasqueDir: e.target.value }))}
                        />
                      </div>
                    )}
                    {form.hy2MasqueType === 'string' && (
                      <div className="form-field">
                        <label htmlFor={`${baseId}-hy2-mstr`} className="form-label">
                          {t.inbounds.fieldHy2MasqueContent}
                        </label>
                        <input
                          id={`${baseId}-hy2-mstr`}
                          type="text"
                          className="input"
                          value={form.hy2MasqueContent}
                          onChange={(e) =>
                            setForm((p) => ({ ...p, hy2MasqueContent: e.target.value }))
                          }
                        />
                      </div>
                    )}
                  </>
                )}

                <div className="form-field form-field-full">
                  <label htmlFor={`${baseId}-hy2-hop`} className="form-label">
                    {t.inbounds.fieldHy2HopPorts}
                  </label>
                  <input
                    id={`${baseId}-hy2-hop`}
                    type="text"
                    className="input mono"
                    value={form.hy2HopPorts}
                    onChange={(e) => setForm((p) => ({ ...p, hy2HopPorts: e.target.value }))}
                  />
                </div>
              </>
            )}

            {/* TUIC */}
            {form.type === 'tuic' && (
              <>
                {renderTlsCertFields()}
                <div className="form-field">
                  <label htmlFor={`${baseId}-tuic-cc`} className="form-label">
                    {t.inbounds.fieldTuicCongestion}
                  </label>
                  <select
                    id={`${baseId}-tuic-cc`}
                    className="select"
                    value={form.tuicCongestion}
                    onChange={(e) =>
                      setForm((p) => ({ ...p, tuicCongestion: e.target.value as any }))
                    }
                  >
                    {['cubic', 'bbr', 'new_reno'].map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="form-field" style={{ justifyContent: 'flex-end' }}>
                  <label htmlFor={`${baseId}-tuic-0rtt`} className="checkbox-row">
                    <input
                      id={`${baseId}-tuic-0rtt`}
                      type="checkbox"
                      checked={form.tuicZeroRtt}
                      onChange={(e) => setForm((p) => ({ ...p, tuicZeroRtt: e.target.checked }))}
                    />
                    <span>{t.inbounds.fieldTuicZeroRtt}</span>
                  </label>
                </div>
                <div className="form-field">
                  <label htmlFor={`${baseId}-tuic-auth`} className="form-label">
                    {t.inbounds.fieldTuicAuthTimeout}
                  </label>
                  <input
                    id={`${baseId}-tuic-auth`}
                    type="text"
                    className="input mono"
                    value={form.tuicAuthTimeout}
                    onChange={(e) => setForm((p) => ({ ...p, tuicAuthTimeout: e.target.value }))}
                  />
                </div>
                <div className="form-field">
                  <label htmlFor={`${baseId}-tuic-hb`} className="form-label">
                    {t.inbounds.fieldTuicHeartbeat}
                  </label>
                  <input
                    id={`${baseId}-tuic-hb`}
                    type="text"
                    className="input mono"
                    value={form.tuicHeartbeat}
                    onChange={(e) => setForm((p) => ({ ...p, tuicHeartbeat: e.target.value }))}
                  />
                </div>
              </>
            )}

            {/* AnyTLS */}
            {form.type === 'anytls' && (
              <>
                <div className="form-field form-field-full">
                  <label htmlFor={`${baseId}-any-tls`} className="checkbox-row">
                    <input
                      id={`${baseId}-any-tls`}
                      type="checkbox"
                      checked={form.tlsEnabled}
                      onChange={(e) => setForm((p) => ({ ...p, tlsEnabled: e.target.checked }))}
                    />
                    <span>{t.inbounds.fieldTlsEnable}</span>
                  </label>
                </div>
                {form.tlsEnabled && renderTlsCertFields()}
                <div className="form-field form-field-full">
                  <label htmlFor={`${baseId}-any-fb`} className="form-label">
                    {t.inbounds.fieldAnytlsFallback}
                  </label>
                  <input
                    id={`${baseId}-any-fb`}
                    type="text"
                    className="input mono"
                    value={form.anytlsFallback}
                    onChange={(e) => setForm((p) => ({ ...p, anytlsFallback: e.target.value }))}
                  />
                </div>
              </>
            )}

            {/* Shadowsocks & SS2022 */}
            {(form.type === 'ss' || form.type === 'ss2022') && (
              <>
                <div className="form-field">
                  <label htmlFor={`${baseId}-ss-cipher`} className="form-label">
                    {t.inbounds.fieldSsCipher}
                  </label>
                  <select
                    id={`${baseId}-ss-cipher`}
                    className="select"
                    value={form.ssCipher}
                    onChange={(e) => {
                      const c = e.target.value;
                      setForm((p) => ({
                        ...p,
                        ssCipher: c,
                        ssPassword:
                          p.type === 'ss2022' && p.ssAuthMode === 'password'
                            ? generateSs2022Key(c)
                            : p.ssPassword,
                      }));
                    }}
                  >
                    {(form.type === 'ss2022' ? SS2022_CIPHERS : SS_CIPHERS).map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="form-field">
                  <label htmlFor={`${baseId}-ss-authmode`} className="form-label">
                    {t.inbounds.fieldSsAuthMode}
                  </label>
                  <select
                    id={`${baseId}-ss-authmode`}
                    className="select"
                    value={form.ssAuthMode}
                    onChange={(e) =>
                      setForm((p) => ({ ...p, ssAuthMode: e.target.value as 'user' | 'password' }))
                    }
                  >
                    <option value="password">{t.inbounds.fieldSsAuthPassword}</option>
                    {users.length > 0 ? (
                      <option value="user">{t.inbounds.fieldSsAuthUser}</option>
                    ) : null}
                  </select>
                </div>

                {form.ssAuthMode === 'user' && users.length > 0 ? (
                  <div className="form-field form-field-full">
                    <label htmlFor={`${baseId}-ss-user`} className="form-label">
                      {t.inbounds.fieldSingleUser}
                    </label>
                    <select
                      id={`${baseId}-ss-user`}
                      className="select"
                      value={form.singleUser}
                      onChange={(e) => setForm((p) => ({ ...p, singleUser: e.target.value }))}
                    >
                      {users.map((u) => (
                        <option key={u.name} value={u.name}>
                          {u.name}
                        </option>
                      ))}
                    </select>
                  </div>
                ) : (
                  <div className="form-field form-field-full">
                    <label htmlFor={`${baseId}-ss-pw`} className="form-label">
                      {t.inbounds.fieldSsPassword}
                    </label>
                    <div className="input-group">
                      <input
                        id={`${baseId}-ss-pw`}
                        type="text"
                        className="input mono"
                        value={form.ssPassword}
                        onChange={(e) => setForm((p) => ({ ...p, ssPassword: e.target.value }))}
                      />
                      <button
                        type="button"
                        className="btn"
                        onClick={() =>
                          setForm((p) => ({
                            ...p,
                            ssPassword:
                              p.type === 'ss2022'
                                ? generateSs2022Key(p.ssCipher)
                                : generatePassword(24),
                          }))
                        }
                      >
                        {t.inbounds.fieldGenerate}
                      </button>
                    </div>
                  </div>
                )}

                <div className="form-field form-field-full">
                  <label htmlFor={`${baseId}-ss-tr`} className="form-label">
                    {t.inbounds.fieldTransport}
                  </label>
                  <select
                    id={`${baseId}-ss-tr`}
                    className="select"
                    value={form.transportType}
                    onChange={(e) => setForm((p) => ({ ...p, transportType: e.target.value }))}
                  >
                    {ssTransportOptions.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>

                {form.transportType === 'tcp-plug-obfs' && (
                  <>
                    <div className="form-field">
                      <label htmlFor={`${baseId}-obfsmode`} className="form-label">
                        mode
                      </label>
                      <select
                        id={`${baseId}-obfsmode`}
                        className="select"
                        value={form.ssPluginMode}
                        onChange={(e) =>
                          setForm((p) => ({ ...p, ssPluginMode: e.target.value as 'http' | 'tls' }))
                        }
                      >
                        <option value="http">http</option>
                        <option value="tls">tls</option>
                      </select>
                    </div>
                    <div className="form-field">
                      <label htmlFor={`${baseId}-obfshost`} className="form-label">
                        host
                      </label>
                      <input
                        id={`${baseId}-obfshost`}
                        type="text"
                        className="input mono"
                        value={form.ssPluginHost}
                        onChange={(e) => setForm((p) => ({ ...p, ssPluginHost: e.target.value }))}
                      />
                    </div>
                  </>
                )}

                {form.transportType === 'ws-plug-v2ray' && (
                  <>
                    <div className="form-field">
                      <label htmlFor={`${baseId}-v2path`} className="form-label">
                        {t.inbounds.fieldWsPath}
                      </label>
                      <input
                        id={`${baseId}-v2path`}
                        type="text"
                        className="input mono"
                        value={form.ssPluginPath}
                        onChange={(e) => setForm((p) => ({ ...p, ssPluginPath: e.target.value }))}
                      />
                    </div>
                    <div className="form-field">
                      <label htmlFor={`${baseId}-v2host`} className="form-label">
                        {t.inbounds.fieldWsHost}
                      </label>
                      <input
                        id={`${baseId}-v2host`}
                        type="text"
                        className="input mono"
                        value={form.ssPluginHost}
                        onChange={(e) => setForm((p) => ({ ...p, ssPluginHost: e.target.value }))}
                      />
                    </div>
                    <div className="form-field form-field-full">
                      <label htmlFor={`${baseId}-v2tls`} className="checkbox-row">
                        <input
                          id={`${baseId}-v2tls`}
                          type="checkbox"
                          checked={form.ssPluginTls}
                          onChange={(e) =>
                            setForm((p) => ({ ...p, ssPluginTls: e.target.checked }))
                          }
                        />
                        <span>{t.inbounds.fieldTlsEnable}</span>
                      </label>
                    </div>
                    {form.ssPluginTls && renderTlsCertFields()}
                  </>
                )}

                {renderAdtpFields()}
              </>
            )}

            {/* Tsubasa */}
            {form.type === 'tsubasa' && (
              <>
                <div className="form-field form-field-full">
                  <div className="notice">{t.inbounds.fieldTsubasaNote}</div>
                </div>
                <div className="form-field form-field-full">
                  <label htmlFor={`${baseId}-ts-pw`} className="form-label">
                    {t.inbounds.fieldTsubasaPassword}
                  </label>
                  <div className="input-group">
                    <input
                      id={`${baseId}-ts-pw`}
                      type="text"
                      className="input mono"
                      value={form.tsubasaPassword}
                      onChange={(e) => setForm((p) => ({ ...p, tsubasaPassword: e.target.value }))}
                    />
                    <button
                      type="button"
                      className="btn"
                      onClick={() =>
                        setForm((p) => ({ ...p, tsubasaPassword: generatePassword(24) }))
                      }
                    >
                      {t.inbounds.fieldGenerate}
                    </button>
                  </div>
                </div>

                <div className="form-field">
                  <label htmlFor={`${baseId}-ts-tr`} className="form-label">
                    {t.inbounds.fieldTsubasaTransport}
                  </label>
                  <select
                    id={`${baseId}-ts-tr`}
                    className="select"
                    value={form.tsubasaTransport}
                    onChange={(e) =>
                      setForm((p) => ({ ...p, tsubasaTransport: e.target.value as any }))
                    }
                  >
                    {['udp', 'faketcp', 'auto'].map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="form-field">
                  <label htmlFor={`${baseId}-ts-ports`} className="form-label">
                    {t.inbounds.fieldTsubasaPorts}
                  </label>
                  <input
                    id={`${baseId}-ts-ports`}
                    type="text"
                    className="input mono"
                    value={form.tsubasaPorts}
                    onChange={(e) => setForm((p) => ({ ...p, tsubasaPorts: e.target.value }))}
                  />
                </div>

                <div className="form-field">
                  <label htmlFor={`${baseId}-ts-look`} className="form-label">
                    {t.inbounds.fieldTsubasaLook}
                  </label>
                  <select
                    id={`${baseId}-ts-look`}
                    className="select"
                    value={form.tsubasaLook}
                    onChange={(e) => setForm((p) => ({ ...p, tsubasaLook: e.target.value as any }))}
                  >
                    <option value="none">none</option>
                    <option value="quic">quic</option>
                    <option value="tls">tls (requires faketcp / auto)</option>
                  </select>
                </div>

                {form.tsubasaLook !== 'none' ? (
                  <div className="form-field">
                    <label htmlFor={`${baseId}-ts-site`} className="form-label">
                      {t.inbounds.fieldTsubasaLookSite}
                    </label>
                    <input
                      id={`${baseId}-ts-site`}
                      type="text"
                      className="input mono"
                      value={form.tsubasaLookSite}
                      onChange={(e) => setForm((p) => ({ ...p, tsubasaLookSite: e.target.value }))}
                    />
                  </div>
                ) : (
                  <div className="form-field" style={{ justifyContent: 'flex-end' }}>
                    <label htmlFor={`${baseId}-ts-obfs`} className="checkbox-row">
                      <input
                        id={`${baseId}-ts-obfs`}
                        type="checkbox"
                        checked={form.tsubasaObfs}
                        onChange={(e) => setForm((p) => ({ ...p, tsubasaObfs: e.target.checked }))}
                      />
                      <span>{t.inbounds.fieldTsubasaObfs}</span>
                    </label>
                  </div>
                )}

                <div className="form-field">
                  <label htmlFor={`${baseId}-ts-rate`} className="form-label">
                    {t.inbounds.fieldTsubasaMaxRate}
                  </label>
                  <input
                    id={`${baseId}-ts-rate`}
                    type="text"
                    className="input mono"
                    value={form.tsubasaMaxRate}
                    onChange={(e) => setForm((p) => ({ ...p, tsubasaMaxRate: e.target.value }))}
                  />
                </div>

                <div className="form-field" style={{ justifyContent: 'flex-end' }}>
                  <label htmlFor={`${baseId}-ts-pq`} className="checkbox-row">
                    <input
                      id={`${baseId}-ts-pq`}
                      type="checkbox"
                      checked={form.tsubasaPq}
                      onChange={(e) => setForm((p) => ({ ...p, tsubasaPq: e.target.checked }))}
                    />
                    <span>{t.inbounds.fieldTsubasaPq}</span>
                  </label>
                </div>
              </>
            )}
          </div>
        )}
      </form>
    </Modal>
  );
}
