import { useId, useMemo, useState } from 'react';

import { loadPublicHost, savePublicHost } from '~/auth/storage';
import { useI18n } from '~/i18n/messages';
import { buildQrSvgData, generateClientConfig } from '~/share/clientConfig';
import { copyToClipboard } from '~/utils/clipboard';
import { InboundView, supportsGlobalUsers, UserConfigItem } from '~/yaml/document';

import { Modal } from './Modal';

export function ShareModal({
  inbounds,
  users,
  initialInboundName,
  initialUserName,
  onClose,
}: {
  inbounds: InboundView[];
  users: UserConfigItem[];
  initialInboundName?: string;
  initialUserName?: string;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const hostId = useId();
  const ibId = useId();
  const userId = useId();

  const [publicHost, setPublicHost] = useState(() => loadPublicHost());
  const [selectedInboundName, setSelectedInboundName] = useState(
    () => initialInboundName ?? inbounds[0]?.name ?? '',
  );

  const selectedInbound = useMemo(
    () => inbounds.find((i) => i.name === selectedInboundName) ?? inbounds[0] ?? null,
    [inbounds, selectedInboundName],
  );

  const candidateUsers = useMemo(() => {
    // Only users of this inbound can log in; a node password is used when there are none.
    if (!selectedInbound || supportsGlobalUsers(selectedInbound.type) === 'none') return [];
    const bound = new Set(selectedInbound.boundUsers);
    return users.filter((u) => bound.has(u.name));
  }, [selectedInbound, users]);

  const [selectedUserName, setSelectedUserName] = useState(
    () => initialUserName ?? candidateUsers[0]?.name ?? '',
  );

  const effectiveUser = useMemo(() => {
    if (candidateUsers.length === 0) return null;
    return candidateUsers.find((u) => u.name === selectedUserName) ?? candidateUsers[0] ?? null;
  }, [candidateUsers, selectedUserName]);

  const effectiveHost = useMemo(() => {
    if (publicHost.trim()) return publicHost.trim();
    const h = selectedInbound?.primaryHost ?? '';
    if (h && h !== '0.0.0.0' && h !== '::' && h !== '127.0.0.1' && h !== '::1') {
      return h;
    }
    return 'example.com';
  }, [publicHost, selectedInbound]);

  const generated = useMemo(() => {
    if (!selectedInbound) return null;
    return generateClientConfig(selectedInbound, effectiveUser, effectiveHost);
  }, [selectedInbound, effectiveUser, effectiveHost]);

  const qrSvg = useMemo(() => {
    if (!generated?.shareUri) return null;
    try {
      return buildQrSvgData(generated.shareUri);
    } catch {
      return null;
    }
  }, [generated?.shareUri]);

  const [copiedField, setCopiedField] = useState<'yaml' | 'uri' | null>(null);

  const copyText = async (text: string, field: 'yaml' | 'uri') => {
    if (!(await copyToClipboard(text))) return;
    setCopiedField(field);
    setTimeout(() => setCopiedField((cur) => (cur === field ? null : cur)), 1500);
  };

  const renderNoUriMessage = (reason: NonNullable<typeof generated>['noUriReason']) => {
    switch (reason) {
      case 'adtp-transport':
        return t.share.noUriAdtp;
      case 'dirtls-extension':
        return t.share.noUriDirtls;
      case 'custom-cipher':
        return t.share.noUriCustomCipher;
      case 'missing-tls':
        return t.share.noUriMissingTls;
      case 'missing-credentials':
        return t.share.noUriMissingCreds;
      default:
        return t.share.noUriUnsupported;
    }
  };

  return (
    <Modal title={t.share.title} onClose={onClose}>
      <div className="form-grid">
        <div className="form-field form-field-full">
          <label htmlFor={hostId} className="form-label">
            {t.share.publicHostLabel}
          </label>
          <input
            id={hostId}
            type="text"
            className="input mono"
            value={publicHost}
            onChange={(e) => {
              const val = e.target.value;
              setPublicHost(val);
              savePublicHost(val);
            }}
            placeholder={t.share.publicHostPlaceholder}
          />
          <span className="form-hint">{t.share.publicHostHint}</span>
        </div>

        <div className="form-field">
          <label htmlFor={ibId} className="form-label">
            {t.share.selectInbound}
          </label>
          <select
            id={ibId}
            className="select"
            value={selectedInbound?.name ?? ''}
            onChange={(e) => setSelectedInboundName(e.target.value)}
          >
            {inbounds.map((ib) => (
              <option key={ib.name} value={ib.name}>
                {ib.name} ({ib.type}
                {ib.transportType ? ` / ${ib.transportType}` : ''})
              </option>
            ))}
          </select>
        </div>

        <div className="form-field">
          <label htmlFor={userId} className="form-label">
            {t.share.selectUser}
          </label>
          <select
            id={userId}
            className="select"
            value={effectiveUser?.name ?? ''}
            onChange={(e) => setSelectedUserName(e.target.value)}
            disabled={candidateUsers.length === 0}
          >
            {candidateUsers.length === 0 ? (
              <option value="">{t.share.noUserInline}</option>
            ) : (
              candidateUsers.map((u) => (
                <option key={u.name} value={u.name}>
                  {u.name}
                </option>
              ))
            )}
          </select>
        </div>
      </div>

      {generated ? (
        <>
          <div className="form-field">
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: 8,
                flexWrap: 'wrap',
              }}
            >
              <span className="form-label">{t.share.caliboxYamlTitle}</span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => copyText(generated.outboundYaml, 'yaml')}
              >
                {copiedField === 'yaml' ? t.share.copied : t.share.copy}
              </button>
            </div>
            <pre className="code-block">{generated.outboundYaml}</pre>
          </div>

          <div className="form-field">
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: 8,
                flexWrap: 'wrap',
              }}
            >
              <span className="form-label">{t.share.shareUriTitle}</span>
              {generated.shareUri ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => copyText(generated.shareUri as string, 'uri')}
                >
                  {copiedField === 'uri' ? t.share.copied : t.share.copy}
                </button>
              ) : null}
            </div>
            {generated.shareUri ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <pre className="code-block">{generated.shareUri}</pre>
                {qrSvg ? (
                  <div>
                    <div className="qr-frame">
                      <svg
                        role="img"
                        aria-label="Share URI QR code"
                        width={184}
                        height={184}
                        viewBox={`0 0 ${qrSvg.size} ${qrSvg.size}`}
                      >
                        <rect width={qrSvg.size} height={qrSvg.size} fill="#ffffff" />
                        <path d={qrSvg.pathD} fill="#000000" />
                      </svg>
                    </div>
                  </div>
                ) : null}
              </div>
            ) : (
              <div className="notice">{renderNoUriMessage(generated.noUriReason)}</div>
            )}
          </div>
        </>
      ) : null}
    </Modal>
  );
}
