import { FormEvent, useId, useMemo, useState } from 'react';

import {
  generatePassword,
  generateShortId,
  generateSs2022Key,
  generateUuidV4,
} from '~/crypto/keys';
import { useI18n } from '~/i18n/messages';
import { describeEditError } from '~/utils/editError';
import {
  InboundView,
  OPTIONAL_USERS_LOCAL_PROTOCOLS,
  supportsGlobalUsers,
  upsertUser,
  UserConfigItem,
} from '~/yaml/document';

import { Modal } from './Modal';

export function UserModal({
  rawConfigYaml,
  existing,
  inbounds,
  onReviewDiff,
  onClose,
}: {
  rawConfigYaml: string;
  existing: UserConfigItem | null;
  inbounds: InboundView[];
  onReviewDiff: (nextYaml: string) => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const baseId = useId();

  const bindableInbounds = useMemo(
    () => inbounds.filter((ib) => supportsGlobalUsers(ib.type) !== 'none'),
    [inbounds],
  );

  const [name, setName] = useState(() => existing?.name ?? '');
  const [id, setId] = useState(() => existing?.id ?? '');
  const [trafficLimit, setTrafficLimit] = useState(() => existing?.trafficLimit ?? '');
  const [uuid, setUuid] = useState(() => existing?.uuid ?? generateUuidV4());
  const [shortId, setShortId] = useState(() => existing?.shortId ?? generateShortId(4));
  const [password, setPassword] = useState(() => existing?.password ?? generatePassword(24));
  const [shortPassword, setShortPassword] = useState(() => existing?.shortPassword ?? '');
  const [username, setUsername] = useState(() => existing?.username ?? '');

  const [selectedInbounds, setSelectedInbounds] = useState<string[]>(() => {
    if (existing) {
      return bindableInbounds
        .filter((ib) => ib.boundUsers.includes(existing.name))
        .map((ib) => ib.name);
    }
    return bindableInbounds
      .filter(
        (ib) =>
          supportsGlobalUsers(ib.type) === 'multi' &&
          // This form has no Sudoku keys, and a first user would lock an open local proxy.
          ib.type !== 'sudoku' &&
          !(OPTIONAL_USERS_LOCAL_PROTOCOLS.has(ib.type) && ib.totalUserCount === 0),
      )
      .map((ib) => ib.name);
  });

  const [error, setError] = useState<string | null>(null);

  const toggleInbound = (ib: InboundView) => {
    setSelectedInbounds((prev) => {
      const has = prev.includes(ib.name);
      if (!has && ib.type === 'ss2022') {
        const cipher = typeof ib.rawObject.cipher === 'string' ? ib.rawObject.cipher : '';
        // Offer a valid Base64 key if current password is not Base64-sized for SS2022
        const expectedLen = cipher === '2022-blake3-aes-128-gcm' ? 24 : 44;
        if (password.trim().length !== expectedLen || !password.trim().endsWith('=')) {
          setPassword(generateSs2022Key(cipher));
        }
      }
      return has ? prev.filter((n) => n !== ib.name) : [...prev, ib.name];
    });
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const nextYaml = upsertUser(
        rawConfigYaml,
        existing ? existing.name : null,
        {
          name,
          id: id || undefined,
          trafficLimit: trafficLimit || undefined,
          uuid: uuid || undefined,
          shortId: shortId || undefined,
          password: password || undefined,
          shortPassword: shortPassword || undefined,
          username: username || undefined,
          sudokuKey: existing?.sudokuKey,
          sudokuCredential: existing?.sudokuCredential,
        },
        selectedInbounds,
      );
      onReviewDiff(nextYaml);
    } catch (err: unknown) {
      setError(describeEditError(err, t));
    }
  };

  return (
    <Modal
      title={existing ? t.users.modalEditTitle : t.users.modalCreateTitle}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            {t.confirm.cancel}
          </button>
          <button type="submit" form={`${baseId}-form`} className="btn btn-primary">
            {t.users.reviewDiff}
          </button>
        </>
      }
    >
      <div className="notice">{t.users.quotaNotice}</div>

      {error ? (
        <div className="notice notice-danger" role="alert">
          {error}
        </div>
      ) : null}

      <form id={`${baseId}-form`} className="form-grid" onSubmit={handleSubmit}>
        <div className="form-field">
          <label htmlFor={`${baseId}-name`} className="form-label">
            {t.users.fieldName}
          </label>
          <input
            id={`${baseId}-name`}
            type="text"
            className="input mono"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
        </div>

        <div className="form-field">
          <label htmlFor={`${baseId}-id`} className="form-label">
            {t.users.fieldId}
          </label>
          <input
            id={`${baseId}-id`}
            type="text"
            className="input mono"
            value={id}
            onChange={(e) => setId(e.target.value)}
          />
        </div>

        <div className="form-field form-field-full">
          <label htmlFor={`${baseId}-quota`} className="form-label">
            {t.users.fieldQuota}
          </label>
          <input
            id={`${baseId}-quota`}
            type="text"
            className="input mono"
            value={trafficLimit}
            onChange={(e) => setTrafficLimit(e.target.value)}
            placeholder="100GiB"
          />
        </div>

        <div className="form-field form-field-full">
          <label htmlFor={`${baseId}-uuid`} className="form-label">
            {t.users.fieldUuid}
          </label>
          <div className="input-group">
            <input
              id={`${baseId}-uuid`}
              type="text"
              className="input mono"
              value={uuid}
              onChange={(e) => setUuid(e.target.value)}
            />
            <button type="button" className="btn" onClick={() => setUuid(generateUuidV4())}>
              {t.inbounds.fieldGenerate}
            </button>
          </div>
        </div>

        <div className="form-field form-field-full">
          <label htmlFor={`${baseId}-sid`} className="form-label">
            {t.users.fieldShortId}
          </label>
          <div className="input-group">
            <input
              id={`${baseId}-sid`}
              type="text"
              className="input mono"
              value={shortId}
              onChange={(e) => setShortId(e.target.value)}
            />
            <button type="button" className="btn" onClick={() => setShortId(generateShortId(4))}>
              {t.inbounds.fieldGenerate}
            </button>
          </div>
        </div>

        <div className="form-field form-field-full">
          <label htmlFor={`${baseId}-pw`} className="form-label">
            {t.users.fieldPassword}
          </label>
          <div className="input-group">
            <input
              id={`${baseId}-pw`}
              type="text"
              className="input mono"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <button type="button" className="btn" onClick={() => setPassword(generatePassword(24))}>
              {t.inbounds.fieldGenerate}
            </button>
          </div>
        </div>

        <div className="form-field">
          <label htmlFor={`${baseId}-uname`} className="form-label">
            {t.users.fieldUsername}
          </label>
          <input
            id={`${baseId}-uname`}
            type="text"
            className="input mono"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
        </div>

        <div className="form-field">
          <label htmlFor={`${baseId}-spw`} className="form-label">
            {t.users.fieldShortPassword}
          </label>
          <input
            id={`${baseId}-spw`}
            type="text"
            className="input mono"
            value={shortPassword}
            onChange={(e) => setShortPassword(e.target.value)}
          />
        </div>

        {bindableInbounds.length > 0 && (
          <div className="form-field form-field-full">
            <span className="form-label">{t.users.fieldInbounds}</span>
            <div className="check-grid">
              {bindableInbounds.map((ib) => {
                const cid = `${baseId}-ib-${ib.name}`;
                const mode = supportsGlobalUsers(ib.type);
                return (
                  <label key={ib.name} htmlFor={cid} className="checkbox-row">
                    <input
                      id={cid}
                      type="checkbox"
                      checked={selectedInbounds.includes(ib.name)}
                      onChange={() => toggleInbound(ib)}
                    />
                    <span className="mono">
                      {ib.name} ({ib.type})
                      {mode === 'single' ? ` · ${t.users.fieldInboundsSingleHint}` : ''}
                    </span>
                  </label>
                );
              })}
            </div>
          </div>
        )}
      </form>
    </Modal>
  );
}
