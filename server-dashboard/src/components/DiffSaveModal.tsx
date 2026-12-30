import { useEffect, useId, useMemo, useState } from 'react';

import { ApiHttpError, ServerApiClient } from '~/api/client';
import { useI18n } from '~/i18n/messages';
import { computeUnifiedDiff } from '~/yaml/diff';

import { Modal } from './Modal';

export function DiffSaveModal({
  client,
  baseContent,
  nextContent,
  revision,
  writable,
  onSaved,
  onReloadFromDisk,
  onClose,
}: {
  client: ServerApiClient;
  baseContent: string;
  nextContent: string;
  revision: string;
  writable: boolean;
  onSaved: (newContent: string, newRevision: string, applied: boolean) => void;
  onReloadFromDisk: () => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const applyId = useId();
  const [applyNow, setApplyNow] = useState(true);
  const [checkState, setCheckState] = useState<'checking' | 'valid' | 'invalid'>('checking');
  const [checkError, setCheckError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [isConflict, setIsConflict] = useState(false);
  const [saving, setSaving] = useState(false);

  const hunks = useMemo(
    () => computeUnifiedDiff(baseContent, nextContent, 3),
    [baseContent, nextContent],
  );

  useEffect(() => {
    let cancelled = false;
    setCheckState('checking');
    setCheckError(null);
    client
      .checkConfigFile(nextContent)
      .then(() => {
        if (!cancelled) {
          setCheckState('valid');
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setCheckState('invalid');
          setCheckError(err instanceof Error ? err.message : String(err));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [client, nextContent]);

  const handleSave = async () => {
    setSaving(true);
    setSaveError(null);
    setIsConflict(false);
    try {
      const res = await client.putConfigFile({
        content: nextContent,
        revision,
        apply: applyNow,
      });
      onSaved(nextContent, res.revision, applyNow);
    } catch (err: unknown) {
      if (err instanceof ApiHttpError && err.isConflict) {
        setIsConflict(true);
      } else {
        setSaveError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      title={t.diffModal.title}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} disabled={saving}>
            {t.diffModal.cancel}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleSave}
            disabled={
              saving ||
              !writable ||
              hunks.length === 0 ||
              checkState === 'checking' ||
              checkState === 'invalid' ||
              isConflict
            }
          >
            {saving
              ? t.diffModal.saving
              : applyNow
                ? t.diffModal.confirmApply
                : t.diffModal.confirmWriteOnly}
          </button>
        </>
      }
    >
      {checkState === 'checking' ? (
        <div className="notice">{t.diffModal.checkRunning}</div>
      ) : checkState === 'valid' ? (
        <div className="notice notice-ok">{t.diffModal.checkValid}</div>
      ) : (
        <div className="notice notice-danger" role="alert">
          <strong>{t.diffModal.checkFailed}: </strong>
          <span>{checkError}</span>
        </div>
      )}

      {isConflict ? (
        <div className="notice notice-danger" role="alert">
          <div style={{ fontWeight: 600, marginBottom: 4 }}>{t.diffModal.conflictTitle}</div>
          <div style={{ marginBottom: 8 }}>{t.diffModal.conflictBody}</div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={async () => {
              await onReloadFromDisk();
              onClose();
            }}
          >
            {t.diffModal.reloadNow}
          </button>
        </div>
      ) : null}

      {saveError ? (
        <div className="notice notice-danger" role="alert">
          {saveError}
        </div>
      ) : null}

      {hunks.length === 0 ? (
        <div className="notice">{t.diffModal.noDiff}</div>
      ) : (
        <div className="diff-box" aria-label="Configuration unified diff">
          {hunks.map((hunk, hIdx) => (
            <div key={`${hunk.header}-${hIdx}`}>
              <div className="diff-hunk-header">{hunk.header}</div>
              {hunk.lines.map((line, lIdx) => (
                <div
                  key={lIdx}
                  className={`diff-line${
                    line.kind === 'add'
                      ? ' diff-line-add'
                      : line.kind === 'remove'
                        ? ' diff-line-remove'
                        : ''
                  }`}
                >
                  <span className="diff-line-no">{line.oldLineNo ?? ''}</span>
                  <span className="diff-line-no">{line.newLineNo ?? ''}</span>
                  <span>{line.kind === 'add' ? '+' : line.kind === 'remove' ? '-' : ' '}</span>
                  <span>{line.text}</span>
                </div>
              ))}
            </div>
          ))}
        </div>
      )}

      <div className="form-field">
        <label htmlFor={applyId} className="checkbox-row">
          <input
            id={applyId}
            type="checkbox"
            checked={applyNow}
            onChange={(e) => setApplyNow(e.target.checked)}
          />
          <span>{t.diffModal.applyLabel}</span>
        </label>
        {applyNow ? (
          <div className="notice notice-warn">{t.diffModal.reconnectWarning}</div>
        ) : (
          <span className="form-hint">{t.diffModal.saveOnlyHint}</span>
        )}
      </div>
    </Modal>
  );
}
