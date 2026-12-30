import { useEffect, useId, useState } from 'react';

import { ServerApiClient } from '~/api/client';
import { ConfirmDialog } from '~/components/ConfirmDialog';
import { useI18n } from '~/i18n/messages';

export function ConfigPage({
  client,
  diskContent,
  revision,
  writable,
  onReloadFromDisk,
  onStageYamlChange,
}: {
  client: ServerApiClient;
  diskContent: string;
  revision: string;
  writable: boolean;
  onReloadFromDisk: () => Promise<void>;
  onStageYamlChange: (nextYaml: string) => void;
}) {
  const { t } = useI18n();
  const editorId = useId();
  const [draft, setDraft] = useState(diskContent);
  const [checking, setChecking] = useState(false);
  const [checkResult, setCheckResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [confirmDiscard, setConfirmDiscard] = useState(false);

  useEffect(() => {
    setDraft(diskContent);
    setCheckResult(null);
  }, [diskContent, revision]);

  const isDirty = draft !== diskContent;

  const runCheck = async () => {
    setChecking(true);
    setCheckResult(null);
    try {
      await client.checkConfigFile(draft);
      setCheckResult({ ok: true, message: t.configPage.checkPassed });
    } catch (err: unknown) {
      setCheckResult({
        ok: false,
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="page-content">
      <div className="page-header">
        <div className="page-title-group">
          <h1 className="page-title">{t.configPage.title}</h1>
          <span className="form-hint mono revision-text">
            {t.configPage.revision}: {revision}
          </span>
        </div>

        <div className="page-actions">
          <button
            type="button"
            className="btn"
            onClick={() => {
              if (isDirty) {
                setConfirmDiscard(true);
              } else {
                void onReloadFromDisk();
              }
            }}
          >
            {t.configPage.reloadDisk}
          </button>

          <button type="button" className="btn" onClick={runCheck} disabled={checking}>
            {checking ? t.configPage.checking : t.configPage.checkBtn}
          </button>

          <button
            type="button"
            className="btn btn-primary"
            disabled={!writable || !isDirty}
            onClick={() => onStageYamlChange(draft)}
          >
            {t.configPage.saveBtn}
          </button>
        </div>
      </div>

      {!writable ? <div className="notice notice-warn">{t.header.readOnly}</div> : null}

      {checkResult ? (
        <div className={`notice ${checkResult.ok ? 'notice-ok' : 'notice-danger'}`} role="status">
          {checkResult.message}
        </div>
      ) : null}

      <div className="panel">
        <div className="panel-body">
          <div className="form-field">
            <label htmlFor={editorId} className="form-label">
              {t.configPage.editorLabel}
            </label>
            <textarea
              id={editorId}
              className="textarea"
              rows={26}
              value={draft}
              onChange={(e) => {
                setDraft(e.target.value);
                setCheckResult(null);
              }}
              spellCheck={false}
              readOnly={!writable}
            />
          </div>
        </div>
      </div>

      {confirmDiscard ? (
        <ConfirmDialog
          title={t.configPage.discardChanges}
          message={t.configPage.confirmDiscardBody}
          onCancel={() => setConfirmDiscard(false)}
          onConfirm={async () => {
            setConfirmDiscard(false);
            await onReloadFromDisk();
          }}
        />
      ) : null}
    </div>
  );
}
