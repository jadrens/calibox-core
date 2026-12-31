import { useI18n } from '~/i18n/messages';

import { Modal } from './Modal';

export function ConfirmDialog({
  title,
  message,
  danger = true,
  onConfirm,
  onCancel,
}: {
  title: string;
  message: string;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const { t } = useI18n();
  return (
    <Modal
      title={title}
      onClose={onCancel}
      small
      footer={
        <>
          <button type="button" className="btn" onClick={onCancel}>
            {t.confirm.cancel}
          </button>
          <button
            type="button"
            className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`}
            onClick={onConfirm}
          >
            {t.confirm.confirm}
          </button>
        </>
      }
    >
      <p style={{ margin: 0 }}>{message}</p>
    </Modal>
  );
}
