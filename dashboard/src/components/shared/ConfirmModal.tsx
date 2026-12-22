import * as React from 'react';

import BaseModal from './BaseModal';
import Button from './Button';
import s from './ConfirmModal.module.scss';

type Props = {
  isOpen: boolean;
  message: string;
  confirmText: string;
  cancelText: string;
  onClose: () => void;
  onConfirm: () => void;
};

export default function ConfirmModal({
  isOpen,
  message,
  confirmText,
  cancelText,
  onClose,
  onConfirm,
}: Props) {
  return (
    <BaseModal isOpen={isOpen} onRequestClose={onClose} title={confirmText}>
      <div className={s.box}>
        <p className={s.message}>{message}</p>
        <div className={s.actions}>
          <Button onClick={onClose}>{cancelText}</Button>
          <Button onClick={onConfirm}>{confirmText}</Button>
        </div>
      </div>
    </BaseModal>
  );
}
