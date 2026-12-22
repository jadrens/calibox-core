import React from 'react';

import Button from '~/components/shared/Button';
import { X } from '~/components/shared/FeatherIcons';
import Modal from '~/components/shared/Modal';
import { t } from '~/misc/i18n';

import s from './ModalCloseAllConnections.module.scss';

const { useRef, useCallback } = React;

type Props = {
  confirm?: string;
  isOpen: boolean;
  onRequestClose: () => void;
  primaryButtonOnTap: (e: React.MouseEvent<HTMLButtonElement>) => unknown;
};

export default function Comp({
  confirm = 'close_all_confirm',
  isOpen,
  onRequestClose,
  primaryButtonOnTap,
}: Props) {
  const primaryButtonRef = useRef<HTMLButtonElement | null>(null);
  const onAfterOpen = useCallback(() => {
    if (primaryButtonRef.current) {
      primaryButtonRef.current.focus();
    }
  }, []);
  return (
    <Modal
      isOpen={isOpen}
      onRequestClose={onRequestClose}
      onAfterOpen={onAfterOpen}
      title={t(confirm)}
      className={s.cnt}
      overlayClassName={s.overlay}
    >
      <p>{t(confirm)}</p>
      <div className={s.btngrp}>
        <Button start={<X size={16} />} onClick={primaryButtonOnTap} ref={primaryButtonRef}>
          {t('close_all_confirm_yes')}
        </Button>
        <div style={{ width: 20 }} />
        <Button onClick={onRequestClose}>{t('close_all_confirm_no')}</Button>
      </div>
    </Modal>
  );
}
