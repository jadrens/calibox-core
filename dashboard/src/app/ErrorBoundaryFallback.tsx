import React from 'react';

import SvgCalibox from '~/components/shared/SvgCalibox';
import { t } from '~/misc/i18n';

import s0 from './ErrorBoundaryFallback.module.scss';

type Props = {
  message?: string;
  detail?: string;
};

// The boundary sits above the router and keeps its error state, so changing the hash alone
// would leave this page up; reload onto /backend, which doesn't mount the data pages.
function openBackendSettings(e: React.MouseEvent) {
  e.preventDefault();
  window.location.hash = '#/backend';
  window.location.reload();
}

function ErrorBoundaryFallback({ message, detail }: Props) {
  return (
    <div className={s0.root}>
      <div className={s0.yacd}>
        <SvgCalibox width={96} height={96} />
      </div>
      {message ? <h1>{message}</h1> : null}
      {detail ? <p>{detail}</p> : null}
      <p>
        <a className={s0.link} href="#/backend" onClick={openBackendSettings}>
          {t('switch_backend')}
        </a>
      </p>
    </div>
  );
}

export default ErrorBoundaryFallback;
