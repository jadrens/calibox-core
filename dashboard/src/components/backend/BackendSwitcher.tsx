import * as React from 'react';

import { Settings } from '~/components/shared/FeatherIcons';
import Select from '~/components/shared/Select';
import { t } from '~/misc/i18n';
import { formatBackendLabel } from '~/modules/backend/utils';
import type { ClashAPIConfigWithAddedAt } from '~/store/types';
import type { ClashAPIConfig } from '~/types';

import s from './BackendSwitcher.module.scss';

type Props = {
  apiConfigs: ClashAPIConfigWithAddedAt[];
  selectedIndex: number;
  onSelect: (config: ClashAPIConfig) => void;
  onManage: () => void;
};

/** 常驻侧边栏的后端切换器：选中即切换，增删改才需要打开管理弹窗 */
export function BackendSwitcher({ apiConfigs, selectedIndex, onSelect, onManage }: Props) {
  const options = React.useMemo(
    () => apiConfigs.map((item, idx) => [String(idx), formatBackendLabel(item.baseURL)]),
    [apiConfigs],
  );

  return (
    <div className={s.root}>
      <Select
        className={s.select}
        options={options}
        selected={String(selectedIndex)}
        title={apiConfigs[selectedIndex]?.baseURL}
        aria-label={t('switch_backend')}
        onChange={(e) => {
          const { baseURL, secret } = apiConfigs[Number(e.target.value)];
          onSelect({ baseURL, secret });
        }}
      />
      <button
        type="button"
        className={s.manage}
        onClick={onManage}
        title={t('manage_backends')}
        aria-label={t('manage_backends')}
      >
        <Settings size={16} />
      </button>
    </div>
  );
}
