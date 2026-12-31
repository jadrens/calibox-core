import * as Switch from '@radix-ui/react-switch';
import cx from 'clsx';
import * as React from 'react';

import s from './SwitchThemed.module.scss';

type Props = {
  checked?: boolean;
  onChange?: (checked: boolean) => void;
  name?: string;
  disabled?: boolean;
  size?: 'default' | 'mini';
  'aria-label'?: string;
  'aria-labelledby'?: string;
};

export default function SwitchThemed({
  checked = false,
  onChange,
  name,
  disabled,
  size = 'default',
  'aria-label': ariaLabel,
  'aria-labelledby': ariaLabelledby,
}: Props) {
  return (
    <Switch.Root
      className={cx(s.root, { [s.mini]: size === 'mini' })}
      checked={checked}
      onCheckedChange={onChange}
      name={name}
      disabled={disabled}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledby}
    >
      <Switch.Thumb className={s.thumb} />
    </Switch.Root>
  );
}
