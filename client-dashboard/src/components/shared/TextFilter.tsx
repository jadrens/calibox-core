import type { PrimitiveAtom } from 'jotai';
import * as React from 'react';

import { X } from '~/components/shared/FeatherIcons';
import { useTextInput } from '~/hooks/useTextInput';
import { t } from '~/misc/i18n';

import s from './TextFilter.module.scss';

export function TextFilter(props: { textAtom: PrimitiveAtom<string>; placeholder?: string }) {
  const [onChange, text, clear] = useTextInput(props.textAtom);
  const inputRef = React.useRef<HTMLInputElement>(null);

  const handleClear = React.useCallback(() => {
    clear();
    inputRef.current?.focus();
  }, [clear]);

  const handleKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLInputElement>) => {
      if (e.key === 'Escape') {
        if (text) {
          e.preventDefault();
          e.stopPropagation();
          clear();
        } else {
          inputRef.current?.blur();
        }
      }
    },
    [clear, text],
  );

  return (
    <div className={s.wrap}>
      <input
        ref={inputRef}
        className={s.input}
        type="text"
        value={text}
        onChange={onChange}
        onKeyDown={handleKeyDown}
        placeholder={props.placeholder}
        aria-label={props.placeholder || t('Search')}
      />
      {text ? (
        <button
          type="button"
          className={s.clearBtn}
          onClick={handleClear}
          aria-label={t('clear_input')}
          title={t('clear_input')}
        >
          <X size={14} />
        </button>
      ) : null}
    </div>
  );
}
