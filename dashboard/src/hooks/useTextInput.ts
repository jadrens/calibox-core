import { useAtom, type PrimitiveAtom } from 'jotai';
import debounce from 'lodash-es/debounce';
import * as React from 'react';

const { useCallback, useEffect, useState, useMemo } = React;

export function useTextInput(
  x: PrimitiveAtom<string>,
): [(e: React.ChangeEvent<HTMLInputElement>) => void, string, () => void] {
  const [globalText, setTextGlobal] = useAtom(x);
  const [text, setText] = useState(globalText);
  const setTextDebounced = useMemo(() => debounce(setTextGlobal, 220), [setTextGlobal]);

  useEffect(() => {
    if (globalText === '') {
      setText((prev) => (prev === '' ? prev : ''));
    }
  }, [globalText]);

  useEffect(() => () => setTextDebounced.cancel(), [setTextDebounced]);

  const onChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      setText(e.target.value);
      setTextDebounced(e.target.value);
    },
    [setTextDebounced],
  );

  const clear = useCallback(() => {
    setTextDebounced.cancel();
    setText('');
    setTextGlobal('');
  }, [setTextDebounced, setTextGlobal]);

  return [onChange, text, clear];
}
