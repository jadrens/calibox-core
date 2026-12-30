import * as React from 'react';

const FOCUSABLE =
  'button:not(:disabled), [href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])';

export function firstFocusable(root: HTMLElement): HTMLElement {
  return root.querySelector<HTMLElement>(FOCUSABLE) ?? root;
}

// 打开着的弹窗，后开的在后面；只有最上层的响应按键
const openModals: object[] = [];

/** 弹窗的按键：Esc 关闭，Tab 只在弹窗内循环 */
export function useModalKeys(
  panelRef: React.RefObject<HTMLElement | null>,
  isOpen: boolean,
  onEscape: () => void,
) {
  const onEscapeRef = React.useRef(onEscape);
  React.useEffect(() => {
    onEscapeRef.current = onEscape;
  });

  React.useEffect(() => {
    if (!isOpen) return;
    const self = {};
    openModals.push(self);
    const onKey = (e: KeyboardEvent) => {
      if (openModals[openModals.length - 1] !== self || e.defaultPrevented) return;
      if (e.key === 'Escape') {
        // 同一次按键不再传给下面一层
        e.preventDefault();
        onEscapeRef.current();
        return;
      }
      const panel = panelRef.current;
      if (e.key !== 'Tab' || !panel) return;
      const items = Array.from(panel.querySelectorAll<HTMLElement>(FOCUSABLE));
      if (items.length === 0) return;
      const edge = e.shiftKey ? items[0] : items[items.length - 1];
      if (document.activeElement !== edge && panel.contains(document.activeElement)) return;
      e.preventDefault();
      (e.shiftKey ? items[items.length - 1] : items[0]).focus();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      openModals.splice(openModals.indexOf(self), 1);
    };
  }, [isOpen, panelRef]);
}
