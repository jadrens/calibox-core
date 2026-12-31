import cx from 'clsx';
import * as React from 'react';
import { createPortal } from 'react-dom';

import s from './Popover.module.scss';
import { firstFocusable } from './useModalKeys';

const { useCallback, useEffect, useLayoutEffect, useRef, useState } = React;

// 弹层与视口边缘的最小间距
const VIEWPORT_MARGIN = 12;
// 弹层与触发器的间距
const ANCHOR_GAP = 8;

type Position = { top: number; left: number; maxWidth: number; maxHeight: number };

type Props = {
  isOpen: boolean;
  onClose: () => void;
  /** 触发器，点击它不会触发「点击外部关闭」 */
  trigger: React.ReactNode;
  children: React.ReactNode;
  /** 面板与触发器的对齐边 */
  align?: 'left' | 'right';
  label?: string;
  /** 锚点外壳的额外 class，比如让触发器撑满网格格子 */
  anchorClassName?: string;
};

/**
 * 锚定弹层，点击外部或按 Esc 关闭。
 *
 * 面板通过 portal 挂到 body 上而不是留在触发器里：页面滚动容器 `.content` 是
 * `overflow-x: auto`，绝对定位的面板会被它裁掉；而顶栏的 `backdrop-filter` 又会
 * 成为 fixed 定位的包含块，所以 fixed 也救不了。挂到 body 上再按触发器的位置
 * 算坐标，顺便把面板夹在视口内，窄屏下就不会溢出到屏幕外。
 */
export function Popover({
  isOpen,
  onClose,
  trigger,
  children,
  align = 'right',
  label,
  anchorClassName,
}: Props) {
  const anchorRef = useRef<HTMLDivElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const closedByOutsidePointerRef = useRef(false);
  const [position, setPosition] = useState<Position | null>(null);

  const updatePosition = useCallback(() => {
    const anchor = anchorRef.current?.getBoundingClientRect();
    const panel = panelRef.current;
    if (!anchor || !panel) return;

    const vw = document.documentElement.clientWidth;
    const vh = document.documentElement.clientHeight;
    const maxWidth = vw - VIEWPORT_MARGIN * 2;
    const width = Math.min(panel.offsetWidth, maxWidth);

    const preferredLeft = align === 'right' ? anchor.right - width : anchor.left;
    // 夹在视口内，窄屏上触发器靠中间时也不会溢出到屏幕外
    const left = Math.min(Math.max(VIEWPORT_MARGIN, preferredLeft), vw - VIEWPORT_MARGIN - width);
    const top = anchor.bottom + ANCHOR_GAP;

    setPosition({
      top,
      left,
      maxWidth,
      maxHeight: Math.max(160, vh - top - VIEWPORT_MARGIN),
    });
  }, [align]);

  // 定位要在绘制前完成，否则会看到面板从左上角跳过来
  useLayoutEffect(() => {
    if (!isOpen) {
      setPosition(null);
      return;
    }
    updatePosition();
  }, [isOpen, updatePosition]);

  // 面板定位之前是隐藏的，那时聚焦无效
  const isShown = isOpen && position !== null;
  useEffect(() => {
    if (!isShown) return;
    closedByOutsidePointerRef.current = false;
    const active = document.activeElement as HTMLElement | null;
    // Safari 点击按钮不会聚焦它
    const prev =
      active && active !== document.body
        ? active
        : anchorRef.current && firstFocusable(anchorRef.current);
    const panel = panelRef.current;
    if (panel && !panel.contains(active)) firstFocusable(panel).focus();
    return () => {
      if (!closedByOutsidePointerRef.current && prev?.isConnected) prev.focus();
    };
  }, [isShown]);

  useEffect(() => {
    if (!isOpen) return;

    const onPointerDown = (e: MouseEvent | TouchEvent) => {
      const target = e.target as Node;
      if (anchorRef.current?.contains(target) || panelRef.current?.contains(target)) return;
      closedByOutsidePointerRef.current = true;
      onClose();
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };

    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('touchstart', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    window.addEventListener('resize', updatePosition);
    // 捕获阶段，这样内层滚动容器（.content）滚动时也能跟着动
    window.addEventListener('scroll', updatePosition, true);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('touchstart', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('resize', updatePosition);
      window.removeEventListener('scroll', updatePosition, true);
    };
  }, [isOpen, onClose, updatePosition]);

  return (
    <div className={cx(s.anchor, anchorClassName)} ref={anchorRef}>
      {trigger}
      {isOpen
        ? createPortal(
            <div
              ref={panelRef}
              className={cx(s.panel, { [s.measuring]: position === null })}
              role="dialog"
              aria-label={label}
              tabIndex={-1}
              style={
                position
                  ? {
                      top: position.top,
                      left: position.left,
                      maxWidth: position.maxWidth,
                      maxHeight: position.maxHeight,
                    }
                  : undefined
              }
            >
              {children}
            </div>,
            document.body,
          )
        : null}
    </div>
  );
}
