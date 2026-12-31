import cx from 'clsx';
import React from 'react';

import s from './Collapsible.module.scss';

const { memo } = React;

const Collapsible = memo(({ children, isOpen }: { children: React.ReactNode; isOpen: boolean }) => {
  // 收起动画播完就卸掉内容：收起的代理组里照样挂着几百张节点卡片，
  // 白白参与每次渲染和布局。展开时内容和动画在同一次提交里回来
  const [hasContent, setHasContent] = React.useState(isOpen);
  if (isOpen && !hasContent) setHasContent(true);
  // 首次挂载就是展开的不播动画，否则一打开页面所有组都在「长出来」
  const [animated, setAnimated] = React.useState(false);
  React.useEffect(() => {
    const id = requestAnimationFrame(() => setAnimated(true));
    return () => cancelAnimationFrame(id);
  }, []);

  // 减弱动效时没有 transitionend，内容不会卸载；inert 保证收起后 Tab 进不去，
  // 内层展开的组用 visibility: visible 也盖不过它
  const rootRef = React.useRef<HTMLDivElement>(null);
  React.useLayoutEffect(() => {
    if (rootRef.current) rootRef.current.inert = !isOpen;
  }, [isOpen]);

  // 没有过渡可等（首帧前或减弱动效）时 transitionend 不会来，收起就直接卸载
  React.useEffect(() => {
    if (isOpen) return;
    const noTransition = !animated || matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (noTransition) setHasContent(false);
  }, [isOpen, animated]);

  const onTransitionEnd = React.useCallback(
    (e: React.TransitionEvent<HTMLDivElement>) => {
      // 内容里的子元素也会冒泡 transitionend 上来，只认自己的
      if (e.target !== e.currentTarget) return;
      // 收起动画还没播完又展开时，迟到的完成事件不能把内容卸掉
      if (!isOpen) setHasContent(false);
    },
    [isOpen],
  );

  return (
    <div
      className={cx(s.root, { [s.open]: isOpen, [s.animated]: animated })}
      onTransitionEnd={onTransitionEnd}
      aria-hidden={!isOpen}
      ref={rootRef}
    >
      <div className={s.inner}>{hasContent ? children : null}</div>
    </div>
  );
});

export default Collapsible;
