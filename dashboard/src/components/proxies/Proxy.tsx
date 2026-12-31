import cx from 'clsx';
import * as React from 'react';

import type { DialerInfo } from '~/api/dialers';
import { getRegionIcon, GroupIcon, hasLeadingEmoji } from '~/components/shared/GroupIcons';
import { getProxyTypeIcon } from '~/components/shared/ProxyTypeIcons';
import { t } from '~/misc/i18n';
import { isDialerChained } from '~/modules/dialers/hooks';
import { formatLayer, formatTransport } from '~/modules/proxies/node-label';
import { ProxyItem } from '~/store/types';

import s0 from './Proxy.module.scss';
import { ProxyLatency } from './ProxyLatency';

const { memo, useMemo } = React;

const LONG_PRESS_MS = 500;
const PULL_ARM_MS = 175;
const MOVE_SLOP_PX = 10;
const PULL_TRIGGER_PX = 24;

/**
 * 长按 / 右键触发 onLongPress（用来测速），返回要挂到元素上的事件和包装过的 onClick。
 * 鼠标左键按住和触屏长按都自己计时：iOS Safari 不会发 contextmenu，
 * Android 长按会在计时触发前后再补一个 contextmenu 和 click，靠 longPressed 吞掉，
 * 鼠标按住松开后也会补一个 click，同样吞掉，不然测完速还顺手选中 / 打开了菜单
 */
export function useLongPress(onLongPress: () => void, onClick?: () => void) {
  const pressTimer = React.useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const longPressed = React.useRef(false);
  // 每张卡片卸载都会走一次：没有挂着的计时器就别调 clearTimeout，搜索时一次卸上千张
  const cancelPress = React.useCallback(() => {
    if (pressTimer.current === undefined) return;
    clearTimeout(pressTimer.current);
    pressTimer.current = undefined;
  }, []);
  React.useEffect(() => cancelPress, [cancelPress]);

  const fire = React.useCallback(() => {
    cancelPress();
    if (longPressed.current) return;
    longPressed.current = true;
    navigator.vibrate?.(10);
    onLongPress();
  }, [cancelPress, onLongPress]);

  const onPointerDown = React.useCallback(
    (e: React.PointerEvent) => {
      longPressed.current = false;
      // 鼠标只认左键，右键交给 contextmenu
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      cancelPress();
      pressTimer.current = setTimeout(fire, LONG_PRESS_MS);
    },
    [cancelPress, fire],
  );

  const onContextMenu = React.useCallback(
    (e: React.MouseEvent) => {
      e.preventDefault();
      fire();
    },
    [fire],
  );

  const handleClick = React.useCallback(() => {
    if (longPressed.current) {
      longPressed.current = false;
      return;
    }
    onClick?.();
  }, [onClick]);

  return {
    onClick: handleClick,
    onContextMenu,
    onPointerDown,
    onPointerUp: cancelPress,
    onPointerCancel: cancelPress,
    onPointerLeave: cancelPress,
  };
}

/**
 * 节点卡片组合手势：
 * - 单击：选中节点
 * - 原地长按 (>= 500ms) 或右键：单节点测速
 * - 按住 (>= 175ms，未发生快速滚动) + 下滑 (>= 24px)：呼出该节点的前置跳板设置弹窗
 */
function useCardGesture({
  onLongPress,
  onClick,
  onPullDown,
}: {
  onLongPress: () => void;
  onClick?: () => void;
  onPullDown?: () => void;
}) {
  const pressTimer = React.useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const armTimer = React.useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const suppressClick = React.useRef(false);
  const pullArmed = React.useRef(false);
  const startPos = React.useRef<{ x: number; y: number } | null>(null);
  const touchCleanup = React.useRef<(() => void) | null>(null);
  const [isPulling, setIsPulling] = React.useState(false);

  const clearTimers = React.useCallback(() => {
    if (pressTimer.current !== undefined) {
      clearTimeout(pressTimer.current);
      pressTimer.current = undefined;
    }
    if (armTimer.current !== undefined) {
      clearTimeout(armTimer.current);
      armTimer.current = undefined;
    }
  }, []);

  const cleanupAll = React.useCallback(() => {
    clearTimers();
    pullArmed.current = false;
    startPos.current = null;
    if (touchCleanup.current) {
      touchCleanup.current();
      touchCleanup.current = null;
    }
    setIsPulling((prev) => (prev ? false : prev));
  }, [clearTimers]);

  React.useEffect(() => cleanupAll, [cleanupAll]);

  const fireLongPress = React.useCallback(() => {
    cleanupAll();
    if (suppressClick.current) return;
    suppressClick.current = true;
    navigator.vibrate?.(10);
    onLongPress();
  }, [cleanupAll, onLongPress]);

  const firePullDown = React.useCallback(() => {
    if (!onPullDown) return;
    cleanupAll();
    suppressClick.current = true;
    navigator.vibrate?.(14);
    onPullDown();
  }, [cleanupAll, onPullDown]);

  const handleDragDelta = React.useCallback(
    (dx: number, dy: number, preventScroll?: () => void) => {
      const dist = Math.hypot(dx, dy);
      if (!pullArmed.current) {
        if (dist > MOVE_SLOP_PX) {
          cleanupAll();
        }
        return;
      }
      if (!onPullDown) {
        if (dist > MOVE_SLOP_PX) cleanupAll();
        return;
      }
      // 已进入按住状态：向下拖动进入前置跳板拉出模式，取消测速计时器
      if (dy > 5 && dy > Math.abs(dx)) {
        preventScroll?.();
        if (pressTimer.current !== undefined) {
          clearTimeout(pressTimer.current);
          pressTimer.current = undefined;
        }
        setIsPulling((prev) => (prev ? prev : true));
        if (dy >= PULL_TRIGGER_PX) {
          firePullDown();
        }
      } else if (dist > MOVE_SLOP_PX * 1.6 && dy < -MOVE_SLOP_PX) {
        cleanupAll();
      }
    },
    [cleanupAll, firePullDown, onPullDown],
  );

  const onPointerDown = React.useCallback(
    (e: React.PointerEvent) => {
      suppressClick.current = false;
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      cleanupAll();
      startPos.current = { x: e.clientX, y: e.clientY };

      if (onPullDown) {
        armTimer.current = setTimeout(() => {
          armTimer.current = undefined;
          pullArmed.current = true;
        }, PULL_ARM_MS);

        if (e.pointerType === 'touch') {
          const onTouchMove = (ev: TouchEvent) => {
            const origin = startPos.current;
            const touch = ev.touches[0];
            if (!origin || !touch) return;
            handleDragDelta(touch.clientX - origin.x, touch.clientY - origin.y, () => {
              if (ev.cancelable) ev.preventDefault();
            });
          };
          window.addEventListener('touchmove', onTouchMove, { passive: false });
          touchCleanup.current = () => window.removeEventListener('touchmove', onTouchMove);
        }
      }

      pressTimer.current = setTimeout(fireLongPress, LONG_PRESS_MS);
    },
    [cleanupAll, fireLongPress, handleDragDelta, onPullDown],
  );

  const onPointerMove = React.useCallback(
    (e: React.PointerEvent) => {
      const origin = startPos.current;
      if (!origin || e.pointerType === 'touch') return;
      handleDragDelta(e.clientX - origin.x, e.clientY - origin.y);
    },
    [handleDragDelta],
  );

  const onContextMenu = React.useCallback(
    (e: React.MouseEvent) => {
      if (isPulling) {
        e.preventDefault();
        return;
      }
      e.preventDefault();
      fireLongPress();
    },
    [fireLongPress, isPulling],
  );

  const handleClick = React.useCallback(() => {
    if (suppressClick.current) {
      suppressClick.current = false;
      return;
    }
    onClick?.();
  }, [onClick]);

  return {
    isPulling,
    handlers: {
      onClick: handleClick,
      onContextMenu,
      onPointerDown,
      onPointerMove,
      onPointerUp: cleanupAll,
      onPointerCancel: cleanupAll,
      onPointerLeave: (e: React.PointerEvent) => {
        // 向下滑出卡片下边缘时如果正在下拉，立即触发而不是取消！
        const origin = startPos.current;
        if (
          pullArmed.current &&
          onPullDown &&
          origin &&
          e.clientY - origin.y >= PULL_TRIGGER_PX * 0.75
        ) {
          firePullDown();
          return;
        }
        cleanupAll();
      },
    },
  };
}

const colorMap = {
  good: 'var(--color-latency-good)',
  normal: 'var(--color-latency-normal)',
  bad: 'var(--color-latency-bad)',
  na: 'var(--color-latency-na)',
};

function getLabelColor(
  {
    number,
  }: {
    number?: number;
  } = {},
  httpsTest: boolean,
) {
  const delayMap = {
    good: httpsTest ? 800 : 200,
    normal: httpsTest ? 1500 : 500,
  };
  if (typeof number !== 'number' || number <= 0) {
    return colorMap.na;
  }
  if (number < delayMap.good) {
    return colorMap.good;
  }
  if (number < delayMap.normal) {
    return colorMap.normal;
  }
  return colorMap.bad;
}

type ProxyBaseProps = {
  name: string;
  now?: boolean;
  proxy: ProxyItem;
  latency?: { number?: number; failed?: boolean; testing?: boolean };
  httpsLatencyTest: boolean;
  isSelectable?: boolean;
  onClick?: (proxyName: string) => unknown;
};

type ProxyProps = ProxyBaseProps & {
  onTestLatency: (name: string, providerName?: string) => void;
  /** dialer-proxy 变体：经由哪个 dialer 出去，以及它的基础节点名（名字里淡化这段） */
  dialerProxy?: string;
  baseName?: string;
  dialerInfo?: DialerInfo;
  onOpenDialer?: (name: string) => void;
};

const PROXY_TYPE_LABELS: Record<string, string> = {
  shadowsocks: 'SS',
  ss: 'SS',
  ss2022: 'SS2022',
  shadowsocksr: 'SSR',
  ssr: 'SSR',
  vless: 'VLESS',
  vmess: 'VMess',
  hy2: 'Hysteria2',
  hysteria2: 'Hysteria2',
  hysteria: 'Hysteria',
  tuic: 'TUIC',
  trojan: 'Trojan',
  wireguard: 'WireGuard',
  anytls: 'AnyTLS',
  'any-tls': 'AnyTLS',
  sudoku: 'Sudoku',
  tsudoku: 'Sudoku',
  socks5: 'Socks5',
  http: 'HTTP',
  https: 'HTTPS',
  ssh: 'SSH',
  direct: 'Direct',
  reject: 'Reject',
  rejectdrop: 'RejectDrop',
  'reject-drop': 'RejectDrop',
  pass: 'Pass',
  compatible: 'Compatible',
  dns: 'DNS',
};

export function formatProxyType(type: string) {
  if (!type) return '';
  return PROXY_TYPE_LABELS[type.trim().toLowerCase()] ?? type;
}

export function ProxyNameIcon({ name, proxy }: { name: string; proxy?: ProxyItem }) {
  const src = proxy?.icon || undefined;
  if (!src && hasLeadingEmoji(name)) return null;
  if (proxy?.all) {
    return (
      <span className={s0.nameIcon} aria-hidden>
        <GroupIcon key={src} name={name} src={src} size={14} />
      </span>
    );
  }
  const Region = getRegionIcon(name);
  return Region ? (
    <span className={s0.nameIcon} aria-hidden>
      <Region size={14} />
    </span>
  ) : null;
}

type ProxyTypeLabelProps = {
  proxy: ProxyItem;
  /** 经由哪个 dialer 出去，标在类型后面 */
  dialer?: string;
};

export function ProxyTypeLabel({ proxy, dialer }: ProxyTypeLabelProps) {
  const Icon = getProxyTypeIcon(proxy.type);
  const text = [formatProxyType(proxy.type), formatTransport(proxy.transport)];
  if (dialer) text.push(`→ ${dialer}`);
  return (
    <>
      {Icon ? <Icon size={12} aria-hidden /> : null}
      <span className={s0.typeText}>{text.filter(Boolean).join(' ')}</span>
    </>
  );
}

export function LayerBadge({ proxy }: { proxy: ProxyItem }) {
  const layer = formatLayer(proxy);
  return layer ? <span className={s0.layerBadge}>{layer}</span> : null;
}

function TfoIcon() {
  return (
    <svg
      viewBox="0 0 1024 1024"
      version="1.1"
      xmlns="http://www.w3.org/2000/svg"
      width="10"
      height="10"
      role="img"
      aria-label="TFO"
    >
      <path
        fill="currentColor"
        d="M648.093513 719.209284l-1.492609-40.940127 31.046263-26.739021c202.73892-174.805813 284.022131-385.860697 255.70521-561.306199-176.938111-28.786027-389.698834 51.857494-563.907604 254.511123l-26.31256 30.619803-40.38573-0.938211c-60.557271-1.407317-111.903014 12.79379-162.822297 47.0385l189.561318 127.084977-37.95491 68.489421c-9.126237 16.461343-0.554398 53.307457 29.084549 82.818465 29.5963 29.511008 67.380626 38.381369 83.287571 29.852176l68.318836-36.760822 127.639376 191.267156c36.163779-52.11337 50.450177-103.629696 48.189941-165.039887zM994.336107 16.105249l10.490908 2.686696 2.64405 10.405615c47.46496 178.089552-1.023503 451.492838-274.170913 686.898568 4.051367 111.263324-35.396151 200.222809-127.255561 291.741051l-15.779008 15.693715-145.934494-218.731157c-51.217805 27.59194-128.790816 10.405616-183.93205-44.522388-55.226525-55.013296-72.41285-132.287785-43.498885-184.529093L0.002773 430.325513l15.736362-15.65107c89.300652-88.959484 178.64395-128.108481 289.011709-125.549722C539.730114 15.806727 815.56422-31.061189 994.336107 16.105249zM214.93844 805.098259c28.572797 28.572797 22.346486 79.49208-12.537914 114.376479C156.428175 965.489735 34.034254 986.002445 34.034254 986.002445s25.331704-127.084978 66.612998-168.323627c34.8844-34.8844 85.633099-41.281295 114.291188-12.580559zM661.01524 298.549479a63.968948 63.968948 0 1 0 0 127.937897 63.968948 63.968948 0 0 0 0-127.937897z"
      />
    </svg>
  );
}

export const Proxy = memo(function Proxy({
  now,
  name,
  proxy,
  latency,
  httpsLatencyTest,
  isSelectable,
  onClick,
  onTestLatency,
  dialerProxy,
  baseName,
  dialerInfo,
  onOpenDialer,
}: ProxyProps) {
  const delay = latency?.failed ? undefined : proxy.history[proxy.history.length - 1]?.delay;
  const latencyNumber =
    typeof latency?.number === 'number'
      ? latency.number
      : typeof delay === 'number'
        ? delay
        : undefined;
  const hasLatencyNumber = typeof latencyNumber === 'number' && latencyNumber > 0;
  const color = useMemo(
    () => getLabelColor({ number: hasLatencyNumber ? latencyNumber : undefined }, httpsLatencyTest),
    [hasLatencyNumber, latencyNumber, httpsLatencyTest],
  );
  const isTestingLatency = Boolean(latency?.testing);

  const doSelect = React.useCallback(() => {
    isSelectable && onClick && onClick(name);
  }, [name, onClick, isSelectable]);

  const openDialer = React.useMemo(() => {
    if (!dialerInfo || !onOpenDialer) return undefined;
    return () => onOpenDialer(name);
  }, [dialerInfo, onOpenDialer, name]);

  const handleKeyDown = React.useCallback(
    (e: React.KeyboardEvent) => {
      if ((e.key === 'd' || e.key === 'D') && openDialer) {
        e.preventDefault();
        e.stopPropagation();
        openDialer();
      }
    },
    [openDialer],
  );

  const runLatencyTest = React.useCallback(() => {
    if (isTestingLatency) return;
    onTestLatency(name, proxy.providerName);
  }, [onTestLatency, isTestingLatency, name, proxy.providerName]);

  const { isPulling, handlers: pressHandlers } = useCardGesture({
    onLongPress: runLatencyTest,
    onClick: doSelect,
    onPullDown: openDialer,
  });

  const className = useMemo(() => {
    return cx(s0.proxy, {
      [s0.now]: now,
      [s0.failed]: latency && latency.failed,
      [s0.selectable]: isSelectable,
      [s0.pulling]: isPulling,
    });
  }, [isSelectable, now, latency, isPulling]);

  const dialerChained = dialerInfo ? isDialerChained(dialerInfo) : false;
  const dialerOverridden = Boolean(dialerInfo && dialerInfo.override !== null);

  return (
    // 键盘操作由里面的按钮负责，它的点击会冒泡到这里
    // oxlint-disable-next-line jsx-a11y/no-static-element-interactions, jsx-a11y/click-events-have-key-events
    <div className={className} {...pressHandlers} onKeyDown={handleKeyDown}>
      <div className={s0.topRow}>
        <button
          type="button"
          className={cx(s0.nameWrap, s0.proxyToggle)}
          aria-current={now || undefined}
        >
          <ProxyNameIcon name={baseName ?? name} proxy={proxy} />
          <span className={s0.proxyName} title={name}>
            {baseName && name.startsWith(baseName) ? (
              <>
                <span className={s0.dimmed}>{baseName}</span>
                {name.slice(baseName.length)}
              </>
            ) : (
              name
            )}
          </span>
        </button>
        <LayerBadge proxy={proxy} />
      </div>

      <div className={s0.bottomRow}>
        <div className={s0.bottomLeft}>
          {dialerProxy ? (
            <span className={s0.proxyType} title={t('dialer_via', { name: dialerProxy })}>
              <ProxyTypeLabel proxy={proxy} dialer={dialerProxy} />
            </span>
          ) : (
            <span className={s0.proxyType}>
              <ProxyTypeLabel proxy={proxy} />
              {proxy.tfo ? <TfoIcon /> : null}
            </span>
          )}

          {dialerInfo && openDialer ? (
            <button
              type="button"
              className={cx(s0.dialerPill, {
                [s0.dialerPillIdle]: !dialerChained && !dialerOverridden,
                [s0.dialerPillActive]: dialerChained && !dialerOverridden,
                [s0.dialerPillOverridden]: dialerOverridden,
              })}
              title={
                dialerChained || dialerOverridden
                  ? t('dialer_btn_tip', { hop: dialerInfo.now })
                  : t('dialer_btn_direct_tip')
              }
              aria-label={
                dialerChained || dialerOverridden
                  ? t('dialer_btn_tip', { hop: dialerInfo.now })
                  : t('dialer_btn_direct_tip')
              }
              onPointerDown={(e) => e.stopPropagation()}
              onClick={(e) => {
                e.preventDefault();
                e.stopPropagation();
                openDialer();
              }}
            >
              {dialerChained || dialerOverridden ? `→ ${dialerInfo.now}` : '⇢'}
            </button>
          ) : null}
        </div>

        <ProxyLatency
          number={hasLatencyNumber ? latencyNumber : undefined}
          color={color}
          isTesting={isTestingLatency}
          onClick={runLatencyTest}
        />
      </div>

      {isPulling ? <span className={s0.pullHint}>{t('dialer_pull_keep')}</span> : null}
    </div>
  );
});
