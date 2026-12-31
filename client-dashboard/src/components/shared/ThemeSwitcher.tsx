import cx from 'clsx';
import * as React from 'react';

import { Check } from '~/components/shared/FeatherIcons';
import { THEME_ICONS } from '~/components/shared/ThemeIcons';
import { Tooltip } from '~/components/shared/Tooltip';
import { t } from '~/misc/i18n';
import { getTheme, switchTheme, THEMES } from '~/store/app';
import { connect } from '~/store/StateProvider';
import { DispatchFn, State } from '~/store/types';

import s from './ThemeSwitcher.module.scss';

export function ThemeSwitcherImpl({ theme, dispatch }: { theme: string; dispatch: DispatchFn }) {
  const [open, setOpen] = React.useState(false);
  const [alignEnd, setAlignEnd] = React.useState(false);
  const containerRef = React.useRef<HTMLDivElement>(null);
  const buttonRef = React.useRef<HTMLButtonElement>(null);
  const itemRefs = React.useRef<Array<HTMLButtonElement | null>>([]);
  const returnFocusRef = React.useRef(false);
  const prevThemeRef = React.useRef(theme);
  const [animateIcon, setAnimateIcon] = React.useState(false);

  const Icon = THEME_ICONS[theme] ?? THEME_ICONS.dark;
  const themeIcon = (
    <Icon key={theme} size={24} className={animateIcon ? s.icon : undefined} aria-hidden />
  );

  React.useEffect(() => {
    if (prevThemeRef.current !== theme) {
      prevThemeRef.current = theme;
      setAnimateIcon(true);
    }
  }, [theme]);

  const closeMenu = React.useCallback((restoreFocus: boolean) => {
    returnFocusRef.current = restoreFocus;
    setOpen(false);
  }, []);

  React.useLayoutEffect(() => {
    if (!open) {
      if (returnFocusRef.current) {
        returnFocusRef.current = false;
        buttonRef.current?.focus();
      }
      return;
    }

    const rect = buttonRef.current?.getBoundingClientRect();
    if (rect) {
      // If centered 148px+ popup would overflow the right edge (e.g. bottom-right corner on setup screen), align to the right edge
      const centerX = rect.left + rect.width / 2;
      setAlignEnd(window.innerWidth - centerX < 84);
    }

    const activeIdx = Math.max(0, (THEMES as readonly string[]).indexOf(theme));
    itemRefs.current[activeIdx]?.focus();
  }, [open, theme]);

  React.useEffect(() => {
    if (!open) return;

    const onPointerDown = (e: PointerEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        closeMenu(false);
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        closeMenu(true);
      }
    };

    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open, closeMenu]);

  const handleSelect = React.useCallback(
    (name: string) => {
      dispatch(switchTheme(name));
      closeMenu(true);
    },
    [dispatch, closeMenu],
  );

  const handleItemKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLButtonElement>, index: number) => {
      const count = THEMES.length;

      let nextIndex: number | null = null;
      if (e.key === 'ArrowDown') {
        nextIndex = (index + 1) % count;
      } else if (e.key === 'ArrowUp') {
        nextIndex = (index - 1 + count) % count;
      } else if (e.key === 'Home') {
        nextIndex = 0;
      } else if (e.key === 'End') {
        nextIndex = count - 1;
      } else if (e.key === 'Tab') {
        buttonRef.current?.focus();
        closeMenu(false);
        return;
      }

      if (nextIndex !== null) {
        e.preventDefault();
        itemRefs.current[nextIndex]?.focus();
      }
    },
    [closeMenu],
  );

  const handleBlur = React.useCallback(
    (e: React.FocusEvent<HTMLDivElement>) => {
      const next = e.relatedTarget as Node | null;
      if (open && next && containerRef.current && !containerRef.current.contains(next)) {
        closeMenu(false);
      }
    },
    [open, closeMenu],
  );

  const trigger = (
    <button
      ref={buttonRef}
      type="button"
      className={s.trigger}
      aria-haspopup="menu"
      aria-expanded={open}
      aria-label={t('switch_theme')}
      onClick={() => setOpen((v) => !v)}
    >
      <span className={s.iconWrapper}>{themeIcon}</span>
    </button>
  );

  return (
    <div ref={containerRef} className={s.themeSwitchContainer} onBlur={handleBlur}>
      <Tooltip label={t('switch_theme')} aria-label="switch theme" disabled={open}>
        {trigger}
      </Tooltip>

      {open ? (
        <div
          className={cx(s.menu, { [s.menuEnd]: alignEnd })}
          role="menu"
          aria-label={t('switch_theme')}
        >
          {THEMES.map((name, index) => {
            const active = theme === name;
            const OptionIcon = THEME_ICONS[name] ?? THEME_ICONS.dark;
            return (
              <button
                key={name}
                ref={(el) => {
                  itemRefs.current[index] = el;
                }}
                type="button"
                role="menuitemradio"
                aria-checked={active}
                className={cx(s.menuItem, { [s.menuItemActive]: active })}
                onClick={() => handleSelect(name)}
                onKeyDown={(e) => handleItemKeyDown(e, index)}
              >
                <OptionIcon size={18} className={s.menuItemIcon} aria-hidden />
                <span className={s.menuItemLabel}>{t(`theme_${name}`)}</span>
                {active ? <Check size={15} className={s.checkIcon} aria-hidden /> : null}
              </button>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}

const mapState = (s: State) => ({ theme: getTheme(s) });
export const ThemeSwitcher = connect(mapState)(ThemeSwitcherImpl);
