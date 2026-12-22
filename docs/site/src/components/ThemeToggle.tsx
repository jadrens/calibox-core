"use client";

import { useEffect, useRef, useState, type CSSProperties } from "react";
import { usePathname } from "next/navigation";
import { Box, IconButton } from "@mui/material";
import { useTheme, type Theme } from "@theme/ThemeProvider";
import { getLocaleFromPathname, UI_STRINGS } from "@lib/i18n";
import SunMoonIcon, { sunMoonColor } from "./SunMoonIcon";

const FULL_MORPH_MS = 650;
const targetFor = (theme: Theme) => (theme === "dark" ? 0 : 100);

export default function ThemeToggle() {
  const { theme, toggleTheme, getRequestedTheme } = useTheme();
  const s = UI_STRINGS[getLocaleFromPathname(usePathname() ?? "/")].nav;
  const [progress, setProgress] = useState(() => targetFor(theme));
  // Until React knows the theme, CSS picks the icon.
  const [ready, setReady] = useState(false);
  const progressRef = useRef(progress);
  const targetRef = useRef(progress);
  const frameRef = useRef(0);
  const mountedRef = useRef(false);

  const animateTo = (target: number, startedAt = performance.now()) => {
    if (target === targetRef.current) return;
    targetRef.current = target;
    cancelAnimationFrame(frameRef.current);
    const set = (value: number) => {
      progressRef.current = value;
      setProgress(value);
    };
    const from = progressRef.current;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      set(target);
      return;
    }
    const duration = (FULL_MORPH_MS * Math.abs(target - from)) / 100;
    if (from === target || duration <= 0) {
      set(target);
      return;
    }
    frameRef.current = requestAnimationFrame(function step(now) {
      const t = Math.min(1, Math.max(0, (now - startedAt) / duration));
      set(from + (target - from) * t);
      if (t < 1) frameRef.current = requestAnimationFrame(step);
    });
  };

  useEffect(() => {
    if (!mountedRef.current) {
      mountedRef.current = true;
      progressRef.current = targetRef.current = targetFor(theme);
      setProgress(progressRef.current);
      setReady(true);
      return;
    }
    animateTo(targetFor(getRequestedTheme()));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [theme]);

  useEffect(() => () => cancelAnimationFrame(frameRef.current), []);

  return (
    <IconButton
      onClick={(event) => {
        const clickedAt = performance.now();
        const rect = event.currentTarget.getBoundingClientRect();
        const fromPointer = event.clientX !== 0 || event.clientY !== 0;
        const next = toggleTheme({
          x: fromPointer ? event.clientX : rect.left + rect.width / 2,
          y: fromPointer ? event.clientY : rect.top + rect.height / 2,
        });
        animateTo(targetFor(next), clickedAt);
      }}
      sx={{
        width: 40,
        height: 40,
        transition: "box-shadow 0.25s ease, background-color 0.25s ease",
        "& svg": { transition: "filter 0.25s ease" },
        "&:hover, &.Mui-focusVisible": {
          backgroundColor: "action.hover",
          boxShadow:
            "inset 0 0 0 1px var(--glow-ring), inset 0 0 10px var(--glow-soft), 0 0 12px var(--glow-halo)",
          "& svg": { filter: "drop-shadow(0 0 3px var(--glow-icon))" },
        },
      }}
      style={
        {
          "--glow-ring": sunMoonColor(progress, 0.45),
          "--glow-soft": sunMoonColor(progress, 0.3),
          "--glow-halo": sunMoonColor(progress, 0.4),
          "--glow-icon": sunMoonColor(progress, 0.75),
        } as CSSProperties
      }
      aria-label={s.toggleTheme}
      title={theme === "dark" ? s.toLight : s.toDark}
    >
      {ready ? (
        <SunMoonIcon progress={progress} glow={false} />
      ) : (
        <>
          <Box component="span" sx={{ display: "flex", "html[data-theme='dark'] &": { display: "none" } }}>
            <SunMoonIcon progress={targetFor("light")} glow={false} />
          </Box>
          <Box component="span" sx={{ display: "none", "html[data-theme='dark'] &": { display: "flex" } }}>
            <SunMoonIcon progress={targetFor("dark")} glow={false} />
          </Box>
        </>
      )}
    </IconButton>
  );
}
