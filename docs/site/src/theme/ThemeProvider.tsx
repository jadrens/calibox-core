"use client";

import {
  createContext,
  type ReactNode,
  useContext,
  useEffect,
  useRef,
  useState,
} from "react";
import { flushSync } from "react-dom";
import { isTheme, type Theme, THEME_STORAGE_KEY } from "./bootstrap";

export type { Theme };

export interface ThemeTransitionOrigin {
  x: number;
  y: number;
}

interface ThemeContextType {
  theme: Theme;
  toggleTheme: (origin?: ThemeTransitionOrigin) => Theme;
  getRequestedTheme: () => Theme;
}

const TRANSITION_CLASS = "theme-transition";
const TRANSITION_MS = 750;

const ThemeContext = createContext<ThemeContextType>({
  theme: "light",
  toggleTheme: () => "light",
  getRequestedTheme: () => "light",
});

function readStoredTheme(): Theme | null {
  try {
    const value = localStorage.getItem(THEME_STORAGE_KEY);
    return isTheme(value) ? value : null;
  } catch {
    return null;
  }
}

function writeStoredTheme(theme: Theme) {
  try {
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // Storage may be unavailable in restricted contexts.
  }
}

export function useTheme() {
  return useContext(ThemeContext);
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<Theme>("light");
  const themeRef = useRef<Theme>("light");
  const preferenceApplied = useRef(false);
  const transitionIdRef = useRef(0);

  const setTheme = (next: Theme) => {
    themeRef.current = next;
    setThemeState(next);
  };

  useEffect(() => {
    if (!preferenceApplied.current) return;
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.style.colorScheme = theme;
  }, [theme]);

  useEffect(() => {
    const stored = readStoredTheme();
    const resolved: Theme =
      stored ?? (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    setTheme(resolved);
    preferenceApplied.current = true;
    document.documentElement.setAttribute("data-theme", resolved);
    document.documentElement.style.colorScheme = resolved;

    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const handleSystemChange = (event: MediaQueryListEvent) => {
      if (!readStoredTheme()) {
        setTheme(event.matches ? "dark" : "light");
      }
    };
    const handleStorage = (event: StorageEvent) => {
      if (event.key === THEME_STORAGE_KEY) {
        if (isTheme(event.newValue)) {
          setTheme(event.newValue);
        } else {
          setTheme(media.matches ? "dark" : "light");
        }
      }
    };

    media.addEventListener("change", handleSystemChange);
    window.addEventListener("storage", handleStorage);
    return () => {
      media.removeEventListener("change", handleSystemChange);
      window.removeEventListener("storage", handleStorage);
    };
  }, []);

  const toggleTheme = (origin?: ThemeTransitionOrigin) => {
    const next: Theme = themeRef.current === "light" ? "dark" : "light";
    themeRef.current = next;
    writeStoredTheme(next);

    const root = document.documentElement;
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (typeof document.startViewTransition !== "function" || reduceMotion) {
      setTheme(next);
      return next;
    }

    const valid = origin && Number.isFinite(origin.x) && Number.isFinite(origin.y);
    const x = valid ? origin.x : window.innerWidth / 2;
    const y = valid ? origin.y : window.innerHeight / 2;
    const radius = Math.hypot(
      Math.max(x, window.innerWidth - x),
      Math.max(y, window.innerHeight - y),
    );

    const transitionId = ++transitionIdRef.current;
    root.classList.add(TRANSITION_CLASS);
    const transition = document.startViewTransition(() => {
      flushSync(() => setThemeState(next));
      root.setAttribute("data-theme", next);
      root.style.colorScheme = next;
    });

    transition.ready
      .then(() => {
        const easing = "cubic-bezier(0.65, 0, 0.35, 1)";
        root.animate(
          {
            clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${radius}px at ${x}px ${y}px)`],
          },
          { duration: TRANSITION_MS, easing, pseudoElement: "::view-transition-new(root)" },
        );
        root.animate(
          { filter: ["brightness(1)", next === "dark" ? "brightness(0.7)" : "brightness(1.25)"] },
          { duration: TRANSITION_MS, easing, pseudoElement: "::view-transition-old(root)" },
        );
      })
      .catch(() => {
        // Transition skipped; the theme is already applied.
      });

    transition.finished
      .catch(() => {
        // Ignore skipped transition rejection.
      })
      .finally(() => {
        if (transitionIdRef.current === transitionId) {
          root.classList.remove(TRANSITION_CLASS);
        }
      });

    return next;
  };

  return (
    <ThemeContext.Provider
      value={{
        theme,
        toggleTheme,
        getRequestedTheme: () => themeRef.current,
      }}
    >
      {children}
    </ThemeContext.Provider>
  );
}
