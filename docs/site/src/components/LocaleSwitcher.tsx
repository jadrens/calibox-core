"use client";

import { useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { IconButton, ListItemIcon, Menu, MenuItem, SvgIcon, Typography } from "@mui/material";
import CheckIcon from "@mui/icons-material/Check";
import { normalizePathname } from "@lib/site";
import { getLocaleFromPathname, switchLocalePath, UI_STRINGS, type Locale } from "@lib/i18n";
import { saveReadingPosition } from "./reading/locale-position";

const LOCALE_LABELS: Record<Locale, string> = { zh: "简体中文", en: "English" };
const LOCALES: readonly Locale[] = ["zh", "en"];

// Matches the theme toggle next to it: the moon's purple in light mode, the sun's yellow in dark mode.
const ACCENT = "var(--locale-accent)";
const ACCENT_VARS = {
  "--locale-accent": "#6366f1",
  "html[data-theme='dark'] &": { "--locale-accent": "#fbbf24" },
};
const accentAlpha = (percent: number) => `color-mix(in srgb, ${ACCENT} ${percent}%, transparent)`;

// Material "Translate" glyph split into its two shapes, so the current language's half can be lit.
const GLYPH_PATHS: Record<Locale, string> = {
  zh: "m12.87 15.07-2.54-2.51.03-.03c1.74-1.94 2.98-4.17 3.71-6.53H17V4h-7V2H8v2H1v1.99h11.17C11.5 7.92 10.44 9.75 9 11.35 8.07 10.32 7.3 9.19 6.69 8h-2c.73 1.63 1.73 3.17 2.98 4.56l-5.09 5.02L4 19l5-5 3.11 3.11z",
  en: "M18.5 10h-2L12 22h2l1.12-3h4.75L21 22h2zm-2.62 7 1.62-4.33L19.12 17z",
};

export default function LocaleSwitcher() {
  const pathname = normalizePathname(usePathname() ?? "/");
  const locale = getLocaleFromPathname(pathname);
  const router = useRouter();
  const [anchorEl, setAnchorEl] = useState<HTMLElement | null>(null);
  const open = Boolean(anchorEl);

  const handleSelect = (target: Locale) => {
    setAnchorEl(null);
    if (target === locale) return;
    const path = switchLocalePath(pathname, target);
    // The address bar lags behind scrolling, and translated headings have other ids, so do not copy its hash.
    const id = saveReadingPosition(path);
    router.push(id ? `${path}#${encodeURIComponent(id)}` : path, { scroll: false });
  };

  return (
    <>
      <IconButton
        onClick={(e) => setAnchorEl(e.currentTarget)}
        aria-label={`${UI_STRINGS[locale].nav.switchAria} (${LOCALE_LABELS[locale]})`}
        aria-haspopup="menu"
        aria-expanded={open}
        sx={(theme) => {
          const glow = {
            backgroundColor: "action.hover",
            boxShadow: [
              `inset 0 0 0 1px ${accentAlpha(45)}`,
              `inset 0 0 10px ${accentAlpha(30)}`,
              `0 0 12px ${accentAlpha(40)}`,
            ].join(", "),
            "& .locale-glyph-active": { filter: `drop-shadow(0 0 2.5px ${accentAlpha(60)})` },
          };
          return {
            ...ACCENT_VARS,
            width: 40,
            height: 40,
            transition: "box-shadow 0.25s ease, background-color 0.25s ease",
            "& .locale-glyph": {
              fill: theme.vars.palette.text.secondary,
              opacity: 0.6,
              transition: "fill 0.3s ease, opacity 0.3s ease, filter 0.25s ease",
            },
            "& .locale-glyph-active": { fill: ACCENT, opacity: 1 },
            "&:hover, &.Mui-focusVisible, &[aria-expanded='true']": glow,
          };
        }}
      >
        <SvgIcon sx={{ fontSize: 22 }}>
          {LOCALES.map((key) => (
            <path
              key={key}
              d={GLYPH_PATHS[key]}
              className={key === locale ? "locale-glyph locale-glyph-active" : "locale-glyph"}
            />
          ))}
        </SvgIcon>
      </IconButton>
      <Menu
        anchorEl={anchorEl}
        open={open}
        onClose={() => setAnchorEl(null)}
        // The scroll lock hides the scrollbar and pads <body>, which nudges the navbar sideways.
        disableScrollLock
        slotProps={{ paper: { sx: { minWidth: 150 } } }}
      >
        {LOCALES.map((key) => {
          const current = key === locale;
          return (
            <MenuItem
              key={key}
              lang={key === "zh" ? "zh-CN" : "en"}
              onClick={() => handleSelect(key)}
              selected={current}
              aria-current={current ? "true" : undefined}
              sx={{
                ...ACCENT_VARS,
                color: current ? ACCENT : "text.primary",
                "&.Mui-selected": { bgcolor: accentAlpha(12) },
                "&.Mui-selected:hover": { bgcolor: accentAlpha(18) },
              }}
            >
              <ListItemIcon sx={{ minWidth: 28, color: "inherit" }}>
                {current ? <CheckIcon fontSize="small" /> : null}
              </ListItemIcon>
              <Typography variant="body2" sx={{ fontWeight: current ? 700 : 400 }}>
                {LOCALE_LABELS[key]}
              </Typography>
            </MenuItem>
          );
        })}
      </Menu>
    </>
  );
}
