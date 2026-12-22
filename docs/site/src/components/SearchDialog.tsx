"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { Box, Button, Dialog, IconButton, InputBase, Typography } from "@mui/material";
import SearchIcon from "@mui/icons-material/Search";
import CloseIcon from "@mui/icons-material/Close";
import { BASE_PATH } from "@lib/site";
import { UI_STRINGS, withLocalePath, type Locale } from "@lib/i18n";
import { searchEntries, type SearchEntry } from "@lib/search";

const MONO = '"JetBrains Mono", Consolas, monospace';

export default function SearchDialog({ locale }: { locale: Locale }) {
  const s = UI_STRINGS[locale].search;
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);
  const [failed, setFailed] = useState(false);
  const [index, setIndex] = useState<{ locale: Locale; entries: SearchEntry[] } | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const entries = index?.locale === locale ? index.entries : null;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const typing = target?.isContentEditable || /^(?:INPUT|TEXTAREA|SELECT)$/.test(target?.tagName ?? "");
      const shortcut = (e.key.toLowerCase() === "k" && (e.ctrlKey || e.metaKey)) || (e.key === "/" && !typing);
      if (!shortcut) return;
      e.preventDefault();
      setOpen(true);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (!open || entries) return;
    let cancelled = false;
    fetch(`${BASE_PATH}/search/${locale}.json`)
      .then((r) => {
        if (!r.ok) throw new Error(String(r.status));
        return r.json() as Promise<SearchEntry[]>;
      })
      .then((loaded) => {
        if (cancelled) return;
        setFailed(false);
        setIndex({ locale, entries: loaded });
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, [open, entries, locale]);

  const results = useMemo(() => (entries ? searchEntries(entries, query) : []), [entries, query]);

  useEffect(() => {
    listRef.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
  }, [selected]);

  const go = (entry: SearchEntry) => {
    setOpen(false);
    setQuery("");
    setSelected(0);
    const path = withLocalePath(`/docs/${entry.slug}/`, locale);
    const hash = entry.id ? `#${encodeURIComponent(entry.id)}` : "";
    const here = window.location.pathname.slice(BASE_PATH.length);
    const target = entry.id ? document.getElementById(entry.id) : null;
    if (here === path && target) {
      window.history.pushState(window.history.state, "", hash);
      // Wait for the dialog to release its scroll lock.
      setTimeout(() => target.scrollIntoView({ block: "start" }), 50);
    } else {
      router.push(path + hash);
    }
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.nativeEvent.isComposing) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (results.length === 0) return;
      const step = e.key === "ArrowDown" ? 1 : -1;
      setSelected((i) => (i + step + results.length) % results.length);
    } else if (e.key === "Enter" && results[selected]) {
      e.preventDefault();
      go(results[selected]);
    }
  };

  const message = failed && !entries ? s.failed : entries && results.length === 0 ? s.empty(query) : null;

  return (
    <>
      <Button
        onClick={() => setOpen(true)}
        aria-label={s.open}
        aria-keyshortcuts="Control+K Meta+K /"
        sx={{
          minWidth: { xs: 40, md: 200 },
          height: 36,
          px: 1.25,
          gap: 1,
          justifyContent: "flex-start",
          color: "text.secondary",
          fontWeight: 400,
          border: { md: 1 },
          borderColor: { md: "divider" },
          bgcolor: { md: "background.paper" },
          "&:hover": { borderColor: "primary.main" },
        }}
      >
        <SearchIcon sx={{ fontSize: { xs: 22, md: 18 } }} />
        <Box component="span" sx={{ display: { xs: "none", md: "inline" }, flex: 1, textAlign: "left" }}>
          {s.button}
        </Box>
        <Box
          component="kbd"
          sx={{ display: { xs: "none", md: "inline" }, fontFamily: MONO, fontSize: "0.7rem" }}
        >
          Ctrl K
        </Box>
      </Button>

      <Dialog
        open={open}
        onClose={() => setOpen(false)}
        fullWidth
        maxWidth="sm"
        aria-label={s.open}
        sx={{ "& .MuiDialog-container": { alignItems: "flex-start" } }}
        slotProps={{
          paper: {
            sx: {
              mt: { xs: 2, sm: 10 },
              mx: { xs: 1.5, sm: 4 },
              width: { xs: "calc(100% - 24px)", sm: "calc(100% - 64px)" },
              maxHeight: "min(70dvh, 620px)",
              borderRadius: 2,
              backgroundImage: "none",
            },
          },
        }}
      >
        <Box sx={{ display: "flex", alignItems: "center", gap: 1, px: 2, py: 1, borderBottom: 1, borderColor: "divider" }}>
          <SearchIcon sx={{ fontSize: 20, color: "text.secondary" }} />
          <InputBase
            autoFocus
            fullWidth
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelected(0);
            }}
            onKeyDown={onKeyDown}
            placeholder={s.placeholder}
            inputProps={{
              role: "combobox",
              "aria-label": s.placeholder,
              "aria-expanded": results.length > 0,
              "aria-controls": "search-results",
              "aria-activedescendant": results[selected] ? `search-result-${selected}` : undefined,
              style: { outline: "none" },
            }}
          />
          <IconButton size="small" onClick={() => setOpen(false)} aria-label={s.close}>
            <CloseIcon fontSize="small" />
          </IconButton>
        </Box>
        {message ? (
          <Typography role="status" variant="body2" color="textSecondary" sx={{ p: 3, textAlign: "center" }}>
            {message}
          </Typography>
        ) : null}
        <Box ref={listRef} id="search-results" role="listbox" aria-label={s.results} sx={{ overflowY: "auto", p: results.length ? 1 : 0 }}>
          {results.map((entry, i) => (
            <Box
              key={`${entry.slug}#${entry.id}`}
              id={`search-result-${i}`}
              role="option"
              aria-selected={i === selected}
              onMouseMove={() => setSelected(i)}
              onClick={() => go(entry)}
              sx={{
                px: 1.5,
                py: 1,
                borderRadius: 1,
                cursor: "pointer",
                bgcolor: i === selected ? "action.selected" : "transparent",
              }}
            >
              <Box sx={{ display: "flex", alignItems: "baseline", gap: 1.5, minWidth: 0 }}>
                <Typography
                  component="span"
                  variant="body2"
                  noWrap
                  sx={{ fontWeight: 600, fontFamily: entry.field ? MONO : undefined }}
                >
                  {entry.text}
                </Typography>
                <Typography component="span" variant="caption" color="textSecondary" noWrap sx={{ ml: "auto", minWidth: 0 }}>
                  {entry.path}
                </Typography>
              </Box>
              {entry.snippet ? (
                <Typography variant="caption" color="textSecondary" noWrap sx={{ display: "block" }}>
                  {entry.snippet}
                </Typography>
              ) : null}
            </Box>
          ))}
        </Box>
      </Dialog>
    </>
  );
}
