"use client";

import { useDeferredValue, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import dynamic from "next/dynamic";
import { useRouter } from "next/navigation";
import { Box, Button, Dialog, IconButton, InputBase, Tooltip, Typography } from "@mui/material";
import SearchIcon from "@mui/icons-material/Search";
import CloseIcon from "@mui/icons-material/Close";
import BackspaceIcon from "@mui/icons-material/BackspaceOutlined";
import DetailsIcon from "@mui/icons-material/ViewAgendaOutlined";
import ChevronRightIcon from "@mui/icons-material/ChevronRight";
import { BASE_PATH } from "@lib/site";
import { UI_STRINGS, withLocalePath, type Locale } from "@lib/i18n";
import { createSearch, type Search, type SearchEntry } from "@lib/search";
import { markText } from "./search/highlight";

const SearchExcerpt = dynamic(() => import("./search/SearchExcerpt"));

const MONO = '"JetBrains Mono", Consolas, monospace';
const DETAILS_KEY = "search-details";

/** Whether results show their text. On unless the reader turned it off. */
const details = {
  listeners: new Set<() => void>(),
  fallback: true,
  get(): boolean {
    try {
      return localStorage.getItem(DETAILS_KEY) !== "off" && details.fallback;
    } catch {
      return details.fallback;
    }
  },
  set(on: boolean) {
    details.fallback = on;
    try {
      localStorage.setItem(DETAILS_KEY, on ? "on" : "off");
    } catch {
      // Storage is blocked: the choice lasts until the page is closed.
    }
    details.listeners.forEach((notify) => notify());
  },
  subscribe(notify: () => void) {
    details.listeners.add(notify);
    return () => {
      details.listeners.delete(notify);
    };
  },
};

function Key({ children }: { children: React.ReactNode }) {
  return (
    <Box
      component="kbd"
      sx={{
        display: "inline-flex",
        alignItems: "center",
        justifyContent: "center",
        minWidth: 26,
        height: 22,
        px: 0.75,
        border: 1,
        borderColor: "divider",
        borderRadius: 0.75,
        bgcolor: "action.hover",
        fontFamily: MONO,
        fontSize: "0.72rem",
      }}
    >
      {children}
    </Box>
  );
}

export default function SearchDialog({ locale }: { locale: Locale }) {
  const s = UI_STRINGS[locale].search;
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);
  const [failed, setFailed] = useState(false);
  const [index, setIndex] = useState<{ locale: Locale; search: Search } | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const search = index?.locale === locale ? index.search : null;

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
    if (!open || search) return;
    let cancelled = false;
    fetch(`${BASE_PATH}/search/${locale}.json`)
      .then((r) => {
        if (!r.ok) throw new Error(String(r.status));
        return r.json() as Promise<SearchEntry[]>;
      })
      .then(createSearch)
      .then((loaded) => {
        if (cancelled) return;
        setFailed(false);
        setIndex({ locale, search: loaded });
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, [open, search, locale]);

  const showDetails = useSyncExternalStore(details.subscribe, details.get, () => true);
  // Rendering the excerpts must not hold up typing.
  const shownQuery = useDeferredValue(query);
  const results = useMemo(() => search?.(shownQuery) ?? [], [search, shownQuery]);

  useEffect(() => {
    listRef.current?.scrollTo({ top: 0 });
  }, [shownQuery]);

  const select = (i: number) => {
    setSelected(i);
    listRef.current?.children[i]?.scrollIntoView({ block: "nearest" });
  };

  const hrefOf = (entry: SearchEntry) =>
    withLocalePath(`/docs/${entry.slug}/`, locale) + (entry.id ? `#${encodeURIComponent(entry.id)}` : "");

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
      select((selected + step + results.length) % results.length);
    } else if (e.key === "Enter") {
      e.preventDefault();
      // The list may still show the previous query.
      const current = query === shownQuery ? results : (search?.(query) ?? []);
      if (current[selected]) go(current[selected].entry);
    }
  };

  const message = failed && !search ? s.failed : search && results.length === 0 ? s.empty(shownQuery) : null;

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
        maxWidth="md"
        aria-label={s.open}
        sx={{ "& .MuiDialog-container": { alignItems: "flex-start" } }}
        slotProps={{
          paper: {
            sx: {
              mt: { xs: 1.5, sm: 8 },
              mx: { xs: 1.5, sm: 4 },
              width: { xs: "calc(100% - 24px)", sm: "calc(100% - 64px)" },
              maxHeight: { xs: "calc(100dvh - 24px)", sm: "calc(100dvh - 128px)" },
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
            inputRef={inputRef}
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
          <Tooltip title={s.details}>
            <IconButton
              size="small"
              color={showDetails ? "primary" : "default"}
              aria-label={s.details}
              aria-pressed={showDetails}
              onClick={() => details.set(!showDetails)}
            >
              <DetailsIcon fontSize="small" />
            </IconButton>
          </Tooltip>
          <Tooltip title={s.clear}>
            <span>
              <IconButton
                size="small"
                aria-label={s.clear}
                disabled={!query}
                onClick={() => {
                  setQuery("");
                  setSelected(0);
                  inputRef.current?.focus();
                }}
              >
                <BackspaceIcon fontSize="small" />
              </IconButton>
            </span>
          </Tooltip>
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
          {results.map(({ entry, excerpt, highlight }, i) => (
            <Box
              key={`${entry.slug}#${entry.id}`}
              component="a"
              href={BASE_PATH + hrefOf(entry)}
              tabIndex={-1}
              id={`search-result-${i}`}
              role="option"
              aria-selected={i === selected}
              onMouseMove={(e: React.MouseEvent) => {
                // Scrolling the list under a resting pointer also fires this event.
                if (e.movementX || e.movementY) setSelected(i);
              }}
              onClick={(e: React.MouseEvent) => {
                // Leave "open in a new tab" to the browser.
                if (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
                e.preventDefault();
                go(entry);
              }}
              sx={{
                display: "block",
                mb: 1,
                px: { xs: 1.25, sm: 1.75 },
                py: 1.25,
                border: 2,
                borderColor: i === selected ? "primary.main" : "divider",
                borderRadius: 1.5,
                scrollMargin: "8px",
                color: "text.primary",
                "&:hover": { color: "text.primary" },
                "& .search-excerpt": { opacity: i === selected ? 1 : 0.7 },
                "& mark": {
                  px: "2px",
                  borderRadius: "3px",
                  bgcolor: "primary.main",
                  color: "primary.contrastText",
                },
              }}
            >
              <Box
                sx={{
                  display: "flex",
                  flexWrap: "wrap",
                  alignItems: "center",
                  columnGap: 0.5,
                  overflowWrap: "anywhere",
                  color: i === selected ? "primary.main" : "text.primary",
                }}
              >
                <Box component="span" aria-hidden sx={{ color: "primary.main", mr: 0.25 }}>
                  #
                </Box>
                {entry.parents.map((parent, depth) => (
                  <Box key={depth} component="span" sx={{ display: "inline-flex", alignItems: "center", gap: 0.5 }}>
                    <span>{markText(parent, highlight)}</span>
                    <ChevronRightIcon sx={{ fontSize: 18, opacity: 0.6 }} />
                  </Box>
                ))}
                <Box
                  component="span"
                  sx={{ fontWeight: 650, ...(entry.field && { fontFamily: MONO, fontSize: "0.93em" }) }}
                >
                  {markText(entry.text, highlight)}
                </Box>
              </Box>
              {showDetails && excerpt ? <SearchExcerpt markdown={excerpt} highlight={highlight} /> : null}
            </Box>
          ))}
        </Box>
        <Box
          aria-hidden
          sx={{
            display: { xs: "none", sm: "flex" },
            alignItems: "center",
            gap: 0.75,
            px: 2,
            py: 1,
            borderTop: 1,
            borderColor: "divider",
            color: "text.secondary",
            fontSize: "0.8rem",
          }}
        >
          <Key>↑</Key>
          <Key>↓</Key>
          <Box component="span" sx={{ mr: 1.5 }}>{s.navigateHint}</Box>
          <Key>↵</Key>
          <Box component="span" sx={{ mr: 1.5 }}>{s.selectHint}</Box>
          <Key>esc</Key>
          <span>{s.closeHint}</span>
        </Box>
      </Dialog>
    </>
  );
}
