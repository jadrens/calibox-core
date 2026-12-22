"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { usePathname } from "next/navigation";
import {
  Box,
  Collapse,
  IconButton,
  List,
  ListItem,
  ListItemButton,
  ListItemText,
  Tooltip,
  Typography,
  alpha,
} from "@mui/material";
import ExpandMoreIcon from "@mui/icons-material/ExpandMore";
import ExpandLessIcon from "@mui/icons-material/ExpandLess";
import { useReadingHeadings, type Heading } from "../reading/ReadingProgressContext";
import { getLocaleFromPathname, UI_STRINGS } from "@lib/i18n";

const ITEM_HEIGHT = 26;
const INDENT_PER_LEVEL = 1.15;

interface TocItemProps {
  heading: Heading;
  expandedIds: Set<string>;
  onToggle: (id: string) => void;
}

function TocItem({
  heading,
  expandedIds,
  onToggle,
  expandAria,
}: TocItemProps & { expandAria: (text: string) => string }) {
  const { activeHeadingId } = useReadingHeadings();
  const hasChildren = heading.children.length > 0;
  const isActive = activeHeadingId === heading.id;
  const isExpanded = expandedIds.has(heading.id);

  const handleClick = () => {
    const element = document.getElementById(heading.id);
    if (element) {
      element.scrollIntoView({
        behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth",
        block: "start",
      });
      window.history.pushState(window.history.state, "", `#${encodeURIComponent(heading.id)}`);
    }
  };

  const indent = (heading.level - 1) * INDENT_PER_LEVEL;

  return (
    <>
      <ListItem
        disablePadding
        disableGutters
        sx={{ minWidth: 0, width: "100%", overflow: "hidden" }}
      >
        <ListItemButton
          component="a"
          href={`#${encodeURIComponent(heading.id)}`}
          data-heading-id={heading.id}
          onClick={(event) => {
            event.preventDefault();
            handleClick();
          }}
          aria-current={isActive ? "location" : undefined}
          sx={{
            flex: "1 1 auto",
            minWidth: 0,
            overflow: "hidden",
            py: 0.125,
            pl: 0.75 + indent,
            pr: 1,
            borderRadius: 1,
            "&:hover": { bgcolor: isActive ? "transparent" : "action.hover" },
            minHeight: ITEM_HEIGHT,
          }}
        >
          <Tooltip title={heading.text} placement="top" arrow>
            <ListItemText
              sx={{ flex: "1 1 auto", minWidth: 0, overflow: "hidden" }}
              primary={
                <Typography
                  variant={heading.level === 1 ? "body2" : "caption"}
                  noWrap
                  sx={{
                    display: "block",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                    fontFamily: heading.isField
                      ? '"JetBrains Mono", Consolas, monospace'
                      : undefined,
                    fontSize: heading.isField ? "0.76rem" : undefined,
                    fontWeight: heading.level === 1 ? 600 : heading.isField ? 400 : 500,
                    transition: "color 200ms ease",
                    color: isActive ? "primary.main" : heading.isField ? "text.secondary" : "text.primary",
                  }}
                >
                  {heading.text}
                </Typography>
              }
            />
          </Tooltip>
        </ListItemButton>
        {hasChildren && (
          <IconButton
            size="small"
            onClick={() => onToggle(heading.id)}
            aria-label={expandAria(heading.text)}
            aria-expanded={isExpanded}
          >
            {isExpanded ? <ExpandLessIcon sx={{ fontSize: 18 }} /> : <ExpandMoreIcon sx={{ fontSize: 18 }} />}
          </IconButton>
        )}
      </ListItem>
      {hasChildren && (
        <Collapse in={isExpanded} timeout="auto" unmountOnExit>
          <List disablePadding>
            {heading.children.map((child) => (
              <TocItem
                key={child.id}
                heading={child}
                expandedIds={expandedIds}
                onToggle={onToggle}
                expandAria={expandAria}
              />
            ))}
          </List>
        </Collapse>
      )}
    </>
  );
}

export default function TableOfContents() {
  const { headings, activeHeadingId } = useReadingHeadings();
  const s = UI_STRINGS[getLocaleFromPathname(usePathname() ?? "/")].toc;
  const [loaded, setLoaded] = useState(false);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(new Set());
  const listRef = useRef<HTMLDivElement>(null);
  const trackRef = useRef<HTMLDivElement>(null);
  const markerRef = useRef<HTMLDivElement>(null);

  const activeAncestorIds = useMemo(() => {
    const result = new Set<string>();
    const revealActiveBranch = (items: Heading[]): boolean =>
      items.some((heading) => {
        if (heading.id === activeHeadingId) return true;
        if (revealActiveBranch(heading.children)) {
          result.add(heading.id);
          return true;
        }
        return false;
      });
    revealActiveBranch(headings);
    return result;
  }, [headings, activeHeadingId]);

  useEffect(() => {
    const timer = setTimeout(() => setLoaded(true), 50);
    return () => clearTimeout(timer);
  }, []);

  useEffect(() => {
    if (headings.length === 0) return;

    const tryExpanded = new Set<string>();
    let itemCount = 0;
    const MAX_DEFAULT_EXPANDED = 60;

    const walk = (items: Heading[]) => {
      for (const h of items) {
        if (itemCount >= MAX_DEFAULT_EXPANDED) return;
        itemCount++;
        if (h.children.length > 0) {
          tryExpanded.add(h.id);
          walk(h.children);
        }
      }
    };
    walk(headings);

    setExpandedIds(tryExpanded);
  }, [headings]);

  useEffect(() => {
    if (activeAncestorIds.size === 0) return;
    setExpandedIds((current) => {
      if ([...activeAncestorIds].every((id) => current.has(id))) return current;
      return new Set([...current, ...activeAncestorIds]);
    });
  }, [activeAncestorIds]);

  useEffect(() => {
    if (!activeHeadingId || !listRef.current) return;
    const reveal = () => {
      const container = listRef.current;
      const activeEl = container?.querySelector(
        `[data-heading-id="${CSS.escape(activeHeadingId)}"]`,
      );
      if (!activeEl || !container) return;
      const active = activeEl.getBoundingClientRect();
      const box = container.getBoundingClientRect();
      const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      const behavior = reduceMotion ? "instant" : "smooth";
      if (active.top < box.top) container.scrollBy({ top: active.top - box.top, behavior });
      else if (active.bottom > box.bottom) container.scrollBy({ top: active.bottom - box.bottom, behavior });
    };
    const raf = requestAnimationFrame(reveal);
    // Run again once the expand animation has finished and the list has its full height.
    const timer = setTimeout(reveal, 400);
    return () => {
      cancelAnimationFrame(raf);
      clearTimeout(timer);
    };
  }, [activeHeadingId, expandedIds]);

  // One marker slides to the active row. It is re-measured while sections expand or collapse.
  useEffect(() => {
    const track = trackRef.current;
    const marker = markerRef.current;
    if (!track || !marker) return;
    const place = () => {
      const row = activeHeadingId
        ? track.querySelector(`[data-heading-id="${CSS.escape(activeHeadingId)}"]`)
        : null;
      if (!row) {
        marker.style.opacity = "0";
        return;
      }
      const wasHidden = marker.style.opacity !== "1";
      const rect = row.getBoundingClientRect();
      // Appear in place instead of flying in from the top of the list.
      if (wasHidden) marker.style.transition = "none";
      marker.style.transform = `translateY(${rect.top - track.getBoundingClientRect().top}px)`;
      marker.style.height = `${rect.height}px`;
      marker.style.opacity = "1";
      if (wasHidden) {
        void marker.offsetHeight;
        marker.style.transition = "";
      }
    };
    place();
    const observer = new ResizeObserver(place);
    observer.observe(track);
    return () => observer.disconnect();
  }, [activeHeadingId, headings, expandedIds]);

  const handleToggle = useCallback((id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  if (headings.length === 0) {
    return (
      <Box
        component="nav"
        aria-label={s.title}
        sx={{
          width: "100%",
          minWidth: 0,
          overflowX: "hidden",
          boxSizing: "border-box",
          flexShrink: 0,
          position: "sticky",
          top: 80,
          px: 2,
          pt: 1.5,
          pb: 2,
          display: "none",
          "@media (min-width: 1360px)": {
            display: "block",
          },
        }}
      >
        <Typography variant="overline" sx={{ px: 1, color: "text.secondary", fontWeight: 600 }}>
          {s.title}
        </Typography>
        <Box sx={{ px: 1, py: 2 }}>
          <Typography variant="body2" color="textSecondary">
            {s.empty}
          </Typography>
        </Box>
      </Box>
    );
  }

  return (
    <Box
      ref={listRef}
      component="nav"
      aria-label={s.title}
      sx={(theme) => ({
        width: "100%",
        minWidth: 0,
        overflowX: "hidden",
        boxSizing: "border-box",
        flexShrink: 0,
        position: "sticky",
        top: 80,
        maxHeight: "calc(100dvh - 112px)",
        overflowY: "auto",
        px: 2,
        pt: 1.5,
        pb: 2,
        zIndex: 1,
        scrollbarWidth: "thin",
        scrollbarColor: `${alpha(theme.palette.text.primary, 0.18)} transparent`,
        display: "none",
        "@media (min-width: 1360px)": {
          display: "block",
        },
        transform: loaded ? "translateX(0)" : "translateX(20px)",
        opacity: loaded ? 1 : 0,
        transition: "transform 0.3s ease-out, opacity 0.3s ease-out",
      })}
    >
      <Typography variant="overline" sx={{ px: 1, color: "text.secondary", fontWeight: 600 }}>
        {s.title}
      </Typography>
      <Box ref={trackRef} sx={{ position: "relative" }}>
        <Box
          ref={markerRef}
          aria-hidden
          sx={{
            position: "absolute",
            top: 0,
            left: 0,
            right: 0,
            borderRadius: 1,
            bgcolor: "action.selected",
            opacity: 0,
            pointerEvents: "none",
            transition:
              "transform 260ms cubic-bezier(0.2, 0, 0, 1), height 260ms cubic-bezier(0.2, 0, 0, 1), opacity 150ms ease",
            "@media (prefers-reduced-motion: reduce)": { transition: "none" },
          }}
        />
        <List disablePadding>
          {headings.map((heading) => (
            <TocItem
              key={heading.id}
              heading={heading}
              expandedIds={expandedIds}
              onToggle={handleToggle}
              expandAria={s.expandAria}
            />
          ))}
        </List>
      </Box>
    </Box>
  );
}
