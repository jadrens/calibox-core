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

const NAV_HEIGHT = 64;
const ITEM_HEIGHT = 30;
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
            py: 0.5,
            pl: 0.5 + indent,
            pr: 1,
            borderRadius: 1,
            bgcolor: isActive ? "action.selected" : "transparent",
            "&:hover": { bgcolor: isActive ? "action.selected" : "action.hover" },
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
  const [navVisible, setNavVisible] = useState(true);
  const [loaded, setLoaded] = useState(false);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(new Set());
  const listRef = useRef<HTMLDivElement>(null);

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
    const handleScroll = () => {
      setNavVisible(window.scrollY <= NAV_HEIGHT);
    };
    window.addEventListener("scroll", handleScroll, { passive: true });
    handleScroll();
    return () => window.removeEventListener("scroll", handleScroll);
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
    const raf = requestAnimationFrame(() => {
      const activeEl = listRef.current?.querySelector(
        `[data-heading-id="${CSS.escape(activeHeadingId)}"]`,
      );
      const container = listRef.current;
      if (activeEl && container) {
        const activeRect = activeEl.getBoundingClientRect();
        const containerRect = container.getBoundingClientRect();
        if (activeRect.top < containerRect.top) {
          container.scrollTop -= containerRect.top - activeRect.top;
        } else if (activeRect.bottom > containerRect.bottom) {
          container.scrollTop += activeRect.bottom - containerRect.bottom;
        }
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [activeHeadingId, expandedIds]);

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
        sx={(theme) => ({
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
          bgcolor: alpha(theme.palette.background.paper, 0.75),
          backdropFilter: "blur(16px)",
          WebkitBackdropFilter: "blur(16px)",
          borderRadius: 3,
          border: 1,
          borderColor: "divider",
          boxShadow: "none",
          display: "none",
          "@media (min-width: 1360px)": {
            display: "block",
          },
        })}
      >
        <Typography variant="overline" sx={{ px: 1, color: "text.secondary", fontWeight: 600 }}>
          {s.title}
        </Typography>
        <Box sx={{ px: 1, py: 2 }}>
          <Typography variant="body2" color="text.secondary">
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
      aria-label="本页目录"
      sx={(theme) => ({
        width: "100%",
        minWidth: 0,
        overflowX: "hidden",
        boxSizing: "border-box",
        flexShrink: 0,
        position: "sticky",
        top: navVisible ? 80 : 16,
        maxHeight: "calc(100dvh - 112px)",
        overflowY: "auto",
        px: 2,
        pt: 1.5,
        pb: 2,
        zIndex: 1,
        bgcolor: alpha(theme.palette.background.paper, 0.75),
        backdropFilter: "blur(16px)",
        WebkitBackdropFilter: "blur(16px)",
        borderRadius: 3,
        border: 1,
        borderColor: "divider",
        boxShadow: "none",
        display: "none",
        "@media (min-width: 1360px)": {
          display: "block",
        },
        transform: loaded ? "translateX(0)" : "translateX(20px)",
        opacity: loaded ? 1 : 0,
        transition: "top 0.2s, transform 0.3s ease-out, opacity 0.3s ease-out",
      })}
    >
      <Typography variant="overline" sx={{ px: 1, color: "text.secondary", fontWeight: 600 }}>
        {s.title}
      </Typography>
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
  );
}
