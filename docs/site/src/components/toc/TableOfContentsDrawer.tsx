"use client";

import { useState } from "react";
import { usePathname } from "next/navigation";
import {
  AppBar,
  Box,
  Collapse,
  Drawer,
  IconButton,
  List,
  ListItem,
  ListItemButton,
  ListItemText,
  Toolbar,
  Tooltip,
  Typography,
} from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import ExpandMoreIcon from "@mui/icons-material/ExpandMore";
import ExpandLessIcon from "@mui/icons-material/ExpandLess";
import { useReadingHeadings, type Heading } from "../reading/ReadingProgressContext";
import { getLocaleFromPathname, UI_STRINGS } from "@lib/i18n";

const TOC_MOBILE_WIDTH = 300;
const INDENT_PER_LEVEL = 1.15;

function TocItem({
  heading,
  onSelect,
  expandAria,
}: {
  heading: Heading;
  onSelect: () => void;
  expandAria: (text: string) => string;
}) {
  const { activeHeadingId } = useReadingHeadings();
  const hasChildren = heading.children.length > 0;
  const isActive = activeHeadingId === heading.id;
  const isH1 = heading.level === 1;

  const isDescendantActive = (h: Heading): boolean => {
    if (h.id === activeHeadingId) return true;
    return h.children.some(isDescendantActive);
  };

  const shouldBeOpen = isH1 || isActive || (hasChildren && heading.children.some(isDescendantActive));
  const [expanded, setExpanded] = useState<boolean | null>(null);
  const open = expanded ?? shouldBeOpen;

  const handleClick = () => {
    const element = document.getElementById(heading.id);
    if (element) {
      element.scrollIntoView({
        behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth",
        block: "start",
      });
      window.history.pushState(window.history.state, "", `#${encodeURIComponent(heading.id)}`);
    }
    onSelect();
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
          onClick={(event) => {
            event.preventDefault();
            handleClick();
          }}
          aria-current={isActive ? "location" : undefined}
          sx={{
            flex: "1 1 auto",
            minWidth: 0,
            overflow: "hidden",
            py: 0.75,
            pl: 1 + indent,
            pr: 1,
            borderRadius: 1,
            bgcolor: isActive ? "action.selected" : "transparent",
            "&:hover": { bgcolor: isActive ? "action.selected" : "action.hover" },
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
            onClick={() => setExpanded(!open)}
            aria-label={expandAria(heading.text)}
            aria-expanded={open}
          >
            {open ? <ExpandLessIcon /> : <ExpandMoreIcon />}
          </IconButton>
        )}
      </ListItem>
      {hasChildren && (
        <Collapse in={open} timeout="auto" unmountOnExit>
          <List disablePadding>
            {heading.children.map((child) => (
              <TocItem key={child.id} heading={child} onSelect={onSelect} expandAria={expandAria} />
            ))}
          </List>
        </Collapse>
      )}
    </>
  );
}

export default function TableOfContentsDrawer({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const { headings } = useReadingHeadings();
  const s = UI_STRINGS[getLocaleFromPathname(usePathname() ?? "/")].toc;

  return (
    <Drawer
      anchor="right"
      open={open}
      onClose={onClose}
      sx={{
        display: "block",
        "@media (min-width: 1360px)": {
          display: "none",
        },
        "& .MuiDrawer-paper": {
          width: `min(${TOC_MOBILE_WIDTH}px, 90vw)`,
          maxWidth: "100vw",
          boxSizing: "border-box",
          bgcolor: "background.default",
        },
      }}
    >
      <AppBar position="static" color="default" elevation={0} sx={{ borderBottom: 1, borderColor: "divider" }}>
        <Toolbar>
          <Typography variant="h6" sx={{ flexGrow: 1, fontWeight: 600 }}>
            {s.title}
          </Typography>
          <IconButton onClick={onClose} aria-label={s.closeAria}>
            <CloseIcon />
          </IconButton>
        </Toolbar>
      </AppBar>
      <Box sx={{ overflowY: "auto", flexGrow: 1 }}>
        {headings.length === 0 ? (
          <Box sx={{ p: 2 }}>
            <Typography variant="body2" color="text.secondary">
              {s.empty}
            </Typography>
          </Box>
        ) : (
          <List disablePadding sx={{ pt: 1 }}>
            {headings.map((heading) => (
              <TocItem key={heading.id} heading={heading} onSelect={onClose} expandAria={s.expandAria} />
            ))}
          </List>
        )}
      </Box>
    </Drawer>
  );
}
