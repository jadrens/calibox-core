"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { Box, Button, IconButton, Tooltip } from "@mui/material";
import ContentCopyIcon from "@mui/icons-material/ContentCopy";
import CheckIcon from "@mui/icons-material/Check";
import ShellHighlighter from "./ShellHighlighter";
import { UI_STRINGS, type Locale } from "@lib/i18n";

/** Longer blocks start collapsed so the text after them stays reachable. */
const COLLAPSE_LINES = 60;

interface CodeBlockProps {
  children: React.ReactNode;
  className?: string;
  locale?: Locale;
  /** Inside tabs, which draw the frame. */
  frameless?: boolean;
}

/** A first line longer than this can reach the label and the copy button. */
const LONG_FIRST_LINE = 60;

const LANGUAGE_NAMES: Record<string, string> = {
  yaml: "YAML",
  yml: "YAML",
  json: "JSON",
  ini: "INI",
  lua: "Lua",
  c: "C",
};

const SHELL_LANGUAGES = new Set(["bash", "sh", "shell", "zsh", "console", "terminal"]);

/** Shared with the tab bar above a pair of examples. */
export const CODE_COLORS = {
  "--code-bg": "#ffffff",
  "--code-border": "#dfe6f0",
  "--code-text": "#2c3340",
  "--code-faint": "#aeb7c6",
  "--code-comment": "#667085",
  "--code-property": "#2f6cb3",
  "--code-string": "#3a7556",
  "--code-number": "#a25a1c",
  "--code-keyword": "#a25a1c",
  "--code-function": "#7650a5",
  "--code-class": "#7650a5",
  "--code-variable": "#a25a1c",
  "--code-operator": "#667085",
  "--code-builtin": "#2f6cb3",
  "html[data-theme='dark'] &": {
    "--code-bg": "#242424",
    "--code-border": "#383838",
    "--code-text": "#e3dfda",
    "--code-faint": "#5f6266",
    "--code-comment": "#9c9fa5",
    "--code-property": "#9dbce4",
    "--code-string": "#a5c9a8",
    "--code-number": "#dcb185",
    "--code-keyword": "#dcb185",
    "--code-function": "#c4b0e6",
    "--code-class": "#c4b0e6",
    "--code-variable": "#dcb185",
    "--code-operator": "#9c9fa5",
    "--code-builtin": "#9dbce4",
  },
} as const;

function extractText(node: React.ReactNode): string {
  if (typeof node === "string") return node;
  if (Array.isArray(node)) return node.map(extractText).join("");
  if (node && typeof node === "object" && "props" in node) {
    return extractText((node as { props: { children?: React.ReactNode } }).props.children);
  }
  return "";
}

export default function CodeBlock({ children, className, locale = "zh", frameless = false }: CodeBlockProps) {
  const [copied, setCopied] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const s = UI_STRINGS[locale].code;
  const rawLang = className?.match(/(?:^|\s)language-([\w-]+)/)?.[1] || "";
  const language = rawLang.toLowerCase();

  const codeText = useMemo(() => extractText(children), [children]);

  const label = SHELL_LANGUAGES.has(language) ? "Shell" : (LANGUAGE_NAMES[language] ?? "");
  const longFirstLine = codeText.split("\n", 1)[0].length > LONG_FIRST_LINE;
  const lineCount = codeText.trimEnd().split("\n").length;
  const collapsible = lineCount > COLLAPSE_LINES;

  const highlightedChildren = useMemo(() => {
    if (!SHELL_LANGUAGES.has(language)) return children;

    return React.Children.map(children, (child) => {
      if (React.isValidElement<{ children?: React.ReactNode }>(child) && child.type === "code") {
        return React.cloneElement(child, {
          children: <ShellHighlighter code={codeText} />,
        });
      }
      return child;
    });
  }, [children, language, codeText]);

  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, []);

  const handleCopy = async () => {
    if (!navigator.clipboard?.writeText) return;
    try {
      await navigator.clipboard.writeText(codeText);
      if (!mountedRef.current) return;
      setCopied(true);
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = setTimeout(() => {
        copyTimerRef.current = null;
        setCopied(false);
      }, 2000);
    } catch {
      // Clipboard API may be blocked in insecure contexts.
    }
  };

  return (
    <Box
      sx={{
        ...CODE_COLORS,
        position: "relative",
        mb: frameless ? 0 : 2.5,
        minWidth: 0,
        maxWidth: "100%",
        borderRadius: frameless ? 0 : 2.5,
        overflow: "hidden",
        bgcolor: "var(--code-bg)",
        border: frameless ? 0 : 1,
        borderColor: "var(--code-border)",
        "& .code-token": { color: "var(--code-text) !important" },
        "& .code-token-comment": { color: "var(--code-comment) !important" },
        "& .code-token-string, & .code-token-path": { color: "var(--code-string) !important" },
        "& .code-token-variable": { color: "var(--code-variable) !important" },
        "& .code-token-option": { color: "var(--code-function) !important" },
        "& .code-token-command": { color: "var(--code-function) !important" },
        "& .code-token-keyword": { color: "var(--code-keyword) !important" },
        "& .code-token-operator": { color: "var(--code-operator) !important" },
        "& .code-token-number": { color: "var(--code-number) !important" },
        "& .code-token-permission, & .code-token-prompt": {
          color: "var(--code-builtin) !important",
        },
        "& .code-token-timestamp, & .code-token-date": {
          color: "var(--code-function) !important",
        },
        "& .code-token-status": { color: "var(--code-keyword) !important" },
      }}
    >
      <Box
        sx={{
          position: "absolute",
          zIndex: 1,
          top: 6,
          right: 6,
          display: "flex",
          alignItems: "center",
          gap: 0.5,
          pl: 1,
          borderRadius: 1.5,
          bgcolor: "var(--code-bg)",
          color: "var(--code-comment)",
        }}
      >
        <Box component="span" sx={{ fontSize: "0.7rem", fontWeight: 500, lineHeight: 1, userSelect: "none" }}>
          {label}
        </Box>
        <Tooltip title={copied ? s.copied : s.copy}>
          <IconButton
            onClick={() => {
              void handleCopy();
            }}
            size="small"
            aria-label={copied ? s.copied : s.copy}
            sx={{
              p: 0.75,
              borderRadius: 1.5,
              color: copied ? "var(--code-string)" : "inherit",
              "&:hover": { color: "var(--code-text)", bgcolor: "action.hover" },
            }}
          >
            {copied ? <CheckIcon sx={{ fontSize: 15 }} /> : <ContentCopyIcon sx={{ fontSize: 15 }} />}
          </IconButton>
        </Tooltip>
      </Box>

      <Box
        data-code-block=""
        tabIndex={collapsible && !expanded ? 0 : undefined}
        sx={{
          display: "block",
          width: "100%",
          containerType: "inline-size",
          "&::-webkit-scrollbar-corner": { bgcolor: "transparent" },
          overflowX: "auto",
          overflowY: collapsible && !expanded ? "auto" : "visible",
          maxHeight: collapsible && !expanded ? "min(60dvh, 560px)" : undefined,
          "& pre": {
            m: 0,
            p: 0,
            minWidth: "100%",
            bgcolor: "transparent",
          },
          "&[data-code-block] code, & .hljs": {
            display: "block",
            width: "max-content",
            minWidth: "100%",
            boxSizing: "border-box",
            m: 0,
            pl: 2.25,
            pr: longFirstLine ? 12 : 2.25,
            py: 1.75,
            bgcolor: "transparent",
            borderRadius: 0,
            fontFamily: '"JetBrains Mono", Consolas, monospace',
            fontSize: "0.8rem",
            // Otherwise `//` and `->` are drawn as one symbol.
            fontVariantLigatures: "none",
            lineHeight: "1.4rem",
            whiteSpace: "pre",
            color: "var(--code-text)",
          },
          "& .hljs": {
            "& .hljs-keyword, & .hljs-selector-tag, & .hljs-literal": {
              color: "var(--code-keyword)",
            },
            "& .hljs-string, & .hljs-attr-value, & .hljs-meta .hljs-string": {
              color: "var(--code-string)",
            },
            "& .hljs-number, & .hljs-symbol": { color: "var(--code-number)" },
            "& .hljs-comment, & .hljs-quote": { color: "var(--code-comment)" },
            "& .hljs-function, & .hljs-title": { color: "var(--code-function)" },
            "& .hljs-class, & .hljs-type": { color: "var(--code-class)" },
            "& .hljs-variable, & .hljs-template-variable": { color: "var(--code-variable)" },
            "& .hljs-operator": { color: "var(--code-operator)" },
            "& .hljs-punctuation": { color: "var(--code-text)" },
            "& .hljs-property, & .hljs-attr, & .hljs-attribute": {
              color: "var(--code-property)",
            },
            // Active keys stand out from the commented-out ones.
            "& .hljs-attr": { fontWeight: 600 },
            "& .doc-commented-option .hljs-attr": { fontWeight: 400 },
            "& :has(> .doc-commented-option) > .hljs-comment, & .doc-note-hash": { color: "var(--code-faint)" },
            // Reads as text, and is narrower than code, so that fewer lines need scrolling.
            "& .doc-note": {
              // Long descriptions wrap in their own column. They start 46 characters in.
              display: "inline-block",
              verticalAlign: "top",
              maxWidth: "max(18rem, calc(100cqw - 25.5rem))",
              whiteSpace: "normal",
              fontFamily: '"Inter", "PingFang SC", "Noto Sans SC", system-ui, sans-serif',
              fontSize: "0.79rem",
              color: "var(--code-comment)",
            },
            "& .doc-key-link": {
              textDecoration: "none",
              borderRadius: "3px",
              "&:hover, &:focus-visible": { textDecoration: "underline", textUnderlineOffset: "3px" },
            },
            "& .hljs-params": { color: "var(--code-text)" },
            "& .hljs-built_in, & .hljs-section": { color: "var(--code-builtin)" },
          },
        }}
      >
        {highlightedChildren}
      </Box>
      {collapsible ? (
        <Button
          fullWidth
          size="small"
          aria-expanded={expanded}
          onClick={() => setExpanded((v) => !v)}
          sx={{ borderRadius: 0, borderTop: 1, borderColor: "var(--code-border)", color: "var(--code-comment)", fontSize: "0.78rem" }}
        >
          {expanded ? s.collapse : s.expand(lineCount)}
        </Button>
      ) : null}
    </Box>
  );
}
