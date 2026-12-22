"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { Box, Button, IconButton, Tooltip, Typography } from "@mui/material";
import ContentCopyIcon from "@mui/icons-material/ContentCopy";
import CheckIcon from "@mui/icons-material/Check";
import {
  mdiBash,
  mdiCodeBraces,
  mdiCodeJson,
  mdiCodeTags,
  mdiCogOutline,
  mdiFileDocumentOutline,
  mdiLanguageC,
  mdiLanguageCpp,
  mdiLanguageCss3,
  mdiLanguageGo,
  mdiLanguageHtml5,
  mdiLanguageJava,
  mdiLanguageJavascript,
  mdiLanguageLua,
  mdiLanguageMarkdown,
  mdiLanguagePython,
  mdiLanguageRust,
  mdiLanguageTypescript,
  mdiSitemapOutline,
} from "@mdi/js";
import { Icon } from "@mdi/react";
import ShellHighlighter from "./ShellHighlighter";
import { UI_STRINGS, type Locale } from "@lib/i18n";

/** Longer blocks start collapsed so the text after them stays reachable. */
const COLLAPSE_LINES = 60;

interface CodeBlockProps {
  children: React.ReactNode;
  className?: string;
  locale?: Locale;
}

const languageColorsLight: Record<string, string> = {
  javascript: "#c49c08",
  js: "#c49c08",
  typescript: "#2565ae",
  ts: "#2565ae",
  python: "#2e6dad",
  py: "#2e6dad",
  bash: "#2e8c1c",
  sh: "#2e8c1c",
  shell: "#2e8c1c",
  zsh: "#2e8c1c",
  console: "#2e8c1c",
  terminal: "#2e8c1c",
  html: "#c23d1e",
  css: "#3d2666",
  json: "#444444",
  yaml: "#cb171e",
  yml: "#cb171e",
  toml: "#9c4221",
  ini: "#5a6778",
  conf: "#2e8c1c",
  md: "#2565ae",
  markdown: "#2565ae",
  txt: "#6d778a",
  text: "#6d778a",
  lua: "#000080",
  mermaid: "#d93675",
  rust: "#b85c32",
  rs: "#b85c32",
  go: "#0095c2",
  java: "#8a4b1c",
  cpp: "#c93068",
  c: "#444444",
};

const languageColorsDark: Record<string, string> = {
  javascript: "#f7df1e",
  js: "#f7df1e",
  typescript: "#3178c6",
  ts: "#3178c6",
  python: "#3572a5",
  py: "#3572a5",
  bash: "#4eaa25",
  sh: "#4eaa25",
  shell: "#4eaa25",
  zsh: "#4eaa25",
  console: "#4eaa25",
  terminal: "#4eaa25",
  html: "#e34c26",
  css: "#7c5cbf",
  json: "#bbbbbb",
  yaml: "#e06c75",
  yml: "#e06c75",
  toml: "#d19a66",
  ini: "#abb2bf",
  conf: "#4eaa25",
  md: "#61afef",
  markdown: "#61afef",
  txt: "#9a9a9a",
  text: "#9a9a9a",
  lua: "#569cd6",
  mermaid: "#ff6ea1",
  rust: "#dea584",
  rs: "#dea584",
  go: "#00add8",
  java: "#b07219",
  cpp: "#f34b7d",
  c: "#cccccc",
};

const languageIcons: Record<string, string> = {
  javascript: mdiLanguageJavascript,
  js: mdiLanguageJavascript,
  typescript: mdiLanguageTypescript,
  ts: mdiLanguageTypescript,
  python: mdiLanguagePython,
  py: mdiLanguagePython,
  bash: mdiBash,
  sh: mdiBash,
  shell: mdiBash,
  zsh: mdiBash,
  console: mdiBash,
  terminal: mdiBash,
  html: mdiLanguageHtml5,
  css: mdiLanguageCss3,
  json: mdiCodeJson,
  yaml: mdiCodeBraces,
  yml: mdiCodeBraces,
  toml: mdiCogOutline,
  ini: mdiCogOutline,
  conf: mdiCogOutline,
  md: mdiLanguageMarkdown,
  markdown: mdiLanguageMarkdown,
  txt: mdiFileDocumentOutline,
  text: mdiFileDocumentOutline,
  lua: mdiLanguageLua,
  mermaid: mdiSitemapOutline,
  rust: mdiLanguageRust,
  rs: mdiLanguageRust,
  go: mdiLanguageGo,
  java: mdiLanguageJava,
  cpp: mdiLanguageCpp,
  c: mdiLanguageC,
};

const SHELL_LANGUAGES = new Set(["bash", "sh", "shell", "zsh", "console", "terminal"]);

function extractText(node: React.ReactNode): string {
  if (typeof node === "string") return node;
  if (Array.isArray(node)) return node.map(extractText).join("");
  if (node && typeof node === "object" && "props" in node) {
    return extractText((node as { props: { children?: React.ReactNode } }).props.children);
  }
  return "";
}

export default function CodeBlock({ children, className, locale = "zh" }: CodeBlockProps) {
  const [copied, setCopied] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const s = UI_STRINGS[locale].code;
  const rawLang = className?.match(/(?:^|\s)language-([\w-]+)/)?.[1] || "";
  const language = rawLang.toLowerCase();

  const codeText = useMemo(() => extractText(children), [children]);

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
        "--code-icon": languageColorsLight[language] ?? "#6d6d6d",
        "--code-hover-text": "#000",
        "--code-hover-bg": "rgba(0,0,0,0.05)",
        "--code-bg": "#ffffff",
        "--code-header-bg": "#ebebeb",
        "--code-border": "#e0e0e0",
        "--code-muted": "#6d6d6d",
        "--code-text": "#24292e",
        "--code-keyword": "#d73a49",
        "--code-string": "#032f62",
        "--code-number": "#005cc5",
        "--code-comment": "#6a737d",
        "--code-function": "#6f42c1",
        "--code-class": "#22863a",
        "--code-variable": "#e36209",
        "--code-operator": "#005cc5",
        "--code-property": "#005cc5",
        "--code-builtin": "#22863a",
        "html[data-theme='dark'] &": {
          "--code-icon": languageColorsDark[language] ?? "#808080",
          "--code-hover-text": "#fff",
          "--code-hover-bg": "rgba(255,255,255,0.1)",
          "--code-bg": "#1e1e1e",
          "--code-header-bg": "#252526",
          "--code-border": "#3c3c3c",
          "--code-muted": "#9a9a9a",
          "--code-text": "#d4d4d4",
          "--code-keyword": "#569cd6",
          "--code-string": "#ce9178",
          "--code-number": "#569cd6",
          "--code-comment": "#8b949e",
          "--code-function": "#dcdcaa",
          "--code-class": "#4ec9b0",
          "--code-variable": "#9cdcfe",
          "--code-operator": "#d4d4d4",
          "--code-property": "#9cdcfe",
          "--code-builtin": "#4ec9b0",
        },
        mb: 2.5,
        minWidth: 0,
        maxWidth: "100%",
        borderRadius: 1.5,
        overflow: "hidden",
        bgcolor: "var(--code-bg)",
        border: 1,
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
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          px: 1.5,
          py: 0.5,
          bgcolor: "var(--code-header-bg)",
          borderBottom: 1,
          borderColor: "var(--code-border)",
        }}
      >
        <Box sx={{ display: "flex", alignItems: "center", gap: 0.75 }}>
          <Icon path={languageIcons[language] || mdiCodeTags} size={0.6} color="var(--code-icon)" />
          <Typography
            variant="caption"
            sx={{
              color: "var(--code-muted)",
              fontFamily: '"JetBrains Mono", Consolas, monospace',
              fontSize: "0.72rem",
              lineHeight: 1,
            }}
          >
            {language || "text"}
          </Typography>
        </Box>
        <Tooltip title={copied ? s.copied : s.copy}>
          <IconButton
            onClick={() => {
              void handleCopy();
            }}
            size="small"
            aria-label={copied ? s.copied : s.copy}
            sx={{
              color: "var(--code-muted)",
              p: 0.5,
              "&:hover": {
                color: "var(--code-hover-text)",
                bgcolor: "var(--code-hover-bg)",
              },
            }}
          >
            {copied ? <CheckIcon sx={{ fontSize: 14 }} /> : <ContentCopyIcon sx={{ fontSize: 14 }} />}
          </IconButton>
        </Tooltip>
      </Box>

      <Box
        data-code-block=""
        tabIndex={collapsible && !expanded ? 0 : undefined}
        sx={{
          display: "block",
          width: "100%",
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
            px: 2,
            py: 1.5,
            bgcolor: "transparent",
            borderRadius: 0,
            fontFamily: '"JetBrains Mono", Consolas, monospace',
            fontSize: "0.84rem",
            lineHeight: 1.62,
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
            // Same colours as active options, only darker.
            "& .doc-commented-option": { opacity: 0.7 },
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
          sx={{ borderRadius: 0, borderTop: 1, borderColor: "var(--code-border)" }}
        >
          {expanded ? s.collapse : s.expand(lineCount)}
        </Button>
      ) : null}
    </Box>
  );
}
