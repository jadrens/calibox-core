"use client";

import React, { memo, useEffect, useMemo, useRef } from "react";
import Link from "next/link";
import ReactMarkdown, { type Options as ReactMarkdownOptions } from "react-markdown";
import remarkMath from "remark-math";
import remarkGfm from "remark-gfm";
import rehypeKatex from "rehype-katex";
import "katex/dist/katex.min.css";
import rehypeHighlight from "rehype-highlight";
import { Box, Typography } from "@mui/material";
import LevelBadge from "../LevelBadge";
import CodeBlock from "./CodeBlock";
import CodeTabs, { type CodeExample, type ExampleKind } from "./CodeTabs";
import { useReadingProgressActions } from "../reading/ReadingProgressContext";
import { getHastText, isFieldSignatureParagraph, type HastNode } from "./hast";
import { findMentionedKey, linkYamlKeys } from "./yaml-key-links";
import { readCommentedOption } from "./yaml-comment-tokens";
import type { Heading } from "../reading/headings";
import { findActiveHeading } from "../reading/active-heading";
import { ACTIVE_LINE, hasReadingPosition, registerArticle, restoreReadingPosition } from "../reading/locale-position";
import { resolveDocHref } from "@lib/doc-links";
import { BASE_PATH } from "@lib/site";
import { UI_STRINGS, withLocalePath, type Locale } from "@lib/i18n";

function decodeHash(hash: string): string {
  try {
    return decodeURIComponent(hash.slice(1));
  } catch {
    return hash.slice(1);
  }
}

/**
 * Moves "Required." and "Default value is `x`." out of the first paragraph of a field, so they can be
 * shown beside its name. Conditional wording ("Required for ...") does not match and stays in the text.
 */
function takeFieldFacts(paragraph: HastNode): { required: boolean; defaultValue: HastNode | null } {
  const facts = { required: false, defaultValue: null as HastNode | null };
  const nodes = paragraph.children ?? [];
  for (let i = 0; i < nodes.length; i++) {
    const node = nodes[i];
    if (node.type !== "text") continue;
    let text = node.value ?? "";
    const atStart = i === 0;

    const required = /(^|\.\s|．)(?:Required\.(?:\s|$)|必填[．，])/.exec(text);
    if (required && (atStart || required[1])) {
      facts.required = true;
      text = text.slice(0, required.index) + required[1] + text.slice(required.index + required[0].length);
    }

    const intro = /(^|\.\s|．)(?:Default value is|默认为)\s*$/.exec(text);
    const code = nodes[i + 1];
    const after = nodes[i + 2];
    if (intro && (atStart || intro[1]) && code?.tagName === "code") {
      const rest = after?.type === "text" ? (after.value ?? "") : "";
      if (!after || /^[.．]/.test(rest)) {
        facts.defaultValue = code;
        text = text.slice(0, intro.index) + intro[1] + rest.slice(1).trimStart();
        nodes.splice(i + 1, after ? 2 : 1);
      } else if (rest.startsWith("，")) {
        facts.defaultValue = code;
      }
    }
    node.value = text;
  }
  return facts;
}

function createRehypeGroupFieldCards(idsByLine: Map<number, string>, locale: Locale) {
  const labels = UI_STRINGS[locale].article;
  const badge = (kind: string, children: HastNode[]): HastNode => ({
    type: "element",
    tagName: "span",
    properties: { className: ["doc-field-badge"], "data-kind": kind },
    children,
  });
  return function rehypeGroupFieldCards() {
    return (tree: HastNode) => {
      const children = tree.children;
      if (!children) return;
      const out: HastNode[] = [];
      let i = 0;
      while (i < children.length) {
        const node = children[i];
        if (node.type === "element" && node.tagName === "p" && isFieldSignatureParagraph(node)) {
          const fieldId =
            idsByLine.get(node.position?.start.line ?? -1) ?? "field";
          // `**name**: [object](#section)`: the name opens the section too.
          const section = node.children?.find((c) => c.tagName === "a")?.properties?.href;
          const name = node.children?.[0];
          if (name && typeof section === "string" && section.startsWith("#")) {
            name.children = [
              { type: "element", tagName: "a", properties: { href: section }, children: name.children },
            ];
          }
          const cardChildren: HastNode[] = [
            {
              type: "element",
              tagName: "div",
              properties: { className: ["doc-field-sig-head"] },
              children: node.children ?? [],
            },
          ];

          let look = i + 1;
          // Everything up to the next field, heading, code block or callout describes this field.
          while (look < children.length) {
            const next = children[look];
            const isBlank = next.type === "text" && /^\s*$/.test(next.value ?? "");
            const isBody =
              next.type === "element" &&
              /^(?:p|ul|ol)$/.test(next.tagName ?? "") &&
              !isFieldSignatureParagraph(next);
            if (!isBlank && !isBody) break;
            if (isBody) cardChildren.push(next);
            look++;
          }
          i = look;

          const intro = cardChildren[1];
          if (intro?.tagName === "p") {
            const { required, defaultValue } = takeFieldFacts(intro);
            const badges: HastNode[] = [];
            if (required) badges.push(badge("required", [{ type: "text", value: labels.required }]));
            if (defaultValue) {
              badges.push(badge("default", [{ type: "text", value: `${labels.default} ` }, defaultValue]));
            }
            cardChildren[0].children = [...(node.children ?? []), ...badges];
            if (!getHastText(intro).trim()) cardChildren.splice(1, 1);
          }

          out.push({
            type: "element",
            tagName: "div",
            properties: {
              className: ["doc-field-card"],
              id: fieldId,
              "data-heading-id": fieldId,
            },
            children: cardChildren,
          });
          continue;
        }
        // Images render as <figure>, which is not allowed inside <p>.
        const only = node.tagName === "p" && node.children?.length === 1 ? node.children[0] : null;
        out.push(only?.tagName === "img" ? only : node);
        i++;
      }
      tree.children = out;
    };
  };
}

/** Turns the keys of YAML examples into links to their description, and highlights commented-out options. Runs after rehype-highlight. */
function createRehypeYamlKeyLinks(headings: Heading[], slug: string) {
  const span = (className: string, children: HastNode[]): HastNode => ({
    type: "element",
    tagName: "span",
    properties: { className: [className] },
    children,
  });
  const keyLink = (id: string) => ({
    className: ["hljs-attr", "doc-key-link"],
    href: `#${encodeURIComponent(id)}`,
  });
  /** The description at the end of a line. The space in front keeps the width of the code. */
  const noteNodes = (note: string): HastNode[] => {
    const [, space, hash, text] = /^(\s*)(#*\s*)([^]*)$/.exec(note) ?? ["", "", "", note];
    return [
      { type: "text", value: space },
      span("doc-note", [
        span("doc-note-hash", [{ type: "text", value: hash }]),
        { type: "text", value: text },
      ]),
    ];
  };
  return function rehypeYamlKeyLinks() {
    return (tree: HastNode) => {
      for (const pre of tree.children ?? []) {
        const code = pre.tagName === "pre" ? pre.children?.[0] : undefined;
        const classes = code?.properties?.className;
        if (!code || !Array.isArray(classes) || !classes.includes("language-yaml")) continue;
        const links = linkYamlKeys(getHastText(code), headings, slug, pre.position?.start.line ?? 0);
        let line = 0;
        // Whether anything but indentation came before the current node on its line.
        let started = false;
        const visit = (node: HastNode) => {
          if (node.type === "text") {
            const parts = (node.value ?? "").split("\n");
            line += parts.length - 1;
            started = (started && parts.length === 1) || parts[parts.length - 1].trim() !== "";
            return;
          }
          const cls = node.properties?.className;
          const id = links.get(line);
          if (id && Array.isArray(cls) && cls.includes("hljs-attr")) {
            // Only the first key of a line is resolved.
            links.delete(line);
            node.tagName = "a";
            node.properties = keyLink(id);
          }
          const isComment = Array.isArray(cls) && cls.includes("hljs-comment");
          if (isComment && started) {
            node.properties = {};
            node.children = noteNodes(getHastText(node));
            return;
          }
          const option = isComment ? readCommentedOption(getHastText(node)) : null;
          if (option) {
            const [first, ...rest] = option.tokens.map((t): HastNode => {
              const text: HastNode = { type: "text", value: t.text };
              return t.className ? span(t.className, [text]) : text;
            });
            if (id && option.tokens[0]?.className === "hljs-attr") {
              links.delete(line);
              first.tagName = "a";
              first.properties = keyLink(id);
            }
            node.properties = {};
            node.children = [
              span("hljs-comment", [{ type: "text", value: option.prefix }]),
              span("doc-commented-option", first ? [first, ...rest] : []),
              ...noteNodes(option.note),
            ];
            started = true;
            return;
          }
          node.children?.forEach(visit);
        };
        visit(code);
      }
    };
  };
}

/** Turns config keys mentioned in the text, such as `reality`, into links to their description. */
function createRehypeKeyMentionLinks(headings: Heading[]) {
  return function rehypeKeyMentionLinks() {
    return (tree: HastNode) => {
      const visit = (node: HastNode, blockLine: number) => {
        // Headings, code blocks, existing links and the names of the fields themselves stay as they are.
        if (/^(?:h[1-6]|pre|a)$/.test(node.tagName ?? "") || isFieldSignatureParagraph(node)) return;
        node.children = node.children?.map((child) => {
          const line = child.position?.start.line ?? blockLine;
          if (child.tagName !== "code") {
            visit(child, line);
            return child;
          }
          const id = findMentionedKey(getHastText(child), headings, line);
          if (!id) return child;
          return {
            type: "element",
            tagName: "a",
            properties: { href: `#${encodeURIComponent(id)}` },
            children: [child],
          };
        });
      };
      visit(tree, 0);
    };
  };
}

/** "yaml typical tls" is the typical example of the variant `tls`. The variant may be left out. */
function readExample(pre: HastNode | undefined): { kind: ExampleKind; variant: string } | null {
  const meta = pre?.tagName === "pre" ? pre.children?.[0]?.data?.meta : null;
  const [, kind, variant] = /^(typical|full)(?:\s+(\S+))?$/.exec(meta ?? "") ?? [];
  return kind ? { kind: kind as ExampleKind, variant: variant ?? "" } : null;
}

/** Puts typical and full examples in a row into one frame with tabs. Runs after the plugins that read top-level blocks. */
function rehypeCodeTabs() {
  return (tree: HastNode) => {
    const out: HastNode[] = [];
    let group: HastNode | null = null;
    for (const node of tree.children ?? []) {
      if (group && node.type === "text" && !node.value?.trim()) continue;
      const example = readExample(node);
      if (!example) {
        group = null;
        out.push(node);
        continue;
      }
      if (!group) {
        group = {
          type: "element",
          tagName: "div",
          properties: { "data-code-tabs": "" },
          position: node.position,
          children: [],
        };
        out.push(group);
      }
      group.children?.push({
        ...node,
        properties: { "data-example-kind": example.kind, "data-example-variant": example.variant },
      });
    }
    tree.children = out;
  };
}

/** Marks the HTTP method of endpoints such as `GET /version` in headings and tables. */
function rehypeHttpMethods() {
  return (tree: HastNode) => {
    const visit = (node: HastNode, marked: boolean) => {
      if (node.tagName === "pre") return;
      const text = node.tagName === "code" && marked ? getHastText(node) : "";
      const method = /^(?:GET|POST|PUT|PATCH|DELETE)(?= \/)/.exec(text)?.[0];
      if (method) {
        node.children = [
          {
            type: "element",
            tagName: "span",
            properties: { className: ["doc-method"], "data-method": method },
            children: [{ type: "text", value: method }],
          },
          { type: "text", value: text.slice(method.length) },
        ];
        return;
      }
      node.children?.forEach((child) => visit(child, marked || /^(?:h[2-4]|td)$/.test(node.tagName ?? "")));
    };
    visit(tree, false);
  };
}

function getBlockquoteKind(node: HastNode | undefined): "tip" | "warning" | "note" {
  const text = getHastText(node).trimStart();
  if (/^(?:注意|警告|WARNING)/i.test(text)) return "warning";
  if (/^(?:提示|TIP)/i.test(text)) return "tip";
  return "note";
}

interface MarkdownContentProps {
  /** The traffic the protocol of this page carries, shown beside the title. */
  level?: string;
  headings: Heading[];
  idsByLine: Map<number, string>;
  content: string;
  currentSlug?: string;
  locale?: Locale;
  anchorTwins?: Record<string, string>;
}

const NO_TWINS: Record<string, string> = {};

function textContent(children: React.ReactNode): string {
  return React.Children.toArray(children)
    .map((child) => {
      if (typeof child === "string" || typeof child === "number") return String(child);
      if (React.isValidElement<{ children?: React.ReactNode; alt?: string }>(child)) {
        return child.props.alt ?? textContent(child.props.children);
      }
      return "";
    })
    .join("");
}

function HeadingWithAnchor({
  id,
  children,
  level,
  badge,
}: {
  id: string;
  children: React.ReactNode;
  level: 1 | 2 | 3 | 4 | 5 | 6;
  badge?: React.ReactNode;
}) {
  const handleClick = (e: React.MouseEvent) => {
    e.preventDefault();
    const element = document.getElementById(id);
    if (element) {
      element.scrollIntoView({
        behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth",
        block: "start",
      });
      window.history.pushState(window.history.state, "", `#${encodeURIComponent(id)}`);
    }
  };

  return (
    <Box
      component={`h${level}` as const}
      id={id}
      data-heading-id={id}
      sx={{
        scrollMarginTop: "80px",
        overflowWrap: "anywhere",
        "& .heading-anchor": {
          ml: 1,
          fontWeight: 400,
          color: "text.secondary",
          opacity: 0,
          transition: "opacity 150ms ease",
        },
        "&:hover .heading-anchor, & .heading-anchor:focus-visible": { opacity: 1 },
      }}
    >
      {children}
      {badge}
      <a
        className="heading-anchor"
        href={`#${encodeURIComponent(id)}`}
        aria-label={`# ${textContent(children)}`}
        onClick={handleClick}
      >
        #
      </a>
    </Box>
  );
}

function MarkdownContent({ content, level = "", headings, idsByLine, currentSlug, locale = "zh", anchorTwins = NO_TWINS }: MarkdownContentProps) {
  const { setHeadings, setActiveHeadingId } = useReadingProgressActions();
  const rehypePlugins = useMemo<NonNullable<ReactMarkdownOptions["rehypePlugins"]>>(
    () => [
      rehypeKatex,
      [rehypeHighlight, { ignoreMissing: true }],
      createRehypeYamlKeyLinks(headings, currentSlug ?? ""),
      createRehypeKeyMentionLinks(headings),
      rehypeHttpMethods,
      createRehypeGroupFieldCards(idsByLine, locale),
      rehypeCodeTabs,
    ],
    [headings, idsByLine, currentSlug, locale],
  );
  const headingId = (
    node: { position?: { start: { line: number } } } | undefined,
    children: React.ReactNode,
  ) => idsByLine.get(node?.position?.start.line ?? -1) ?? "section";
  const contentRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const listed = new Set<string>();
    const list = (hs: Heading[]) => hs.forEach((h) => (listed.add(h.id), list(h.children)));
    list(headings);
    const headingEls = Array.from(
      contentRef.current?.querySelectorAll<HTMLElement>("[data-heading-id]") ?? [],
    ).filter(
      (el) => listed.has(el.id),
    );
    const unregister = registerArticle({ headings: headingEls, twins: anchorTwins });
    let frame: number | null = null;
    const updateActiveHeading = () => {
      frame = null;
      // A short section at the end of the page cannot reach the top. Keep it active if it was the jump target.
      const atBottom = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
      if (atBottom && window.location.hash) {
        const target = headingEls.find((el) => el.id === decodeHash(window.location.hash));
        const top = target?.getBoundingClientRect().top ?? -1;
        if (target && top >= 0 && top < window.innerHeight) {
          setActiveHeadingId(target.id);
          return;
        }
      }
      setActiveHeadingId(findActiveHeading(headingEls, ACTIVE_LINE));
    };
    const scheduleUpdate = () => {
      if (frame === null) frame = requestAnimationFrame(updateActiveHeading);
    };
    window.addEventListener("scroll", scheduleUpdate, { passive: true });
    window.addEventListener("resize", scheduleUpdate);
    const observer = new ResizeObserver(scheduleUpdate);
    if (contentRef.current) observer.observe(contentRef.current);
    if (!window.location.hash) scheduleUpdate();
    const path = withLocalePath(`/docs/${currentSlug}`, locale);
    const stopRestoring =
      contentRef.current && restoreReadingPosition(path, contentRef.current, headingEls);

    return () => {
      unregister();
      stopRestoring?.();
      window.removeEventListener("scroll", scheduleUpdate);
      window.removeEventListener("resize", scheduleUpdate);
      observer.disconnect();
      if (frame !== null) cancelAnimationFrame(frame);
    };
  }, [headings, anchorTwins, currentSlug, locale, setActiveHeadingId]);

  useEffect(() => {
    // The position kept from the other language is more exact than the hash.
    if (hasReadingPosition(withLocalePath(`/docs/${currentSlug}`, locale))) return;
    const hash = window.location.hash;
    if (!hash || headings.length === 0) return;

    const targetId = decodeHash(hash);
    const flatten = (hs: typeof headings): typeof headings =>
      hs.flatMap((h) => [h, ...flatten(h.children)]);
    const match = flatten(headings).find((h) => h.id === targetId);
    if (!match) return;

    let attempts = 0;
    const maxAttempts = 10;
    let frame: number;
    const tryScroll = () => {
      const element = document.getElementById(match.id);
      if (element) {
        element.scrollIntoView({ behavior: "instant", block: "start" });
        setActiveHeadingId(match.id);
      } else if (attempts < maxAttempts) {
        attempts++;
        frame = requestAnimationFrame(tryScroll);
      }
    };
    frame = requestAnimationFrame(tryScroll);
    return () => cancelAnimationFrame(frame);
  }, [headings, currentSlug, locale, setActiveHeadingId]);

  useEffect(() => {
    setHeadings(headings);
  }, [headings, setHeadings]);

  return (
    <Box
      ref={contentRef}
      sx={{
        minWidth: 0,
        maxWidth: "100%",
        color: "text.primary",
        "& h1": { mt: 0, mb: 2.5, fontWeight: 700, fontSize: { xs: "1.65rem", sm: "1.95rem" }, lineHeight: 1.3 },
        "& h2": {
          mt: 5,
          mb: 1.75,
          pb: 0.75,
          borderBottom: 1,
          borderColor: "divider",
          fontWeight: 700,
          fontSize: { xs: "1.3rem", sm: "1.45rem" },
          lineHeight: 1.35,
        },
        "& h3": { mt: 3, mb: 1.25, fontWeight: 650, fontSize: "1.18rem", lineHeight: 1.4 },
        "& h4": { mt: 2.5, mb: 1, fontWeight: 650, fontSize: "1.05rem", lineHeight: 1.45 },
        "& h5": { mt: 2, mb: 0.75, fontWeight: 600, fontSize: "0.98rem" },
        "& h6": { mt: 2, mb: 0.75, fontWeight: 600, fontSize: "0.9rem", color: "text.secondary" },
        "& p": { mb: 2, lineHeight: 1.75, color: "text.primary" },
        "& :is(p, li, td) a": {
          textDecoration: "underline",
          textDecorationThickness: "1px",
          textUnderlineOffset: "3px",
        },
        "& ul, & ol": { mb: 2, pl: 3.25, color: "text.primary", lineHeight: 1.75 },
        "& ul": { listStyleType: "disc" },
        "& ol": { listStyleType: "decimal" },
        "& li": { mb: 0.6 },
        "& li > ul, & li > ol": { mt: 0.5, mb: 0.5 },
        "& hr": { my: 3.5, border: 0, borderTop: 1, borderColor: "divider" },
        "& blockquote": {
          my: 2.5,
          mx: 0,
          px: 2.25,
          py: 1.25,
          borderLeft: "4px solid",
          borderColor: "secondary.main",
          bgcolor: "action.hover",
          borderRadius: "0 8px 8px 0",
          "& p": { mb: 0.75, color: "text.primary" },
          "& p:last-child": { mb: 0 },
        },
        "& blockquote[data-callout='tip']": {
          borderColor: "#2fa876",
          bgcolor: "rgba(47, 168, 118, 0.08)",
          "html[data-theme='dark'] &": {
            borderColor: "#3fb984",
            bgcolor: "rgba(63, 185, 132, 0.12)",
          },
        },
        "& blockquote[data-callout='warning']": {
          borderColor: "#d49b4b",
          bgcolor: "rgba(212, 155, 75, 0.1)",
          "html[data-theme='dark'] &": {
            borderColor: "#e2b264",
            bgcolor: "rgba(226, 178, 100, 0.12)",
          },
        },
        "& .doc-field-card": {
          my: 2.5,
          pl: 2,
          borderLeft: "2px solid",
          borderColor: "divider",
          scrollMarginTop: "80px",
          transition: "border-color 150ms ease",
          "&:hover, &:target": { borderColor: "primary.main" },
          "& > p, & > ul, & > ol": { mb: 1 },
          "& > :last-child": { mb: 0 },
          "& .doc-field-sig-head": {
            mb: 0.75,
            lineHeight: 1.7,
            color: "text.secondary",
            fontSize: "0.9rem",
            overflowWrap: "anywhere",
            "& strong code": {
              fontWeight: 700,
              fontSize: "0.95rem",
              color: "primary.main",
              bgcolor: "transparent",
              px: 0,
            },
            "& > code": { bgcolor: "transparent", px: 0, color: "text.secondary" },
            "& a": { fontFamily: '"JetBrains Mono", Consolas, monospace' },
            "& > a > code": { bgcolor: "transparent", px: 0 },
            "& .doc-field-badge": {
              ml: 1.25,
              fontSize: "0.78rem",
              whiteSpace: "nowrap",
              "&[data-kind='required']": { color: "warning.main", fontWeight: 600 },
              "& code": { whiteSpace: "normal" },
            },
          },
        },
        "& :not(pre, [data-code-block]) > code": {
          bgcolor: "rgba(110, 125, 150, 0.1)",
          px: 0.55,
          py: 0.1,
          borderRadius: "4px",
          "html[data-theme='dark'] &": { bgcolor: "rgba(255, 255, 255, 0.07)" },
          fontFamily: '"JetBrains Mono", Consolas, monospace',
          fontSize: "0.86em",
          color: "text.primary",
          wordBreak: "break-word",
        },
        "& a:has(> code)": {
          color: "primary.main",
          textDecoration: "underline",
          textDecorationThickness: "1px",
          textUnderlineOffset: "4px",
          "&:hover": { textDecorationThickness: "2px" },
          "& > code": { color: "inherit" },
        },
        "& :is(h2, h3) > code": {
          px: 0,
          fontSize: "0.92em",
          bgcolor: "transparent",
          "html[data-theme='dark'] &": { bgcolor: "transparent" },
        },
        "& :is(h2, h3) > code:has(> .doc-method)": {
          px: 0,
          bgcolor: "transparent",
          "html[data-theme='dark'] &": { bgcolor: "transparent" },
        },
        "& .doc-method": {
          "--method": "#2f6cb3",
          "&[data-method='POST']": { "--method": "#2f7a4f" },
          "&[data-method='PUT']": { "--method": "#a25a1c" },
          "&[data-method='PATCH']": { "--method": "#7650a5" },
          "&[data-method='DELETE']": { "--method": "#b3403a" },
          "html[data-theme='dark'] &": {
            "--method": "#9dbce4",
            "&[data-method='POST']": { "--method": "#a5c9a8" },
            "&[data-method='PUT']": { "--method": "#dcb185" },
            "&[data-method='PATCH']": { "--method": "#c4b0e6" },
            "&[data-method='DELETE']": { "--method": "#eaa39c" },
          },
          px: 0.75,
          py: 0.25,
          borderRadius: "4px",
          fontSize: "0.88em",
          fontWeight: 700,
          color: "var(--method)",
          bgcolor: "color-mix(in srgb, var(--method) 13%, transparent)",
        },
        "& table": {
          width: "100%",
          borderCollapse: "collapse",
          fontSize: "0.92rem",
          lineHeight: 1.6,
        },
        "& th, & td": {
          border: 1,
          borderColor: "divider",
          px: 1.5,
          py: 1,
          textAlign: "left",
          verticalAlign: "top",
        },
        "& th": {
          fontWeight: 650,
          bgcolor: "action.hover",
          color: "text.primary",
          whiteSpace: "nowrap",
        },
        "& td:first-of-type code": {
          whiteSpace: "nowrap",
        },
        "& img": {
          maxWidth: "100%",
          height: "auto",
          borderRadius: 2,
        },
        "& .katex-display": {
          overflowX: "auto",
          overflowY: "hidden",
          py: 1,
        },
      }}
    >
      {/* Intentionally omit rehypeRaw so angle-bracket placeholders like <端口> / <节点> render verbatim. */}
      <ReactMarkdown
        remarkPlugins={[remarkMath, remarkGfm]}
        rehypePlugins={rehypePlugins}
        components={{
          blockquote: ({ node, children }) => {
            const kind = getBlockquoteKind(node as HastNode | undefined);
            return (
              <Box component="blockquote" data-callout={kind}>
                {children}
              </Box>
            );
          },
          img: ({ src = "", alt = "" }) => {
            const rawSrc = typeof src === "string" ? src : "";
            const resolvedSrc =
              rawSrc.startsWith("/") &&
              !rawSrc.startsWith("//") &&
              BASE_PATH &&
              !rawSrc.startsWith(`${BASE_PATH}/`)
                ? `${BASE_PATH}${rawSrc}`
                : rawSrc;
            // Generated diagrams ship as a light/dark pair: /diagrams/x.svg → x.light.svg + x.dark.svg
            const themed = /\/diagrams\/.+\.svg$/.test(resolvedSrc);
            const imgSx = {
              display: "block",
              mx: "auto",
              maxWidth: "100%",
              height: "auto",
            } as const;
            return (
              <Box
                component="figure"
                sx={{
                  my: 3.5,
                  mx: 0,
                  textAlign: "center",
                  ...(themed && {
                    p: { xs: 1.5, sm: 2.5 },
                    border: 1,
                    borderColor: "divider",
                    borderRadius: 3,
                    overflowX: "auto",
                  }),
                }}
              >
                {themed ? (
                  <>
                    <Box
                      component="img"
                      src={resolvedSrc.replace(/\.svg$/, ".light.svg")}
                      alt={alt}
                      loading="lazy"
                      sx={{ ...imgSx, "html[data-theme='dark'] &": { display: "none" } }}
                    />
                    <Box
                      component="img"
                      src={resolvedSrc.replace(/\.svg$/, ".dark.svg")}
                      alt=""
                      aria-hidden
                      loading="lazy"
                      sx={{ ...imgSx, display: "none", "html[data-theme='dark'] &": { display: "block" } }}
                    />
                  </>
                ) : (
                  <Box
                    component="img"
                    src={resolvedSrc}
                    alt={alt}
                    loading="lazy"
                    sx={{ ...imgSx, borderRadius: 2, border: 1, borderColor: "divider" }}
                  />
                )}
                {alt ? (
                  <Typography
                    component="figcaption"
                    variant="caption"
                    color="textSecondary"
                    sx={{ display: "block", mt: 1.5 }}
                  >
                    {alt}
                  </Typography>
                ) : null}
              </Box>
            );
          },
          pre: ({ node, children }) => {
            let className = "";
            React.Children.forEach(children, (child) => {
              if (React.isValidElement<{ className?: string }>(child) && child.type === "code") {
                className = child.props.className || "";
              }
            });
            const frameless = node?.properties["data-example-kind"] !== undefined;
            return <CodeBlock className={className} locale={locale} frameless={frameless}>{children}</CodeBlock>;
          },
          div: ({ node, children, ...props }) => {
            if (node?.properties["data-code-tabs"] === undefined) return <div {...props}>{children}</div>;
            const contents = React.Children.toArray(children);
            const examples = node.children.flatMap((pre, i): CodeExample[] =>
              pre.type === "element"
                ? [
                    {
                      kind: pre.properties["data-example-kind"] as ExampleKind,
                      variant: String(pre.properties["data-example-variant"]),
                      content: contents[i],
                    },
                  ]
                : [],
            );
            return <CodeTabs examples={examples} locale={locale} />;
          },
          table: ({ children }) => (
            <Box
              sx={{
                width: "100%",
                overflowX: "auto",
                mb: 2.5,
                borderRadius: 1.5,
              }}
            >
              <table>{children}</table>
            </Box>
          ),
          a: ({ href = "", className, children }) => {
            const resolved = resolveDocHref(href, currentSlug, locale);
            if (resolved.external) {
              return (
                <a href={resolved.href} target="_blank" rel="noopener noreferrer">
                  {children}
                </a>
              );
            }
            if (resolved.href.startsWith("#")) {
              return (
                <a href={resolved.href} className={className}>
                  {children}
                </a>
              );
            }
            return <Link href={resolved.href}>{children}</Link>;
          },
          h1: ({ node, children }) => (
            <HeadingWithAnchor
              id={headingId(node, children)}
              level={1}
              badge={
                level ? (
                  <Link
                    href={withLocalePath("/docs/other/levels/", locale)}
                    style={{ marginLeft: 10, verticalAlign: "middle", display: "inline-flex", textDecoration: "none" }}
                  >
                    <LevelBadge level={level} />
                  </Link>
                ) : null
              }
            >
              {children}
            </HeadingWithAnchor>
          ),
          h2: ({ node, children }) => (
            <HeadingWithAnchor id={headingId(node, children)} level={2}>
              {children}
            </HeadingWithAnchor>
          ),
          h3: ({ node, children }) => (
            <HeadingWithAnchor id={headingId(node, children)} level={3}>
              {children}
            </HeadingWithAnchor>
          ),
          h4: ({ node, children }) => (
            <HeadingWithAnchor id={headingId(node, children)} level={4}>
              {children}
            </HeadingWithAnchor>
          ),
          h5: ({ node, children }) => (
            <HeadingWithAnchor id={headingId(node, children)} level={5}>
              {children}
            </HeadingWithAnchor>
          ),
          h6: ({ node, children }) => (
            <HeadingWithAnchor id={headingId(node, children)} level={6}>
              {children}
            </HeadingWithAnchor>
          ),
        }}
      >
        {content}
      </ReactMarkdown>
    </Box>
  );
}

export default memo(MarkdownContent);
