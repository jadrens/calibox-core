"use client";

import React, { memo, useEffect, useMemo, useRef } from "react";
import Link from "next/link";
import ReactMarkdown, { type Options as ReactMarkdownOptions } from "react-markdown";
import remarkMath from "remark-math";
import remarkGfm from "remark-gfm";
import rehypeKatex from "rehype-katex";
import "katex/dist/katex.min.css";
import rehypeHighlight from "rehype-highlight";
import { Box, Paper, Typography } from "@mui/material";
import TagIcon from "@mui/icons-material/Tag";
import CodeBlock from "./CodeBlock";
import { useReadingProgressActions } from "../reading/ReadingProgressContext";
import { parseHeadings, slugify } from "../reading/headings";
import { findActiveHeading } from "../reading/active-heading";
import { resolveDocHref } from "@lib/doc-links";
import { BASE_PATH } from "@lib/site";
import type { Locale } from "@lib/i18n";

interface HastNode {
  type?: string;
  tagName?: string;
  value?: string;
  properties?: Record<string, unknown>;
  position?: { start: { line: number } };
  children?: HastNode[];
}

function createRehypeGroupFieldCards(idsByLine: Map<number, string>) {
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
            idsByLine.get(node.position?.start.line ?? -1) ??
            (slugify(getHastText(node.children?.[0])) || "field");
          const cardChildren: HastNode[] = [
            {
              type: "element",
              tagName: "div",
              properties: { className: ["doc-field-sig-head"] },
              children: node.children ?? [],
            },
          ];

          let look = i + 1;
          while (
            look < children.length &&
            children[look].type === "text" &&
            /^\s*$/.test(children[look].value ?? "")
          ) {
            look++;
          }

          if (
            look < children.length &&
            children[look].type === "element" &&
            children[look].tagName === "p" &&
            !isFieldSignatureParagraph(children[look])
          ) {
            cardChildren.push({
              type: "element",
              tagName: "p",
              properties: { className: ["doc-field-sig-body"] },
              children: children[look].children ?? [],
            });
            i = look + 1;
          } else {
            i++;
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
        out.push(node);
        i++;
      }
      tree.children = out;
    };
  };
}

function getHastText(node: HastNode | undefined): string {
  if (!node) return "";
  if (node.type === "text") return node.value ?? "";
  return (node.children ?? []).map(getHastText).join("");
}

function isFieldSignatureParagraph(node: HastNode | undefined): boolean {
  const children = node?.children;
  if (!children || children.length < 2) return false;

  const first = children[0];
  if (first.type !== "element" || first.tagName !== "strong") return false;
  const strongChildren = first.children ?? [];
  if (strongChildren.length === 0) return false;

  const hasCode = strongChildren.some((c) => c.type === "element" && c.tagName === "code");
  if (!hasCode) return false;

  for (const child of strongChildren) {
    if (child.type === "element" && child.tagName === "code") continue;
    if (child.type === "text" && /^\s*\/\s*$/.test(child.value ?? "")) continue;
    return false;
  }

  const second = children[1];
  if (second.type !== "text" || !/^\s*[:：]/.test(second.value ?? "")) return false;

  const fullText = getHastText(node);
  if (fullText.includes("。") || /\.\s/.test(fullText)) return false;
  return true;
}

function getBlockquoteKind(node: HastNode | undefined): "tip" | "warning" | "note" {
  const text = getHastText(node).trimStart();
  if (/^(?:注意|警告|WARNING)/i.test(text)) return "warning";
  if (/^(?:提示|TIP)/i.test(text)) return "tip";
  return "note";
}

interface MarkdownContentProps {
  content: string;
  currentSlug?: string;
  locale?: Locale;
}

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
  sx,
  level,
}: {
  id: string;
  children: React.ReactNode;
  sx?: object;
  level: 1 | 2 | 3 | 4 | 5 | 6;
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

  const Tag = `h${level}` as const;
  const levelIndicator = { 1: "H1", 2: "H2", 3: "H3", 4: "H4", 5: "H5", 6: "H6" }[level];

  return (
    <Tag id={id} data-heading-id={id} style={{ scrollMarginTop: "80px", position: "relative" }}>
      <Paper
        component="span"
        elevation={0}
        sx={{
          position: "relative",
          maxWidth: "100%",
          overflow: "hidden",
          overflowWrap: "anywhere",
          display: "inline-flex",
          alignItems: "center",
          gap: 0.5,
          px: 1,
          py: 0.25,
          ml: -1,
          borderRadius: 1,
          color: "text.primary",
          textDecoration: "none",
          fontWeight: "inherit",
          fontSize: "inherit",
          lineHeight: "inherit",
          bgcolor: "transparent",
          transition: "all 0.2s ease",
          "& .heading-hash": {
            position: "absolute",
            opacity: 0.75,
            transition: "opacity 0.2s ease",
            display: "flex",
            alignItems: "center",
          },
          "& .heading-label": {
            opacity: 0,
            transition: "opacity 0.2s ease",
            display: "flex",
            alignItems: "center",
            fontWeight: 600,
            fontSize: "0.72em",
            color: "text.secondary",
          },
          "&:hover": { bgcolor: "action.selected", transform: "translateX(2px)" },
          "&:hover .heading-hash": { opacity: 0 },
          "&:hover .heading-label": { opacity: 1 },
          "& a:focus-visible": {
            outline: "2px solid",
            outlineColor: "primary.main",
            outlineOffset: 2,
            borderRadius: 1,
          },
          ...sx,
        }}
      >
        <a
          href={`#${encodeURIComponent(id)}`}
          aria-label={`# ${textContent(children)}`}
          onClick={handleClick}
          style={{
            display: "inline-flex",
            alignItems: "center",
            justifyContent: "center",
            width: "1.25em",
            minWidth: "1.25em",
            color: "inherit",
            flexShrink: 0,
          }}
        >
          <span className="heading-hash" aria-hidden="true">
            <TagIcon sx={{ fontSize: "0.82em", color: "text.secondary" }} />
          </span>
          <span className="heading-label" aria-hidden="true">
            {levelIndicator}
          </span>
        </a>
        <span style={{ fontWeight: "inherit", fontSize: "inherit", position: "relative", zIndex: 1 }}>
          {children}
        </span>
      </Paper>
    </Tag>
  );
}

function MarkdownContent({ content, currentSlug, locale = "zh" }: MarkdownContentProps) {
  const { setHeadings, setActiveHeadingId } = useReadingProgressActions();
  const { headings, idsByLine } = useMemo(() => parseHeadings(content), [content]);
  const rehypePlugins = useMemo<NonNullable<ReactMarkdownOptions["rehypePlugins"]>>(
    () => [
      rehypeKatex,
      [rehypeHighlight, { ignoreMissing: true }],
      createRehypeGroupFieldCards(idsByLine),
    ],
    [idsByLine],
  );
  const headingId = (
    node: { position?: { start: { line: number } } } | undefined,
    children: React.ReactNode,
  ) => idsByLine.get(node?.position?.start.line ?? -1) ?? (slugify(textContent(children)) || "section");
  const contentRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const headingEls = Array.from(contentRef.current?.querySelectorAll("[data-heading-id]") ?? []);
    let frame: number | null = null;
    const updateActiveHeading = () => {
      frame = null;
      setActiveHeadingId(findActiveHeading(headingEls, window.innerHeight * 0.3));
    };
    const scheduleUpdate = () => {
      if (frame === null) frame = requestAnimationFrame(updateActiveHeading);
    };
    window.addEventListener("scroll", scheduleUpdate, { passive: true });
    window.addEventListener("resize", scheduleUpdate);
    const observer = new ResizeObserver(scheduleUpdate);
    if (contentRef.current) observer.observe(contentRef.current);
    if (!window.location.hash) scheduleUpdate();

    return () => {
      window.removeEventListener("scroll", scheduleUpdate);
      window.removeEventListener("resize", scheduleUpdate);
      observer.disconnect();
      if (frame !== null) cancelAnimationFrame(frame);
    };
  }, [content, setActiveHeadingId]);

  useEffect(() => {
    const hash = window.location.hash;
    if (!hash || headings.length === 0) return;

    let targetId: string;
    try {
      targetId = decodeURIComponent(hash.slice(1));
    } catch {
      return;
    }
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
        element.scrollIntoView({
          behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth",
          block: "start",
        });
        setActiveHeadingId(match.id);
      } else if (attempts < maxAttempts) {
        attempts++;
        frame = requestAnimationFrame(tryScroll);
      }
    };
    frame = requestAnimationFrame(tryScroll);
    return () => cancelAnimationFrame(frame);
  }, [headings, setActiveHeadingId]);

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
        "& h1": { mt: 4, mb: 2, fontWeight: 700, fontSize: { xs: "1.65rem", sm: "1.95rem" }, lineHeight: 1.3 },
        "& h2": {
          mt: 4,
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
        "& p": { mb: 2, lineHeight: 1.78, color: "text.secondary" },
        "& ul, & ol": { mb: 2, pl: 3.25, color: "text.secondary", lineHeight: 1.75 },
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
          my: 1.5,
          px: 2.25,
          py: 1.5,
          borderRadius: "8px",
          border: "1px solid",
          borderColor: "rgba(58, 65, 80, 0.12)",
          borderLeft: "3px solid",
          borderLeftColor: "primary.main",
          bgcolor: "rgba(123, 164, 217, 0.045)",
          scrollMarginTop: "80px",
          "html[data-theme='dark'] &": {
            borderColor: "rgba(255, 255, 255, 0.1)",
            borderLeftColor: "primary.main",
            bgcolor: "rgba(255, 255, 255, 0.035)",
          },
          "&:target": {
            borderColor: "primary.main",
          },
          "& + :not(.doc-field-card)": { mt: 3 },
          "& .doc-field-sig-head": {
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            gap: 0.5,
            lineHeight: 1.5,
            color: "text.secondary",
            fontSize: "0.9rem",
            "& strong": {
              display: "inline-flex",
              alignItems: "center",
              gap: 0.5,
              fontWeight: 600,
            },
            "& strong > code": {
              fontWeight: 700,
              fontSize: "0.88rem",
              color: "#25589b",
              bgcolor: "rgba(123, 164, 217, 0.16)",
              border: "none",
              px: 0.9,
              py: 0.25,
              borderRadius: "5px",
              "html[data-theme='dark'] &": {
                color: "#b8d0f2",
                bgcolor: "rgba(157, 180, 212, 0.16)",
              },
            },
            "& > code": {
              bgcolor: "transparent",
              border: "none",
              px: 0.25,
              py: 0,
              color: "text.secondary",
              fontSize: "0.88rem",
            },
            "& a": {
              fontFamily: '"JetBrains Mono", Consolas, monospace',
              fontWeight: 600,
              textDecoration: "underline",
              textUnderlineOffset: "3px",
            },
          },
          "& .doc-field-sig-body": {
            mt: 1,
            pt: 1,
            borderTop: "1px solid",
            borderColor: "divider",
            mb: 0,
            lineHeight: 1.75,
            fontSize: "0.94rem",
            color: "text.secondary",
          },
        },
        "& :not(pre) > code": {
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
        "& td": {
          color: "text.secondary",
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
                    color="text.secondary"
                    sx={{ display: "block", mt: 1.5 }}
                  >
                    {alt}
                  </Typography>
                ) : null}
              </Box>
            );
          },
          pre: ({ children }) => {
            let className = "";
            React.Children.forEach(children, (child) => {
              if (React.isValidElement<{ className?: string }>(child) && child.type === "code") {
                className = child.props.className || "";
              }
            });
            return <CodeBlock className={className}>{children}</CodeBlock>;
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
          a: ({ href = "", children }) => {
            const resolved = resolveDocHref(href, currentSlug, locale);
            if (resolved.external) {
              return (
                <a href={resolved.href} target="_blank" rel="noopener noreferrer">
                  {children}
                </a>
              );
            }
            if (resolved.href.startsWith("#")) {
              return <a href={resolved.href}>{children}</a>;
            }
            return <Link href={resolved.href}>{children}</Link>;
          },
          h1: ({ node, children }) => (
            <HeadingWithAnchor id={headingId(node, children)} level={1}>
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
