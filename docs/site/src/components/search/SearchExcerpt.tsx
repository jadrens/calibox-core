"use client";

import { memo, useLayoutEffect, useMemo, useRef, useState } from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { Box } from "@mui/material";
import { getHastText, isFieldSignatureParagraph, type HastNode } from "../content/hast";
import { splitMatches } from "./highlight";

/** Blocks rendered from the first match on. The box shows less than this. */
const MAX_BLOCKS = 10;
const FADE = "20px";
const REMARK_PLUGINS = [remarkGfm];

// The whole result is one link, so links inside it are only styled as links.
const COMPONENTS: Components = {
  a: ({ children }) => <span className="excerpt-link">{children}</span>,
  img: () => null,
  input: () => null,
};

function createRehypeExcerpt(pattern: RegExp | null) {
  const mark = (node: HastNode) => {
    if (!pattern || !node.children) return;
    node.children = node.children.flatMap((child): HastNode[] => {
      if (child.type !== "text") {
        mark(child);
        return [child];
      }
      return splitMatches(child.value ?? "", pattern).flatMap((value, i): HastNode[] => {
        if (!value) return [];
        const text: HastNode = { type: "text", value };
        return [i % 2 ? { type: "element", tagName: "mark", properties: {}, children: [text] } : text];
      });
    });
  };
  return function rehypeExcerpt() {
    return (tree: HastNode) => {
      const blocks = (tree.children ?? []).filter((n) => n.type === "element");
      const matched = pattern ? blocks.findIndex((n) => getHastText(n).search(pattern) >= 0) : 0;
      // One block of context before the match.
      const from = Math.max(matched - 1, 0);
      tree.children = blocks.slice(from, from + MAX_BLOCKS);
      for (const node of tree.children) {
        if (isFieldSignatureParagraph(node)) node.properties = { className: ["excerpt-field"] };
      }
      mark(tree);
    };
  };
}

function SearchExcerpt({ markdown, highlight }: { markdown: string; highlight: RegExp | null }) {
  const ref = useRef<HTMLDivElement>(null);
  const [fade, setFade] = useState({ top: false, bottom: false });
  const rehypePlugins = useMemo(() => [createRehypeExcerpt(highlight)], [highlight]);

  // Bring the first match into the middle of the box.
  useLayoutEffect(() => {
    const box = ref.current;
    if (!box) return;
    const match = box.querySelector("mark");
    box.scrollTop = 0;
    if (match) {
      const offset = match.getBoundingClientRect().top - box.getBoundingClientRect().top;
      if (offset > box.clientHeight * 0.7) box.scrollTop = offset - box.clientHeight / 2;
    }
    const top = box.scrollTop > 1;
    const bottom = box.scrollTop + box.clientHeight < box.scrollHeight - 1;
    setFade((old) => (old.top === top && old.bottom === bottom ? old : { top, bottom }));
  }, [markdown, highlight]);

  const mask = `linear-gradient(to bottom, ${fade.top ? "transparent" : "#000"}, #000 ${FADE}, #000 calc(100% - ${FADE}), ${fade.bottom ? "transparent" : "#000"})`;

  return (
    <Box
      ref={ref}
      className="search-excerpt"
      style={{ maskImage: mask, WebkitMaskImage: mask }}
      sx={{
        mt: 1,
        maxHeight: 150,
        overflow: "hidden",
        fontSize: "0.875rem",
        lineHeight: 1.6,
        overflowWrap: "anywhere",
        "& > :first-of-type": { mt: 0 },
        "& > :last-child": { mb: 0 },
        "& p": { my: 1 },
        "& ul, & ol": { my: 1, pl: 3 },
        "& ul": { listStyleType: "disc" },
        "& ol": { listStyleType: "decimal" },
        "& li": { my: 0.25 },
        "& :is(h1, h2, h3, h4, h5, h6)": { my: 1, fontSize: "0.95rem", fontWeight: 650 },
        "& blockquote": { mx: 0, my: 1, pl: 1.5, borderLeft: 3, borderColor: "secondary.main" },
        "& .excerpt-field": {
          px: 1.5,
          py: 0.75,
          borderLeft: "4px solid",
          borderColor: "primary.main",
          borderRadius: 1,
          bgcolor: "action.hover",
        },
        "& code": { fontSize: "0.92em" },
        "& :not(pre) > code": { px: 0.5, py: 0.1, borderRadius: "4px", bgcolor: "action.selected", color: "primary.main" },
        "& pre": {
          my: 1,
          p: 1.25,
          borderRadius: 1,
          bgcolor: "action.hover",
          whiteSpace: "pre-wrap",
          fontSize: "0.8rem",
        },
        "& table": { my: 1, width: "100%", borderCollapse: "collapse", fontSize: "0.82rem" },
        "& th, & td": { px: 1, py: 0.5, border: 1, borderColor: "divider", textAlign: "left", verticalAlign: "top" },
        "& .excerpt-link": { color: "primary.main", textDecoration: "underline", textUnderlineOffset: "3px" },
        "& .excerpt-link code": { color: "inherit" },
      }}
    >
      <ReactMarkdown remarkPlugins={REMARK_PLUGINS} rehypePlugins={rehypePlugins} components={COMPONENTS}>
        {markdown}
      </ReactMarkdown>
    </Box>
  );
}

export default memo(SearchExcerpt);
