import { unified } from "unified";
import remarkParse from "remark-parse";
import remarkGfm from "remark-gfm";
import remarkMath from "remark-math";
import { toString } from "mdast-util-to-string";
import { pinyin } from "pinyin-pro";

// Only runs on the server: the pinyin dictionary is too large to send to the browser.

export interface Heading {
  id: string;
  text: string;
  level: 1 | 2 | 3 | 4;
  isField?: boolean;
  /** The heading is only a config key, such as `dns.cache` or `type: ws`. */
  isKey?: boolean;
  /** Line in the Markdown source. */
  line: number;
  children: Heading[];
}

interface MarkdownNode {
  type: string;
  depth?: number;
  value?: string;
  children?: MarkdownNode[];
  position?: { start: { line: number } };
}

const parser = unified().use(remarkParse).use(remarkGfm).use(remarkMath);

/** Ids only use `a-z`, `0-9`, `_` and `-`, so links to them stay readable when copied. Chinese becomes pinyin. */
function slugify(text: string): string {
  return text
    .replace(/\p{Script=Han}+/gu, (han) => ` ${pinyin(han, { toneType: "none", v: true, type: "array" }).join(" ")} `)
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, "-")
    .replace(/^-|-$/g, "");
}

/** A heading that is only a config key, such as `dns.cache` or `type: ws`. */
function configKeyId(node: MarkdownNode): string | null {
  const [only, ...rest] = node.children ?? [];
  if (only?.type !== "inlineCode" || rest.length > 0) return null;
  return slugify(only.value ?? "");
}

function extractFieldSignatureLabel(node: MarkdownNode): string | null {
  if (node.type !== "paragraph") return null;
  const children = node.children;
  if (!children || children.length < 2) return null;

  const first = children[0];
  if (first.type !== "strong") return null;
  const strongChildren = first.children ?? [];
  if (strongChildren.length === 0) return null;

  const hasCode = strongChildren.some((c) => c.type === "inlineCode");
  if (!hasCode) return null;

  for (const child of strongChildren) {
    if (child.type === "inlineCode") continue;
    if (child.type === "text" && /^\s*\/\s*$/.test(child.value ?? "")) continue;
    return null;
  }

  const second = children[1];
  if (second.type !== "text" || !/^\s*[:：]/.test(second.value ?? "")) return null;

  const fullText = toString(node, { includeHtml: false });
  if (/[。．]/.test(fullText) || /\.\s/.test(fullText)) return null;

  const label = toString(first, { includeHtml: false }).trim();
  return label || null;
}

export function parseHeadings(content: string) {
  const headings: Heading[] = [];
  const idsByLine = new Map<number, string>();
  const usedIds = new Set<string>();
  const parents: { level: number; children: Heading[] }[] = [{ level: 0, children: headings }];

  const root: MarkdownNode = parser.parse(content);
  // `#tls` must open the `tls` section, not the one-line `tls` field that links to it.
  const sectionIds = new Set(
    (root.children ?? []).flatMap((n) => (n.type === "heading" ? (configKeyId(n) ?? []) : [])),
  );

  function uniqueId(base: string, isField = false): string {
    const clean = slugify(base) || "section";
    let id = clean;
    let suffix = 0;
    while (usedIds.has(id) || (isField && sectionIds.has(id))) id = `${clean}-${++suffix}`;
    usedIds.add(id);
    return id;
  }

  function visit(node: MarkdownNode) {
    if (node.type === "heading" && node.depth) {
      const text = toString(node, { includeHtml: false }).trim();
      const keyId = configKeyId(node);
      const id = uniqueId(keyId ?? text);
      if (node.position) idsByLine.set(node.position.start.line, id);
      if (node.depth <= 3) {
        const heading: Heading = {
          id,
          text,
          level: node.depth as Heading["level"],
          isKey: keyId !== null,
          line: node.position?.start.line ?? 0,
          children: [],
        };
        while (parents.length > 1 && parents[parents.length - 1].level >= node.depth) parents.pop();
        parents[parents.length - 1].children.push(heading);
        parents.push(heading);
      }
      return;
    }

    const fieldLabel = extractFieldSignatureLabel(node);
    if (fieldLabel) {
      const id = uniqueId(fieldLabel, true);
      if (node.position) idsByLine.set(node.position.start.line, id);
      // The section of the same name is listed instead.
      if (sectionIds.has(slugify(fieldLabel))) return;
      const parent = parents[parents.length - 1];
      const level = Math.min(Math.max(parent.level + 1, 2), 4) as Heading["level"];
      parent.children.push({
        id,
        text: fieldLabel,
        level,
        isField: true,
        line: node.position?.start.line ?? 0,
        children: [],
      });
      return;
    }

    for (const child of node.children ?? []) visit(child);
  }

  visit(root);
  return { headings, idsByLine };
}
