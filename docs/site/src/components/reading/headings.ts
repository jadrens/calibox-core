import { unified } from "unified";
import remarkParse from "remark-parse";
import remarkGfm from "remark-gfm";
import remarkMath from "remark-math";
import { toString } from "mdast-util-to-string";

export interface Heading {
  id: string;
  text: string;
  level: 1 | 2 | 3 | 4;
  isField?: boolean;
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

export function slugify(text: string): string {
  return text.trim().toLowerCase().replace(".", "").replace(/\s+/g, "-").replace(/-+/g, "-");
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
  if (fullText.includes("。") || /\.\s/.test(fullText)) return null;

  const label = toString(first, { includeHtml: false }).trim();
  return label || null;
}

export function parseHeadings(content: string) {
  const headings: Heading[] = [];
  const idsByLine = new Map<number, string>();
  const usedIds = new Set<string>();
  const parents: { level: number; children: Heading[] }[] = [{ level: 0, children: headings }];

  function uniqueId(base: string): string {
    const clean = slugify(base) || "section";
    let id = clean;
    let suffix = 0;
    while (usedIds.has(id)) id = `${clean}-${++suffix}`;
    usedIds.add(id);
    return id;
  }

  function visit(node: MarkdownNode) {
    if (node.type === "heading" && node.depth) {
      const text = toString(node, { includeHtml: false }).trim();
      const id = uniqueId(text);
      if (node.position) idsByLine.set(node.position.start.line, id);
      if (node.depth <= 3) {
        const heading: Heading = { id, text, level: node.depth as Heading["level"], children: [] };
        while (parents.length > 1 && parents[parents.length - 1].level >= node.depth) parents.pop();
        parents[parents.length - 1].children.push(heading);
        parents.push(heading);
      }
      return;
    }

    const fieldLabel = extractFieldSignatureLabel(node);
    if (fieldLabel) {
      const id = uniqueId(fieldLabel);
      if (node.position) idsByLine.set(node.position.start.line, id);
      const parent = parents[parents.length - 1];
      const level = Math.min(Math.max(parent.level + 1, 2), 4) as Heading["level"];
      parent.children.push({ id, text: fieldLabel, level, isField: true, children: [] });
      return;
    }

    for (const child of node.children ?? []) visit(child);
  }

  visit(parser.parse(content));
  return { headings, idsByLine };
}
