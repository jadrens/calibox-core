export interface HastNode {
  type?: string;
  tagName?: string;
  value?: string;
  properties?: Record<string, unknown>;
  position?: { start: { line: number } };
  /** The words after the language of a code block. */
  data?: { meta?: string | null };
  children?: HastNode[];
}

export function getHastText(node: HastNode | undefined): string {
  if (!node) return "";
  if (node.type === "text") return node.value ?? "";
  return (node.children ?? []).map(getHastText).join("");
}

export function isFieldSignatureParagraph(node: HastNode | undefined): boolean {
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
  if (/[。．]/.test(fullText) || /\.\s/.test(fullText)) return false;
  return true;
}
