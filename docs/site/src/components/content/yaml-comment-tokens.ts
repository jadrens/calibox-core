export interface YamlToken {
  text: string;
  /** Highlight class, or null for plain text such as `:`. */
  className: string | null;
}

/** `key: value` behind one or more `#`. Keys in the docs are lowercase, unlike `Note: ...`. */
const OPTION = /^((?:#\s+)+(?:-\s+)*)([a-z\d][\w-]*)(:)(?=\s|$)/;
/** A list item without a key, such as `# - value`. */
const ITEM = /^((?:#\s+)+(?:-\s+)+)(?=\S)/;

const FLOW = /('(?:[^']|'')*'|"(?:[^"\\]|\\.)*")|([\w-]+)(?=:\s)|([[\]{},:]|\s+)|([^\s,[\]{}](?:[^,[\]{}]*[^\s,[\]{}])?)/g;

function scalarClass(text: string): string {
  if (/^-?\d+(?:\.\d+)?$/.test(text)) return "hljs-number";
  if (/^(?:true|false|null)$/.test(text)) return "hljs-literal";
  return "hljs-string";
}

function readValue(value: string): YamlToken[] {
  if (!/^\s*[[{]/.test(value)) {
    const [, space, scalar, rest] = /^(\s*)(.*?)(\s*)$/.exec(value) ?? ["", "", value, ""];
    return [
      { text: space, className: null },
      { text: scalar, className: scalarClass(scalar) },
      { text: rest, className: null },
    ];
  }
  return Array.from(value.matchAll(FLOW), ([text, quoted, key, plain]) => ({
    text,
    className: quoted ? "hljs-string" : key ? "hljs-attr" : plain ? null : scalarClass(text),
  }));
}

/**
 * Splits a commented-out option into the `#` in front, its tokens and the note behind it.
 * Returns null for an ordinary comment.
 */
export function readCommentedOption(
  comment: string,
): { prefix: string; tokens: YamlToken[]; note: string } | null {
  const option = OPTION.exec(comment);
  const start = option ?? ITEM.exec(comment);
  if (!start) return null;
  const body = comment.slice(start[0].length);
  const value = /^(?:'(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|(?!\s#(?:\s|$)).)*/.exec(body)?.[0] ?? "";
  const tokens: YamlToken[] = option
    ? [{ text: option[2], className: "hljs-attr" }, { text: option[3], className: null }]
    : [];
  tokens.push(...readValue(value));
  return { prefix: start[1], tokens: tokens.filter((t) => t.text), note: body.slice(value.length) };
}
