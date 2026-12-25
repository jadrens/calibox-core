import type { Heading } from "../reading/headings";

interface YamlKey {
  /** Zero-based line in the code block. */
  line: number;
  key: string;
  value: string;
  parent: YamlKey | null;
  /** Distinguishes the items of a list, so each one only sees its own `type`. */
  item: number;
}

/** Keys that start a line. Enough for the block-style YAML used in the docs. */
function parseYamlKeys(code: string): YamlKey[] {
  const keys: YamlKey[] = [];
  const stack: { column: number; node: YamlKey }[] = [];
  let item = 0;
  code.split("\n").forEach((source, line) => {
    // Read commented-out options as if they were active.
    let text = source;
    while (/^\s*# /.test(text)) text = text.replace("# ", "");
    const match = /^(\s*(?:-\s+)*)([\w-]+):(?:\s+(.*))?$/.exec(text);
    if (!match) return;
    const [, lead, key, rest = ""] = match;
    if (lead.includes("-")) item++;
    while (stack.length > 0 && stack[stack.length - 1].column >= lead.length) stack.pop();
    const previous = keys.findLast((k) => k.parent === (stack.at(-1)?.node ?? null));
    const value = rest.replace(/\s+#.*$/, "").replace(/^(['"])(.*)\1$/, "$2");
    const node: YamlKey = {
      line,
      key,
      value,
      parent: stack.at(-1)?.node ?? null,
      item: lead.includes("-") ? item : (previous?.item ?? item),
    };
    keys.push(node);
    stack.push({ column: lead.length, node });
  });
  return keys;
}

function pathOf(node: YamlKey): string {
  return node.parent ? `${pathOf(node.parent)}.${node.key}` : node.key;
}

function isSuffix(path: string, suffix: string): boolean {
  return path === suffix || path.endsWith(`.${suffix}`);
}

function commonPrefix(a: string, b: string): number {
  let length = 0;
  while (length < a.length && a[length] === b[length]) length++;
  return length;
}

const fieldNames = (h: Heading) => h.text.split(/\s*\/\s*/);
const sectionsOf = (h: Heading) => h.children.filter((c) => !c.isField);
const findField = (h: Heading, name: string) =>
  h.children.find((c) => c.isField && fieldNames(c).includes(name));

/** The config key a section describes: `dns.cache`, `transport`, or the first word of "`proxy.tun` Fields". */
function sectionKey(h: Heading): string | null {
  if (h.isKey) return h.text.startsWith("type:") ? null : h.text;
  return /^[\w-]+(?:\.[\w-]+)+(?=\s)/.exec(h.text)?.[0] ?? null;
}

/**
 * Finds where each key of a YAML example is described on the page.
 * Returns heading ids by line of the code block; keys without a description are left out.
 */
export function linkYamlKeys(
  code: string,
  headings: Heading[],
  slug: string,
  blockLine: number,
): Map<number, string> {
  const links = new Map<number, string>();
  const root = headings[0];
  if (!root) return links;

  const sections: Heading[] = [];
  const collect = (h: Heading) => {
    sections.push(h);
    sectionsOf(h).forEach(collect);
  };
  headings.forEach(collect);
  const keyed = sections
    .flatMap((h) => {
      const key = sectionKey(h);
      return key ? [{ key, h }] : [];
    })
    .sort((a, b) => b.key.length - a.key.length);
  const enclosing = sections.findLast((h) => h.line < blockLine);

  const keys = parseYamlKeys(code);
  const pageKeys = new Set([...slug.split("/"), ...root.text.split(/[^\w-]+/)]);
  const describes = (node: YamlKey) => keyed.find((s) => isSuffix(pathOf(node), s.key))?.h ?? null;

  const typeSection = (parent: YamlKey | null, item: number): Heading | null => {
    const type = keys.find((k) => k.parent === parent && k.item === item && k.key === "type");
    const scope = parent && contents(parent);
    if (!type || !scope) return null;
    return sectionsOf(scope).find((h) => h.text === `type: ${type.value}`) ?? null;
  };

  /** The section that lists the fields inside a key. */
  function contents(node: YamlKey): Heading | null {
    const own = describes(node);
    if (own) return own;
    if (node.key === "config" && node.parent) return typeSection(node.parent, node.item);
    return !node.parent && pageKeys.has(node.key) ? root : null;
  }

  /** Fields of the page itself may sit below plain headings, which only group them. */
  const fieldIn = (scope: Heading, name: string): Heading | undefined =>
    findField(scope, name) ??
    (scope === root
      ? sections.filter((h) => !h.isKey && !sectionKey(h)).map((h) => findField(h, name)).find(Boolean)
      : undefined);

  function target(node: YamlKey): string | null {
    const own = describes(node);
    if (own) return own.id;
    const scope = node.parent ? contents(node.parent) : null;
    if (node.key === "type" && node.parent) {
      const section = typeSection(node.parent, node.item);
      if (section) return section.id;
    }
    if (node.key === "config") {
      const section = contents(node);
      if (section && section !== root) return section.id;
    }
    if (scope) {
      const typed = node.parent && typeSection(node.parent, node.item);
      const field = (typed && findField(typed, node.key)) ?? fieldIn(scope, node.key);
      if (field) return field.id;
      // "Takes the same fields as ..." sections do not repeat them.
      if (scope.text.startsWith("type:") && node.key !== "type") {
        const parent = sections.find((h) => h.children.includes(scope));
        const siblings = parent ? sectionsOf(parent) : [];
        // `adtp-udp-obfs` takes `mode` from `adtp-udp`, not from `xhttp`.
        const family = siblings
          .filter((h) => commonPrefix(h.text, scope.text) > "type: ".length)
          .toSorted((x, y) => commonPrefix(y.text, scope.text) - commonPrefix(x.text, scope.text));
        const shared = [...family, ...(parent ? [parent] : []), ...siblings]
          .map((h) => findField(h, node.key))
          .find(Boolean);
        if (shared) return shared.id;
      }
    }
    if (enclosing && enclosing !== root) {
      const path = pathOf(node);
      // Plain sections side by side, such as server and client, describe shared fields only once.
      const near = enclosing.isKey ? [] : (sections.find((h) => h.children.includes(enclosing))?.children ?? []);
      const field = [enclosing, ...near]
        .flatMap((h) => h.children)
        .find((c) => c.isField && fieldNames(c).some((n) => isSuffix(path, n)));
      if (field) return field.id;
    }
    if (!node.parent) return findField(root, node.key)?.id ?? null;
    return target(node.parent);
  }

  for (const node of keys) {
    const id = target(node);
    if (id) links.set(node.line, id);
  }
  return links;
}

/**
 * Finds the description of a key mentioned in the text, written as `key` or `key: value`.
 * A bare word such as `path` may just as well be a value, so only hyphenated names count on their own.
 */
export function findMentionedKey(text: string, headings: Heading[], line: number): string | null {
  const match = /^([\w-]+)(?:: \S.*)?$/.exec(text);
  if (!match) return null;
  const [, name] = match;
  if (name === text && !name.includes("-")) return null;

  const all: Heading[] = [];
  const collect = (h: Heading) => {
    all.push(h);
    h.children.forEach(collect);
  };
  headings.forEach(collect);
  const sections = all.filter((h) => !h.isField);
  const current = all.findLast((h) => h.line <= line);
  const scope = sections.findLast((h) => h.line <= line);
  const only = (found: Heading[]) => (found.length === 1 ? found[0] : undefined);

  const target =
    sections.find((h) => h.text === `type: ${text}` || h.text === text) ??
    (scope && findField(scope, name)) ??
    only(sections.filter((h) => h.isKey && isSuffix(h.text, name))) ??
    only(all.filter((h) => h.isField && fieldNames(h).includes(name)));
  // A key does not link to the description it is mentioned in.
  return target && target !== current ? target.id : null;
}
