/**
 * Resolve relative markdown links (e.g. `./modules/webapi.md`, `../protocols/adtp.md#section`)
 * or `/docs/...` paths into Next.js `<Link>` routes compatible with `trailingSlash: true`.
 */
export function resolveDocHref(href: string, currentSlug?: string): { href: string; external: boolean } {
  if (!href) return { href: "#", external: false };

  if (/^(?:https?:|mailto:|tel:)/i.test(href)) {
    return { href, external: true };
  }

  if (href.startsWith("#")) {
    return { href, external: false };
  }

  const hashIndex = href.indexOf("#");
  const rawPath = hashIndex >= 0 ? href.slice(0, hashIndex) : href;
  const hash = hashIndex >= 0 ? href.slice(hashIndex) : "";

  if (!rawPath) {
    return { href: hash || "#", external: false };
  }

  // Already a docs route
  if (rawPath.startsWith("/docs")) {
    const clean = rawPath.replace(/\.md$/i, "").replace(/\/+$/, "");
    return { href: `${clean}/${hash}`, external: false };
  }

  // Root-relative non-docs path
  if (rawPath.startsWith("/")) {
    return { href: `${rawPath}${hash}`, external: false };
  }

  // Relative markdown link resolution based on current doc slug
  if (rawPath.endsWith(".md") || rawPath.startsWith("./") || rawPath.startsWith("../")) {
    const baseSegments = currentSlug ? currentSlug.split("/").slice(0, -1) : [];
    const relSegments = rawPath.replace(/\.md$/i, "").split("/");
    const resolved: string[] = [...baseSegments];

    for (const seg of relSegments) {
      if (!seg || seg === ".") continue;
      if (seg === "..") {
        resolved.pop();
      } else {
        resolved.push(seg);
      }
    }

    if (resolved.length === 0) {
      return { href: `/docs/${hash}`, external: false };
    }
    return { href: `/docs/${resolved.join("/")}/${hash}`, external: false };
  }

  return { href, external: false };
}
