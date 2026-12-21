/**
 * Resolve relative markdown links (e.g. `./foo.md`, `../config/dns.md#section`)
 * or `/docs/...` paths into Next.js `<Link>` routes compatible with `trailingSlash: true`.
 */
export function resolveDocHref(
  href: string,
  currentSlug?: string,
): { href: string; external: boolean } {
  if (!href) return { href: "#", external: false };

  if (/^(?:https?:|mailto:|tel:)/i.test(href)) {
    return { href, external: true };
  }

  if (href.startsWith("#")) {
    return { href, external: false };
  }

  const hashIndex = href.indexOf("#");
  const beforeHash = hashIndex >= 0 ? href.slice(0, hashIndex) : href;
  const hash = hashIndex >= 0 ? href.slice(hashIndex) : "";

  const queryIndex = beforeHash.indexOf("?");
  const rawPath = queryIndex >= 0 ? beforeHash.slice(0, queryIndex) : beforeHash;
  const query = queryIndex >= 0 ? beforeHash.slice(queryIndex) : "";
  const suffix = `${query}${hash}`;

  if (!rawPath) {
    return { href: suffix || "#", external: false };
  }

  // Already a docs route: normalize optional `.md` extension and trailing slash.
  if (rawPath === "/docs" || rawPath.startsWith("/docs/")) {
    const clean = rawPath.replace(/\.md$/i, "").replace(/\/+$/, "");
    if (!clean || clean === "/docs") {
      return { href: `/docs/${suffix}`, external: false };
    }
    return { href: `${clean}/${suffix}`, external: false };
  }

  // Root-relative non-docs path
  if (rawPath.startsWith("/")) {
    return { href: `${rawPath}${suffix}`, external: false };
  }

  // Relative markdown/doc link resolution based on current doc slug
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
      return { href: `/docs/${suffix}`, external: false };
    }
    return { href: `/docs/${resolved.join("/")}/${suffix}`, external: false };
  }

  return { href, external: false };
}
