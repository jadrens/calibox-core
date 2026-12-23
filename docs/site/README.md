# calibox-core Docs Site

Static-export **Next.js 16 + React 19 + Bun + MUI v9 + Tailwind CSS v4** documentation site for `calibox-core`.

## Sub-pages

A page at `config/<section>/<page>.md` or `other/<section>/<page>.md` (in both `content/` and `content-en/`) appears in the sidebar under `<section>`, ordered by `sidebar_position`. Set `sidebar_label` in its front matter when the title is too long for the sidebar. Its icon comes from `PAGE_ICONS` in `src/components/DocsSidebar.tsx`.

## Commands

```sh
cd docs/site
bun install
bun run dev
```

Build static output (`./out`):

```sh
cd docs/site
bun run build
```

Override the default `/calibox-core` base path when previewing locally at root:

```sh
NEXT_PUBLIC_BASE_PATH="" bun run dev
NEXT_PUBLIC_BASE_PATH="" bun run build
```

Type-check:

```sh
cd docs/site
bunx tsc --noEmit
```

## Structure

- `content/`, `content-en/` — Markdown sources in Chinese and English (51 pages each, 3 categories); `inbounds` and `outbounds` have one page per protocol.
  A section shared by several pages lives in `_shared/` and is inserted with a `<!-- quote: name -->` line
- `public/calibox-icon.svg` — Official Calibox SVG icon (served under `basePath`)
- `src/app/` — App Router pages (`/` landing, `/docs/` index, `/docs/[...slug]/` articles, the same under `/en/`) and the search index route (`/search/<locale>.json`)
- `src/components/` — Navigation, search dialog, footer, sidebar, Markdown renderer, code blocks, reading progress, TOC
- `src/lib/` — Content loader (`fs` + `gray-matter`), search index and matching (MiniSearch), route helpers, site constants
- `src/theme/` — Light/dark theme provider (circular View Transitions) and MUI v9 registry
