# calibox-core Docs Site

Static-export **Next.js 16 + React 19 + Bun + MUI v9 + Tailwind CSS v4** documentation site for `calibox-core`.

## Sub-pages

A page at `config/<section>/<page>.md` or `other/<section>/<page>.md` (in both `content/` and `content-en/`) appears in the sidebar under `<section>`, ordered by `sidebar_position`. Set `sidebar_label` in its front matter when the title is too long for the sidebar. Its icon comes from `PAGE_ICONS` in `src/components/DocsSidebar.tsx`.

## Sections in the sidebar

`section: wrapper` or `section: proxy` in the front matter puts a page under that heading in the sidebar and the lists of pages. The names are in `DOC_SECTIONS` in `src/lib/docs.ts`. Keep the pages of one section together in the `sidebar_position` order.

`level: L3`, `level: L4UT` or `level: L4T` shows a purple label beside the title of a proxy protocol. `other/levels.md` explains the levels.

## Links to sections

Heading ids only use `a-z`, `0-9`, `_` and `-`; Chinese headings become pinyin. Link to `## 多个端口` as `#duo-ge-duan-kou`, and to `` ## `GET /mitm/ca` `` as `#get-mitm-ca`.

## Typical and full examples

A long example gets a short one in front of it. Two YAML blocks in a row, marked ` ```yaml typical ` and ` ```yaml full `, are shown in one frame with two tabs; the typical one is open at first. With many transports, add the name of one to both, such as ` ```yaml typical tls `: a second row of tabs then picks the transport, and the choice applies to both examples. The typical example should hold what most readers need and pass `calibox-core --check` once the placeholders are filled in.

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

- `content/`, `content-en/` — Markdown sources in Chinese and English (57 pages each, 3 categories); `inbounds` and `outbounds` have one page per protocol.
  A section shared by several pages lives in `_shared/` and is inserted with a `<!-- quote: name -->` line; `adtp/name` reads from the folder `_shared/adtp/`
- `public/calibox-icon.svg` — Official Calibox SVG icon (served under `basePath`)
- `src/app/` — App Router pages (`/zh/` and `/en/`, each with a landing page, `docs/` index and `docs/[...slug]/` articles; `/` redirects to `/zh/`) and the search index route (`/search/<locale>.json`)
- `src/components/` — Navigation, search dialog, footer, sidebar, Markdown renderer, code blocks, reading progress, TOC
- `src/lib/` — Content loader (`fs` + `gray-matter`), search index and matching (MiniSearch), route helpers, site constants
- `src/theme/` — Light/dark theme provider (circular View Transitions) and MUI v9 registry
