"use client";

import Link from "next/link";
import { Box, Button, Typography } from "@mui/material";
import DocList from "./DocList";
import type { DocGroup } from "./DocsSidebar";
import Footer from "./Footer";
import { DASHBOARD_DEMO_HREF, DOCS_ICON_SRC, GITHUB_REPO, SITE_NAME } from "@lib/site";
import { UI_STRINGS, withLocalePath, type Locale } from "@lib/i18n";

const FEATURED_SLUGS = new Set([
  "guide/choose",
  "guide/dirtls",
  "guide/relay",
  "guide/lfp",
  "guide/lossy",
  "guide/tailscale",
  "guide/routing",
  "guide/lua",
  "config/inbounds",
  "config/outbounds",
  "config/route",
  "config/dns",
  "protocols/adtp",
  "protocols/dirtls",
  "protocols/vless",
  "protocols/hysteria2",
  "protocols/tuic",
  "protocols/shadowsocks",
  "protocols/anytls",
  "protocols/sudoku",
  "protocols/naive",
  "protocols/lfp",
  "protocols/wireguard",
  "other/cli",
  "other/server-panel",
  "other/benchmarks",
  "other/webapi",
  "other/flow",
  "other/levels",
  "other/architecture",
]);

export default function HomeClient({ groups, locale = "zh" }: { groups: DocGroup[]; locale?: Locale }) {
  const s = UI_STRINGS[locale].home;

  return (
    <div className="page-below-navbar flex flex-col">
      <Box
        component="main"
        id="main-content"
        sx={{ flex: 1, width: "100%", maxWidth: 1040, mx: "auto", px: { xs: 2.5, sm: 3.5 }, py: { xs: 5, sm: 8 } }}
      >
        <Box sx={{ display: "flex", alignItems: "center", gap: { xs: 2, sm: 3 } }}>
          <Box
            component="img"
            src={DOCS_ICON_SRC}
            alt=""
            sx={{ width: { xs: 56, sm: 80 }, height: { xs: 56, sm: 80 }, borderRadius: 3, flexShrink: 0 }}
          />
          <Box>
            <Typography component="h1" sx={{ fontWeight: 700, fontSize: { xs: "1.8rem", sm: "2.4rem" }, lineHeight: 1.2 }}>
              {SITE_NAME}
            </Typography>
            <Typography color="textSecondary" sx={{ mt: 0.5 }}>
              {s.subtitle}
            </Typography>
          </Box>
        </Box>

        <Box sx={{ display: "flex", flexWrap: "wrap", gap: 1.5, mt: 3 }}>
          <Button component={Link} href={withLocalePath("/docs/guide/choose/", locale)} variant="contained" disableElevation>
            {s.start}
          </Button>
          <Button component={Link} href={withLocalePath("/docs/", locale)} variant="outlined">
            {s.browseAll}
          </Button>
          <Button component="a" href={DASHBOARD_DEMO_HREF} variant="outlined">
            {s.dashboardDemo}
          </Button>
          <Button component="a" href={GITHUB_REPO} target="_blank" rel="noopener noreferrer">
            GitHub
          </Button>
        </Box>

        <Box
          sx={{
            display: "grid",
            gridTemplateColumns: { xs: "1fr", sm: "repeat(2, 1fr)", md: "repeat(4, 1fr)" },
            gap: { xs: 4, md: 5 },
            mt: { xs: 5, sm: 7 },
          }}
        >
          {groups.map(({ category, docs }) => (
            <Box component="section" key={category.id}>
              <Typography
                component="h2"
                variant="h6"
                sx={{ fontWeight: 700, pb: 0.75, mb: 1, borderBottom: 1, borderColor: "divider" }}
              >
                {category.label}
              </Typography>
              <DocList docs={docs.filter((d) => FEATURED_SLUGS.has(d.slug))} locale={locale} />
            </Box>
          ))}
        </Box>
      </Box>
      <Footer locale={locale} />
    </div>
  );
}
