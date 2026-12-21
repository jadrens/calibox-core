"use client";

import Link from "next/link";
import { Box, Button, Chip, Stack, Typography } from "@mui/material";
import type { DocGroup } from "./DocsSidebar";
import Footer from "./Footer";
import { DOCS_ICON_SRC, SITE_NAME } from "@lib/site";
import { UI_STRINGS, withLocalePath, type Locale } from "@lib/i18n";

const FEATURED_SLUGS: Record<"config" | "protocols" | "other", readonly string[]> = {
  config: [
    "config/overview",
    "config/inbounds",
    "config/outbounds",
    "config/tun",
    "config/dns",
    "config/route",
  ],
  protocols: [
    "protocols/adtp",
    "protocols/dirtls",
    "protocols/hysteria2",
    "protocols/shadowsocks",
  ],
  other: ["other/benchmarks", "other/webapi", "other/architecture"],
};

export default function HomeClient({
  groups,
  locale = "zh",
}: {
  groups: DocGroup[];
  locale?: Locale;
}) {
  const s = UI_STRINGS[locale].home;
  const href = (p: string) => withLocalePath(p, locale);

  return (
    <div className="page-below-navbar flex flex-col">
      <Box
        component="main"
        id="main-content"
        sx={{
          flex: 1,
          width: "100%",
          maxWidth: 960,
          mx: "auto",
          px: { xs: 2.5, sm: 3.5 },
          py: { xs: 6, sm: 9 },
          display: "flex",
          flexDirection: "column",
          justifyContent: "center",
        }}
      >
        <Box
          sx={{
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            textAlign: "center",
            mb: { xs: 5, sm: 6 },
          }}
        >
          <Box
            component="img"
            src={DOCS_ICON_SRC}
            alt={SITE_NAME}
            sx={{
              width: 68,
              height: 68,
              borderRadius: "16px",
              display: "block",
              mb: 2,
              border: 1,
              borderColor: "divider",
            }}
          />

          <Typography
            component="h1"
            sx={{
              fontWeight: 700,
              letterSpacing: "-0.025em",
              fontSize: { xs: "1.9rem", sm: "2.25rem" },
              lineHeight: 1.2,
              mb: 1,
              color: "text.primary",
            }}
          >
            {SITE_NAME}
          </Typography>

          <Typography
            variant="body1"
            color="text.secondary"
            sx={{
              maxWidth: 520,
              lineHeight: 1.6,
              fontSize: { xs: "0.92rem", sm: "0.98rem" },
              mb: 3,
            }}
          >
            {s.subtitle}
          </Typography>

          <Stack
            direction="row"
            spacing={1}
            sx={{ flexWrap: "wrap", justifyContent: "center", gap: 1 }}
          >
            <Button
              component={Link}
              href={href("/docs/config/overview/")}
              variant="outlined"
              size="small"
              sx={{ borderRadius: 2, px: 2 }}
            >
              {s.configBtn}
            </Button>
            <Button
              component={Link}
              href={href("/docs/protocols/adtp/")}
              variant="outlined"
              size="small"
              sx={{ borderRadius: 2, px: 2 }}
            >
              {s.protocolsBtn}
            </Button>
            <Button
              component={Link}
              href={href("/docs/other/benchmarks/")}
              variant="outlined"
              size="small"
              sx={{ borderRadius: 2, px: 2 }}
            >
              {s.otherBtn}
            </Button>
          </Stack>
        </Box>

        <Box
          sx={{
            display: "grid",
            gridTemplateColumns: { xs: "1fr", md: "repeat(3, 1fr)" },
            gap: 2,
          }}
        >
          {groups.map(({ category, docs }) => {
            const featured = new Set(FEATURED_SLUGS[category.id]);
            const shown = docs.filter((d) => featured.has(d.slug));
            return (
              <Box
                key={category.id}
                sx={{
                  bgcolor: "background.paper",
                  border: 1,
                  borderColor: "divider",
                  borderRadius: 2.5,
                  p: 2.5,
                  display: "flex",
                  flexDirection: "column",
                  gap: 1.25,
                }}
              >
                <Typography
                  component="h2"
                  variant="subtitle1"
                  sx={{ fontWeight: 700, color: "text.primary", lineHeight: 1.2 }}
                >
                  {category.label}
                </Typography>
                <Typography
                  variant="body2"
                  color="text.secondary"
                  sx={{ lineHeight: 1.55, fontSize: "0.86rem" }}
                >
                  {category.description}
                </Typography>
                <Box sx={{ display: "flex", flexWrap: "wrap", gap: 0.75, mt: "auto", pt: 0.5 }}>
                  {shown.map((doc) => (
                    <Chip
                      key={doc.slug}
                      component={Link}
                      href={href(`/docs/${doc.slug}/`)}
                      label={doc.tag}
                      size="small"
                      clickable
                      variant="outlined"
                      sx={{
                        borderRadius: 1.5,
                        fontSize: "0.75rem",
                        fontFamily:
                          category.id === "config"
                            ? '"JetBrains Mono", Consolas, monospace'
                            : undefined,
                      }}
                    />
                  ))}
                </Box>
              </Box>
            );
          })}
        </Box>

        <Box sx={{ mt: 3, textAlign: "center" }}>
          <Typography
            component={Link}
            href={href("/docs/")}
            variant="body2"
            sx={{ color: "text.secondary", "&:hover": { color: "primary.main" } }}
          >
            {s.browseAll}
          </Typography>
        </Box>
      </Box>

      <Footer locale={locale} />
    </div>
  );
}
