"use client";

import { useState } from "react";
import Link from "next/link";
import {
  Box,
  Breadcrumbs,
  Card,
  CardActionArea,
  CardContent,
  Chip,
  Stack,
  Typography,
} from "@mui/material";
import ArrowBackIcon from "@mui/icons-material/ArrowBack";
import ArrowForwardIcon from "@mui/icons-material/ArrowForward";
import MarkdownContent from "./content/MarkdownContent";
import TableOfContents from "./toc/TableOfContents";
import TableOfContentsDrawer from "./toc/TableOfContentsDrawer";
import FloatingTOCButton from "./toc/FloatingTOCButton";
import ReadingProgressBar from "./reading/ReadingProgressBar";
import BackToTopButton from "./reading/BackToTopButton";
import { ReadingProgressProvider } from "./reading/ReadingProgressContext";
import { DocsSidebar, DocsSidebarMobileBar, type DocGroup } from "./DocsSidebar";
import Footer from "./Footer";
import { useScrollProgress } from "@hooks/useScrollProgress";
import type { Doc, DocMeta } from "@lib/docs";
import { UI_STRINGS, withLocalePath, type Locale } from "@lib/i18n";

interface DocArticleClientProps {
  doc: Doc;
  groups: DocGroup[];
  prev: DocMeta | null;
  next: DocMeta | null;
  locale?: Locale;
}

function DocArticleInner({ doc, groups, prev, next, locale = "zh" }: DocArticleClientProps) {
  const [tocOpen, setTocOpen] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const s = UI_STRINGS[locale].article;
  const href = (p: string) => withLocalePath(p, locale);
  useScrollProgress();

  return (
    <div className="page-below-navbar flex flex-col">
      <ReadingProgressBar />
      <BackToTopButton />
      <FloatingTOCButton onClick={() => setTocOpen(true)} />
      <TableOfContentsDrawer open={tocOpen} onClose={() => setTocOpen(false)} />

      <Box
        sx={{
          width: "100%",
          maxWidth: 1520,
          boxSizing: "border-box",
          mx: "auto",
          px: { xs: 2, sm: 3, md: 3.5 },
          py: { xs: 3.5, md: 5 },
          flex: 1,
          display: { xs: "block", lg: "grid" },
          gridTemplateColumns: "240px minmax(0, 1fr)",
          "@media (min-width: 1360px)": {
            gridTemplateColumns: "240px minmax(0, 1fr) 216px",
          },
          gap: 3,
          alignItems: "start",
        }}
      >
        <DocsSidebar groups={groups} activeSlug={doc.slug} locale={locale} />

        <Box component="main" id="main-content" sx={{ minWidth: 0 }}>
          <DocsSidebarMobileBar
            groups={groups}
            activeSlug={doc.slug}
            locale={locale}
            open={sidebarOpen}
            onOpen={() => setSidebarOpen(true)}
            onClose={() => setSidebarOpen(false)}
          />

          <Breadcrumbs aria-label="Breadcrumb" sx={{ mb: 2, fontSize: "0.875rem" }}>
            <Link href={href("/docs/")}>{s.docsBreadcrumb}</Link>
            <Typography variant="body2" color="text.secondary">
              {doc.categoryLabel}
            </Typography>
            <Typography variant="body2" color="text.primary">
              {doc.title}
            </Typography>
          </Breadcrumbs>

          <Box
            component="article"
            sx={{
              bgcolor: "background.paper",
              border: 1,
              borderColor: "divider",
              borderRadius: 4,
              px: { xs: 2, sm: 3.5, md: 4.5 },
              py: { xs: 3, sm: 4 },
              minWidth: 0,
              overflow: "visible",
            }}
          >
            <Stack
              direction="row"
              spacing={1}
              sx={{ mb: 2, flexWrap: "wrap", gap: 0.75, alignItems: "center" }}
            >
              <Chip size="small" label={doc.categoryLabel} variant="outlined" />
              <Chip size="small" label={doc.tag} color="primary" variant="outlined" />
            </Stack>

            <MarkdownContent content={doc.content} currentSlug={doc.slug} locale={locale} />
          </Box>

          {(prev || next) && (
            <Box
              sx={{
                mt: 3,
                display: "grid",
                gridTemplateColumns: { xs: "1fr", sm: "repeat(2, 1fr)" },
                gap: 2,
              }}
            >
              {prev ? (
                <Card variant="outlined" sx={{ borderRadius: 3, bgcolor: "background.paper" }}>
                  <CardActionArea
                    component={Link}
                    href={href(`/docs/${prev.slug}/`)}
                    sx={{ height: "100%" }}
                  >
                    <CardContent sx={{ p: 2.5 }}>
                      <Stack
                        direction="row"
                        spacing={0.75}
                        sx={{ alignItems: "center", mb: 0.5, color: "text.secondary" }}
                      >
                        <ArrowBackIcon sx={{ fontSize: 15 }} />
                        <Typography variant="caption">
                          {s.prev} · {prev.categoryLabel}
                        </Typography>
                      </Stack>
                      <Typography variant="subtitle2" sx={{ fontWeight: 650, color: "text.primary" }}>
                        {prev.title}
                      </Typography>
                    </CardContent>
                  </CardActionArea>
                </Card>
              ) : (
                <Box />
              )}

              {next ? (
                <Card variant="outlined" sx={{ borderRadius: 3, bgcolor: "background.paper" }}>
                  <CardActionArea
                    component={Link}
                    href={href(`/docs/${next.slug}/`)}
                    sx={{ height: "100%" }}
                  >
                    <CardContent sx={{ p: 2.5, textAlign: "right" }}>
                      <Stack
                        direction="row"
                        spacing={0.75}
                        sx={{
                          alignItems: "center",
                          justifyContent: "flex-end",
                          mb: 0.5,
                          color: "text.secondary",
                        }}
                      >
                        <Typography variant="caption">
                          {s.next} · {next.categoryLabel}
                        </Typography>
                        <ArrowForwardIcon sx={{ fontSize: 15 }} />
                      </Stack>
                      <Typography variant="subtitle2" sx={{ fontWeight: 650, color: "text.primary" }}>
                        {next.title}
                      </Typography>
                    </CardContent>
                  </CardActionArea>
                </Card>
              ) : (
                <Box />
              )}
            </Box>
          )}
        </Box>

        <TableOfContents />
      </Box>

      <Footer locale={locale} />
    </div>
  );
}

export default function DocArticleClient(props: DocArticleClientProps) {
  return (
    <ReadingProgressProvider>
      <DocArticleInner {...props} />
    </ReadingProgressProvider>
  );
}
