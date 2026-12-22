"use client";

import { Box, Typography } from "@mui/material";
import DocList from "./DocList";
import Footer from "./Footer";
import type { CategoryInfo, DocMeta } from "@lib/docs";
import { UI_STRINGS, type Locale } from "@lib/i18n";

interface DocsIndexClientProps {
  docs: DocMeta[];
  categories: CategoryInfo[];
  locale?: Locale;
}

export default function DocsIndexClient({ docs, categories, locale = "zh" }: DocsIndexClientProps) {
  const s = UI_STRINGS[locale].docsIndex;

  return (
    <div className="page-below-navbar flex flex-col">
      <Box
        component="main"
        id="main-content"
        sx={{ flex: 1, width: "100%", maxWidth: 960, mx: "auto", px: { xs: 2.5, sm: 3.5 }, py: { xs: 4, sm: 6 } }}
      >
        <Typography component="h1" variant="h4" sx={{ fontWeight: 700, mb: 1 }}>
          {s.title}
        </Typography>
        <Typography color="textSecondary">{s.subtitle(docs.length)}</Typography>

        {categories.map((category) => (
          <Box component="section" key={category.id} aria-labelledby={category.id} sx={{ mt: 5 }}>
            <Typography
              id={category.id}
              component="h2"
              variant="h6"
              sx={{ fontWeight: 700, pb: 0.75, mb: 1, borderBottom: 1, borderColor: "divider" }}
            >
              {category.label}
            </Typography>
            <Box sx={{ "& ul": { display: "grid", gridTemplateColumns: { xs: "1fr", sm: "1fr 1fr" }, columnGap: 5 } }}>
              <DocList docs={docs.filter((d) => d.category === category.id)} locale={locale} />
            </Box>
          </Box>
        ))}
      </Box>
      <Footer locale={locale} />
    </div>
  );
}
