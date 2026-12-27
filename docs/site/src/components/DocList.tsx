import Link from "next/link";
import { Box, Typography } from "@mui/material";
import LevelBadge from "./LevelBadge";
import type { DocMeta } from "@lib/docs";
import { withLocalePath, type Locale } from "@lib/i18n";
import { groupBySection } from "@lib/sections";

/** Lists of pages, one for each section, under the name of the section. */
export default function DocList({ docs, locale }: { docs: DocMeta[]; locale: Locale }) {
  return groupBySection(docs).map(({ label, docs: pages }) => (
    <Box key={label} sx={{ "& + &": { mt: 2 } }}>
      {label ? (
        <Typography component="h3" variant="body2" color="textSecondary" sx={{ fontWeight: 600, mt: 1.5 }}>
          {label}
        </Typography>
      ) : null}
      <PageList docs={pages} locale={locale} />
    </Box>
  ));
}

/** Plain list of pages: title, then one line on what the page covers. */
function PageList({ docs, locale }: { docs: DocMeta[]; locale: Locale }) {
  return (
    <Box component="ul" sx={{ listStyle: "none", m: 0, p: 0 }}>
      {docs.map((doc) => (
        <Box component="li" key={doc.slug}>
          <Box
            component={Link}
            href={withLocalePath(`/docs/${doc.slug}/`, locale)}
            sx={{
              display: "block",
              px: 1.5,
              mx: -1.5,
              py: 1,
              borderRadius: 1,
              "&:hover": { bgcolor: "action.hover" },
            }}
          >
            <Typography component="span" sx={{ display: "flex", alignItems: "center", gap: 1, fontWeight: 600, color: "primary.main" }}>
              {doc.title}
              {doc.level ? <LevelBadge level={doc.level} /> : null}
            </Typography>
            <Typography component="span" variant="body2" color="textSecondary" sx={{ display: "block" }}>
              {doc.description}
            </Typography>
          </Box>
        </Box>
      ))}
    </Box>
  );
}
