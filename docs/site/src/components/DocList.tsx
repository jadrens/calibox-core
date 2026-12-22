import Link from "next/link";
import { Box, Typography } from "@mui/material";
import type { DocMeta } from "@lib/docs";
import { withLocalePath, type Locale } from "@lib/i18n";

/** Plain list of pages: title, then one line on what the page covers. */
export default function DocList({ docs, locale }: { docs: DocMeta[]; locale: Locale }) {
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
            <Typography component="span" sx={{ display: "block", fontWeight: 600, color: "primary.main" }}>
              {doc.title}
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
