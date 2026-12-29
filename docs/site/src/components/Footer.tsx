"use client";

import Link from "next/link";
import { Box, Chip, Typography } from "@mui/material";
import TuneIcon from "@mui/icons-material/Tune";
import HubIcon from "@mui/icons-material/Hub";
import SchoolIcon from "@mui/icons-material/School";
import MoreHorizIcon from "@mui/icons-material/MoreHoriz";
import GitHubIcon from "@mui/icons-material/GitHub";
import { DOCS_ICON_SRC, GITHUB_REPO, SITE_NAME } from "@lib/site";
import { UI_STRINGS, withLocalePath, type Locale } from "@lib/i18n";

export default function Footer({ locale = "zh" }: { locale?: Locale }) {
  const s = UI_STRINGS[locale].footer;
  const href = (p: string) => withLocalePath(p, locale);

  return (
    <Box
      component="footer"
      sx={{
        mt: "auto",
        py: 3,
        px: { xs: 3, sm: 3 },
        borderTop: 1,
        borderColor: "divider",
        bgcolor: "background.paper",
      }}
    >
      <Box
        sx={{
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          gap: 1.25,
        }}
      >
        <Box
          component={Link}
          href={href("/")}
          aria-label={SITE_NAME}
          sx={{ display: "inline-flex", borderRadius: "10px" }}
        >
          <Box
            component="img"
            src={DOCS_ICON_SRC}
            alt="calibox-core"
            sx={{
              width: 36,
              height: 36,
              borderRadius: "10px",
              display: "block",
            }}
          />
        </Box>
        <Typography variant="body2" color="textSecondary">
          {SITE_NAME} · {s.subtitle}
        </Typography>
        <Box sx={{ display: "flex", gap: 1, flexWrap: "wrap", justifyContent: "center" }}>
          <Chip
            icon={<SchoolIcon sx={{ fontSize: 14 }} />}
            label={s.guide}
            component={Link}
            href={href("/docs/guide/choose/")}
            clickable
            size="small"
            variant="outlined"
            sx={{ px: 0.75, py: 1.5 }}
          />
          <Chip
            icon={<TuneIcon sx={{ fontSize: 14 }} />}
            label={s.config}
            component={Link}
            href={href("/docs/config/overview/")}
            clickable
            size="small"
            variant="outlined"
            sx={{ px: 0.75, py: 1.5 }}
          />
          <Chip
            icon={<HubIcon sx={{ fontSize: 14 }} />}
            label={s.protocols}
            component={Link}
            href={href("/docs/protocols/adtp/")}
            clickable
            size="small"
            variant="outlined"
            sx={{ px: 0.75, py: 1.5 }}
          />
          <Chip
            icon={<MoreHorizIcon sx={{ fontSize: 14 }} />}
            label={s.other}
            component={Link}
            href={href("/docs/other/benchmarks/")}
            clickable
            size="small"
            variant="outlined"
            sx={{ px: 0.75, py: 1.5 }}
          />
          <Chip
            icon={<GitHubIcon sx={{ fontSize: 14 }} />}
            label="GitHub"
            component="a"
            href={GITHUB_REPO}
            clickable
            size="small"
            variant="outlined"
            target="_blank"
            rel="noopener noreferrer"
            sx={{ px: 0.75, py: 1.5 }}
          />
        </Box>
      </Box>
    </Box>
  );
}
