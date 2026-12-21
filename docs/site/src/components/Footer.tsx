"use client";

import Link from "next/link";
import { Box, Chip, Typography } from "@mui/material";
import MenuBookIcon from "@mui/icons-material/MenuBook";
import TuneIcon from "@mui/icons-material/Tune";
import HubIcon from "@mui/icons-material/Hub";
import GitHubIcon from "@mui/icons-material/GitHub";
import { DOCS_ICON_SRC, GITHUB_REPO, SITE_NAME } from "@lib/site";

export default function Footer() {
  return (
    <Box
      component="footer"
      sx={{
        mt: "auto",
        py: 3.5,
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
          gap: 1.5,
        }}
      >
        <Box
          component={Link}
          href="/"
          aria-label={SITE_NAME}
          sx={{ display: "inline-flex", borderRadius: "12px" }}
        >
          <Box
            component="img"
            src={DOCS_ICON_SRC}
            alt="calibox-core"
            sx={{
              width: 48,
              height: 48,
              borderRadius: "12px",
              display: "block",
              transition: "transform 0.2s ease",
              "&:hover": { transform: "scale(1.15)" },
            }}
          />
        </Box>
        <Typography variant="body2" color="text.secondary">
          {SITE_NAME} · Rust 代理内核文档
        </Typography>
        <Box sx={{ display: "flex", gap: 1, flexWrap: "wrap", justifyContent: "center" }}>
          <Chip
            icon={<MenuBookIcon sx={{ fontSize: 14 }} />}
            label="文档总览"
            component={Link}
            href="/docs/"
            clickable
            size="small"
            variant="outlined"
            sx={{ px: 0.75, py: 1.5 }}
          />
          <Chip
            icon={<TuneIcon sx={{ fontSize: 14 }} />}
            label="配置指南"
            component={Link}
            href="/docs/getting-started/configuration/"
            clickable
            size="small"
            variant="outlined"
            sx={{ px: 0.75, py: 1.5 }}
          />
          <Chip
            icon={<HubIcon sx={{ fontSize: 14 }} />}
            label="ADTP 协议"
            component={Link}
            href="/docs/protocols/adtp/"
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
