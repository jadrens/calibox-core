"use client";

import Link from "next/link";
import { Box, Button, Card, CardContent, Stack, Typography, alpha } from "@mui/material";
import RocketLaunchIcon from "@mui/icons-material/RocketLaunch";
import TuneIcon from "@mui/icons-material/Tune";
import HubIcon from "@mui/icons-material/Hub";
import SpeedIcon from "@mui/icons-material/Speed";
import ChevronRightIcon from "@mui/icons-material/ChevronRight";
import CodeBlock from "./content/CodeBlock";
import Footer from "./Footer";
import type { DocGroup } from "./DocsSidebar";
import { DOCS_ICON_SRC, SITE_NAME } from "@lib/site";

const QUICKSTART_CLI = `cargo build --locked
target/debug/calibox-core --check -c examples/linux.yaml
target/debug/calibox-core -c examples/linux.yaml`;

const METRICS = [
  { value: "18", label: "Workspace Crates" },
  { value: "35.6 GB/s", label: "GF(2⁸) SIMD (adtp_bench)" },
  { value: "1.1 µs", label: "ADTP DP 决策 (feat/adtp-recovery-v2)" },
  { value: "307 Mbps", label: "SS2022-ADTP 回环" },
] as const;

export default function HomeClient({ groups }: { groups: DocGroup[] }) {
  return (
    <div className="page-below-navbar flex flex-col">
      <Box
        component="main"
        id="main-content"
        sx={{
          flex: 1,
          width: "100%",
          maxWidth: 1080,
          mx: "auto",
          px: { xs: 2.5, sm: 3 },
          py: { xs: 5, sm: 7 },
        }}
      >
        {/* Crisp Engineering Header */}
        <Box
          sx={{
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            textAlign: "center",
            mb: { xs: 4.5, sm: 5.5 },
          }}
        >
          <Box
            component="img"
            src={DOCS_ICON_SRC}
            alt={SITE_NAME}
            sx={{
              width: { xs: 96, sm: 104 },
              height: { xs: 96, sm: 104 },
              borderRadius: "22px",
              display: "block",
              mb: 2.5,
              transition: "transform 220ms cubic-bezier(0.2, 0.8, 0.2, 1), filter 220ms ease",
              willChange: "transform",
              "@media (hover: hover) and (pointer: fine)": {
                "&:hover": {
                  transform: "scale(1.06)",
                  filter: "brightness(1.04)",
                },
              },
              "@media (prefers-reduced-motion: reduce)": {
                transition: "none",
                "&:hover": { transform: "none" },
              },
              "html[data-theme='dark'] &": {
                boxShadow:
                  "0 0 28px 6px rgba(255,255,255,.07), 0 0 64px 20px rgba(255,190,100,.07), 0 0 120px 44px rgba(123,164,217,.10)",
              },
            }}
          />

          <Typography
            component="h1"
            variant="h2"
            sx={{
              fontWeight: 700,
              letterSpacing: "-0.03em",
              fontSize: { xs: "2.1rem", sm: "2.7rem" },
              mb: 1.25,
              color: "text.primary",
            }}
          >
            {SITE_NAME}
          </Typography>

          <Typography
            color="text.secondary"
            sx={{
              maxWidth: 640,
              lineHeight: 1.65,
              fontSize: { xs: "0.95rem", sm: "1.02rem" },
              mb: 3,
            }}
          >
            面向高级用户的 Rust 网络代理与流量管理内核 · Linux / Android ARM64
          </Typography>

          <Stack
            direction="row"
            spacing={1}
            sx={{ flexWrap: "wrap", justifyContent: "center", gap: 1 }}
          >
            <Button
              component={Link}
              href="/docs/guide/quickstart/"
              variant="contained"
              startIcon={<RocketLaunchIcon />}
              sx={{ borderRadius: 2.25, px: 2.25, boxShadow: "none" }}
            >
              快速上手
            </Button>
            <Button
              component={Link}
              href="/docs/config/general/"
              variant="outlined"
              startIcon={<TuneIcon />}
              sx={{ borderRadius: 2.25, px: 2 }}
            >
              配置手册
            </Button>
            <Button
              component={Link}
              href="/docs/protocols/adtp/"
              variant="outlined"
              startIcon={<HubIcon />}
              sx={{ borderRadius: 2.25, px: 2 }}
            >
              ADTP 参数
            </Button>
            <Button
              component={Link}
              href="/docs/guide/benchmarks/"
              variant="outlined"
              startIcon={<SpeedIcon />}
              sx={{ borderRadius: 2.25, px: 2 }}
            >
              性能基准
            </Button>
          </Stack>
        </Box>

        {/* Compact Factual Metric Strip */}
        <Box
          sx={{
            display: "grid",
            gridTemplateColumns: { xs: "repeat(2, 1fr)", md: "repeat(4, 1fr)" },
            gap: 1.5,
            mb: { xs: 4.5, sm: 5.5 },
          }}
        >
          {METRICS.map((metric) => (
            <Box
              key={metric.label}
              sx={{
                bgcolor: "background.paper",
                border: 1,
                borderColor: "divider",
                borderRadius: 2.5,
                px: 2.25,
                py: 1.75,
                textAlign: "center",
              }}
            >
              <Typography
                sx={{
                  fontFamily: '"JetBrains Mono", Consolas, monospace',
                  fontWeight: 700,
                  fontSize: { xs: "1.15rem", sm: "1.3rem" },
                  color: "text.primary",
                  lineHeight: 1.3,
                  mb: 0.35,
                }}
              >
                {metric.value}
              </Typography>
              <Typography
                variant="caption"
                color="text.secondary"
                sx={{ display: "block", lineHeight: 1.35 }}
              >
                {metric.label}
              </Typography>
            </Box>
          ))}
        </Box>

        {/* 4-Section Manual Directory Grid */}
        <Box
          component="section"
          aria-label="手册目录"
          sx={{ mb: { xs: 4.5, sm: 5.5 } }}
        >
          <Stack
            direction="row"
            sx={{
              justifyContent: "space-between",
              alignItems: "baseline",
              mb: 1.75,
              gap: 1,
            }}
          >
            <Typography variant="h5" component="h2" sx={{ fontWeight: 700 }}>
              手册目录
            </Typography>
            <Typography
              component={Link}
              href="/docs/"
              variant="body2"
              sx={{
                color: "primary.main",
                textDecoration: "none",
                "&:hover": { textDecoration: "underline" },
              }}
            >
              检索全部页面 →
            </Typography>
          </Stack>

          <Box
            sx={{
              display: "grid",
              gridTemplateColumns: { xs: "1fr", md: "repeat(2, 1fr)" },
              gap: 2,
            }}
          >
            {groups.map(({ category, docs }) => (
              <Card
                key={category.id}
                variant="outlined"
                sx={{
                  borderRadius: 3,
                  bgcolor: "background.paper",
                  display: "flex",
                  flexDirection: "column",
                }}
              >
                <CardContent sx={{ p: 2.5, flex: 1 }}>
                  <Stack
                    direction="row"
                    sx={{
                      alignItems: "baseline",
                      justifyContent: "space-between",
                      mb: 0.75,
                      gap: 1,
                    }}
                  >
                    <Typography
                      variant="subtitle1"
                      component="h3"
                      sx={{ fontWeight: 700, color: "text.primary" }}
                    >
                      {category.label}
                    </Typography>
                    <Typography
                      variant="caption"
                      color="text.secondary"
                      sx={{ fontFamily: '"JetBrains Mono", Consolas, monospace' }}
                    >
                      {docs.length} pages
                    </Typography>
                  </Stack>

                  <Typography
                    variant="body2"
                    color="text.secondary"
                    sx={{ mb: 1.75, lineHeight: 1.55 }}
                  >
                    {category.description}
                  </Typography>

                  <Box
                    component="ul"
                    sx={{
                      listStyle: "none",
                      m: 0,
                      p: 0,
                      display: "grid",
                      gridTemplateColumns: { xs: "1fr", sm: "repeat(2, 1fr)" },
                      gap: 0.75,
                    }}
                  >
                    {docs.map((doc) => (
                      <Box component="li" key={doc.slug} sx={{ minWidth: 0 }}>
                        <Box
                          component={Link}
                          href={`/docs/${doc.slug}/`}
                          sx={(theme) => ({
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 0.5,
                            px: 1.25,
                            py: 0.7,
                            borderRadius: 1.75,
                            border: 1,
                            borderColor: "divider",
                            textDecoration: "none",
                            color: "text.primary",
                            fontSize: "0.84rem",
                            lineHeight: 1.35,
                            transition:
                              "border-color 140ms ease, background-color 140ms ease, color 140ms ease",
                            "&:hover": {
                              borderColor: "primary.main",
                              color: "primary.main",
                              bgcolor: alpha(
                                theme.palette.primary.main,
                                theme.palette.mode === "dark" ? 0.1 : 0.06,
                              ),
                            },
                          })}
                        >
                          <Box
                            component="span"
                            sx={{
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {doc.title}
                          </Box>
                          <ChevronRightIcon
                            sx={{ fontSize: 15, opacity: 0.55, flexShrink: 0 }}
                          />
                        </Box>
                      </Box>
                    ))}
                  </Box>
                </CardContent>
              </Card>
            ))}
          </Box>
        </Box>

        {/* Minimal Quick Start CLI */}
        <Box component="section" aria-label="最小启动命令">
          <Stack
            direction={{ xs: "column", sm: "row" }}
            sx={{
              justifyContent: "space-between",
              alignItems: { xs: "flex-start", sm: "baseline" },
              mb: 1.25,
              gap: 0.75,
            }}
          >
            <Typography variant="h5" component="h2" sx={{ fontWeight: 700 }}>
              最小启动
            </Typography>
            <Typography variant="body2" color="text.secondary">
              Linux 回环校验与启动（详见{" "}
              <Link href="/docs/guide/quickstart/">快速上手</Link>）
            </Typography>
          </Stack>
          <CodeBlock className="language-sh">
            <code className="language-sh">{QUICKSTART_CLI}</code>
          </CodeBlock>
        </Box>
      </Box>

      <Footer />
    </div>
  );
}
