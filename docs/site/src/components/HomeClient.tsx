"use client";

import Link from "next/link";
import { Box, Button, Card, CardActionArea, CardContent, Chip, Stack, Typography } from "@mui/material";
import MenuBookIcon from "@mui/icons-material/MenuBook";
import TuneIcon from "@mui/icons-material/Tune";
import HubIcon from "@mui/icons-material/Hub";
import GitHubIcon from "@mui/icons-material/GitHub";
import SecurityIcon from "@mui/icons-material/Security";
import DnsIcon from "@mui/icons-material/Dns";
import ArchitectureIcon from "@mui/icons-material/Architecture";
import CodeBlock from "./content/CodeBlock";
import Footer from "./Footer";
import { DOCS_ICON_SRC, GITHUB_REPO, SITE_NAME } from "@lib/site";

const QUICKSTART_CLI = `cargo build --locked
target/debug/calibox-core --check -c examples/linux.yaml
target/debug/calibox-core -c examples/linux.yaml`;

const PILLARS = [
  {
    title: "ADTP 自适应传输",
    tag: "协议",
    description:
      "10 字节统一基础头与按需 TLV 扩展，支持 adtp-udp、eBPF Fake-TCP 与用户态 TUN 封装，默认零加密数据面并硬隔离 FEC / 重传模式。",
    href: "/docs/protocols/adtp/",
    icon: HubIcon,
  },
  {
    title: "多协议后端与后量子传输",
    tag: "传输",
    description:
      "统一覆盖 VLESS + DirTLS / REALITY / Vision / X25519MLKEM768、Hysteria 2（Brutal / 端口跳跃 / MASQUE）与 Shadowsocks / SS2022。",
    href: "/docs/protocols/dirtls-reality/",
    icon: SecurityIcon,
  },
  {
    title: "Fake-IP DNS 与可编程路由",
    tag: "核心模块",
    description:
      "SQLite 双栈 Fake-IP 地址池、UDP/TCP/DoT/DoH/DoQ 上游、TLS/HTTP/QUIC 首包嗅探、有序规则与内嵌 LuaJIT 脚本选路。",
    href: "/docs/modules/dns/",
    icon: DnsIcon,
  },
  {
    title: "TUN、控制器与模块契约",
    tag: "架构",
    description:
      "Linux / Android 跨平台三层 TUN（smoltcp / mixed / system）、axum Clash 兼容 WebAPI 控制器与 18-crate 模块契约 v2。",
    href: "/docs/architecture/contracts/",
    icon: ArchitectureIcon,
  },
] as const;

export default function HomeClient() {
  return (
    <div className="page-below-navbar flex flex-col">
      <Box
        component="main"
        id="main-content"
        sx={{
          flex: 1,
          width: "100%",
          maxWidth: 1000,
          mx: "auto",
          px: { xs: 2.5, sm: 3 },
          py: { xs: 6, sm: 8 },
        }}
      >
        {/* Centered Editorial Hero */}
        <Box
          sx={{
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            textAlign: "center",
            mb: { xs: 6, sm: 8 },
          }}
        >
          <Box
            component="img"
            src={DOCS_ICON_SRC}
            alt={SITE_NAME}
            sx={{
              width: 112,
              height: 112,
              borderRadius: "24px",
              display: "block",
              mb: 3,
              transition: "transform 220ms cubic-bezier(0.2, 0.8, 0.2, 1), filter 220ms ease",
              willChange: "transform",
              "@media (hover: hover) and (pointer: fine)": {
                "&:hover": {
                  transform: "scale(1.08) rotate(-2deg)",
                  filter: "brightness(1.04)",
                },
              },
              "@media (prefers-reduced-motion: reduce)": {
                transition: "none",
                "&:hover": { transform: "none" },
              },
              "html[data-theme='dark'] &": {
                boxShadow:
                  "0 0 30px 8px rgba(255,255,255,.08), 0 0 72px 24px rgba(255,190,100,.08), 0 0 140px 56px rgba(123,164,217,.10)",
              },
            }}
          />

          <Typography
            component="h1"
            variant="h2"
            sx={{
              fontWeight: 700,
              letterSpacing: "-0.03em",
              fontSize: { xs: "2.25rem", sm: "2.9rem" },
              mb: 1.5,
              color: "text.primary",
            }}
          >
            {SITE_NAME}
          </Typography>

          <Typography
            color="text.secondary"
            sx={{
              maxWidth: 620,
              lineHeight: 1.75,
              fontSize: { xs: "0.98rem", sm: "1.06rem" },
              mb: 3.5,
            }}
          >
            面向 Linux 与 Android 的高性能 Rust 2024 代理内核。进程内集成双栈 Fake-IP DNS、协议嗅探、LuaJIT 可编程路由、ADTP / DirTLS-REALITY / Hysteria 2 / Shadowsocks 与 WebAPI 控制器。
          </Typography>

          <Stack
            direction="row"
            spacing={1.25}
            sx={{ flexWrap: "wrap", justifyContent: "center", gap: 1.25 }}
          >
            <Button
              component={Link}
              href="/docs/"
              variant="contained"
              startIcon={<MenuBookIcon />}
              sx={{ borderRadius: 2.5, px: 2.5, boxShadow: "none" }}
            >
              阅读文档
            </Button>
            <Button
              component={Link}
              href="/docs/getting-started/configuration/"
              variant="outlined"
              startIcon={<TuneIcon />}
              sx={{ borderRadius: 2.5, px: 2.25 }}
            >
              配置指南
            </Button>
            <Button
              component={Link}
              href="/docs/protocols/adtp/"
              variant="outlined"
              startIcon={<HubIcon />}
              sx={{ borderRadius: 2.5, px: 2.25 }}
            >
              ADTP 协议
            </Button>
            <Button
              component="a"
              href={GITHUB_REPO}
              target="_blank"
              rel="noopener noreferrer"
              variant="text"
              startIcon={<GitHubIcon />}
              sx={{ borderRadius: 2.5, px: 2, color: "text.primary" }}
            >
              GitHub
            </Button>
          </Stack>
        </Box>

        {/* Core Pillars Grid */}
        <Box
          sx={{
            display: "grid",
            gridTemplateColumns: { xs: "1fr", md: "repeat(2, 1fr)" },
            gap: 2,
            mb: 6,
          }}
        >
          {PILLARS.map(({ title, tag, description, href, icon: IconComponent }) => (
            <Card
              key={href}
              variant="outlined"
              sx={{
                borderRadius: 3,
                bgcolor: "background.paper",
                transition: "border-color 180ms ease, transform 180ms ease",
                "&:hover": {
                  borderColor: "primary.main",
                  transform: "translateY(-2px)",
                },
              }}
            >
              <CardActionArea component={Link} href={href} sx={{ height: "100%", alignItems: "flex-start" }}>
                <CardContent sx={{ p: 3, width: "100%" }}>
                  <Stack direction="row" spacing={1.25} sx={{ alignItems: "center", mb: 1.75 }}>
                    <Box
                      sx={{
                        width: 34,
                        height: 34,
                        borderRadius: 2,
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "center",
                        bgcolor: "action.hover",
                        color: "primary.main",
                      }}
                    >
                      <IconComponent sx={{ fontSize: 19 }} />
                    </Box>
                    <Chip size="small" label={tag} variant="outlined" />
                  </Stack>
                  <Typography variant="h6" component="h2" sx={{ fontWeight: 700, mb: 1, color: "text.primary" }}>
                    {title}
                  </Typography>
                  <Typography variant="body2" color="text.secondary" sx={{ lineHeight: 1.7 }}>
                    {description}
                  </Typography>
                </CardContent>
              </CardActionArea>
            </Card>
          ))}
        </Box>

        {/* Quick Start CLI */}
        <Box>
          <Stack
            direction={{ xs: "column", sm: "row" }}
            sx={{
              justifyContent: "space-between",
              alignItems: { xs: "flex-start", sm: "baseline" },
              mb: 1.5,
              gap: 0.75,
            }}
          >
            <Typography variant="h5" component="h2" sx={{ fontWeight: 700 }}>
              快速开始
            </Typography>
            <Typography variant="body2" color="text.secondary">
              Linux 回环校验与启动（详见{" "}
              <Link href="/docs/intro/">项目总览与快速开始</Link>）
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
