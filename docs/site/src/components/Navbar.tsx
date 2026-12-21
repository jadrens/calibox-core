"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  AppBar,
  Box,
  Button,
  Drawer,
  IconButton,
  List,
  ListItem,
  ListItemButton,
  ListItemText,
  Toolbar,
  Typography,
  alpha,
  useTheme,
} from "@mui/material";
import MenuIcon from "@mui/icons-material/Menu";
import CloseIcon from "@mui/icons-material/Close";
import HomeIcon from "@mui/icons-material/Home";
import RocketLaunchIcon from "@mui/icons-material/RocketLaunch";
import TuneIcon from "@mui/icons-material/Tune";
import HubIcon from "@mui/icons-material/Hub";
import SpeedIcon from "@mui/icons-material/Speed";
import GitHubIcon from "@mui/icons-material/GitHub";
import OpenInNewIcon from "@mui/icons-material/OpenInNew";
import ThemeToggle from "./ThemeToggle";
import { DOCS_ICON_SRC, GITHUB_REPO, normalizePathname, SITE_NAME } from "@lib/site";

interface NavItem {
  label: string;
  href: string;
  external?: boolean;
  icon: React.ReactElement<{ sx?: object }>;
  match: (path: string) => boolean;
}

const NAV_ITEMS: NavItem[] = [
  {
    label: "首页",
    href: "/",
    icon: <HomeIcon />,
    match: (path) => path === "/",
  },
  {
    label: "快速上手",
    href: "/docs/guide/overview/",
    icon: <RocketLaunchIcon />,
    match: (path) =>
      path === "/docs/guide/overview" || path === "/docs/guide/quickstart",
  },
  {
    label: "配置手册",
    href: "/docs/config/general/",
    icon: <TuneIcon />,
    match: (path) => path.startsWith("/docs/config/"),
  },
  {
    label: "协议与传输",
    href: "/docs/protocols/adtp/",
    icon: <HubIcon />,
    match: (path) => path.startsWith("/docs/protocols/"),
  },
  {
    label: "性能基准",
    href: "/docs/guide/benchmarks/",
    icon: <SpeedIcon />,
    match: (path) => path.startsWith("/docs/guide/benchmarks"),
  },
  {
    label: "GitHub",
    href: GITHUB_REPO,
    external: true,
    icon: <GitHubIcon />,
    match: () => false,
  },
];

export default function Navbar() {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const rawPathname = usePathname();
  const pathname = normalizePathname(rawPathname ?? "/");
  const theme = useTheme();

  return (
    <>
      <AppBar
        position="sticky"
        color="default"
        elevation={0}
        sx={{
          top: 0,
          zIndex: (t) => t.zIndex.appBar,
          borderBottom: 1,
          borderColor: "divider",
          backdropFilter: "blur(8px)",
          WebkitBackdropFilter: "blur(8px)",
          backgroundColor: alpha(theme.palette.background.default, 0.82),
        }}
      >
        <Toolbar
          sx={{
            px: { xs: 2, sm: 4 },
            display: "flex",
            flexDirection: "row",
            alignItems: "center",
            gap: 1,
            maxWidth: 1440,
            width: "100%",
            mx: "auto",
          }}
        >
          <Box
            component={Link}
            href="/"
            sx={{
              display: "inline-flex",
              alignItems: "center",
              gap: 1.25,
              flexShrink: 0,
              color: "text.primary",
              textDecoration: "none",
              borderRadius: 2,
              pr: 1,
              py: 0.5,
              "&:hover": { color: "primary.main" },
            }}
          >
            <Box
              component="img"
              src={DOCS_ICON_SRC}
              alt="calibox-core"
              sx={{
                width: 30,
                height: 30,
                borderRadius: "8px",
                display: "block",
                flexShrink: 0,
              }}
            />
            <Typography
              variant="subtitle1"
              sx={{
                fontWeight: 700,
                letterSpacing: "-0.02em",
                lineHeight: 1,
                fontFamily: '"Inter", system-ui, sans-serif',
              }}
            >
              {SITE_NAME}
            </Typography>
          </Box>

          {/* Desktop nav */}
          <Box
            component="nav"
            aria-label="主导航"
            sx={{
              display: { xs: "none", md: "flex" },
              gap: 0.5,
              alignItems: "center",
              ml: "auto",
              flexShrink: 0,
              whiteSpace: "nowrap",
            }}
          >
            {NAV_ITEMS.map((item) => {
              const active = item.match(pathname);
              return item.external ? (
                <Button
                  key={item.href}
                  component="a"
                  href={item.href}
                  target="_blank"
                  rel="noopener noreferrer"
                  size="small"
                  endIcon={<OpenInNewIcon sx={{ fontSize: "13px !important", opacity: 0.7 }} />}
                  sx={{
                    color: "text.primary",
                    transition: "background-color 150ms ease, color 150ms ease",
                    "&:hover, &:focus-visible": {
                      color: theme.palette.mode === "dark" ? "primary.light" : "primary.dark",
                      bgcolor: alpha(
                        theme.palette.primary.main,
                        theme.palette.mode === "dark" ? 0.2 : 0.16,
                      ),
                    },
                  }}
                >
                  {item.label}
                </Button>
              ) : (
                <Button
                  key={item.href}
                  component={Link}
                  href={item.href}
                  size="small"
                  aria-current={active ? "page" : undefined}
                  variant={active ? "outlined" : "text"}
                  sx={{
                    transition: "background-color 150ms ease, color 150ms ease, border-color 150ms ease",
                    "&:hover, &:focus-visible": {
                      color: theme.palette.mode === "dark" ? "primary.light" : "primary.dark",
                      bgcolor: alpha(
                        theme.palette.primary.main,
                        theme.palette.mode === "dark" ? 0.2 : 0.16,
                      ),
                      borderColor: "primary.main",
                    },
                  }}
                >
                  {item.label}
                </Button>
              );
            })}
            <ThemeToggle />
          </Box>

          {/* Mobile controls */}
          <Box
            sx={{
              display: { xs: "flex", md: "none" },
              alignItems: "center",
              justifyContent: "flex-end",
              flexGrow: 1,
              gap: 0.5,
            }}
          >
            <ThemeToggle />
            <IconButton
              onClick={() => setDrawerOpen(true)}
              aria-label="打开导航菜单"
              aria-expanded={drawerOpen}
              aria-controls={drawerOpen ? "mobile-navigation" : undefined}
            >
              <MenuIcon />
            </IconButton>
          </Box>
        </Toolbar>
      </AppBar>

      {/* Mobile Drawer */}
      <Drawer
        id="mobile-navigation"
        anchor="right"
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        sx={{
          display: { xs: "block", md: "none" },
          "& .MuiDrawer-paper": {
            width: "100%",
            maxWidth: 320,
            borderRadius: "16px 0 0 16px",
            bgcolor: "background.default",
          },
          "& .MuiBackdrop-root": {
            backgroundColor: "rgba(0,0,0,0.45)",
            backdropFilter: "blur(4px)",
          },
        }}
      >
        <Box sx={{ display: "flex", flexDirection: "column", height: "100%", pt: 2 }}>
          <Box
            sx={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              px: 3,
              pb: 2,
              borderBottom: 1,
              borderColor: "divider",
            }}
          >
            <Box sx={{ display: "flex", alignItems: "center", gap: 1.5, minWidth: 0 }}>
              <Box
                component="img"
                src={DOCS_ICON_SRC}
                alt="calibox-core"
                sx={{ width: 40, height: 40, borderRadius: "10px", display: "block" }}
              />
              <Box sx={{ minWidth: 0 }}>
                <Typography variant="subtitle1" noWrap sx={{ fontWeight: 700, lineHeight: 1.2 }}>
                  {SITE_NAME}
                </Typography>
                <Typography variant="caption" color="text.secondary" noWrap sx={{ display: "block" }}>
                  Rust 代理内核文档
                </Typography>
              </Box>
            </Box>
            <IconButton onClick={() => setDrawerOpen(false)} aria-label="关闭菜单" size="small">
              <CloseIcon />
            </IconButton>
          </Box>

          <List aria-label="移动端导航" sx={{ px: 2, pt: 1.5, flex: 1 }}>
            {NAV_ITEMS.map((item) => {
              const active = item.match(pathname);
              return (
                <ListItem key={item.href} disablePadding sx={{ mb: 0.5 }}>
                  <ListItemButton
                    {...(item.external
                      ? {
                          component: "a" as const,
                          href: item.href,
                          target: "_blank",
                          rel: "noopener noreferrer",
                        }
                      : {
                          component: Link,
                          href: item.href,
                        })}
                    onClick={() => setDrawerOpen(false)}
                    selected={active}
                    aria-current={active ? "page" : undefined}
                    sx={{
                      borderRadius: 2,
                      py: 1.25,
                      "&:hover": {
                        bgcolor: alpha(theme.palette.primary.main, 0.08),
                      },
                    }}
                  >
                    <Box sx={{ display: "flex", alignItems: "center", gap: 2, width: "100%" }}>
                      <Box
                        sx={{
                          width: 38,
                          height: 38,
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "center",
                          borderRadius: 1.5,
                          bgcolor: alpha(theme.palette.primary.main, 0.09),
                          color: "primary.main",
                          flexShrink: 0,
                        }}
                      >
                        {React.cloneElement(item.icon, { sx: { fontSize: 20 } })}
                      </Box>
                      <ListItemText
                        primary={item.label}
                        slotProps={{ primary: { sx: { fontWeight: 500 } } }}
                      />
                    </Box>
                  </ListItemButton>
                </ListItem>
              );
            })}
          </List>
        </Box>
      </Drawer>
    </>
  );
}
