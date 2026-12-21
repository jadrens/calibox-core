"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  AppBar,
  Box,
  Button,
  Divider,
  Drawer,
  IconButton,
  List,
  ListItem,
  ListItemButton,
  ListItemText,
  Toolbar,
  Tooltip,
  Typography,
  alpha,
  useTheme,
} from "@mui/material";
import MenuIcon from "@mui/icons-material/Menu";
import CloseIcon from "@mui/icons-material/Close";
import HomeIcon from "@mui/icons-material/Home";
import HubIcon from "@mui/icons-material/Hub";
import TuneIcon from "@mui/icons-material/Tune";
import MoreHorizIcon from "@mui/icons-material/MoreHoriz";
import GitHubIcon from "@mui/icons-material/GitHub";
import TranslateIcon from "@mui/icons-material/Translate";
import ThemeToggle from "./ThemeToggle";
import { DOCS_ICON_SRC, GITHUB_REPO, normalizePathname, SITE_NAME } from "@lib/site";
import {
  getLocaleFromPathname,
  stripLocalePrefix,
  switchLocalePath,
  UI_STRINGS,
  withLocalePath,
} from "@lib/i18n";

interface NavItem {
  label: string;
  href: string;
  icon: React.ReactElement<{ sx?: object }>;
  match: (logicalPath: string) => boolean;
}

export default function Navbar() {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const rawPathname = usePathname();
  const router = useRouter();
  const pathname = normalizePathname(rawPathname ?? "/");
  const locale = getLocaleFromPathname(pathname);
  const logicalPath = stripLocalePrefix(pathname);
  const otherLocale = locale === "zh" ? "en" : "zh";
  const s = UI_STRINGS[locale].nav;
  const theme = useTheme();

  const navItems: NavItem[] = [
    {
      label: s.home,
      href: withLocalePath("/", locale),
      icon: <HomeIcon />,
      match: (p) => p === "/",
    },
    {
      label: s.protocols,
      href: withLocalePath("/docs/protocols/adtp/", locale),
      icon: <HubIcon />,
      match: (p) => p.startsWith("/docs/protocols/"),
    },
    {
      label: s.config,
      href: withLocalePath("/docs/config/overview/", locale),
      icon: <TuneIcon />,
      match: (p) => p.startsWith("/docs/config/"),
    },
    {
      label: s.other,
      href: withLocalePath("/docs/other/benchmarks/", locale),
      icon: <MoreHorizIcon />,
      match: (p) => p.startsWith("/docs/other/"),
    },
  ];

  const handleLocaleSwitch = () => {
    const hash = typeof window !== "undefined" ? window.location.hash : "";
    const target = switchLocalePath(pathname, otherLocale) + hash;
    setDrawerOpen(false);
    router.push(target);
  };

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
            maxWidth: 1520,
            width: "100%",
            mx: "auto",
          }}
        >
          <Box
            component={Link}
            href={withLocalePath("/", locale)}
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
                width: 28,
                height: 28,
                borderRadius: "7px",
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
            aria-label={s.mainNavAria}
            sx={{
              display: { xs: "none", md: "flex" },
              gap: 0.5,
              alignItems: "center",
              ml: "auto",
              flexShrink: 0,
              whiteSpace: "nowrap",
            }}
          >
            {navItems.map((item) => {
              const active = item.match(logicalPath);
              return (
                <Button
                  key={item.href}
                  component={Link}
                  href={item.href}
                  size="small"
                  aria-current={active ? "page" : undefined}
                  variant={active ? "outlined" : "text"}
                  sx={{
                    transition:
                      "background-color 150ms ease, color 150ms ease, border-color 150ms ease",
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
            <Tooltip title={s.switchAria}>
              <Button
                onClick={handleLocaleSwitch}
                size="small"
                aria-label={s.switchAria}
                startIcon={<TranslateIcon sx={{ fontSize: 15 }} />}
                sx={{
                  ml: 0.5,
                  minWidth: 0,
                  px: 1,
                  color: "text.secondary",
                  textTransform: "none",
                  fontSize: "0.8rem",
                  "&:hover": { color: "primary.main" },
                }}
              >
                {s.switchLabel}
              </Button>
            </Tooltip>
            <Tooltip title="GitHub">
              <IconButton
                component="a"
                href={GITHUB_REPO}
                target="_blank"
                rel="noopener noreferrer"
                aria-label="GitHub"
                size="small"
                sx={{
                  color: "text.primary",
                  "&:hover": { color: "primary.main" },
                }}
              >
                <GitHubIcon fontSize="small" />
              </IconButton>
            </Tooltip>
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
            <Button
              onClick={handleLocaleSwitch}
              size="small"
              aria-label={s.switchAria}
              sx={{ minWidth: 0, px: 1, color: "text.secondary", textTransform: "none" }}
            >
              {s.switchLabel}
            </Button>
            <ThemeToggle />
            <IconButton
              onClick={() => setDrawerOpen(true)}
              aria-label={s.menuAria}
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
                sx={{ width: 38, height: 38, borderRadius: "10px", display: "block" }}
              />
              <Box sx={{ minWidth: 0 }}>
                <Typography variant="subtitle1" noWrap sx={{ fontWeight: 700, lineHeight: 1.2 }}>
                  {SITE_NAME}
                </Typography>
                <Typography variant="caption" color="text.secondary" noWrap sx={{ display: "block" }}>
                  {s.drawerSubtitle}
                </Typography>
              </Box>
            </Box>
            <IconButton onClick={() => setDrawerOpen(false)} aria-label={s.closeAria} size="small">
              <CloseIcon />
            </IconButton>
          </Box>

          <List sx={{ px: 2, pt: 1.5, flex: 1 }}>
            {navItems.map((item) => {
              const active = item.match(logicalPath);
              return (
                <ListItem key={item.href} disablePadding sx={{ mb: 0.5 }}>
                  <ListItemButton
                    component={Link}
                    href={item.href}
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
                          width: 36,
                          height: 36,
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "center",
                          borderRadius: 1.5,
                          bgcolor: alpha(theme.palette.primary.main, 0.09),
                          color: "primary.main",
                          flexShrink: 0,
                        }}
                      >
                        {React.cloneElement(item.icon, { sx: { fontSize: 19 } })}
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

          <Divider />
          <List sx={{ px: 2, py: 1.25 }}>
            <ListItem disablePadding>
              <ListItemButton
                component="a"
                href={GITHUB_REPO}
                target="_blank"
                rel="noopener noreferrer"
                onClick={() => setDrawerOpen(false)}
                sx={{ borderRadius: 2, py: 1 }}
              >
                <Box sx={{ display: "flex", alignItems: "center", gap: 2, width: "100%" }}>
                  <GitHubIcon sx={{ color: "text.secondary" }} />
                  <ListItemText primary="GitHub" slotProps={{ primary: { sx: { fontWeight: 500 } } }} />
                </Box>
              </ListItemButton>
            </ListItem>
          </List>
        </Box>
      </Drawer>
    </>
  );
}
