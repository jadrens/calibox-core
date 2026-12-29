"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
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
} from "@mui/material";
import MenuIcon from "@mui/icons-material/Menu";
import CloseIcon from "@mui/icons-material/Close";
import HomeIcon from "@mui/icons-material/Home";
import HubIcon from "@mui/icons-material/Hub";
import SchoolIcon from "@mui/icons-material/School";
import TuneIcon from "@mui/icons-material/Tune";
import MoreHorizIcon from "@mui/icons-material/MoreHoriz";
import GitHubIcon from "@mui/icons-material/GitHub";
import LocaleSwitcher from "./LocaleSwitcher";
import SearchDialog from "./SearchDialog";
import ThemeToggle from "./ThemeToggle";
import { DOCS_ICON_SRC, GITHUB_REPO, normalizePathname, SITE_NAME } from "@lib/site";
import {
  getLocaleFromPathname,
  stripLocalePrefix,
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
  const pathname = normalizePathname(rawPathname ?? "/");
  const locale = getLocaleFromPathname(pathname);
  const logicalPath = stripLocalePrefix(pathname);
  const s = UI_STRINGS[locale].nav;

  const navItems: NavItem[] = [
    {
      label: s.home,
      href: withLocalePath("/", locale),
      icon: <HomeIcon />,
      match: (p) => p === "/",
    },
    {
      label: s.guide,
      href: withLocalePath("/docs/guide/choose/", locale),
      icon: <SchoolIcon />,
      match: (p) => p.startsWith("/docs/guide/"),
    },
    {
      label: s.config,
      href: withLocalePath("/docs/config/overview/", locale),
      icon: <TuneIcon />,
      match: (p) => p.startsWith("/docs/config/"),
    },
    {
      label: s.protocols,
      href: withLocalePath("/docs/protocols/adtp/", locale),
      icon: <HubIcon />,
      match: (p) => p.startsWith("/docs/protocols/"),
    },
    {
      label: s.other,
      href: withLocalePath("/docs/other/benchmarks/", locale),
      icon: <MoreHorizIcon />,
      match: (p) => p.startsWith("/docs/other/"),
    },
  ];

  return (
    <>
      <AppBar
        position="sticky"
        color="transparent"
        elevation={0}
        sx={{
          top: 0,
          zIndex: (t) => t.zIndex.appBar,
          borderBottom: 1,
          borderColor: "divider",
          backdropFilter: "blur(8px)",
          WebkitBackdropFilter: "blur(8px)",
          backgroundColor: "color-mix(in srgb, var(--background) 82%, transparent)",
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

          <Box sx={{ ml: "auto", flexShrink: 0 }}>
            <SearchDialog locale={locale} />
          </Box>

          {/* Desktop nav */}
          <Box
            component="nav"
            aria-label={s.mainNavAria}
            sx={{
              display: { xs: "none", md: "flex" },
              gap: 0.5,
              alignItems: "center",
              ml: 1,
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
                  variant="text"
                  sx={{
                    color: active ? "primary.main" : "text.primary",
                    fontWeight: active ? 600 : 400,
                    bgcolor: active ? "action.selected" : undefined,
                    transition:
                      "background-color 150ms ease, color 150ms ease, border-color 150ms ease",
                    "&:hover, &:focus-visible": {
                      color: "primary.dark",
                      bgcolor: "color-mix(in srgb, var(--primary) 16%, transparent)",
                      "html[data-theme='dark'] &": {
                        color: "primary.light",
                        bgcolor: "color-mix(in srgb, var(--primary) 20%, transparent)",
                      },
                      borderColor: "primary.main",
                    },
                  }}
                >
                  {item.label}
                </Button>
              );
            })}
            <LocaleSwitcher />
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
              gap: 0.5,
            }}
          >
            <LocaleSwitcher />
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
                <Typography variant="caption" color="textSecondary" noWrap sx={{ display: "block" }}>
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
                        bgcolor: "color-mix(in srgb, var(--primary) 8%, transparent)",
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
                          bgcolor: "color-mix(in srgb, var(--primary) 9%, transparent)",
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
