"use client";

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
} from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import MenuBookIcon from "@mui/icons-material/MenuBook";
import { normalizePathname } from "@lib/site";
import type { CategoryInfo, DocMeta } from "@lib/docs";

export interface DocGroup {
  category: CategoryInfo;
  docs: DocMeta[];
}

function SidebarContent({
  groups,
  currentSlug,
  onNavigate,
}: {
  groups: DocGroup[];
  currentSlug: string;
  onNavigate?: () => void;
}) {
  return (
    <Box component="nav" aria-label="文档导航" sx={{ display: "flex", flexDirection: "column", gap: 2 }}>
      {groups.map(({ category, docs }) => (
        <Box key={category.id}>
          <Typography
            variant="overline"
            sx={{
              px: 1.25,
              pb: 0.5,
              display: "block",
              color: "text.secondary",
              fontWeight: 700,
              letterSpacing: "0.06em",
              lineHeight: 1.6,
            }}
          >
            {category.label}
          </Typography>
          <List disablePadding sx={{ display: "flex", flexDirection: "column", gap: 0.25 }}>
            {docs.map((doc) => {
              const active = currentSlug === doc.slug;
              return (
                <ListItem key={doc.slug} disablePadding>
                  <ListItemButton
                    component={Link}
                    href={`/docs/${doc.slug}/`}
                    onClick={onNavigate}
                    selected={active}
                    aria-current={active ? "page" : undefined}
                    sx={(theme) => ({
                      borderRadius: 2,
                      py: 0.7,
                      px: 1.25,
                      transition: "background-color 150ms ease, color 150ms ease",
                      bgcolor: active ? alpha(theme.palette.primary.main, theme.palette.mode === "dark" ? 0.16 : 0.12) : "transparent",
                      "&.Mui-selected": {
                        bgcolor: alpha(theme.palette.primary.main, theme.palette.mode === "dark" ? 0.18 : 0.12),
                      },
                      "&:hover": {
                        bgcolor: active
                          ? alpha(theme.palette.primary.main, theme.palette.mode === "dark" ? 0.22 : 0.16)
                          : "action.hover",
                      },
                    })}
                  >
                    <ListItemText
                      primary={doc.title}
                      slotProps={{
                        primary: {
                          variant: "body2",
                          sx: {
                            fontWeight: active ? 600 : 400,
                            color: active ? "primary.main" : "text.primary",
                            lineHeight: 1.4,
                          },
                        },
                      }}
                    />
                  </ListItemButton>
                </ListItem>
              );
            })}
          </List>
        </Box>
      ))}
    </Box>
  );
}

export function DocsSidebar({ groups, activeSlug }: { groups: DocGroup[]; activeSlug?: string }) {
  const pathname = normalizePathname(usePathname() ?? "/");
  const currentSlug =
    activeSlug ??
    (pathname.startsWith("/docs/") ? pathname.slice("/docs/".length) : "");

  return (
    <Box
      component="aside"
      sx={(theme) => ({
        width: 240,
        flexShrink: 0,
        position: "sticky",
        top: 80,
        maxHeight: "calc(100dvh - 104px)",
        overflowY: "auto",
        px: 1.5,
        py: 2,
        bgcolor: alpha(theme.palette.background.paper, 0.75),
        backdropFilter: "blur(16px)",
        WebkitBackdropFilter: "blur(16px)",
        borderRadius: 4,
        border: 1,
        borderColor: "divider",
        display: { xs: "none", lg: "block" },
      })}
    >
      <SidebarContent groups={groups} currentSlug={currentSlug} />
    </Box>
  );
}

export function DocsSidebarMobileBar({
  groups,
  activeSlug,
  open,
  onOpen,
  onClose,
}: {
  groups: DocGroup[];
  activeSlug: string;
  open: boolean;
  onOpen: () => void;
  onClose: () => void;
}) {
  return (
    <>
      <Box sx={{ display: { xs: "flex", lg: "none" }, mb: 2 }}>
        <Button
          size="small"
          variant="outlined"
          startIcon={<MenuBookIcon fontSize="small" />}
          onClick={onOpen}
          sx={{ borderRadius: 2 }}
        >
          文档分类
        </Button>
      </Box>
      <Drawer
        anchor="left"
        open={open}
        onClose={onClose}
        sx={{
          display: { xs: "block", lg: "none" },
          "& .MuiDrawer-paper": {
            width: "min(300px, 88vw)",
            boxSizing: "border-box",
            bgcolor: "background.default",
          },
        }}
      >
        <AppBar position="static" color="default" elevation={0} sx={{ borderBottom: 1, borderColor: "divider" }}>
          <Toolbar>
            <Typography variant="subtitle1" sx={{ flexGrow: 1, fontWeight: 700 }}>
              文档导航
            </Typography>
            <IconButton onClick={onClose} aria-label="关闭文档导航">
              <CloseIcon />
            </IconButton>
          </Toolbar>
        </AppBar>
        <Box sx={{ overflowY: "auto", flexGrow: 1, p: 2 }}>
          <SidebarContent groups={groups} currentSlug={activeSlug} onNavigate={onClose} />
        </Box>
      </Drawer>
    </>
  );
}
