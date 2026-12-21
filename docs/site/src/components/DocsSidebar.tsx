"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  AppBar,
  Box,
  Button,
  Collapse,
  Drawer,
  IconButton,
  InputAdornment,
  List,
  ListItem,
  ListItemButton,
  ListItemText,
  TextField,
  Toolbar,
  Typography,
  alpha,
} from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import MenuBookIcon from "@mui/icons-material/MenuBook";
import SearchIcon from "@mui/icons-material/Search";
import ExpandMoreIcon from "@mui/icons-material/ExpandMore";
import ChevronRightIcon from "@mui/icons-material/ChevronRight";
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
  const activeCategoryId = useMemo(() => {
    for (const group of groups) {
      if (group.docs.some((d) => d.slug === currentSlug)) {
        return group.category.id;
      }
    }
    return groups[0]?.category.id ?? null;
  }, [groups, currentSlug]);

  const [expanded, setExpanded] = useState<Record<string, boolean>>(() => {
    const initial: Record<string, boolean> = {};
    for (const group of groups) {
      initial[group.category.id] = group.category.id === activeCategoryId;
    }
    return initial;
  });

  const [filter, setFilter] = useState("");

  useEffect(() => {
    if (!activeCategoryId) return;
    setExpanded((prev) =>
      prev[activeCategoryId] ? prev : { ...prev, [activeCategoryId]: true },
    );
  }, [activeCategoryId]);

  const normalizedFilter = filter.trim().toLowerCase();

  const visibleGroups = useMemo(() => {
    if (!normalizedFilter) return groups;
    return groups
      .map((group) => ({
        category: group.category,
        docs: group.docs.filter(
          (doc) =>
            doc.title.toLowerCase().includes(normalizedFilter) ||
            doc.slug.toLowerCase().includes(normalizedFilter) ||
            doc.tag.toLowerCase().includes(normalizedFilter) ||
            doc.description.toLowerCase().includes(normalizedFilter) ||
            doc.categoryLabel.toLowerCase().includes(normalizedFilter),
        ),
      }))
      .filter((group) => group.docs.length > 0);
  }, [groups, normalizedFilter]);

  const toggleGroup = (categoryId: string) => {
    setExpanded((prev) => ({ ...prev, [categoryId]: !prev[categoryId] }));
  };

  return (
    <Box
      component="nav"
      aria-label="文档导航"
      sx={{ display: "flex", flexDirection: "column", gap: 1.5 }}
    >
      <TextField
        size="small"
        fullWidth
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        placeholder="筛选文档..."
        aria-label="筛选侧边栏文档"
        sx={{
          "& .MuiOutlinedInput-root": {
            borderRadius: 2,
            fontSize: "0.84rem",
            bgcolor: "background.default",
          },
          "& .MuiOutlinedInput-input": {
            py: 0.75,
          },
        }}
        slotProps={{
          input: {
            startAdornment: (
              <InputAdornment position="start" sx={{ mr: 0.5 }}>
                <SearchIcon sx={{ fontSize: 16, color: "text.secondary" }} />
              </InputAdornment>
            ),
            endAdornment: filter ? (
              <InputAdornment position="end" sx={{ ml: 0.25 }}>
                <IconButton
                  size="small"
                  aria-label="清除筛选"
                  onClick={() => setFilter("")}
                  edge="end"
                  sx={{ p: 0.25 }}
                >
                  <CloseIcon sx={{ fontSize: 14 }} />
                </IconButton>
              </InputAdornment>
            ) : undefined,
          },
        }}
      />

      {visibleGroups.length === 0 ? (
        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ px: 1.25, py: 1, display: "block" }}
        >
          无匹配页面
        </Typography>
      ) : (
        <Box sx={{ display: "flex", flexDirection: "column", gap: 0.75 }}>
          {visibleGroups.map(({ category, docs }) => {
            const isOpen = normalizedFilter ? true : Boolean(expanded[category.id]);
            const hasActive = docs.some((d) => d.slug === currentSlug);

            return (
              <Box key={category.id}>
                <Button
                  fullWidth
                  size="small"
                  onClick={() => toggleGroup(category.id)}
                  aria-expanded={isOpen}
                  sx={{
                    justifyContent: "space-between",
                    alignItems: "center",
                    px: 1,
                    py: 0.5,
                    minHeight: 30,
                    borderRadius: 1.5,
                    textTransform: "none",
                    color: hasActive ? "primary.main" : "text.secondary",
                    fontWeight: 700,
                    fontSize: "0.78rem",
                    letterSpacing: "0.04em",
                    "&:hover": {
                      bgcolor: "action.hover",
                      color: "text.primary",
                    },
                  }}
                >
                  <Box
                    component="span"
                    sx={{ display: "inline-flex", alignItems: "center", gap: 0.75 }}
                  >
                    {category.label}
                    <Box
                      component="span"
                      sx={{
                        fontSize: "0.7rem",
                        fontWeight: 500,
                        color: "text.secondary",
                        opacity: 0.75,
                      }}
                    >
                      {docs.length}
                    </Box>
                  </Box>
                  {isOpen ? (
                    <ExpandMoreIcon sx={{ fontSize: 16, opacity: 0.8 }} />
                  ) : (
                    <ChevronRightIcon sx={{ fontSize: 16, opacity: 0.8 }} />
                  )}
                </Button>

                <Collapse in={isOpen} timeout="auto">
                  <List
                    disablePadding
                    sx={{
                      display: "flex",
                      flexDirection: "column",
                      gap: 0.25,
                      mt: 0.25,
                      pl: 0.75,
                      ml: 1,
                      borderLeft: 1,
                      borderColor: "divider",
                    }}
                  >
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
                              borderRadius: 1.75,
                              py: 0.6,
                              px: 1.1,
                              transition: "background-color 150ms ease, color 150ms ease",
                              bgcolor: active
                                ? alpha(
                                    theme.palette.primary.main,
                                    theme.palette.mode === "dark" ? 0.16 : 0.12,
                                  )
                                : "transparent",
                              "&.Mui-selected": {
                                bgcolor: alpha(
                                  theme.palette.primary.main,
                                  theme.palette.mode === "dark" ? 0.18 : 0.12,
                                ),
                              },
                              "&:hover": {
                                bgcolor: active
                                  ? alpha(
                                      theme.palette.primary.main,
                                      theme.palette.mode === "dark" ? 0.22 : 0.16,
                                    )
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
                                    fontSize: "0.84rem",
                                    fontWeight: active ? 600 : 400,
                                    color: active ? "primary.main" : "text.primary",
                                    lineHeight: 1.38,
                                  },
                                },
                              }}
                            />
                          </ListItemButton>
                        </ListItem>
                      );
                    })}
                  </List>
                </Collapse>
              </Box>
            );
          })}
        </Box>
      )}
    </Box>
  );
}

export function DocsSidebar({
  groups,
  activeSlug,
}: {
  groups: DocGroup[];
  activeSlug?: string;
}) {
  const pathname = normalizePathname(usePathname() ?? "/");
  const currentSlug =
    activeSlug ??
    (pathname.startsWith("/docs/") ? pathname.slice("/docs/".length) : "");

  return (
    <Box
      component="aside"
      sx={(theme) => ({
        width: 248,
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
          文档目录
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
        <AppBar
          position="static"
          color="default"
          elevation={0}
          sx={{ borderBottom: 1, borderColor: "divider" }}
        >
          <Toolbar>
            <Typography variant="subtitle1" sx={{ flexGrow: 1, fontWeight: 700 }}>
              文档目录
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
