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
import type { CategoryInfo, DocCategory, DocMeta } from "@lib/docs";

export interface DocGroup {
  category: CategoryInfo;
  docs: DocMeta[];
}

interface SidebarLeaf {
  label: string;
  href: string;
  slug: string;
  hash?: string;
}

const CONFIG_TOP_ITEMS: readonly SidebarLeaf[] = [
  { label: "配置概览", href: "/docs/config/overview/", slug: "config/overview" },
  { label: "config / 内核配置", href: "/docs/config/config/", slug: "config/config" },
  { label: "perf / 性能", href: "/docs/config/perf/", slug: "config/perf" },
  { label: "stats / 流量统计", href: "/docs/config/stats/", slug: "config/stats" },
  { label: "users / 用户", href: "/docs/config/users/", slug: "config/users" },
  { label: "api / 控制接口", href: "/docs/config/api/", slug: "config/api" },
  { label: "dns / 域名解析", href: "/docs/config/dns/", slug: "config/dns" },
  { label: "tun / 虚拟网卡", href: "/docs/config/tun/", slug: "config/tun" },
  { label: "route / 路由", href: "/docs/config/route/", slug: "config/route" },
  { label: "groups / 组", href: "/docs/config/group/", slug: "config/group" },
  { label: "sniffer / 嗅探", href: "/docs/config/sniffer/", slug: "config/sniffer" },
  { label: "mitm / 重写", href: "/docs/config/mitm/", slug: "config/mitm" },
  { label: "capture / 抓包", href: "/docs/config/capture/", slug: "config/capture" },
];

const INBOUNDS_ITEMS: readonly SidebarLeaf[] = [
  { label: "公共字段", href: "/docs/config/inbounds/", slug: "config/inbounds", hash: "" },
  { label: "HTTP", href: "/docs/config/inbounds/#http", slug: "config/inbounds", hash: "http" },
  { label: "HTTPS", href: "/docs/config/inbounds/#https", slug: "config/inbounds", hash: "https" },
  { label: "SOCKS5", href: "/docs/config/inbounds/#socks5", slug: "config/inbounds", hash: "socks5" },
  { label: "Mixed", href: "/docs/config/inbounds/#mixed", slug: "config/inbounds", hash: "mixed" },
  { label: "TPROXY", href: "/docs/config/inbounds/#tproxy", slug: "config/inbounds", hash: "tproxy" },
  { label: "Shadowsocks", href: "/docs/protocols/shadowsocks/", slug: "protocols/shadowsocks" },
  { label: "Hysteria 2", href: "/docs/protocols/hysteria2/", slug: "protocols/hysteria2" },
  { label: "VLESS / DirTLS", href: "/docs/protocols/dirtls/", slug: "protocols/dirtls" },
  { label: "ADTP", href: "/docs/protocols/adtp/", slug: "protocols/adtp" },
];

const OUTBOUNDS_ITEMS: readonly SidebarLeaf[] = [
  { label: "公共字段", href: "/docs/config/outbounds/", slug: "config/outbounds", hash: "" },
  { label: "Direct", href: "/docs/config/outbounds/#direct", slug: "config/outbounds", hash: "direct" },
  { label: "Reject", href: "/docs/config/outbounds/#reject", slug: "config/outbounds", hash: "reject" },
  { label: "HTTP", href: "/docs/config/outbounds/#http", slug: "config/outbounds", hash: "http" },
  { label: "HTTPS", href: "/docs/config/outbounds/#https", slug: "config/outbounds", hash: "https" },
  { label: "SOCKS5", href: "/docs/config/outbounds/#socks5", slug: "config/outbounds", hash: "socks5" },
  { label: "Shadowsocks", href: "/docs/protocols/shadowsocks/", slug: "protocols/shadowsocks" },
  { label: "Hysteria 2", href: "/docs/protocols/hysteria2/", slug: "protocols/hysteria2" },
  { label: "VLESS / DirTLS", href: "/docs/protocols/dirtls/", slug: "protocols/dirtls" },
  { label: "ADTP", href: "/docs/protocols/adtp/", slug: "protocols/adtp" },
];

function inferActiveCategory(slug: string): DocCategory {
  if (slug.startsWith("protocols/")) return "protocols";
  if (slug.startsWith("other/")) return "other";
  return "config";
}

function isLeafActive(leaf: SidebarLeaf, currentSlug: string, currentHash: string): boolean {
  if (currentSlug !== leaf.slug) return false;
  if (leaf.hash === undefined) return true;
  if (leaf.hash === "") return currentHash === "";
  return currentHash === leaf.hash;
}

function SidebarLinkRow({
  label,
  href,
  active,
  subtitle,
  onNavigate,
  onHashClick,
}: {
  label: string;
  href: string;
  active: boolean;
  subtitle?: string;
  onNavigate?: () => void;
  onHashClick?: (hash: string) => void;
}) {
  const handleClick = (e: React.MouseEvent<HTMLAnchorElement>) => {
    if (onHashClick) {
      const idx = href.indexOf("#");
      const hash = idx >= 0 ? href.slice(idx + 1) : "";
      const targetId = decodeURIComponent(hash);
      onHashClick(targetId);
      if (targetId) {
        const el = document.getElementById(targetId);
        if (el) {
          e.preventDefault();
          el.scrollIntoView({
            behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches
              ? "instant"
              : "smooth",
            block: "start",
          });
          window.history.pushState(window.history.state, "", `#${encodeURIComponent(targetId)}`);
        }
      } else {
        e.preventDefault();
        window.scrollTo({
          top: 0,
          behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches
            ? "instant"
            : "smooth",
        });
        window.history.pushState(window.history.state, "", window.location.pathname);
      }
    }
    onNavigate?.();
  };

  return (
    <ListItem disablePadding sx={{ minWidth: 0 }}>
      <ListItemButton
        component={Link}
        href={href}
        onClick={handleClick}
        selected={active}
        aria-current={active ? "page" : undefined}
        sx={(theme) => ({
          minWidth: 0,
          borderRadius: 1.75,
          py: 0.55,
          px: 1.1,
          transition: "background-color 150ms ease, color 150ms ease",
          bgcolor: active
            ? alpha(theme.palette.primary.main, theme.palette.mode === "dark" ? 0.16 : 0.12)
            : "transparent",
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
          primary={label}
          secondary={subtitle}
          sx={{ minWidth: 0, my: 0 }}
          slotProps={{
            primary: {
              variant: "body2",
              sx: {
                fontSize: "0.84rem",
                fontWeight: active ? 600 : 400,
                color: active ? "primary.main" : "text.primary",
                lineHeight: 1.38,
                overflowWrap: "anywhere",
              },
            },
            secondary: subtitle
              ? {
                  variant: "caption",
                  sx: {
                    fontSize: "0.7rem",
                    color: "text.secondary",
                    lineHeight: 1.25,
                  },
                }
              : undefined,
          }}
        />
      </ListItemButton>
    </ListItem>
  );
}

function CollapsibleProtocolGroup({
  title,
  items,
  expanded,
  onToggle,
  currentSlug,
  currentHash,
  onHashChange,
  onNavigate,
}: {
  title: string;
  items: readonly SidebarLeaf[];
  expanded: boolean;
  onToggle: () => void;
  currentSlug: string;
  currentHash: string;
  onHashChange: (hash: string) => void;
  onNavigate?: () => void;
}) {
  const hasActive = items.some((item) => currentSlug === item.slug && item.hash !== undefined);

  return (
    <Box>
      <Button
        fullWidth
        size="small"
        onClick={onToggle}
        aria-expanded={expanded}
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
          fontSize: "0.8rem",
          letterSpacing: "0.02em",
          "&:hover": {
            bgcolor: "action.hover",
            color: "text.primary",
          },
        }}
      >
        <Box component="span">{title}</Box>
        {expanded ? (
          <ExpandMoreIcon sx={{ fontSize: 16, opacity: 0.8 }} />
        ) : (
          <ChevronRightIcon sx={{ fontSize: 16, opacity: 0.8 }} />
        )}
      </Button>

      <Collapse in={expanded} timeout="auto">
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
          {items.map((item) => (
            <SidebarLinkRow
              key={`${title}-${item.href}`}
              label={item.label}
              href={item.href}
              active={isLeafActive(item, currentSlug, currentHash)}
              onNavigate={onNavigate}
              onHashClick={currentSlug === item.slug ? onHashChange : undefined}
            />
          ))}
        </List>
      </Collapse>
    </Box>
  );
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
  const activeCategory = inferActiveCategory(currentSlug);
  const [filter, setFilter] = useState("");
  const [currentHash, setCurrentHash] = useState("");
  const [inboundsOpen, setInboundsOpen] = useState(true);
  const [outboundsOpen, setOutboundsOpen] = useState(true);

  useEffect(() => {
    const syncHash = () => {
      const raw = window.location.hash.replace(/^#/, "");
      try {
        setCurrentHash(decodeURIComponent(raw));
      } catch {
        setCurrentHash(raw);
      }
    };
    syncHash();
    window.addEventListener("hashchange", syncHash);
    return () => window.removeEventListener("hashchange", syncHash);
  }, [currentSlug]);

  const normalizedFilter = filter.trim().toLowerCase();

  const searchResults = useMemo(() => {
    if (!normalizedFilter) return [];
    const matches: DocMeta[] = [];
    for (const group of groups) {
      for (const doc of group.docs) {
        if (
          doc.title.toLowerCase().includes(normalizedFilter) ||
          doc.slug.toLowerCase().includes(normalizedFilter) ||
          doc.tag.toLowerCase().includes(normalizedFilter) ||
          doc.description.toLowerCase().includes(normalizedFilter) ||
          doc.categoryLabel.toLowerCase().includes(normalizedFilter)
        ) {
          matches.push(doc);
        }
      }
    }
    return matches;
  }, [groups, normalizedFilter]);

  const activeDocs = useMemo(() => {
    return groups.find((g) => g.category.id === activeCategory)?.docs ?? [];
  }, [groups, activeCategory]);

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

      {normalizedFilter ? (
        searchResults.length === 0 ? (
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ px: 1.25, py: 1, display: "block" }}
          >
            无匹配页面
          </Typography>
        ) : (
          <List disablePadding sx={{ display: "flex", flexDirection: "column", gap: 0.35 }}>
            {searchResults.map((doc) => (
              <SidebarLinkRow
                key={doc.slug}
                label={doc.title}
                subtitle={doc.categoryLabel}
                href={`/docs/${doc.slug}/`}
                active={currentSlug === doc.slug}
                onNavigate={onNavigate}
              />
            ))}
          </List>
        )
      ) : activeCategory === "config" ? (
        <Box sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
          <List disablePadding sx={{ display: "flex", flexDirection: "column", gap: 0.25 }}>
            {CONFIG_TOP_ITEMS.map((item) => (
              <SidebarLinkRow
                key={item.slug}
                label={item.label}
                href={item.href}
                active={currentSlug === item.slug}
                onNavigate={onNavigate}
              />
            ))}
          </List>

          <CollapsibleProtocolGroup
            title="inbounds / 入站"
            items={INBOUNDS_ITEMS}
            expanded={inboundsOpen}
            onToggle={() => setInboundsOpen((prev) => !prev)}
            currentSlug={currentSlug}
            currentHash={currentHash}
            onHashChange={setCurrentHash}
            onNavigate={onNavigate}
          />

          <CollapsibleProtocolGroup
            title="outbounds / 出站"
            items={OUTBOUNDS_ITEMS}
            expanded={outboundsOpen}
            onToggle={() => setOutboundsOpen((prev) => !prev)}
            currentSlug={currentSlug}
            currentHash={currentHash}
            onHashChange={setCurrentHash}
            onNavigate={onNavigate}
          />
        </Box>
      ) : (
        <List disablePadding sx={{ display: "flex", flexDirection: "column", gap: 0.25 }}>
          {activeDocs.map((doc) => (
            <SidebarLinkRow
              key={doc.slug}
              label={doc.title}
              href={`/docs/${doc.slug}/`}
              active={currentSlug === doc.slug}
              onNavigate={onNavigate}
            />
          ))}
        </List>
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
    activeSlug ?? (pathname.startsWith("/docs/") ? pathname.slice("/docs/".length) : "");

  return (
    <Box
      component="aside"
      sx={(theme) => ({
        width: "100%",
        minWidth: 0,
        overflowX: "hidden",
        boxSizing: "border-box",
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
