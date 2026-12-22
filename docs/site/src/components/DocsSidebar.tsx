"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  AppBar,
  Box,
  Button,
  Collapse,
  Divider,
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
import ChevronRightIcon from "@mui/icons-material/ChevronRight";
import DashboardIcon from "@mui/icons-material/DashboardOutlined";
import TuneIcon from "@mui/icons-material/TuneOutlined";
import SpeedIcon from "@mui/icons-material/SpeedOutlined";
import BarChartIcon from "@mui/icons-material/BarChartOutlined";
import PeopleIcon from "@mui/icons-material/PeopleOutlined";
import ApiIcon from "@mui/icons-material/ApiOutlined";
import DnsIcon from "@mui/icons-material/DnsOutlined";
import SettingsEthernetIcon from "@mui/icons-material/SettingsEthernetOutlined";
import AltRouteIcon from "@mui/icons-material/AltRouteOutlined";
import AccountTreeIcon from "@mui/icons-material/AccountTreeOutlined";
import ManageSearchIcon from "@mui/icons-material/ManageSearchOutlined";
import SwapHorizIcon from "@mui/icons-material/SwapHorizOutlined";
import RadarIcon from "@mui/icons-material/RadarOutlined";
import NetworkCheckIcon from "@mui/icons-material/NetworkCheck";
import LoginIcon from "@mui/icons-material/LoginOutlined";
import LogoutIcon from "@mui/icons-material/LogoutOutlined";
import type { SvgIconComponent } from "@mui/icons-material";
import { normalizePathname } from "@lib/site";
import type { CategoryInfo, DocCategory, DocMeta } from "@lib/docs";
import { stripLocalePrefix, UI_STRINGS, withLocalePath, type Locale } from "@lib/i18n";

export interface DocGroup {
  category: CategoryInfo;
  docs: DocMeta[];
}

interface SidebarLeaf {
  label: string;
  href: string;
  slug: string;
  hash?: string;
  hint?: string;
  mono?: boolean;
  icon?: SvgIconComponent;
}

const CONFIG_KEYS: readonly { key: string; slug: string; zh: string; icon: SvgIconComponent }[] = [
  { key: "config", slug: "config", zh: "内核配置", icon: TuneIcon },
  { key: "perf", slug: "perf", zh: "性能", icon: SpeedIcon },
  { key: "stats", slug: "stats", zh: "流量统计", icon: BarChartIcon },
  { key: "users", slug: "users", zh: "用户", icon: PeopleIcon },
  { key: "api", slug: "api", zh: "控制接口", icon: ApiIcon },
  { key: "dns", slug: "dns", zh: "域名解析", icon: DnsIcon },
  { key: "tun", slug: "tun", zh: "虚拟网卡", icon: SettingsEthernetIcon },
  { key: "route", slug: "route", zh: "路由", icon: AltRouteIcon },
  { key: "qos", slug: "qos", zh: "带宽调度", icon: NetworkCheckIcon },
  { key: "groups", slug: "group", zh: "组", icon: AccountTreeIcon },
  { key: "sniffer", slug: "sniffer", zh: "嗅探", icon: ManageSearchIcon },
  { key: "mitm", slug: "mitm", zh: "重写", icon: SwapHorizIcon },
  { key: "capture", slug: "capture", zh: "抓包", icon: RadarIcon },
];

function getConfigTopItems(locale: Locale): readonly SidebarLeaf[] {
  const s = UI_STRINGS[locale].sidebar;
  const p = (path: string) => withLocalePath(path, locale);
  return [
    { label: s.overview, href: p("/docs/config/overview/"), slug: "config/overview", icon: DashboardIcon },
    ...CONFIG_KEYS.map((k) => ({
      label: k.key,
      icon: k.icon,
      hint: locale === "zh" ? k.zh : undefined,
      mono: true,
      href: p(`/docs/config/${k.slug}/`),
      slug: `config/${k.slug}`,
    })),
  ];
}

function getInboundsItems(locale: Locale): readonly SidebarLeaf[] {
  const s = UI_STRINGS[locale].sidebar;
  const p = (path: string) => withLocalePath(path, locale);
  return [
    { label: s.commonFields, href: p("/docs/config/inbounds/"), slug: "config/inbounds", hash: "" },
    { label: "HTTP", href: p("/docs/config/inbounds/#http"), slug: "config/inbounds", hash: "http" },
    { label: "HTTPS", href: p("/docs/config/inbounds/#https"), slug: "config/inbounds", hash: "https" },
    { label: "SOCKS5", href: p("/docs/config/inbounds/#socks5"), slug: "config/inbounds", hash: "socks5" },
    { label: "Mixed", href: p("/docs/config/inbounds/#mixed"), slug: "config/inbounds", hash: "mixed" },
    { label: "TPROXY", href: p("/docs/config/inbounds/#tproxy"), slug: "config/inbounds", hash: "tproxy" },
    { label: "Shadowsocks", href: p("/docs/config/inbounds/#shadowsocks"), slug: "config/inbounds", hash: "shadowsocks" },
    { label: "Hysteria 2", href: p("/docs/config/inbounds/#hysteria-2"), slug: "config/inbounds", hash: "hysteria-2" },
    { label: "VLESS", href: p("/docs/config/inbounds/#vless"), slug: "config/inbounds", hash: "vless" },
    { label: "ADTP", href: p("/docs/config/inbounds/#adtp"), slug: "config/inbounds", hash: "adtp" },
  ];
}

function getOutboundsItems(locale: Locale): readonly SidebarLeaf[] {
  const s = UI_STRINGS[locale].sidebar;
  const p = (path: string) => withLocalePath(path, locale);
  return [
    { label: s.commonFields, href: p("/docs/config/outbounds/"), slug: "config/outbounds", hash: "" },
    { label: "Direct", href: p("/docs/config/outbounds/#direct"), slug: "config/outbounds", hash: "direct" },
    { label: "Reject", href: p("/docs/config/outbounds/#reject"), slug: "config/outbounds", hash: "reject" },
    { label: "HTTP", href: p("/docs/config/outbounds/#http"), slug: "config/outbounds", hash: "http" },
    { label: "HTTPS", href: p("/docs/config/outbounds/#https"), slug: "config/outbounds", hash: "https" },
    { label: "SOCKS5", href: p("/docs/config/outbounds/#socks5"), slug: "config/outbounds", hash: "socks5" },
    { label: "Shadowsocks", href: p("/docs/config/outbounds/#shadowsocks"), slug: "config/outbounds", hash: "shadowsocks" },
    { label: "Hysteria 2", href: p("/docs/config/outbounds/#hysteria-2"), slug: "config/outbounds", hash: "hysteria-2" },
    { label: "VLESS", href: p("/docs/config/outbounds/#vless"), slug: "config/outbounds", hash: "vless" },
    { label: "ADTP", href: p("/docs/config/outbounds/#adtp"), slug: "config/outbounds", hash: "adtp" },
  ];
}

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

const MONO_FONT = '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace';

function SidebarLinkRow({
  label,
  href,
  active,
  subtitle,
  hint,
  mono,
  icon: Icon,
  onNavigate,
  onHashClick,
}: {
  label: string;
  href: string;
  active: boolean;
  subtitle?: string;
  hint?: string;
  mono?: boolean;
  icon?: SvgIconComponent;
  onNavigate?: () => void;
  onHashClick?: (hash: string) => void;
}) {
  const handleClick = (e: React.MouseEvent<HTMLAnchorElement>) => {
    if (onHashClick) {
      const idx = href.indexOf("#");
      const hash = idx >= 0 ? href.slice(idx + 1) : "";
      const targetId = decodeURIComponent(hash);
      onHashClick(targetId);
      const behavior: ScrollBehavior = window.matchMedia("(prefers-reduced-motion: reduce)").matches
        ? "instant"
        : "smooth";
      if (targetId) {
        const el = document.getElementById(targetId);
        if (el) {
          e.preventDefault();
          el.scrollIntoView({ behavior, block: "start" });
          window.history.pushState(window.history.state, "", `#${encodeURIComponent(targetId)}`);
        }
      } else {
        e.preventDefault();
        window.scrollTo({ top: 0, behavior });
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
          position: "relative",
          minWidth: 0,
          borderRadius: 1.5,
          py: 0.6,
          pl: 1.5,
          pr: 1,
          gap: 1,
          alignItems: Icon ? "center" : "baseline",
          transition: "background-color 120ms ease, color 120ms ease",
          color: active ? "primary.main" : "text.secondary",
          "&::before": {
            content: '""',
            position: "absolute",
            left: 0,
            top: 6,
            bottom: 6,
            width: 3,
            borderRadius: 2,
            bgcolor: "primary.main",
            opacity: active ? 1 : 0,
            transition: "opacity 120ms ease",
          },
          "&.Mui-selected, &.Mui-selected:hover": {
            bgcolor: alpha(theme.palette.primary.main, theme.palette.mode === "dark" ? 0.12 : 0.08),
          },
          "&:hover": {
            bgcolor: "action.hover",
            color: active ? "primary.main" : "text.primary",
          },
        })}
      >
        {Icon ? (
          <Icon
            sx={{
              fontSize: 17,
              flexShrink: 0,
              opacity: active ? 1 : 0.7,
              color: "inherit",
            }}
          />
        ) : null}
        <Box sx={{ minWidth: 0, flex: 1 }}>
          <Box
            component="span"
            sx={{
              display: "block",
              fontFamily: mono ? MONO_FONT : undefined,
              fontSize: mono ? "0.8rem" : "0.85rem",
              fontWeight: active ? 600 : 450,
              lineHeight: 1.5,
              color: "inherit",
              overflowWrap: "anywhere",
            }}
          >
            {label}
          </Box>
          {subtitle ? (
            <Box
              component="span"
              sx={{ display: "block", fontSize: "0.7rem", color: "text.disabled", lineHeight: 1.3 }}
            >
              {subtitle}
            </Box>
          ) : null}
        </Box>
        {hint ? (
          <Box
            component="span"
            sx={{
              flexShrink: 0,
              fontSize: "0.75rem",
              color: active ? "primary.main" : "text.disabled",
              opacity: active ? 0.8 : 1,
              whiteSpace: "nowrap",
            }}
          >
            {hint}
          </Box>
        ) : null}
      </ListItemButton>
    </ListItem>
  );
}

function CollapsibleProtocolGroup({
  title,
  hint,
  icon: Icon,
  items,
  expanded,
  onToggle,
  currentSlug,
  currentHash,
  onHashChange,
  onNavigate,
}: {
  title: string;
  hint?: string;
  icon?: SvgIconComponent;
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
          justifyContent: "flex-start",
          alignItems: "center",
          gap: 0.75,
          pl: 0.75,
          pr: 1,
          py: 0.5,
          minHeight: 32,
          borderRadius: 1.5,
          textTransform: "none",
          color: hasActive ? "text.secondary" : "text.disabled",
          "&:hover": { bgcolor: "action.hover", color: "text.primary" },
        }}
      >
        <ChevronRightIcon
          sx={{
            fontSize: 16,
            opacity: 0.7,
            transform: expanded ? "rotate(90deg)" : "none",
            transition: "transform 150ms ease",
          }}
        />
        {Icon ? <Icon sx={{ fontSize: 16, opacity: 0.8 }} /> : null}
        <Box
          component="span"
          sx={{
            fontSize: "0.7rem",
            fontWeight: 600,
            letterSpacing: "0.08em",
            textTransform: "uppercase",
            flex: 1,
            textAlign: "left",
          }}
        >
          {title}
        </Box>
        {hint ? (
          <Box component="span" sx={{ fontSize: "0.75rem", color: "text.disabled", fontWeight: 400 }}>
            {hint}
          </Box>
        ) : null}
      </Button>

      <Collapse in={expanded} timeout="auto">
        <List
          disablePadding
          sx={{
            display: "flex",
            flexDirection: "column",
            gap: 0.125,
            mt: 0.25,
            ml: 1.25,
            pl: 0.5,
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

function SectionLabel({ children }: { children: React.ReactNode }) {
  return (
    <Typography
      component="div"
      sx={{
        px: 1.5,
        pt: 0.5,
        fontSize: "0.7rem",
        fontWeight: 600,
        letterSpacing: "0.08em",
        textTransform: "uppercase",
        color: "text.disabled",
      }}
    >
      {children}
    </Typography>
  );
}

function SidebarContent({
  groups,
  currentSlug,
  locale,
  onNavigate,
}: {
  groups: DocGroup[];
  currentSlug: string;
  locale: Locale;
  onNavigate?: () => void;
}) {
  const s = UI_STRINGS[locale].sidebar;
  const activeCategory = inferActiveCategory(currentSlug);
  const [filter, setFilter] = useState("");
  const [currentHash, setCurrentHash] = useState("");
  const [inboundsOpen, setInboundsOpen] = useState(true);
  const [outboundsOpen, setOutboundsOpen] = useState(true);

  const configTopItems = useMemo(() => getConfigTopItems(locale), [locale]);
  const inboundsItems = useMemo(() => getInboundsItems(locale), [locale]);
  const outboundsItems = useMemo(() => getOutboundsItems(locale), [locale]);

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
      aria-label={s.navAria}
      sx={{ display: "flex", flexDirection: "column", gap: 1.5 }}
    >
      <TextField
        size="small"
        fullWidth
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        placeholder={s.filterPlaceholder}
        aria-label={s.filterAria}
        sx={{
          "& .MuiOutlinedInput-root": {
            borderRadius: 2,
            fontSize: "0.84rem",
            bgcolor: "action.hover",
            "& fieldset": { borderColor: "transparent" },
            "&:hover fieldset": { borderColor: "divider" },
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
                  aria-label={s.clearAria}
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
            {s.noMatches}
          </Typography>
        ) : (
          <List disablePadding sx={{ display: "flex", flexDirection: "column", gap: 0.35 }}>
            {searchResults.map((doc) => (
              <SidebarLinkRow
                key={doc.slug}
                label={doc.title}
                subtitle={doc.categoryLabel}
                href={withLocalePath(`/docs/${doc.slug}/`, locale)}
                active={currentSlug === doc.slug}
                onNavigate={onNavigate}
              />
            ))}
          </List>
        )
      ) : activeCategory === "config" ? (
        <Box sx={{ display: "flex", flexDirection: "column", gap: 0.75 }}>
          <SectionLabel>{s.configSection}</SectionLabel>
          <List disablePadding sx={{ display: "flex", flexDirection: "column", gap: 0.125 }}>
            {configTopItems.map((item) => (
              <SidebarLinkRow
                key={item.slug}
                label={item.label}
                hint={item.hint}
                mono={item.mono}
                icon={item.icon}
                href={item.href}
                active={currentSlug === item.slug}
                onNavigate={onNavigate}
              />
            ))}
          </List>

          <Divider sx={{ my: 0.75 }} />

          <CollapsibleProtocolGroup
            title={s.inboundsGroup}
            hint={s.inboundsHint}
            icon={LoginIcon}
            items={inboundsItems}
            expanded={inboundsOpen}
            onToggle={() => setInboundsOpen((prev) => !prev)}
            currentSlug={currentSlug}
            currentHash={currentHash}
            onHashChange={setCurrentHash}
            onNavigate={onNavigate}
          />

          <Divider sx={{ my: 0.75 }} />

          <CollapsibleProtocolGroup
            title={s.outboundsGroup}
            hint={s.outboundsHint}
            icon={LogoutIcon}
            items={outboundsItems}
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
              href={withLocalePath(`/docs/${doc.slug}/`, locale)}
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
  locale = "zh",
}: {
  groups: DocGroup[];
  activeSlug?: string;
  locale?: Locale;
}) {
  const pathname = stripLocalePrefix(normalizePathname(usePathname() ?? "/"));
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
        height: "calc(100dvh - 104px)",
        overflowY: "auto",
        pr: 2,
        pb: 2,
        borderRight: 1,
        borderColor: "divider",
        scrollbarWidth: "thin",
        scrollbarColor: `${alpha(theme.palette.text.primary, 0.18)} transparent`,
        "&::-webkit-scrollbar": { width: 4 },
        "&::-webkit-scrollbar-thumb": {
          background: alpha(theme.palette.text.primary, 0.18),
          borderRadius: 2,
        },
        "&:not(:hover)::-webkit-scrollbar-thumb": { background: "transparent" },
        display: { xs: "none", lg: "block" },
      })}
    >
      <SidebarContent groups={groups} currentSlug={currentSlug} locale={locale} />
    </Box>
  );
}

export function DocsSidebarMobileBar({
  groups,
  activeSlug,
  locale = "zh",
  open,
  onOpen,
  onClose,
}: {
  groups: DocGroup[];
  activeSlug: string;
  locale?: Locale;
  open: boolean;
  onOpen: () => void;
  onClose: () => void;
}) {
  const s = UI_STRINGS[locale].sidebar;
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
          {s.mobileButton}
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
              {s.mobileTitle}
            </Typography>
            <IconButton onClick={onClose} aria-label={s.mobileCloseAria}>
              <CloseIcon />
            </IconButton>
          </Toolbar>
        </AppBar>
        <Box sx={{ overflowY: "auto", flexGrow: 1, p: 2 }}>
          <SidebarContent
            groups={groups}
            currentSlug={activeSlug}
            locale={locale}
            onNavigate={onClose}
          />
        </Box>
      </Drawer>
    </>
  );
}
