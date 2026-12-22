"use client";

import { useEffect, useMemo, useRef, useState } from "react";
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
  List,
  ListItem,
  ListItemButton,
  Toolbar,
  Typography,
} from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import MenuBookIcon from "@mui/icons-material/MenuBook";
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

const PROXY_PAGES: Record<"inbounds" | "outbounds", readonly (readonly [label: string, page: string])[]> = {
  inbounds: [
    ["HTTP", "http"],
    ["HTTPS", "https"],
    ["SOCKS5", "socks5"],
    ["Mixed", "mixed"],
    ["TPROXY", "tproxy"],
    ["Shadowsocks", "shadowsocks"],
    ["Hysteria 2", "hysteria2"],
    ["VLESS", "vless"],
  ],
  outbounds: [
    ["Direct", "direct"],
    ["Reject", "reject"],
    ["HTTP", "http"],
    ["HTTPS", "https"],
    ["SOCKS5", "socks5"],
    ["Shadowsocks", "shadowsocks"],
    ["Hysteria 2", "hysteria2"],
    ["VLESS", "vless"],
  ],
};

function getProxyItems(kind: keyof typeof PROXY_PAGES, locale: Locale): readonly SidebarLeaf[] {
  return PROXY_PAGES[kind].map(([label, page]) => {
    const slug = `config/${kind}/${page}`;
    return { label, slug, href: withLocalePath(`/docs/${slug}/`, locale) };
  });
}

function inferActiveCategory(slug: string): DocCategory {
  if (slug.startsWith("protocols/")) return "protocols";
  if (slug.startsWith("other/")) return "other";
  return "config";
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
}: {
  label: string;
  href: string;
  active: boolean;
  subtitle?: string;
  hint?: string;
  mono?: boolean;
  icon?: SvgIconComponent;
  onNavigate?: () => void;
}) {
  return (
    <ListItem disablePadding sx={{ minWidth: 0 }}>
      <ListItemButton
        component={Link}
        href={href}
        onClick={onNavigate}
        selected={active}
        aria-current={active ? "page" : undefined}
        sx={{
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
            bgcolor: "color-mix(in srgb, var(--primary) 8%, transparent)",
            "html[data-theme='dark'] &": { bgcolor: "color-mix(in srgb, var(--primary) 12%, transparent)" },
          },
          "&:hover": {
            bgcolor: "action.hover",
            color: active ? "primary.main" : "text.primary",
          },
        }}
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
              sx={{ display: "block", fontSize: "0.7rem", color: "text.secondary", lineHeight: 1.3 }}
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
              color: active ? "primary.main" : "text.secondary",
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
  onNavigate,
}: {
  title: string;
  hint?: string;
  icon?: SvgIconComponent;
  items: readonly SidebarLeaf[];
  expanded: boolean;
  onToggle: () => void;
  currentSlug: string;
  onNavigate?: () => void;
}) {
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
          color: "text.secondary",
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
          <Box component="span" sx={{ fontSize: "0.75rem", color: "text.secondary", fontWeight: 400 }}>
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
              active={currentSlug === item.slug}
              onNavigate={onNavigate}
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
        color: "text.secondary",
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
  const [inboundsOpen, setInboundsOpen] = useState(true);
  const [outboundsOpen, setOutboundsOpen] = useState(true);

  const configTopItems = useMemo(() => getConfigTopItems(locale), [locale]);
  const inboundsItems = useMemo(() => getProxyItems("inbounds", locale), [locale]);
  const outboundsItems = useMemo(() => getProxyItems("outbounds", locale), [locale]);

  const activeDocs = useMemo(() => {
    return groups.find((g) => g.category.id === activeCategory)?.docs ?? [];
  }, [groups, activeCategory]);

  return (
    <Box
      component="nav"
      aria-label={s.navAria}
      sx={{ display: "flex", flexDirection: "column", gap: 1.5 }}
    >
      {activeCategory === "config" ? (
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

// Every page mounts its own sidebar, so the scroll position is kept here between pages.
let savedScrollTop = 0;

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
  const asideRef = useRef<HTMLElement>(null);

  useEffect(() => {
    const aside = asideRef.current;
    if (!aside) return;
    aside.scrollTop = savedScrollTop;
    const active = aside.querySelector('[aria-current="page"]');
    if (!active) return;
    const box = aside.getBoundingClientRect();
    const row = active.getBoundingClientRect();
    if (row.top < box.top || row.bottom > box.bottom) {
      aside.scrollTop += row.top - box.top - (box.height - row.height) / 2;
    }
  }, [currentSlug]);

  return (
    <Box
      component="aside"
      ref={asideRef}
      onScroll={(e: React.UIEvent<HTMLElement>) => {
        savedScrollTop = e.currentTarget.scrollTop;
      }}
      sx={{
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
        scrollbarColor: "color-mix(in srgb, var(--foreground) 18%, transparent) transparent",
        "&::-webkit-scrollbar": { width: 4 },
        "&::-webkit-scrollbar-thumb": {
          background: "color-mix(in srgb, var(--foreground) 18%, transparent)",
          borderRadius: 2,
        },
        "&:not(:hover)::-webkit-scrollbar-thumb": { background: "transparent" },
        display: { xs: "none", lg: "block" },
      }}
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
