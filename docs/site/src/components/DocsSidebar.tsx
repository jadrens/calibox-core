"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  AppBar,
  Box,
  Button,
  Collapse,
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
import ArticleIcon from "@mui/icons-material/ArticleOutlined";
import MapIcon from "@mui/icons-material/MapOutlined";
import LeakIcon from "@mui/icons-material/PrivacyTipOutlined";
import DirectIcon from "@mui/icons-material/ArrowForwardOutlined";
import LabIcon from "@mui/icons-material/ScienceOutlined";
import RejectIcon from "@mui/icons-material/BlockOutlined";
import HttpIcon from "@mui/icons-material/PublicOutlined";
import HttpsIcon from "@mui/icons-material/LockOutlined";
import SocksIcon from "@mui/icons-material/LanOutlined";
import MixedIcon from "@mui/icons-material/CallMergeOutlined";
import TproxyIcon from "@mui/icons-material/VisibilityOffOutlined";
import ShadowsocksIcon from "@mui/icons-material/SendOutlined";
import HysteriaIcon from "@mui/icons-material/BoltOutlined";
import VlessIcon from "@mui/icons-material/ShieldOutlined";
import LfpIcon from "@mui/icons-material/SyncAltOutlined";
import WireguardIcon from "@mui/icons-material/VpnLockOutlined";
import TailscaleIcon from "@mui/icons-material/DeviceHubOutlined";
import RequestsIcon from "@mui/icons-material/VpnKeyOutlined";
import SettingsIcon from "@mui/icons-material/SettingsOutlined";
import HubIcon from "@mui/icons-material/HubOutlined";
import ConnectionsIcon from "@mui/icons-material/CableOutlined";
import StreamIcon from "@mui/icons-material/StreamOutlined";
import RuleIcon from "@mui/icons-material/RuleOutlined";
import SystemIcon from "@mui/icons-material/SystemUpdateAltOutlined";
import type { SvgIconComponent } from "@mui/icons-material";
import LevelBadge from "./LevelBadge";
import { groupBySection } from "@lib/sections";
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
  level?: string;
  mono?: boolean;
  icon?: SvgIconComponent;
  /** Pages below this one, shown in a collapsible list. */
  items?: readonly SidebarLeaf[];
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
  { key: "inbounds", slug: "inbounds", zh: "入站", icon: LoginIcon },
  { key: "outbounds", slug: "outbounds", zh: "出站", icon: LogoutIcon },
];

/** Icons of the pages below another page, by file name. Others get `ArticleIcon`. */
const PAGE_ICONS: Record<string, SvgIconComponent> = {
  modes: MapIcon,
  leak: LeakIcon,
  direct: DirectIcon,
  "direct-lab": LabIcon,
  reject: RejectIcon,
  http: HttpIcon,
  https: HttpsIcon,
  socks5: SocksIcon,
  mixed: MixedIcon,
  tproxy: TproxyIcon,
  shadowsocks: ShadowsocksIcon,
  hysteria2: HysteriaIcon,
  vless: VlessIcon,
  wireguard: WireguardIcon,
  lfp: LfpIcon,
  tailscale: TailscaleIcon,
  requests: RequestsIcon,
  configs: SettingsIcon,
  proxies: HubIcon,
  connections: ConnectionsIcon,
  streams: StreamIcon,
  dns: DnsIcon,
  rules: RuleIcon,
  mitm: SwapHorizIcon,
  capture: RadarIcon,
  system: SystemIcon,
};

/** Pages in `<slug>/` become the children of the page `<slug>`. */
function getSubPages(slug: string, locale: Locale, docs: readonly DocMeta[]): readonly SidebarLeaf[] {
  return docs
    .filter((doc) => doc.slug.startsWith(`${slug}/`))
    .map((doc) => ({
      label: doc.sidebarLabel,
      href: withLocalePath(`/docs/${doc.slug}/`, locale),
      slug: doc.slug,
      icon: PAGE_ICONS[doc.slug.slice(slug.length + 1)] ?? ArticleIcon,
    }));
}

function getConfigItems(locale: Locale, docs: readonly DocMeta[]): readonly SidebarLeaf[] {
  const s = UI_STRINGS[locale].sidebar;
  const p = (slug: string) => withLocalePath(`/docs/${slug}/`, locale);
  return [
    { label: s.overview, href: p("config/overview"), slug: "config/overview", icon: DashboardIcon },
    ...CONFIG_KEYS.map((k) => {
      const slug = `config/${k.slug}`;
      return {
        label: k.key,
        icon: k.icon,
        hint: locale === "zh" ? k.zh : undefined,
        mono: true,
        href: p(slug),
        slug,
        items: getSubPages(slug, locale, docs),
      };
    }),
  ];
}

/** Pages of the other categories, `<category>/<page>`, with the pages below them. */
function getPageItems(locale: Locale, docs: readonly DocMeta[]): readonly SidebarLeaf[] {
  return docs
    .filter((doc) => doc.slugParts.length === 2)
    .map((doc) => ({
      label: doc.sidebarLabel,
      href: withLocalePath(`/docs/${doc.slug}/`, locale),
      slug: doc.slug,
      level: doc.level,
      items: getSubPages(doc.slug, locale, docs),
    }));
}

function inferActiveCategory(slug: string): DocCategory {
  if (slug.startsWith("guide/")) return "guide";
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
  level,
  mono,
  icon: Icon,
  containsActive = false,
  toggle,
  onNavigate,
}: {
  label: string;
  href: string;
  active: boolean;
  subtitle?: string;
  hint?: string;
  level?: string;
  mono?: boolean;
  icon?: SvgIconComponent;
  /** The current page is one of the pages below this one. */
  containsActive?: boolean;
  toggle?: { expanded: boolean; label: string; onClick: () => void };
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
          // Rows with an icon keep a column for the arrow, so that the hints line up.
          pr: Icon || toggle ? 3.75 : 1,
          gap: 1,
          alignItems: Icon ? "center" : "baseline",
          transition: "background-color 120ms ease, color 120ms ease",
          color: active ? "primary.main" : containsActive ? "text.primary" : "text.secondary",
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
              fontWeight: active || containsActive ? 600 : 450,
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
        {level ? <LevelBadge level={level} /> : null}
      </ListItemButton>
      {toggle ? (
        <IconButton
          size="small"
          onClick={toggle.onClick}
          aria-expanded={toggle.expanded}
          aria-label={toggle.label}
          sx={{
            position: "absolute",
            right: 4,
            top: "50%",
            transform: "translateY(-50%)",
            p: 0.25,
            color: "text.secondary",
            "&:hover": { color: "text.primary" },
          }}
        >
          <ChevronRightIcon
            sx={{
              fontSize: 17,
              transform: toggle.expanded ? "rotate(90deg)" : "none",
              transition: "transform 150ms ease",
            }}
          />
        </IconButton>
      ) : null}
    </ListItem>
  );
}

// Sections the reader opened or closed. Every page mounts its own sidebar, so this is kept here.
const savedExpanded = new Map<string, boolean>();

function SidebarSection({
  item,
  currentSlug,
  locale,
  onNavigate,
}: {
  item: SidebarLeaf;
  currentSlug: string;
  locale: Locale;
  onNavigate?: () => void;
}) {
  const s = UI_STRINGS[locale].sidebar;
  const active = currentSlug === item.slug;
  const containsActive = currentSlug.startsWith(`${item.slug}/`);
  const [choice, setChoice] = useState(() => savedExpanded.get(item.slug));
  const expanded = choice ?? (active || containsActive);
  const items = item.items ?? [];

  return (
    <>
      <SidebarLinkRow
        label={item.label}
        hint={item.hint}
        level={item.level}
        mono={item.mono}
        icon={item.icon}
        href={item.href}
        active={active}
        containsActive={containsActive}
        toggle={
          items.length > 0
            ? {
                expanded,
                label: expanded ? s.collapseAria(item.label) : s.expandAria(item.label),
                onClick: () => {
                  savedExpanded.set(item.slug, !expanded);
                  setChoice(!expanded);
                },
              }
            : undefined
        }
        onNavigate={onNavigate}
      />
      {items.length > 0 ? (
        <Collapse component="li" in={expanded} timeout="auto" unmountOnExit>
          <List
            disablePadding
            sx={{
              display: "flex",
              flexDirection: "column",
              gap: 0.125,
              // The line runs below the middle of the section's icon.
              ml: "20px",
              pl: 0.75,
              my: 0.25,
              borderLeft: 1,
              borderColor: "divider",
            }}
          >
            {items.map((child) => (
              <SidebarLinkRow
                key={child.slug}
                label={child.label}
                icon={child.icon}
                href={child.href}
                active={currentSlug === child.slug}
                onNavigate={onNavigate}
              />
            ))}
          </List>
        </Collapse>
      ) : null}
    </>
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
  const activeDocs = useMemo(() => {
    return groups.find((g) => g.category.id === activeCategory)?.docs ?? [];
  }, [groups, activeCategory]);
  const sections = useMemo(
    () =>
      activeCategory === "config"
        ? [{ label: s.configSection, items: getConfigItems(locale, activeDocs) }]
        : groupBySection(activeDocs).map(({ label, docs }) => ({ label, items: getPageItems(locale, docs) })),
    [activeCategory, locale, activeDocs, s.configSection],
  );

  return (
    <Box
      component="nav"
      aria-label={s.navAria}
      sx={{ display: "flex", flexDirection: "column", gap: 1.5 }}
    >
      {sections.map(({ label, items }) => (
        <Box key={label} sx={{ display: "flex", flexDirection: "column", gap: 0.75 }}>
          {label ? <SectionLabel>{label}</SectionLabel> : null}
          <List disablePadding sx={{ display: "flex", flexDirection: "column", gap: 0.125 }}>
            {items.map((item) => (
              <SidebarSection
                key={item.slug}
                item={item}
                currentSlug={currentSlug}
                locale={locale}
                onNavigate={onNavigate}
              />
            ))}
          </List>
        </Box>
      ))}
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
