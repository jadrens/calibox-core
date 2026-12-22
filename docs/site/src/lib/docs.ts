import fs from "node:fs";
import path from "node:path";
import matter from "gray-matter";
import type { Locale } from "./i18n";

export type DocCategory = "config" | "protocols" | "other";

export interface CategoryInfo {
  id: DocCategory;
  label: string;
  description: string;
  order: number;
}

export interface DocMeta {
  slug: string;
  slugParts: string[];
  category: DocCategory;
  categoryLabel: string;
  order: number;
  title: string;
  description: string;
  tag: string;
}

export interface Doc extends DocMeta {
  content: string;
}

const DOC_CATEGORIES_ZH: readonly CategoryInfo[] = [
  {
    id: "config",
    label: "配置",
    description: "完整 YAML 概览及 14 个顶级配置块参考。",
    order: 1,
  },
  {
    id: "protocols",
    label: "协议",
    description: "ADTP、VLESS / DirTLS、Hysteria 2 与 Shadowsocks 规范。",
    order: 2,
  },
  {
    id: "other",
    label: "其他",
    description: "性能基准、WebAPI 控制接口、架构与构建。",
    order: 3,
  },
] as const;

const DOC_CATEGORIES_EN: readonly CategoryInfo[] = [
  {
    id: "config",
    label: "Config",
    description: "Full YAML overview and all 14 top-level config blocks.",
    order: 1,
  },
  {
    id: "protocols",
    label: "Protocols",
    description: "ADTP, VLESS / DirTLS, Hysteria 2, and Shadowsocks specs.",
    order: 2,
  },
  {
    id: "other",
    label: "Other",
    description: "Benchmarks, WebAPI control plane, architecture & builds.",
    order: 3,
  },
] as const;

export const DOC_CATEGORIES: readonly CategoryInfo[] = DOC_CATEGORIES_ZH;

export function getDocCategories(locale: Locale = "zh"): readonly CategoryInfo[] {
  return locale === "en" ? DOC_CATEGORIES_EN : DOC_CATEGORIES_ZH;
}

type OverrideEntry = {
  category: DocCategory;
  order: number;
  title?: string;
  description: string;
  tag: string;
};

const DOC_OVERRIDES_ZH: Record<string, OverrideEntry> = {
  "config/overview": {
    category: "config",
    order: 1,
    title: "配置概览",
    description: "14 个顶级配置块索引与全量选项注释 YAML。",
    tag: "概览",
  },
  "config/config": {
    category: "config",
    order: 2,
    title: "config / 内核配置",
    description: "data-dir、mode、log-level、find-process-mode、持久化与在线更新。",
    tag: "config",
  },
  "config/perf": {
    category: "config",
    order: 3,
    title: "perf / 性能",
    description: "profile 档位、IP/域名匹配器、SIMD 加速与缓冲区尺寸。",
    tag: "perf",
  },
  "config/stats": {
    category: "config",
    order: 4,
    title: "stats / 流量统计",
    description: "persist、users、connections、apps 按需统计开关。",
    tag: "stats",
  },
  "config/users": {
    category: "config",
    order: 5,
    title: "users / 用户",
    description: "全局用户目录、凭据复用与共享 traffic-limit 配额。",
    tag: "users",
  },
  "config/api": {
    category: "config",
    order: 6,
    title: "api / 控制接口",
    description: "enable、listen、secret、ui 与 redact-logs 控制面配置。",
    tag: "api",
  },
  "config/dns": {
    category: "config",
    order: 7,
    title: "dns / 域名解析",
    description: "Fake-IP 双栈地址池、上游 DNS、fake-ip-filter、cache、hosts 与 53 劫持。",
    tag: "dns",
  },
  "config/tun": {
    category: "config",
    order: 8,
    title: "tun / 虚拟网卡",
    description: "proxy.tun 协议栈、Netlink 路由表 2026、nf_tables 重定向与 Android ABI。",
    tag: "tun",
  },
  "config/route": {
    category: "config",
    order: 9,
    title: "route / 路由",
    description: "有序规则语法、SLOT、RULE-SET 与 LuaJIT 沙盒选路。",
    tag: "route",
  },
  "config/qos": {
    category: "config",
    order: 9.5,
    title: "qos / 带宽调度",
    description: "按路由规则分配带宽权重、限速与自动带宽探测。",
    tag: "qos",
  },
  "config/group": {
    category: "config",
    order: 10,
    title: "groups / 组",
    description: "select/dialer 策略组、dialer-proxy 与 allowed-dialer-group。",
    tag: "groups",
  },
  "config/sniffer": {
    category: "config",
    order: 11,
    title: "sniffer / 嗅探",
    description: "HTTP Host、TLS SNI 与 QUIC Initial SNI 首包嗅探参数。",
    tag: "sniffer",
  },
  "config/mitm": {
    category: "config",
    order: 12,
    title: "mitm / 重写",
    description: "MITM CA、主机名单、RewriteObject 与编码/超时限制。",
    tag: "mitm",
  },
  "config/capture": {
    category: "config",
    order: 13,
    title: "capture / 抓包",
    description: "HTTP/HTTPS 环形抓包缓冲、体截断上限与 SQLite 写队列。",
    tag: "capture",
  },
  "config/inbounds": {
    category: "config",
    order: 14,
    title: "inbounds / 入站",
    description: "入站公共字段与 http、https、socks5、mixed、tproxy、ss/ss2022、hy2、vless、adtp 配置。",
    tag: "inbounds",
  },
  "config/outbounds": {
    category: "config",
    order: 15,
    title: "outbounds / 出站",
    description: "出站公共字段、direct/reject、http/https/socks5、ss/ss2022、hy2、vless、adtp 与 Happy Eyeballs。",
    tag: "outbounds",
  },
  "protocols/adtp": {
    category: "protocols",
    order: 1,
    title: "ADTP",
    description: "ADTP 协议定义、线缆格式图解、握手生命周期与双模式隔离。",
    tag: "ADTP",
  },
  "protocols/dirtls": {
    category: "protocols",
    order: 2,
    title: "VLESS / DirTLS",
    description: "VLESS/DirTLS 协议栈图解、三路径握手、UpgradeTag 与 splice。",
    tag: "VLESS",
  },
  "protocols/hysteria2": {
    category: "protocols",
    order: 3,
    title: "Hysteria 2",
    description: "QUIC/HTTP3 封装图解、Brutal 协商、0-RTT 与 Chrome Parrot。",
    tag: "HY2",
  },
  "protocols/shadowsocks": {
    category: "protocols",
    order: 4,
    title: "Shadowsocks",
    description: "SIP004/SIP022/chacha8-lite 帧图解、transport 与 UoT v1/v2。",
    tag: "SS",
  },
  "other/benchmarks": {
    category: "other",
    order: 1,
    title: "性能基准",
    description: "adtp_bench、recovery_bench、adtp_lab 数据口径与复现命令。",
    tag: "Benchmark",
  },
  "other/webapi": {
    category: "other",
    order: 2,
    title: "WebAPI",
    description: "REST 与 WebSocket 控制接口、/dialers、/version 与 SQLite 表。",
    tag: "API",
  },
  "other/architecture": {
    category: "other",
    order: 3,
    title: "架构与构建",
    description: "18-crate 分层、数据流、musl/Android 构建、Capabilities 与 systemd 模板。",
    tag: "构建",
  },
};

const DOC_OVERRIDES_EN: Record<string, OverrideEntry> = {
  "config/overview": {
    category: "config",
    order: 1,
    title: "Overview",
    description: "Index of all 14 top-level YAML blocks and complete reference config.",
    tag: "overview",
  },
  "config/config": {
    category: "config",
    order: 2,
    title: "Config",
    description: "data-dir, mode, log-level, find-process-mode, persistence, and updates.",
    tag: "config",
  },
  "config/perf": {
    category: "config",
    order: 3,
    title: "Perf",
    description: "Performance profiles, IP/domain matchers, SIMD dispatch, and buffer sizes.",
    tag: "perf",
  },
  "config/stats": {
    category: "config",
    order: 4,
    title: "Stats",
    description: "On-demand traffic accounting switches and stat.db persistence.",
    tag: "stats",
  },
  "config/users": {
    category: "config",
    order: 5,
    title: "Users",
    description: "Global user directory, credential reuse, and shared traffic-limit quotas.",
    tag: "users",
  },
  "config/api": {
    category: "config",
    order: 6,
    title: "API",
    description: "REST/WebSocket controller settings: enable, listen, secret, ui, redact-logs.",
    tag: "api",
  },
  "config/dns": {
    category: "config",
    order: 7,
    title: "DNS",
    description: "Dual-stack Fake-IP pools, upstreams, fake-ip-filter, cache, hosts, hijack.",
    tag: "dns",
  },
  "config/tun": {
    category: "config",
    order: 8,
    title: "TUN",
    description: "proxy.tun stacks, Netlink table 2026, nf_tables redirect, Android ABI.",
    tag: "tun",
  },
  "config/route": {
    category: "config",
    order: 9,
    title: "Route",
    description: "Ordered rule syntax, SLOT anchors, RULE-SET, and LuaJIT sandbox.",
    tag: "route",
  },
  "config/qos": {
    category: "config",
    order: 9.5,
    title: "QoS",
    description: "Weighted bandwidth sharing, rate limits per rule, and bandwidth detection.",
    tag: "qos",
  },
  "config/group": {
    category: "config",
    order: 10,
    title: "Groups",
    description: "select/dialer groups, dialer-proxy chaining, and allowed-dialer-group.",
    tag: "groups",
  },
  "config/sniffer": {
    category: "config",
    order: 11,
    title: "Sniffer",
    description: "First-packet HTTP Host, TLS SNI, and QUIC Initial SNI sniffing.",
    tag: "sniffer",
  },
  "config/mitm": {
    category: "config",
    order: 12,
    title: "MITM",
    description: "Local MITM CA, host matching, RewriteObject, and encoding/timeout limits.",
    tag: "mitm",
  },
  "config/capture": {
    category: "config",
    order: 13,
    title: "Capture",
    description: "Ring-buffer HTTP/HTTPS capture limits and async SQLite writer.",
    tag: "capture",
  },
  "config/inbounds": {
    category: "config",
    order: 14,
    title: "Inbounds",
    description: "Common inbound fields and http, https, socks5, mixed, tproxy, ss/ss2022, hy2, vless, adtp.",
    tag: "inbounds",
  },
  "config/outbounds": {
    category: "config",
    order: 15,
    title: "Outbounds",
    description: "Common outbound fields, direct/reject, http/https/socks5, ss/ss2022, hy2, vless, adtp, and Happy Eyeballs.",
    tag: "outbounds",
  },
  "protocols/adtp": {
    category: "protocols",
    order: 1,
    title: "ADTP",
    description: "ADTP definition, wire format diagrams, handshake, and dual-mode isolation.",
    tag: "ADTP",
  },
  "protocols/dirtls": {
    category: "protocols",
    order: 2,
    title: "VLESS / DirTLS",
    description: "VLESS/DirTLS layers, 3-path handshake, UpgradeTag, and Linux splice.",
    tag: "VLESS",
  },
  "protocols/hysteria2": {
    category: "protocols",
    order: 3,
    title: "Hysteria 2",
    description: "QUIC/HTTP3 encapsulation, Brutal negotiation, 0-RTT, and Chrome Parrot.",
    tag: "HY2",
  },
  "protocols/shadowsocks": {
    category: "protocols",
    order: 4,
    title: "Shadowsocks",
    description: "SIP004/SIP022/chacha8-lite framing, unified transport, and UoT v1/v2.",
    tag: "SS",
  },
  "other/benchmarks": {
    category: "other",
    order: 1,
    title: "Benchmarks",
    description: "adtp_bench, recovery_bench, and adtp_lab methodology and results.",
    tag: "Benchmark",
  },
  "other/webapi": {
    category: "other",
    order: 2,
    title: "WebAPI",
    description: "REST and WebSocket control endpoints, /dialers, /version, SQLite files.",
    tag: "API",
  },
  "other/architecture": {
    category: "other",
    order: 3,
    title: "Architecture & Build",
    description: "18-crate layering, data flow, musl/Android builds, capabilities, systemd.",
    tag: "Build",
  },
};

function getContentRoot(locale: Locale): string {
  return path.join(process.cwd(), locale === "en" ? "content-en" : "content");
}

function collectMarkdownFiles(dir: string, baseDir = dir): string[] {
  if (!fs.existsSync(dir)) return [];
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const results: string[] = [];

  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectMarkdownFiles(fullPath, baseDir));
    } else if (entry.isFile() && entry.name.endsWith(".md")) {
      results.push(path.relative(baseDir, fullPath));
    }
  }

  return results;
}

function inferCategory(slug: string): DocCategory {
  if (slug.startsWith("protocols/")) return "protocols";
  if (slug.startsWith("other/")) return "other";
  return "config";
}

function extractFallbackDescription(content: string): string {
  const lines = content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(
      (line) =>
        line.length > 0 &&
        !line.startsWith("#") &&
        !line.startsWith("```") &&
        !line.startsWith("---") &&
        !line.startsWith("|") &&
        !line.startsWith(">"),
    );
  const first = lines[0] ?? "";
  return first
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .slice(0, 140);
}

function readDocFile(relPath: string, locale: Locale): Doc {
  const contentRoot = getContentRoot(locale);
  const fullPath = path.join(contentRoot, relPath);
  const raw = fs.readFileSync(fullPath, "utf8");
  const { data, content } = matter(raw);

  const normalizedRel = relPath.split(path.sep).join("/");
  const slug = normalizedRel.replace(/\.md$/i, "");
  const slugParts = slug.split("/");
  const overrides = locale === "en" ? DOC_OVERRIDES_EN : DOC_OVERRIDES_ZH;
  const categories = getDocCategories(locale);
  const categoryMap = new Map<DocCategory, CategoryInfo>(categories.map((c) => [c.id, c]));

  const override = overrides[slug];
  const category = override?.category ?? inferCategory(slug);
  const categoryInfo = categoryMap.get(category) ?? categories[0];

  const headingMatch = content.match(/^#\s+(.+)$/m);
  const title =
    typeof data.title === "string" && data.title.trim()
      ? data.title.trim()
      : override?.title ?? headingMatch?.[1]?.trim() ?? slug;

  const order =
    typeof data.sidebar_position === "number"
      ? data.sidebar_position
      : override?.order ?? 99;

  const description =
    typeof data.description === "string" && data.description.trim()
      ? data.description.trim()
      : override?.description ?? extractFallbackDescription(content);

  const tag =
    typeof data.tag === "string" && data.tag.trim()
      ? data.tag.trim()
      : override?.tag ?? categoryInfo.label;

  return {
    slug,
    slugParts,
    category,
    categoryLabel: categoryInfo.label,
    order,
    title,
    description,
    tag,
    content,
  };
}

const cachedDocsByLocale: Partial<Record<Locale, Doc[]>> = {};

function loadDocs(locale: Locale = "zh"): Doc[] {
  const existing = cachedDocsByLocale[locale];
  if (existing && process.env.NODE_ENV === "production") {
    return existing;
  }
  const categories = getDocCategories(locale);
  const categoryMap = new Map<DocCategory, CategoryInfo>(categories.map((c) => [c.id, c]));
  const files = collectMarkdownFiles(getContentRoot(locale));
  const docs = files
    .map((f) => readDocFile(f, locale))
    .sort((a, b) => {
      const catOrderA = categoryMap.get(a.category)?.order ?? 99;
      const catOrderB = categoryMap.get(b.category)?.order ?? 99;
      if (catOrderA !== catOrderB) return catOrderA - catOrderB;
      if (a.order !== b.order) return a.order - b.order;
      return a.slug.localeCompare(b.slug);
    });
  cachedDocsByLocale[locale] = docs;
  return docs;
}

export function getAllDocs(locale: Locale = "zh"): DocMeta[] {
  return loadDocs(locale).map((doc) => ({
    slug: doc.slug,
    slugParts: doc.slugParts,
    category: doc.category,
    categoryLabel: doc.categoryLabel,
    order: doc.order,
    title: doc.title,
    description: doc.description,
    tag: doc.tag,
  }));
}

export function getDocsByCategory(
  locale: Locale = "zh",
): Array<{ category: CategoryInfo; docs: DocMeta[] }> {
  const all = getAllDocs(locale);
  return getDocCategories(locale)
    .map((category) => ({
      category,
      docs: all.filter((doc) => doc.category === category.id),
    }))
    .filter((group) => group.docs.length > 0);
}

export function getDocBySlug(slugParts: string[], locale: Locale = "zh"): Doc | null {
  const target = slugParts.join("/").replace(/\/+$/, "");
  return loadDocs(locale).find((doc) => doc.slug === target) ?? null;
}

export function getPrevNextDocs(
  slug: string,
  locale: Locale = "zh",
): { prev: DocMeta | null; next: DocMeta | null } {
  const all = getAllDocs(locale);
  const index = all.findIndex((doc) => doc.slug === slug);
  if (index === -1) return { prev: null, next: null };
  return {
    prev: index > 0 ? all[index - 1] : null,
    next: index < all.length - 1 ? all[index + 1] : null,
  };
}
