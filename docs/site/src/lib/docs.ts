import fs from "node:fs";
import path from "node:path";
import matter from "gray-matter";
import type { Locale } from "./i18n";

export type DocCategory = "guide" | "config" | "protocols" | "other";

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
  /** Name of the section, or of the category for pages without one. */
  categoryLabel: string;
  /** Name of the section within the category, or "". */
  section: string;
  /** The traffic a proxy protocol carries, such as `L4UT`, or "". */
  level: string;
  order: number;
  title: string;
  /** `sidebar_label`, or the title. */
  sidebarLabel: string;
  description: string;
  tag: string;
}

export interface Doc extends DocMeta {
  content: string;
}

const DOC_CATEGORIES_ZH: readonly CategoryInfo[] = [
  {
    id: "guide",
    label: "教程",
    description: "选择方案、部署服务端，以及分流和组网．",
    order: 0,
  },
  {
    id: "config",
    label: "配置",
    description: "配置文件的 15 个顶级块．",
    order: 1,
  },
  {
    id: "protocols",
    label: "协议",
    description: "各传输协议的报文格式和握手过程．",
    order: 2,
  },
  {
    id: "other",
    label: "其他",
    description: "性能测试、控制接口和构建方法．",
    order: 3,
  },
] as const;

const DOC_CATEGORIES_EN: readonly CategoryInfo[] = [
  {
    id: "guide",
    label: "Guides",
    description: "Choose a setup, deploy a server, route traffic and join networks.",
    order: 0,
  },
  {
    id: "config",
    label: "Config",
    description: "The 15 top-level blocks of the config file.",
    order: 1,
  },
  {
    id: "protocols",
    label: "Protocols",
    description: "Packet formats and handshakes of each protocol.",
    order: 2,
  },
  {
    id: "other",
    label: "Other",
    description: "Benchmarks, the control API and builds.",
    order: 3,
  },
] as const;

export const DOC_CATEGORIES: readonly CategoryInfo[] = DOC_CATEGORIES_ZH;

export function getDocCategories(locale: Locale = "zh"): readonly CategoryInfo[] {
  return locale === "en" ? DOC_CATEGORIES_EN : DOC_CATEGORIES_ZH;
}

/** Sections within a category, by the `section` in the front matter of a page. */
const DOC_SECTIONS: Record<string, Record<Locale, string>> = {
  wrapper: { zh: "外包装协议", en: "Wrapper protocols" },
  proxy: { zh: "代理协议", en: "Proxy protocols" },
};

function getSectionLabel(id: unknown, locale: Locale, relPath: string): string {
  if (id === undefined) return "";
  const section = DOC_SECTIONS[String(id)];
  if (!section) throw new Error(`${relPath}: unknown section ${String(id)}`);
  return section[locale];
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
    description: "配置文件的顶级结构，以及包含全部选项的 YAML 示例．",
    tag: "概览",
  },
  "config/config": {
    category: "config",
    order: 2,
    title: "config / 内核配置",
    description: "运行模式、日志、数据目录、降级策略和在线更新．",
    tag: "config",
  },
  "config/perf": {
    category: "config",
    order: 3,
    title: "perf / 性能",
    description: "性能档位、匹配器、缓存和缓冲区大小．",
    tag: "perf",
  },
  "config/stats": {
    category: "config",
    order: 4,
    title: "stats / 流量统计",
    description: "按用户、连接和应用统计流量．",
    tag: "stats",
  },
  "config/users": {
    category: "config",
    order: 5,
    title: "users / 用户",
    description: "供各入站共用的用户，以及流量配额．",
    tag: "users",
  },
  "config/api": {
    category: "config",
    order: 6,
    title: "api / 控制接口",
    description: "控制接口的监听地址、密钥和面板路径．",
    tag: "api",
  },
  "config/dns": {
    category: "config",
    order: 7,
    title: "dns / 域名解析",
    description: "Fake-IP、上游服务器、缓存、hosts 和 53 端口劫持．",
    tag: "dns",
  },
  "config/tun": {
    category: "config",
    order: 8,
    title: "tun / 虚拟网卡",
    description: "透明代理使用的虚拟网卡和自动路由．",
    tag: "tun",
  },
  "config/route": {
    category: "config",
    order: 9,
    title: "route / 路由",
    description: "路由规则的写法、规则集和 Lua 脚本．",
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
    description: "选择、自动测速、故障转移、负载均衡，以及链式代理的拨号组．",
    tag: "groups",
  },
  "config/sniffer": {
    category: "config",
    order: 11,
    title: "sniffer / 嗅探",
    description: "从首包中识别 HTTP、TLS 和 QUIC 的域名．",
    tag: "sniffer",
  },
  "config/mitm": {
    category: "config",
    order: 12,
    title: "mitm / 重写",
    description: "解密 HTTPS，并改写请求和响应．",
    tag: "mitm",
  },
  "config/capture": {
    category: "config",
    order: 13,
    title: "capture / 抓包",
    description: "抓取 HTTP 和已解密的 HTTPS 报文．",
    tag: "capture",
  },
  "config/inbounds": {
    category: "config",
    order: 14,
    title: "inbounds / 入站",
    description: "各协议的监听端配置．",
    tag: "inbounds",
  },
  "config/outbounds": {
    category: "config",
    order: 15,
    title: "outbounds / 出站",
    description: "各协议的出站节点配置．",
    tag: "outbounds",
  },
  "protocols/adtp": {
    category: "protocols",
    order: 1,
    title: "ADTP",
    description: "报文格式、握手过程，以及 FEC 和重传两种模式．",
    tag: "ADTP",
  },
  "protocols/dirtls": {
    category: "protocols",
    order: 1.5,
    title: "REALITY / Vision / DirTLS",
    description: "借用真实网站的握手、避免重复加密，以及直接复用网站的 TLS 连接．",
    tag: "REALITY",
  },
  "protocols/vless": {
    category: "protocols",
    order: 2,
    title: "VLESS",
    description: "请求和应答的格式、内层加密和 UDP 复用．",
    tag: "VLESS",
  },
  "protocols/hysteria2": {
    category: "protocols",
    order: 3,
    title: "Hysteria 2",
    description: "QUIC 封装、带宽协商和 0-RTT．",
    tag: "HY2",
  },
  "protocols/shadowsocks": {
    category: "protocols",
    order: 4,
    title: "Shadowsocks",
    description: "各加密方式的帧格式，以及 UDP over TCP．",
    tag: "SS",
  },
  "protocols/lfp": {
    category: "protocols",
    order: 5,
    title: "LFP",
    description: "在可靠流上传输 IP 数据包，让 TCP 与 TLS 延迟一致．",
    tag: "LFP",
  },
  "other/cli": {
    category: "other",
    order: 1,
    title: "命令行",
    description: "启动选项、配置校验、信号和环境变量．",
    tag: "CLI",
  },
  "other/server-panel": {
    category: "other",
    order: 1.5,
    title: "服务端面板",
    description: "在服务器上用网页改配置、管理用户和重启内核．",
    tag: "面板",
  },
  "other/benchmarks": {
    category: "other",
    order: 2,
    title: "性能基准",
    description: "测试方法、结果和复现命令．",
    tag: "Benchmark",
  },
  "other/webapi": {
    category: "other",
    order: 3,
    title: "WebAPI",
    description: "控制接口的各类端点、调用示例和数据文件．",
    tag: "API",
  },
  "other/flow": {
    category: "other",
    order: 4,
    title: "启动与流量处理顺序",
    description: "核心启动和重载的步骤，以及连接、数据包和 DNS 查询依次经过哪些处理．",
    tag: "流程",
  },
  "other/architecture": {
    category: "other",
    order: 5,
    title: "架构与构建",
    description: "代码分层、所需权限、构建方法和 systemd 配置．",
    tag: "构建",
  },
};

const DOC_OVERRIDES_EN: Record<string, OverrideEntry> = {
  "config/overview": {
    category: "config",
    order: 1,
    title: "Overview",
    description: "Top-level structure of the config file, with a YAML example of every option.",
    tag: "overview",
  },
  "config/config": {
    category: "config",
    order: 2,
    title: "Config",
    description: "Run mode, logging, data directory, fallback policy and online updates.",
    tag: "config",
  },
  "config/perf": {
    category: "config",
    order: 3,
    title: "Perf",
    description: "Performance profiles, matchers, caches and buffer sizes.",
    tag: "perf",
  },
  "config/stats": {
    category: "config",
    order: 4,
    title: "Stats",
    description: "Traffic accounting by user, connection and app.",
    tag: "stats",
  },
  "config/users": {
    category: "config",
    order: 5,
    title: "Users",
    description: "Users shared between inbounds, and their traffic quotas.",
    tag: "users",
  },
  "config/api": {
    category: "config",
    order: 6,
    title: "API",
    description: "Listen address, secret and dashboard path of the controller.",
    tag: "api",
  },
  "config/dns": {
    category: "config",
    order: 7,
    title: "DNS",
    description: "Fake-IP, upstream servers, cache, hosts and port 53 hijacking.",
    tag: "dns",
  },
  "config/tun": {
    category: "config",
    order: 8,
    title: "TUN",
    description: "The virtual interface for transparent proxying, and automatic routing.",
    tag: "tun",
  },
  "config/route": {
    category: "config",
    order: 9,
    title: "Route",
    description: "Rule syntax, rule sets and Lua scripts.",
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
    description: "Manual selection, latency test, fallback, load balancing, and dialer groups.",
    tag: "groups",
  },
  "config/sniffer": {
    category: "config",
    order: 11,
    title: "Sniffer",
    description: "Reads the domain from the first HTTP, TLS or QUIC packet.",
    tag: "sniffer",
  },
  "config/mitm": {
    category: "config",
    order: 12,
    title: "MITM",
    description: "Decrypts HTTPS and rewrites requests and responses.",
    tag: "mitm",
  },
  "config/capture": {
    category: "config",
    order: 13,
    title: "Capture",
    description: "Records HTTP and decrypted HTTPS messages.",
    tag: "capture",
  },
  "config/inbounds": {
    category: "config",
    order: 14,
    title: "Inbounds",
    description: "Listener settings for each protocol.",
    tag: "inbounds",
  },
  "config/outbounds": {
    category: "config",
    order: 15,
    title: "Outbounds",
    description: "Outbound node settings for each protocol.",
    tag: "outbounds",
  },
  "protocols/adtp": {
    category: "protocols",
    order: 1,
    title: "ADTP",
    description: "Packet format, handshake, and the FEC and retransmit modes.",
    tag: "ADTP",
  },
  "protocols/dirtls": {
    category: "protocols",
    order: 1.5,
    title: "REALITY / Vision / DirTLS",
    description: "Borrowing a real website's handshake, avoiding double encryption, and reusing the website's TLS connection.",
    tag: "REALITY",
  },
  "protocols/vless": {
    category: "protocols",
    order: 2,
    title: "VLESS",
    description: "Request and response format, inner encryption and UDP multiplexing.",
    tag: "VLESS",
  },
  "protocols/hysteria2": {
    category: "protocols",
    order: 3,
    title: "Hysteria 2",
    description: "QUIC encapsulation, bandwidth negotiation and 0-RTT.",
    tag: "HY2",
  },
  "protocols/shadowsocks": {
    category: "protocols",
    order: 4,
    title: "Shadowsocks",
    description: "Frame format of each cipher, and UDP over TCP.",
    tag: "SS",
  },
  "protocols/lfp": {
    category: "protocols",
    order: 5,
    title: "LFP",
    description: "IP packets over a reliable stream, with the same delay for TCP and TLS.",
    tag: "LFP",
  },
  "other/cli": {
    category: "other",
    order: 1,
    title: "Command Line",
    description: "Options, configuration checks, signals and environment variables.",
    tag: "CLI",
  },
  "other/server-panel": {
    category: "other",
    order: 1.5,
    title: "Server Panel",
    description: "Edit the configuration, manage users and restart the core in the browser.",
    tag: "Panel",
  },
  "other/benchmarks": {
    category: "other",
    order: 2,
    title: "Benchmarks",
    description: "Test methods, results and commands to reproduce them.",
    tag: "Benchmark",
  },
  "other/webapi": {
    category: "other",
    order: 3,
    title: "WebAPI",
    description: "Endpoints of the control API, first requests and data files.",
    tag: "API",
  },
  "other/flow": {
    category: "other",
    order: 4,
    title: "Startup and Traffic Order",
    description: "The steps of startup and reload, and what connections, packets and DNS queries go through, in order.",
    tag: "Flow",
  },
  "other/architecture": {
    category: "other",
    order: 5,
    title: "Architecture & Build",
    description: "Code layers, required capabilities, builds and a systemd unit.",
    tag: "Build",
  },
};

function getContentRoot(locale: Locale): string {
  return path.join(process.cwd(), locale === "en" ? "content-en" : "content");
}

/** Sections used by several pages. They are not pages themselves. */
const SHARED_DIR = "_shared";

/**
 * Replaces each `<!-- quote: name -->` line with `_shared/name.md`, so every page shows its fields in full.
 * Inside a YAML example, the indentation and `#` before the quote are repeated on every line.
 */
function expandQuotes(content: string, contentRoot: string): string {
  return content.replace(/^([ #]*)<!-- quote: ([\w/-]+) -->$/gm, (_, prefix: string, name: string) => {
    const shared = fs.readFileSync(path.join(contentRoot, SHARED_DIR, `${name}.md`), "utf8").trim();
    return expandQuotes(shared, contentRoot)
      .split("\n")
      .map((line) => (prefix + line).trimEnd())
      .join("\n");
  });
}

function collectMarkdownFiles(dir: string, baseDir = dir): string[] {
  if (!fs.existsSync(dir)) return [];
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const results: string[] = [];

  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === SHARED_DIR) continue;
      results.push(...collectMarkdownFiles(fullPath, baseDir));
    } else if (entry.isFile() && entry.name.endsWith(".md")) {
      results.push(path.relative(baseDir, fullPath));
    }
  }

  return results;
}

function inferCategory(slug: string): DocCategory {
  if (slug.startsWith("guide/")) return "guide";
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
  const { data, content: source } = matter(raw);
  const content = expandQuotes(source, contentRoot);

  const normalizedRel = relPath.split(path.sep).join("/");
  const slug = normalizedRel.replace(/\.md$/i, "");
  const slugParts = slug.split("/");
  const overrides = locale === "en" ? DOC_OVERRIDES_EN : DOC_OVERRIDES_ZH;
  const categories = getDocCategories(locale);
  const categoryMap = new Map<DocCategory, CategoryInfo>(categories.map((c) => [c.id, c]));

  const override = overrides[slug];
  const category = override?.category ?? inferCategory(slug);
  const categoryInfo = categoryMap.get(category) ?? categories[0];

  const section = getSectionLabel(data.section, locale, relPath);

  const headingMatch = content.match(/^#\s+(.+)$/m);
  const title =
    typeof data.title === "string" && data.title.trim()
      ? data.title.trim()
      : override?.title ?? headingMatch?.[1]?.trim() ?? slug;

  const sidebarLabel =
    typeof data.sidebar_label === "string" && data.sidebar_label.trim() ? data.sidebar_label.trim() : title;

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
    categoryLabel: section || categoryInfo.label,
    section,
    level: typeof data.level === "string" ? data.level : "",
    order,
    title,
    sidebarLabel,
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
    sidebarLabel: doc.sidebarLabel,
    category: doc.category,
    categoryLabel: doc.categoryLabel,
    section: doc.section,
    level: doc.level,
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
