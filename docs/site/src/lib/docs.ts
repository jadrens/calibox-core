import fs from "node:fs";
import path from "node:path";
import matter from "gray-matter";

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

export const DOC_CATEGORIES: readonly CategoryInfo[] = [
  {
    id: "config",
    label: "配置",
    description: "完整配置概览及 inbounds、outbounds、tun、dns、路由、嗅探与 MITM 参数。",
    order: 1,
  },
  {
    id: "protocols",
    label: "协议",
    description: "ADTP、VLESS / DirTLS、Hysteria 2 与 Shadowsocks 传输与参数参考。",
    order: 2,
  },
  {
    id: "other",
    label: "其他",
    description: "性能基准、WebAPI 控制接口、架构分层与构建方式。",
    order: 3,
  },
] as const;

const CATEGORY_MAP = new Map<DocCategory, CategoryInfo>(
  DOC_CATEGORIES.map((c) => [c.id, c]),
);

const DOC_OVERRIDES: Record<
  string,
  { category: DocCategory; order: number; title?: string; description: string; tag: string }
> = {
  "config/overview": {
    category: "config",
    order: 1,
    title: "配置概览",
    description: "14 个顶级配置块索引与全量选项注释 YAML。",
    tag: "概览",
  },
  "config/inbounds": {
    category: "config",
    order: 2,
    title: "inbounds",
    description: "入站公共字段与 http、https、socks5、mixed、tproxy 参数。",
    tag: "inbounds",
  },
  "config/outbounds": {
    category: "config",
    order: 3,
    title: "outbounds",
    description: "出站公共字段、direct/reject、http/https/socks5 与 Happy Eyeballs。",
    tag: "outbounds",
  },
  "config/tun": {
    category: "config",
    order: 4,
    title: "tun",
    description: "proxy.tun 协议栈、Netlink 路由表 2026、nf_tables 重定向与 Android ABI。",
    tag: "tun",
  },
  "config/dns": {
    category: "config",
    order: 5,
    title: "dns",
    description: "Fake-IP 双栈地址池、上游 DNS、fake-ip-filter、cache、hosts 与 53 劫持。",
    tag: "dns",
  },
  "config/routing": {
    category: "config",
    order: 6,
    title: "groups 与 route",
    description: "规则语法全表、select/dialer 策略组、SLOT 与 LuaJIT 沙盒选路。",
    tag: "route",
  },
  "config/general": {
    category: "config",
    order: 7,
    title: "通用与性能",
    description: "config、perf、stats、users、api 顶层块参数参考。",
    tag: "general",
  },
  "config/sniffer": {
    category: "config",
    order: 8,
    title: "sniffer",
    description: "HTTP Host、TLS SNI 与 QUIC Initial SNI 首包嗅探参数。",
    tag: "sniffer",
  },
  "config/mitm": {
    category: "config",
    order: 9,
    title: "mitm 与 capture",
    description: "MITM CA、主机名单、Rewrite 规则与环形报文抓包配置。",
    tag: "mitm",
  },
  "protocols/adtp": {
    category: "protocols",
    order: 1,
    title: "ADTP",
    description: "adtp-udp、adtp-ftcp-mimic、adtp-ftcp-tun 参数与 v2 差异。",
    tag: "ADTP",
  },
  "protocols/dirtls": {
    category: "protocols",
    order: 2,
    title: "VLESS / DirTLS",
    description: "dirtls-reality-vision、reality-vision、TLS/WS/WSS/XHTTP 与后量子参数。",
    tag: "VLESS",
  },
  "protocols/hysteria2": {
    category: "protocols",
    order: 3,
    title: "Hysteria 2",
    description: "QUIC/HTTP3、BBR/Brutal、Salamander、端口跳跃、MASQUE 与 Chrome Parrot。",
    tag: "HY2",
  },
  "protocols/shadowsocks": {
    category: "protocols",
    order: 4,
    title: "Shadowsocks",
    description: "SS/SS2022 套件、transport 插件与 UoT v1/v2 配置。",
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

const CONTENT_ROOT = path.join(process.cwd(), "content");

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

function readDocFile(relPath: string): Doc {
  const fullPath = path.join(CONTENT_ROOT, relPath);
  const raw = fs.readFileSync(fullPath, "utf8");
  const { data, content } = matter(raw);

  const normalizedRel = relPath.split(path.sep).join("/");
  const slug = normalizedRel.replace(/\.md$/i, "");
  const slugParts = slug.split("/");
  const override = DOC_OVERRIDES[slug];
  const category = override?.category ?? inferCategory(slug);
  const categoryInfo = CATEGORY_MAP.get(category) ?? DOC_CATEGORIES[0];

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

let cachedDocs: Doc[] | null = null;

function loadDocs(): Doc[] {
  if (cachedDocs && process.env.NODE_ENV === "production") {
    return cachedDocs;
  }
  const files = collectMarkdownFiles(CONTENT_ROOT);
  const docs = files.map(readDocFile).sort((a, b) => {
    const catOrderA = CATEGORY_MAP.get(a.category)?.order ?? 99;
    const catOrderB = CATEGORY_MAP.get(b.category)?.order ?? 99;
    if (catOrderA !== catOrderB) return catOrderA - catOrderB;
    if (a.order !== b.order) return a.order - b.order;
    return a.slug.localeCompare(b.slug);
  });
  cachedDocs = docs;
  return docs;
}

export function getAllDocs(): DocMeta[] {
  return loadDocs().map((doc) => ({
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

export function getDocsByCategory(): Array<{ category: CategoryInfo; docs: DocMeta[] }> {
  const all = getAllDocs();
  return DOC_CATEGORIES.map((category) => ({
    category,
    docs: all.filter((doc) => doc.category === category.id),
  })).filter((group) => group.docs.length > 0);
}

export function getDocBySlug(slugParts: string[]): Doc | null {
  const target = slugParts.join("/").replace(/\/+$/, "");
  return loadDocs().find((doc) => doc.slug === target) ?? null;
}

export function getPrevNextDocs(slug: string): { prev: DocMeta | null; next: DocMeta | null } {
  const all = getAllDocs();
  const index = all.findIndex((doc) => doc.slug === slug);
  if (index === -1) return { prev: null, next: null };
  return {
    prev: index > 0 ? all[index - 1] : null,
    next: index < all.length - 1 ? all[index + 1] : null,
  };
}
