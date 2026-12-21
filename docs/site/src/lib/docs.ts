import fs from "node:fs";
import path from "node:path";
import matter from "gray-matter";

export type DocCategory = "guide" | "config" | "protocols" | "reference";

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
    id: "guide",
    label: "概览与入门",
    description: "内核定位、快速部署与真实回环/基准性能数据。",
    order: 1,
  },
  {
    id: "config",
    label: "配置手册",
    description: "13 个顶层配置块参考：通用、DNS、嗅探、路由、TUN 与 MITM。",
    order: 2,
  },
  {
    id: "protocols",
    label: "协议与传输",
    description: "本地入站、ADTP、DirTLS / REALITY、Hysteria 2 与 Shadowsocks。",
    order: 3,
  },
  {
    id: "reference",
    label: "运维与参考",
    description: "WebAPI 控制器、SQLite 持久化、18-crate 架构与交叉编译。",
    order: 4,
  },
] as const;

const CATEGORY_MAP = new Map<DocCategory, CategoryInfo>(
  DOC_CATEGORIES.map((c) => [c.id, c]),
);

const DOC_OVERRIDES: Record<
  string,
  { category: DocCategory; order: number; title?: string; description: string; tag: string }
> = {
  "guide/overview": {
    category: "guide",
    order: 1,
    description:
      "calibox-core 设计目标、数据流路径、平台支持矩阵与核心能力总览。",
    tag: "概览",
  },
  "guide/quickstart": {
    category: "guide",
    order: 2,
    description:
      "Linux 与 Android ARM64 的编译、配置校验（--check）、最小可运行示例与日常排障命令。",
    tag: "快速上手",
  },
  "guide/benchmarks": {
    category: "guide",
    order: 3,
    description:
      "ADTP GF(2⁸) SIMD、DP 决策耗时、SS2022-ADTP 回环与内核对比基准测试方法及实测数据。",
    tag: "性能基准",
  },
  "config/general": {
    category: "config",
    order: 1,
    description:
      "config、perf、api、users 与出站拨号链（dialer-proxy）、网卡/源 IP 绑定等基础配置项。",
    tag: "通用配置",
  },
  "config/dns": {
    category: "config",
    order: 2,
    description:
      "双栈 Fake-IP 地址池、多协议上游（UDP/TCP/DoT/DoH/DoQ）、hosts 覆盖、fake-ip-filter 与租约缓存。",
    tag: "DNS",
  },
  "config/sniffer": {
    category: "config",
    order: 3,
    description:
      "TLS SNI、HTTP/1.x Host 与 QUIC Initial SNI 首包嗅探、域名过滤及覆盖目标策略。",
    tag: "嗅探",
  },
  "config/routing": {
    category: "config",
    order: 4,
    description:
      "有序规则类型、策略组（select/dialer）、规则集、UID/进程归属匹配与内嵌 LuaJIT 脚本选路。",
    tag: "路由与组",
  },
  "config/tun": {
    category: "config",
    order: 5,
    description:
      "smoltcp / mixed / system 三层协议栈、Linux netlink 自动路由/重定向、FullCone 与 Android VpnService。",
    tag: "TUN / 平台",
  },
  "config/mitm": {
    category: "config",
    order: 6,
    description:
      "本地 MITM Root CA、域名通配过滤、Surge/Loon/QX 重写规则、模块化文件与实时抓包。",
    tag: "MITM / 抓包",
  },
  "protocols/local-inbounds": {
    category: "protocols",
    order: 1,
    description:
      "HTTP、HTTPS、SOCKS5（TCP/UDP）、Mixed 与 Linux TPROXY 本地入站协议与鉴权配置。",
    tag: "本地入站",
  },
  "protocols/adtp": {
    category: "protocols",
    order: 2,
    description:
      "ADTP v1 协议规范、10B 统一头、FEC / 重传双模式、UtilityOptimizer 与 eBPF/TUN Fake-TCP 封装。",
    tag: "ADTP",
  },
  "protocols/dirtls": {
    category: "protocols",
    order: 3,
    description:
      "VLESS 全传输模式：dirtls-reality-vision、X25519MLKEM768、PQ 加密、TLS/WS/WSS/XHTTP 与回落。",
    tag: "DirTLS / VLESS",
  },
  "protocols/hysteria2": {
    category: "protocols",
    order: 4,
    description:
      "Hysteria 2 QUIC 入/出站、Brutal 拥塞协商、Chrome Parrot、Salamander 混淆、端口跳跃与 MASQUE。",
    tag: "Hysteria 2",
  },
  "protocols/shadowsocks": {
    category: "protocols",
    order: 5,
    description:
      "Shadowsocks 与 SS2022 加密套件（含私有弱 CPU 高速套件）、内置插件与 ADTP / UoT 承载。",
    tag: "Shadowsocks",
  },
  "reference/webapi": {
    category: "reference",
    order: 1,
    description:
      "Clash 兼容 REST 与 WebSocket 接口全表、鉴权模型、拨号链覆盖、/ui 静态服务与 SQLite 持久化。",
    tag: "WebAPI",
  },
  "reference/architecture": {
    category: "reference",
    order: 2,
    description:
      "18-crate 依赖分层、模块契约 v2、release 编译参数、静态 musl 与 Android ARM64 交叉构建。",
    tag: "架构与构建",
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
  if (slug.startsWith("config/")) return "config";
  if (slug.startsWith("protocols/")) return "protocols";
  if (slug.startsWith("reference/")) return "reference";
  return "guide";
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
