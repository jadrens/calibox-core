import fs from "node:fs";
import path from "node:path";
import matter from "gray-matter";

export type DocCategory = "getting-started" | "protocols" | "modules" | "architecture";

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
    id: "getting-started",
    label: "快速上手",
    description: "项目总览、运行模型与 Linux / Android 配置指南。",
    order: 1,
  },
  {
    id: "protocols",
    label: "传输与协议",
    description: "ADTP、调度优化、DirTLS / REALITY、Hysteria 2 与 Shadowsocks。",
    order: 2,
  },
  {
    id: "modules",
    label: "核心模块",
    description: "DNS 地址池、规则路由与嗅探、TUN/本地入站及 WebAPI 控制器。",
    order: 3,
  },
  {
    id: "architecture",
    label: "架构与契约",
    description: "共享 ABI、运行时装配与跨 crate 边界规范。",
    order: 4,
  },
] as const;

const CATEGORY_MAP = new Map<DocCategory, CategoryInfo>(
  DOC_CATEGORIES.map((c) => [c.id, c]),
);

const DOC_OVERRIDES: Record<
  string,
  { category: DocCategory; order: number; description: string; tag: string }
> = {
  intro: {
    category: "getting-started",
    order: 1,
    description:
      "支持 Linux、Android ARM64 原生 CLI 与 VpnService 宿主的 Rust 代理内核总览、数据流与快速启动。",
    tag: "总览",
  },
  "getting-started/configuration": {
    category: "getting-started",
    order: 2,
    description:
      "完整的 config.yaml 参数参考，覆盖性能调优、多协议出站、DNS、Sniffer、LuaJIT 选路、Android 与平台接入。",
    tag: "配置",
  },
  "protocols/adtp": {
    category: "protocols",
    order: 1,
    description:
      "ADTP v1（Adaptive Datagram Transport Protocol）自适应数据报传输协议规范、帧结构与部署手册。",
    tag: "ADTP",
  },
  "protocols/adtp-optimizer": {
    category: "protocols",
    order: 2,
    description:
      "ADTP 数学调度优化模型、FEC/拥塞参数协同与轻量级机器学习辅助调度技术设计。",
    tag: "调度优化",
  },
  "protocols/dirtls-reality": {
    category: "protocols",
    order: 3,
    description:
      "VLESS 多传输模式配置与实现，支持 dirtls-reality-vision、reality-vision、tls、ws、wss、xhttp 与 ADTP 封装。",
    tag: "DirTLS / REALITY",
  },
  "protocols/hysteria2": {
    category: "protocols",
    order: 4,
    description:
      "基于 Quinn、rustls 与 h3 的 Rust 2024 Hysteria 2 入站与出站实现及 Brutal 参数说明。",
    tag: "Hysteria 2",
  },
  "protocols/shadowsocks": {
    category: "protocols",
    order: 5,
    description:
      "进程内 Shadowsocks 与 SS2022 入站/出站后端，基于 shadowsocks-rust 与 calibox-transport。",
    tag: "Shadowsocks",
  },
  "modules/dns": {
    category: "modules",
    order: 1,
    description:
      "SQLite 双栈 Fake-IP 地址池、UDP/TCP DNS 服务、静态解析、租约缓存与多上游传输后端。",
    tag: "DNS",
  },
  "modules/route-sniffer": {
    category: "modules",
    order: 2,
    description:
      "Clash/Mihomo 风格有序规则匹配、元数据判定与 TLS/HTTP/QUIC 协议嗅探器。",
    tag: "路由与嗅探",
  },
  "modules/tun-linux-proxy": {
    category: "modules",
    order: 3,
    description:
      "跨平台三层 TUN 入站（Linux / macOS / Windows / Android serve_fd）、Linux 平台集成与本地入站代理。",
    tag: "TUN / 入站",
  },
  "modules/webapi": {
    category: "modules",
    order: 4,
    description:
      "基于 axum 的 Clash 兼容 HTTP 与 WebSocket 控制器接口，暴露连接、策略组与流量状态。",
    tag: "WebAPI",
  },
  "architecture/contracts": {
    category: "architecture",
    order: 1,
    description:
      "以 crates/core 的 Flow、Stream、Handler 为基准的模块契约 v2 与跨 crate 集成约定。",
    tag: "契约 v2",
  },
};

const CONTENT_ROOT = path.join(process.cwd(), "content");

function collectMarkdownFiles(dir: string, baseDir = dir): string[] {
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
  if (slug.startsWith("modules/")) return "modules";
  if (slug.startsWith("architecture/")) return "architecture";
  return "getting-started";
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
  return first.replace(/`([^`]+)`/g, "$1").replace(/\[([^\]]+)\]\([^)]+\)/g, "$1").slice(0, 140);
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
      : headingMatch?.[1]?.trim() ?? slug;

  const order =
    override?.order ??
    (typeof data.sidebar_position === "number" ? data.sidebar_position : 99);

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
