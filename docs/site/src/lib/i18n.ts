export type Locale = "zh" | "en";

export function getLocaleFromPathname(pathname: string): Locale {
  if (pathname === "/en" || pathname.startsWith("/en/")) return "en";
  return "zh";
}

export function stripLocalePrefix(pathname: string): string {
  if (!pathname || pathname === "/" || pathname === "/en" || pathname === "/en/") return "/";
  if (pathname.startsWith("/en/")) {
    return pathname.slice(3) || "/";
  }
  return pathname;
}

export function withLocalePath(path: string, locale: Locale): string {
  const normalized = path.startsWith("/") ? path : `/${path}`;
  if (locale === "zh") return normalized;
  if (normalized === "/en" || normalized.startsWith("/en/")) return normalized;
  if (normalized === "/") return "/en/";
  return `/en${normalized}`;
}

export function switchLocalePath(pathname: string, target: Locale): string {
  const logical = stripLocalePrefix(pathname);
  return withLocalePath(logical, target);
}

export interface UiStrings {
  nav: {
    home: string;
    protocols: string;
    config: string;
    other: string;
    switchLabel: string;
    switchAria: string;
    drawerSubtitle: string;
    menuAria: string;
    closeAria: string;
    mainNavAria: string;
  };
  home: {
    subtitle: string;
    configBtn: string;
    protocolsBtn: string;
    otherBtn: string;
    browseAll: string;
  };
  docsIndex: {
    title: string;
    subtitle: (count: number) => string;
    all: (count: number) => string;
    searchPlaceholder: string;
    searchAria: string;
    clearAria: string;
    empty: (query: string) => string;
  };
  article: {
    docsBreadcrumb: string;
    prev: string;
    next: string;
  };
  sidebar: {
    filterPlaceholder: string;
    filterAria: string;
    clearAria: string;
    noMatches: string;
    navAria: string;
    mobileButton: string;
    mobileTitle: string;
    mobileCloseAria: string;
    overview: string;
    commonFields: string;
    inboundsGroup: string;
    outboundsGroup: string;
    inboundsHint: string;
    outboundsHint: string;
    configSection: string;
  };
  toc: {
    title: string;
    empty: string;
    openAria: string;
    closeAria: string;
    expandAria: (text: string) => string;
  };
  footer: {
    subtitle: string;
    config: string;
    protocols: string;
    other: string;
  };
}

export const UI_STRINGS: Record<Locale, UiStrings> = {
  zh: {
    nav: {
      home: "首页",
      protocols: "协议",
      config: "配置",
      other: "其他",
      switchLabel: "EN",
      switchAria: "Switch to English",
      drawerSubtitle: "Rust 网络管理内核手册",
      menuAria: "打开导航菜单",
      closeAria: "关闭菜单",
      mainNavAria: "主导航",
    },
    home: {
      subtitle: "Rust 网络代理与流量管理内核 · Linux / Android ARM64",
      configBtn: "配置",
      protocolsBtn: "协议",
      otherBtn: "其他",
      browseAll: "浏览全部文档 →",
    },
    docsIndex: {
      title: "文档目录",
      subtitle: (count) => `按「配置」「协议」「其他」索引全部 ${count} 篇技术文档。`,
      all: (count) => `全部 (${count})`,
      searchPlaceholder: "搜索标题、路径或关键词...",
      searchAria: "搜索文档",
      clearAria: "清空搜索",
      empty: (query) => `没有找到与「${query}」匹配的文档。`,
    },
    article: {
      docsBreadcrumb: "文档",
      prev: "上一篇",
      next: "下一篇",
    },
    sidebar: {
      filterPlaceholder: "筛选文档...",
      filterAria: "筛选侧边栏文档",
      clearAria: "清除筛选",
      noMatches: "无匹配页面",
      navAria: "文档导航",
      mobileButton: "文档目录",
      mobileTitle: "文档目录",
      mobileCloseAria: "关闭文档导航",
      overview: "配置概览",
      commonFields: "公共字段",
      inboundsGroup: "inbounds",
      outboundsGroup: "outbounds",
      inboundsHint: "入站",
      outboundsHint: "出站",
      configSection: "配置项",
    },
    toc: {
      title: "本页目录",
      empty: "暂无标题",
      openAria: "打开本页目录",
      closeAria: "关闭目录",
      expandAria: (text) => `展开或折叠章节: ${text}`,
    },
    footer: {
      subtitle: "Rust 网络代理内核文档",
      config: "配置",
      protocols: "协议",
      other: "其他",
    },
  },
  en: {
    nav: {
      home: "Home",
      protocols: "Protocols",
      config: "Config",
      other: "Other",
      switchLabel: "中文",
      switchAria: "切换到中文",
      drawerSubtitle: "Rust Network Core Manual",
      menuAria: "Open navigation menu",
      closeAria: "Close menu",
      mainNavAria: "Main navigation",
    },
    home: {
      subtitle: "Rust network proxy & traffic core · Linux / Android ARM64",
      configBtn: "Config",
      protocolsBtn: "Protocols",
      otherBtn: "Other",
      browseAll: "Browse all docs →",
    },
    docsIndex: {
      title: "Documentation",
      subtitle: (count) => `Browse all ${count} pages across Config, Protocols, and Other.`,
      all: (count) => `All (${count})`,
      searchPlaceholder: "Search title, path, or keyword...",
      searchAria: "Search docs",
      clearAria: "Clear search",
      empty: (query) => `No documents matching "${query}".`,
    },
    article: {
      docsBreadcrumb: "Docs",
      prev: "Previous",
      next: "Next",
    },
    sidebar: {
      filterPlaceholder: "Filter docs...",
      filterAria: "Filter sidebar docs",
      clearAria: "Clear filter",
      noMatches: "No matches",
      navAria: "Documentation navigation",
      mobileButton: "Contents",
      mobileTitle: "Contents",
      mobileCloseAria: "Close navigation",
      overview: "Overview",
      commonFields: "Common Fields",
      inboundsGroup: "inbounds",
      outboundsGroup: "outbounds",
      inboundsHint: "",
      outboundsHint: "",
      configSection: "Configuration",
    },
    toc: {
      title: "On this page",
      empty: "No headings",
      openAria: "Open table of contents",
      closeAria: "Close table of contents",
      expandAria: (text) => `Toggle section: ${text}`,
    },
    footer: {
      subtitle: "Rust network core manual",
      config: "Config",
      protocols: "Protocols",
      other: "Other",
    },
  },
};
