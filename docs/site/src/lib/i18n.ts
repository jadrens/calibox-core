export type Locale = "zh" | "en";

export const DEFAULT_LOCALE: Locale = "zh";

const LOCALE_PREFIX = /^\/(zh|en)(?=\/|$)/;

export function getLocaleFromPathname(pathname: string): Locale {
  return (LOCALE_PREFIX.exec(pathname)?.[1] as Locale | undefined) ?? DEFAULT_LOCALE;
}

export function stripLocalePrefix(pathname: string): string {
  return pathname.replace(LOCALE_PREFIX, "") || "/";
}

/** Every page is under `/zh/` or `/en/`. Paths that already have a locale stay as they are. */
export function withLocalePath(path: string, locale: Locale): string {
  const normalized = path.startsWith("/") ? path : `/${path}`;
  return LOCALE_PREFIX.test(normalized) ? normalized : `/${locale}${normalized}`;
}

export function switchLocalePath(pathname: string, target: Locale): string {
  const logical = stripLocalePrefix(pathname);
  return withLocalePath(logical, target);
}

export interface UiStrings {
  nav: {
    home: string;
    guide: string;
    protocols: string;
    config: string;
    other: string;
    switchAria: string;
    drawerSubtitle: string;
    menuAria: string;
    closeAria: string;
    mainNavAria: string;
    skip: string;
    backToTop: string;
    toggleTheme: string;
    toLight: string;
    toDark: string;
  };
  search: {
    button: string;
    open: string;
    close: string;
    clear: string;
    details: string;
    navigateHint: string;
    selectHint: string;
    closeHint: string;
    placeholder: string;
    results: string;
    empty: (query: string) => string;
    failed: string;
  };
  code: {
    copy: string;
    copied: string;
    expand: (lines: number) => string;
    collapse: string;
    tabs: string;
    variants: string;
    typical: string;
    full: string;
  };
  home: {
    subtitle: string;
    start: string;
    browseAll: string;
    dashboardDemo: string;
  };
  docsIndex: {
    title: string;
    subtitle: (count: number) => string;
  };
  article: {
    docsBreadcrumb: string;
    prev: string;
    next: string;
    required: string;
    default: string;
  };
  sidebar: {
    navAria: string;
    mobileButton: string;
    mobileTitle: string;
    mobileCloseAria: string;
    overview: string;
    configSection: string;
    expandAria: (section: string) => string;
    collapseAria: (section: string) => string;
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
    guide: string;
    config: string;
    protocols: string;
    other: string;
  };
}

export const UI_STRINGS: Record<Locale, UiStrings> = {
  zh: {
    nav: {
      home: "首页",
      guide: "教程",
      protocols: "协议",
      config: "配置",
      other: "其他",
      switchAria: "切换语言",
      drawerSubtitle: "Rust 网络代理内核文档",
      menuAria: "打开导航菜单",
      closeAria: "关闭菜单",
      mainNavAria: "主导航",
      skip: "跳至正文",
      backToTop: "回到顶部",
      toggleTheme: "切换主题",
      toLight: "切换到浅色模式",
      toDark: "切换到深色模式",
    },
    search: {
      button: "搜索",
      open: "搜索文档",
      close: "关闭搜索",
      clear: "清空",
      details: "显示正文摘录",
      navigateHint: "切换",
      selectHint: "打开",
      closeHint: "关闭",
      placeholder: "搜索页面、章节或字段名",
      results: "搜索结果",
      empty: (query) => `没有找到与「${query}」匹配的内容．`,
      failed: "搜索索引加载失败，请刷新页面后重试．",
    },
    code: {
      copy: "复制代码",
      copied: "已复制",
      expand: (lines) => `展开全部 ${lines} 行`,
      collapse: "收起",
      tabs: "配置示例",
      variants: "类型",
      typical: "典型配置",
      full: "全部配置",
    },
    home: {
      subtitle: "用 Rust 编写的多平台网络代理内核．",
      start: "开始使用",
      browseAll: "全部文档",
      dashboardDemo: "面板演示",
    },
    docsIndex: {
      title: "文档目录",
      subtitle: (count) => `共 ${count} 篇，分为配置、协议和其他三类．`,
    },
    article: {
      docsBreadcrumb: "文档",
      prev: "上一篇",
      next: "下一篇",
      required: "必填",
      default: "默认",
    },
    sidebar: {
      navAria: "文档导航",
      mobileButton: "文档目录",
      mobileTitle: "文档目录",
      mobileCloseAria: "关闭文档导航",
      overview: "配置概览",
      configSection: "配置项",
      expandAria: (section) => `展开 ${section}`,
      collapseAria: (section) => `收起 ${section}`,
    },
    toc: {
      title: "本页目录",
      empty: "暂无标题",
      openAria: "打开本页目录",
      closeAria: "关闭目录",
      expandAria: (text) => `展开或折叠章节：${text}`,
    },
    footer: {
      subtitle: "Rust 网络代理内核文档",
      guide: "教程",
      config: "配置",
      protocols: "协议",
      other: "其他",
    },
  },
  en: {
    nav: {
      home: "Home",
      guide: "Guides",
      protocols: "Protocols",
      config: "Config",
      other: "Other",
      switchAria: "Switch language",
      drawerSubtitle: "Rust network proxy core",
      menuAria: "Open navigation menu",
      closeAria: "Close menu",
      mainNavAria: "Main navigation",
      skip: "Skip to content",
      backToTop: "Back to top",
      toggleTheme: "Toggle theme",
      toLight: "Switch to light mode",
      toDark: "Switch to dark mode",
    },
    search: {
      button: "Search",
      open: "Search the docs",
      close: "Close search",
      clear: "Clear",
      details: "Show excerpts",
      navigateHint: "Navigate",
      selectHint: "Select",
      closeHint: "Close",
      placeholder: "Search pages, sections or field names",
      results: "Search results",
      empty: (query) => `No results for "${query}".`,
      failed: "The search index failed to load. Reload the page to try again.",
    },
    code: {
      copy: "Copy code",
      copied: "Copied",
      expand: (lines) => `Show all ${lines} lines`,
      collapse: "Show less",
      tabs: "Configuration examples",
      variants: "Type",
      typical: "Typical",
      full: "All options",
    },
    home: {
      subtitle: "A cross-platform network proxy core written in Rust.",
      start: "Get started",
      browseAll: "All pages",
      dashboardDemo: "Dashboard demo",
    },
    docsIndex: {
      title: "Documentation",
      subtitle: (count) => `${count} pages in three sections: Config, Protocols and Other.`,
    },
    article: {
      docsBreadcrumb: "Docs",
      prev: "Previous",
      next: "Next",
      required: "required",
      default: "default",
    },
    sidebar: {
      navAria: "Documentation navigation",
      mobileButton: "Contents",
      mobileTitle: "Contents",
      mobileCloseAria: "Close navigation",
      overview: "Overview",
      configSection: "Configuration",
      expandAria: (section) => `Expand ${section}`,
      collapseAria: (section) => `Collapse ${section}`,
    },
    toc: {
      title: "On this page",
      empty: "No headings",
      openAria: "Open table of contents",
      closeAria: "Close table of contents",
      expandAria: (text) => `Toggle section: ${text}`,
    },
    footer: {
      subtitle: "Rust network proxy core",
      guide: "Guides",
      config: "Config",
      protocols: "Protocols",
      other: "Other",
    },
  },
};
