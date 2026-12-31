const rawBasePath = process.env.NEXT_PUBLIC_BASE_PATH;

export const BASE_PATH =
  rawBasePath === undefined ? "/calibox-core" : rawBasePath.replace(/\/+$/, "");

export const SITE_NAME = "calibox-core";
export const SITE_TITLE = "calibox-core 文档";
export const SITE_DESCRIPTION =
  "calibox-core 是用 Rust 编写的多平台网络代理内核．本站包含配置参考、协议说明和 WebAPI 文档．";
export const SITE_TITLE_EN = "calibox-core Documentation";
export const SITE_DESCRIPTION_EN =
  "calibox-core is a cross-platform network proxy core written in Rust. This site covers configuration, protocols and the WebAPI.";
export const GITHUB_REPO = "https://github.com/jadrens/calibox-core";
/** Built from client-dashboard/ by the deploy workflow; not part of the Next.js app. */
export const DASHBOARD_DEMO_HREF = `${BASE_PATH}/client-dashboard/`;
export const DOCS_ICON_SRC = `${BASE_PATH}/calibox-icon.svg`;

export function normalizePathname(pathname: string): string {
  if (!pathname || pathname === "/") return "/";
  return pathname.replace(/\/+$/, "") || "/";
}
