const rawBasePath = process.env.NEXT_PUBLIC_BASE_PATH;

export const BASE_PATH =
  rawBasePath === undefined ? "/calibox-core" : rawBasePath.replace(/\/+$/, "");

export const SITE_NAME = "calibox-core";
export const SITE_TITLE = "calibox-core 文档";
export const SITE_DESCRIPTION =
  "面向 Linux 与 Android 的 Rust 代理内核：Fake-IP DNS、规则路由、ADTP / DirTLS-REALITY / Hysteria 2 / Shadowsocks 与 WebAPI 控制器。";
export const GITHUB_REPO = "https://github.com/jadrens/calibox-core";
export const DOCS_ICON_SRC = `${BASE_PATH}/calibox-icon.svg`;

export function normalizePathname(pathname: string): string {
  if (!pathname || pathname === "/") return "/";
  return pathname.replace(/\/+$/, "") || "/";
}
