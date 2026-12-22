"use client";

import { useEffect } from "react";
import { usePathname } from "next/navigation";
import { getLocaleFromPathname, UI_STRINGS } from "@lib/i18n";

/** Skip link in the page language. Also keeps <html lang> right after client-side navigation. */
export default function LocaleShell() {
  const locale = getLocaleFromPathname(usePathname() ?? "/");

  useEffect(() => {
    document.documentElement.lang = locale === "en" ? "en" : "zh-CN";
  }, [locale]);

  return (
    <a
      href="#main-content"
      className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[11000] focus:px-4 focus:py-2 focus:rounded-lg focus:bg-[var(--paper)] focus:text-[var(--foreground)] focus:shadow-lg"
    >
      {UI_STRINGS[locale].nav.skip}
    </a>
  );
}
