import type { Metadata, Viewport } from "next";
import { AppRouterCacheProvider } from "@mui/material-nextjs/v16-appRouter";
import "@fontsource/inter/400.css";
import "@fontsource/inter/600.css";
import "@fontsource/inter/700.css";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import "./globals.css";
import { ThemeProvider } from "@theme/ThemeProvider";
import { THEME_INIT_SCRIPT } from "@theme/bootstrap";
import ThemeRegistry from "@theme/ThemeRegistry";
import Navbar from "@components/Navbar";
import { SITE_DESCRIPTION, SITE_NAME, SITE_TITLE } from "@lib/site";

export const metadata: Metadata = {
  title: {
    default: SITE_TITLE,
    template: `%s | ${SITE_NAME}`,
  },
  description: SITE_DESCRIPTION,
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html
      lang="zh-CN"
      data-theme="light"
      suppressHydrationWarning
      style={{
        maxWidth: "100vw",
        overflowX: "clip",
        overflowWrap: "break-word",
        colorScheme: "light",
      }}
    >
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body className="min-h-screen antialiased" suppressHydrationWarning>
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[11000] focus:px-4 focus:py-2 focus:rounded-lg focus:bg-[var(--paper)] focus:text-[var(--foreground)] focus:shadow-lg"
        >
          跳至正文
        </a>
        <AppRouterCacheProvider>
          <ThemeProvider>
            <ThemeRegistry>
              <Navbar />
              {children}
            </ThemeRegistry>
          </ThemeProvider>
        </AppRouterCacheProvider>
      </body>
    </html>
  );
}
