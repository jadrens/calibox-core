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
import LocaleShell from "@components/LocaleShell";
import Navbar from "@components/Navbar";
import { DOCS_ICON_SRC, SITE_DESCRIPTION, SITE_NAME, SITE_TITLE } from "@lib/site";

export const metadata: Metadata = {
  title: {
    default: SITE_TITLE,
    template: `%s | ${SITE_NAME}`,
  },
  description: SITE_DESCRIPTION,
  icons: { icon: DOCS_ICON_SRC },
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
        <LocaleShell />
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
