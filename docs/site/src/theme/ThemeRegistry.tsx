"use client";

import { createTheme, ThemeProvider as MuiThemeProvider } from "@mui/material/styles";
import CssBaseline from "@mui/material/CssBaseline";
import type { ReactNode } from "react";

declare module "@mui/material/styles" {
  interface CssThemeVariables {
    enabled: true;
  }
}

const FONT_FAMILY =
  '"Inter", "PingFang SC", "Noto Sans SC", system-ui, -apple-system, sans-serif';

const lightPalette = {
  primary: { main: "#2f6cb3", light: "#5b8fce", dark: "#235389", contrastText: "#ffffff" },
  secondary: { main: "#96612a", light: "#c08a52", dark: "#744a1f", contrastText: "#ffffff" },
  background: { default: "#f7f9fc", paper: "#ffffff" },
  text: { primary: "#2c3340", secondary: "#586174" },
  divider: "#e6ecf5",
  action: { hover: "#eff4fb", selected: "#e4edf8" },
};

const darkPalette = {
  primary: { main: "#9db4d4", light: "#b8c5db", dark: "#7a92b8" },
  secondary: { main: "#c9a87c", light: "#d4bc94", dark: "#b08f5f" },
  background: { default: "#1e1e1e", paper: "#2a2a2a" },
  text: { primary: "#e8e4df", secondary: "#b4b1ac" },
  divider: "#3a3a3a",
  action: { hover: "#2f2f2f", selected: "#3a3a3a" },
};

/**
 * Both palettes are in the stylesheet as CSS variables, chosen by `data-theme` on <html>. The script in
 * bootstrap.ts sets it before first paint, so the exported HTML already has the right colours.
 * Styles must not read `palette.mode` or raw palette colours: those are always the light ones.
 */
const theme = createTheme({
  cssVariables: { colorSchemeSelector: '[data-theme="%s"]' },
  colorSchemes: { light: { palette: lightPalette }, dark: { palette: darkPalette } },
  typography: {
    fontFamily: FONT_FAMILY,
    button: { textTransform: "none" },
  },
});

export default function ThemeRegistry({ children }: { children: ReactNode }) {
  return (
    // Our own ThemeProvider stores the choice and sets `data-theme`, so MUI must do neither.
    <MuiThemeProvider theme={theme} storageManager={null} colorSchemeNode={null}>
      <CssBaseline />
      {children}
    </MuiThemeProvider>
  );
}
