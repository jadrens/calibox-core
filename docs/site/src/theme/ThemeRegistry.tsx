"use client";

import { createTheme, ThemeProvider as MuiThemeProvider } from "@mui/material/styles";
import CssBaseline from "@mui/material/CssBaseline";
import type { ReactNode } from "react";
import { useTheme } from "@theme/ThemeProvider";

const FONT_FAMILY =
  '"Inter", "PingFang SC", "Noto Sans SC", system-ui, -apple-system, sans-serif';

const lightTheme = createTheme({
  palette: {
    mode: "light",
    primary: { main: "#7ba4d9", light: "#a7c6ec", dark: "#5d87bf", contrastText: "#ffffff" },
    secondary: { main: "#d4a87a", light: "#e5c5a1", dark: "#b6895b", contrastText: "#ffffff" },
    background: { default: "#f7f9fc", paper: "#ffffff" },
    text: { primary: "#3a4150", secondary: "#6d778a" },
    divider: "#e6ecf5",
    action: { hover: "#eff4fb", selected: "#e4edf8" },
  },
  typography: {
    fontFamily: FONT_FAMILY,
  },
});

const darkTheme = createTheme({
  palette: {
    mode: "dark",
    primary: { main: "#9db4d4", light: "#b8c5db", dark: "#7a92b8" },
    secondary: { main: "#c9a87c", light: "#d4bc94", dark: "#b08f5f" },
    background: { default: "#1e1e1e", paper: "#2a2a2a" },
    text: { primary: "#e8e4df", secondary: "#d3d3d3" },
    divider: "#3a3a3a",
    action: { hover: "#2f2f2f", selected: "#3a3a3a" },
  },
  typography: {
    fontFamily: FONT_FAMILY,
  },
});

export default function ThemeRegistry({ children }: { children: ReactNode }) {
  const { theme } = useTheme();
  const currentTheme = theme === "dark" ? darkTheme : lightTheme;

  return (
    <MuiThemeProvider theme={currentTheme}>
      <CssBaseline />
      {children}
    </MuiThemeProvider>
  );
}
