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
    primary: { main: "#2f6cb3", light: "#5b8fce", dark: "#235389", contrastText: "#ffffff" },
    secondary: { main: "#96612a", light: "#c08a52", dark: "#744a1f", contrastText: "#ffffff" },
    background: { default: "#f7f9fc", paper: "#ffffff" },
    text: { primary: "#2c3340", secondary: "#586174" },
    divider: "#e6ecf5",
    action: { hover: "#eff4fb", selected: "#e4edf8" },
  },
  typography: {
    fontFamily: FONT_FAMILY,
    button: { textTransform: "none" },
  },
});

const darkTheme = createTheme({
  palette: {
    mode: "dark",
    primary: { main: "#9db4d4", light: "#b8c5db", dark: "#7a92b8" },
    secondary: { main: "#c9a87c", light: "#d4bc94", dark: "#b08f5f" },
    background: { default: "#1e1e1e", paper: "#2a2a2a" },
    text: { primary: "#e8e4df", secondary: "#b4b1ac" },
    divider: "#3a3a3a",
    action: { hover: "#2f2f2f", selected: "#3a3a3a" },
  },
  typography: {
    fontFamily: FONT_FAMILY,
    button: { textTransform: "none" },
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
