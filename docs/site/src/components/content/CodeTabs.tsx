"use client";

import React, { useId, useState } from "react";
import { Box, Tab, Tabs } from "@mui/material";
import { CODE_COLORS } from "./CodeBlock";
import { UI_STRINGS, type Locale } from "@lib/i18n";

export type ExampleKind = "typical" | "full";

export interface CodeExample {
  kind: ExampleKind;
  /** The variant shown, such as a transport. Empty when there is only one. */
  variant: string;
  content: React.ReactNode;
}

interface CodeTabsProps {
  examples: CodeExample[];
  locale?: Locale;
}

/**
 * A short example for most readers, with the one that lists every option behind a second tab.
 * Examples with variants get a second row of tabs, whose choice applies to both.
 */
export default function CodeTabs({ examples, locale = "zh" }: CodeTabsProps) {
  const variants = [...new Set(examples.map((e) => e.variant))];
  const [kind, setKind] = useState<ExampleKind>("typical");
  const [variant, setVariant] = useState(variants[0]);
  const id = useId();
  const s = UI_STRINGS[locale].code;
  const panelId = (k: ExampleKind, v: string) => `${id}-panel-${k}-${variants.indexOf(v)}`;

  return (
    <Box
      sx={{
        ...CODE_COLORS,
        mb: 2.5,
        minWidth: 0,
        maxWidth: "100%",
        borderRadius: 2.5,
        overflow: "hidden",
        bgcolor: "var(--code-bg)",
        border: 1,
        borderColor: "var(--code-border)",
      }}
    >
      <Tabs
        value={kind}
        onChange={(_, value: ExampleKind) => setKind(value)}
        aria-label={s.tabs}
        sx={{
          minHeight: 38,
          px: 1,
          borderBottom: 1,
          borderColor: "var(--code-border)",
          "& .MuiTab-root": {
            minHeight: 38,
            minWidth: 0,
            px: 1.5,
            py: 0,
            fontSize: "0.8rem",
            textTransform: "none",
          },
        }}
      >
        <Tab value="typical" label={s.typical} id={`${id}-typical`} aria-controls={panelId("typical", variant)} />
        <Tab value="full" label={s.full} id={`${id}-full`} aria-controls={panelId("full", variant)} />
      </Tabs>
      {variants.length > 1 ? (
        <Tabs
          value={variant}
          onChange={(_, value: string) => setVariant(value)}
          aria-label={s.variants}
          variant="scrollable"
          scrollButtons={false}
          slotProps={{ indicator: { sx: { display: "none" } } }}
          sx={{
            minHeight: 40,
            px: 1,
            borderBottom: 1,
            borderColor: "var(--code-border)",
            "& .MuiTabs-scroller": { display: "flex", alignItems: "center" },
            "& .MuiTabs-list": { gap: 0.5, py: 0.75, flexWrap: { xs: "nowrap", md: "wrap" } },
            "& .MuiTab-root": {
              minHeight: 26,
              minWidth: 0,
              px: 1.25,
              py: 0,
              borderRadius: 1.5,
              fontFamily: '"JetBrains Mono", Consolas, monospace',
              fontVariantLigatures: "none",
              fontSize: "0.75rem",
              textTransform: "none",
              color: "var(--code-comment)",
              "&.Mui-selected": { color: "var(--code-property)", bgcolor: "action.selected" },
            },
          }}
        >
          {variants.map((v, i) => (
            <Tab key={v} value={v} label={v} id={`${id}-variant-${i}`} aria-controls={panelId(kind, v)} />
          ))}
        </Tabs>
      ) : null}
      {examples.map((e) => (
        <div
          key={`${e.kind} ${e.variant}`}
          role="tabpanel"
          id={panelId(e.kind, e.variant)}
          aria-labelledby={`${id}-${e.kind}${variants.length > 1 ? ` ${id}-variant-${variants.indexOf(e.variant)}` : ""}`}
          hidden={e.kind !== kind || e.variant !== variant}
        >
          {e.content}
        </div>
      ))}
    </Box>
  );
}
