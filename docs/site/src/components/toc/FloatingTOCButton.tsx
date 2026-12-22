"use client";

import { usePathname } from "next/navigation";
import { Fab } from "@mui/material";
import FormatListBulletedIcon from "@mui/icons-material/FormatListBulleted";
import { getLocaleFromPathname, UI_STRINGS } from "@lib/i18n";

export default function FloatingTOCButton({ onClick }: { onClick: () => void }) {
  const s = UI_STRINGS[getLocaleFromPathname(usePathname() ?? "/")].toc;
  return (
    <Fab
      onClick={onClick}
      aria-label={s.openAria}
      aria-haspopup="dialog"
      color="default"
      sx={{
        width: 40,
        height: 40,
        position: "fixed",
        bottom: 76,
        right: 24,
        zIndex: 1300,
        display: "flex",
        "@media (min-width: 1360px)": {
          display: "none",
        },
        bgcolor: "background.paper",
        color: "text.primary",
        boxShadow: 2,
        border: 1,
        borderColor: "divider",
      }}
    >
      <FormatListBulletedIcon />
    </Fab>
  );
}
