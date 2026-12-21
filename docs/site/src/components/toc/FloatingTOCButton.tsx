"use client";

import { Fab } from "@mui/material";
import FormatListBulletedIcon from "@mui/icons-material/FormatListBulleted";

export default function FloatingTOCButton({ onClick }: { onClick: () => void }) {
  return (
    <Fab
      onClick={onClick}
      aria-label="打开本页目录"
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
        border: 1,
        borderColor: "divider",
      }}
    >
      <FormatListBulletedIcon />
    </Fab>
  );
}
