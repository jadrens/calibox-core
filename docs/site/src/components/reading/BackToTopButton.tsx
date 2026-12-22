"use client";

import { useEffect, useState } from "react";
import { usePathname } from "next/navigation";
import { Fab, Zoom } from "@mui/material";
import KeyboardArrowUpIcon from "@mui/icons-material/KeyboardArrowUp";
import { getLocaleFromPathname, UI_STRINGS } from "@lib/i18n";

export default function BackToTopButton() {
  const label = UI_STRINGS[getLocaleFromPathname(usePathname() ?? "/")].nav.backToTop;
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    const handleScroll = () => {
      setVisible(window.scrollY > 400);
    };

    window.addEventListener("scroll", handleScroll, { passive: true });
    handleScroll();
    return () => window.removeEventListener("scroll", handleScroll);
  }, []);

  const handleClick = () => {
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    window.scrollTo({ top: 0, behavior: reduceMotion ? "instant" : "smooth" });
  };

  return (
    <Zoom in={visible}>
      <Fab
        onClick={handleClick}
        aria-label={label}
        color="default"
        sx={{
          width: 40,
          height: 40,
          position: "fixed",
          bottom: 24,
          right: 24,
          zIndex: 1300,
          bgcolor: "background.paper",
          color: "text.primary",
          boxShadow: 2,
          border: 1,
          borderColor: "divider",
        }}
      >
        <KeyboardArrowUpIcon />
      </Fab>
    </Zoom>
  );
}
