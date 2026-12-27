import { Box } from "@mui/material";

/** The purple label for the traffic a proxy protocol carries, such as `L4UT`. */
export default function LevelBadge({ level }: { level: string }) {
  return (
    <Box
      component="span"
      sx={{
        display: "inline-block",
        flexShrink: 0,
        px: 0.75,
        borderRadius: 1,
        fontSize: "0.68rem",
        fontWeight: 600,
        lineHeight: 1.6,
        letterSpacing: "0.02em",
        whiteSpace: "nowrap",
        color: "var(--level)",
        bgcolor: "color-mix(in srgb, var(--level) 14%, transparent)",
      }}
    >
      {level}
    </Box>
  );
}
