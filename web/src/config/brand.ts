import { t } from "@/i18n";

// The product's identity, in one place. The name, the tagline, the page title
// and the mark are read from here by the sidebar, the sign-in pages, the
// metadata and the icons (npm run generate:icons). Colours live in the theme:
// src/styles/theme/artex.css.
export const BRAND = {
  name: "ARTEX",
  tagline: t("Security testing console"),
  title: t("ARTEX — Autonomous Penetration Testing Console"),
  description: t("Console for the LLM-driven autonomous penetration testing system"),
  // The mark's glyph, a geometric "A", drawn in a 24 x 24 box. The tile behind
  // it is a gradient from --brand-mark-from to --brand-mark-to.
  markGlyph: "M12 4 4 20h3.4l1.6-3.6h6L16.6 20H20L12 4Zm-1.6 9.6L12 10l1.6 3.6h-3.2Z",
  // The mark's colours outside the app (favicon, icons, README logo), where no
  // theme variable exists. Keep them equal to the theme's mark colours.
  markColors: { from: "#8a5cf0", to: "#5a26c9", glyph: "#ffffff" },
} as const;
