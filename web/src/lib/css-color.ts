"use client";

import { useEffect, useState } from "react";

// resolveCssColor turns a CSS colour that may name theme variables, such as
// "var(--cat-3)" or "color-mix(in oklch, var(--brand) 20%, var(--card))", into
// "#rrggbb" (or "rgba(…)" when translucent), which canvas and SVG attributes
// accept. It reads the colour in
// the context of the document's root, so the active theme, preset and mode
// apply. fallback is returned outside the browser or if the colour is invalid.
export function resolveCssColor(color: string, fallback = "#888888"): string {
  if (typeof document === "undefined") return fallback;
  const probe = document.createElement("span");
  probe.style.display = "none";
  probe.style.color = color;
  if (!probe.style.color) return fallback;
  document.body.appendChild(probe);
  const computed = getComputedStyle(probe).color;
  probe.remove();
  return normalize(computed) ?? fallback;
}

let ctx: CanvasRenderingContext2D | null | undefined;

const hex = (n: number) => n.toString(16).padStart(2, "0");

function format(r: number, g: number, b: number, a: number): string {
  return a >= 1 ? `#${hex(r)}${hex(g)}${hex(b)}` : `rgba(${r}, ${g}, ${b}, ${a.toFixed(3)})`;
}

// normalize maps any computed colour (rgb(), oklch(), color(srgb …), …) to hex
// or rgba(). rgb() is parsed; anything else is painted on one pixel and read back.
function normalize(color: string): string | null {
  const m = /^rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)$/.exec(color);
  if (m) return format(Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4]));
  if (ctx === undefined) {
    const canvas = document.createElement("canvas");
    canvas.width = 1;
    canvas.height = 1;
    ctx = canvas.getContext("2d", { willReadFrequently: true });
  }
  if (!ctx) return null;
  ctx.clearRect(0, 0, 1, 1);
  ctx.fillStyle = color;
  ctx.fillRect(0, 0, 1, 1);
  const [r, g, b, a] = ctx.getImageData(0, 0, 1, 1).data;
  return format(r, g, b, a / 255);
}

// useThemeVersion changes whenever the theme on the root element changes: the
// dark class, the preset or the font. A renderer that resolves colours once
// (a canvas) depends on it to redraw.
export function useThemeVersion(): number {
  const [version, setVersion] = useState(0);
  useEffect(() => {
    const observer = new MutationObserver(() => setVersion((v) => v + 1));
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class", "data-theme-preset", "data-theme-mode", "style"],
    });
    return () => observer.disconnect();
  }, []);
  return version;
}
