import { parse } from "postcss";

// readThemeColors returns the --primary colour of a theme in light and dark
// mode. preset names a preset file's selectors; without it the brand theme's
// :root and .dark are read. A value that is a var() reference is resolved
// against the same file, so "--primary: var(--brand)" yields the brand colour.
// Dark mode inherits a light declaration only when it is a var() reference
// (resolved against dark's own values, as the cascade does); a literal light
// colour never fills in a missing dark one.
export function readThemeColors(css: string, preset?: string): { light: string; dark: string } {
  const light = preset ? `:root[data-theme-preset="${preset}"]` : ":root";
  const dark = preset ? `.dark${light}` : ".dark";
  const vars = { light: new Map<string, string>(), dark: new Map<string, string>() };

  parse(css).walkDecls((declaration) => {
    if (!declaration.prop.startsWith("--")) return;
    const rule = declaration.parent;
    if (rule?.type !== "rule" || rule.parent?.type !== "root") return;
    if (rule.selectors.includes(light)) vars.light.set(declaration.prop, declaration.value.trim());
    if (rule.selectors.includes(dark)) vars.dark.set(declaration.prop, declaration.value.trim());
  });

  const resolve = (mode: "light" | "dark", prop: string, depth = 0): string => {
    const inherited = mode === "dark" ? vars.light.get(prop) : undefined;
    const raw = vars[mode].get(prop) ?? (inherited?.startsWith("var(") ? inherited : undefined) ?? "";
    const ref = /^var\((--[\w-]+)\)$/.exec(raw);
    if (!ref || depth > 8) return raw;
    return resolve(mode, ref[1], depth + 1);
  };

  return { light: resolve("light", "--primary"), dark: resolve("dark", "--primary") };
}
