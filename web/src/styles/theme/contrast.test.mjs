// Contrast floor for the brand theme (artex.css). Every pair of text and the
// surface it sits on must reach 4.5:1 (WCAG AA) in light and dark mode; the
// switch track, a control boundary, must reach 3:1. A rebrand that breaks a
// pair fails here instead of in front of an operator.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const css = readFileSync(new URL("./artex.css", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");

function block(selector) {
  const re = new RegExp(`(^|\\n)${selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\{([^}]*)\\}`);
  const m = re.exec(css);
  assert.ok(m, `no ${selector} block in artex.css`);
  return Object.fromEntries([...m[2].matchAll(/(--[\w-]+)\s*:\s*([^;]+);/g)].map((d) => [d[1], d[2].trim()]));
}

const light = block(":root");
const dark = { ...light, ...block(".dark") };

function value(vars, name, depth = 0) {
  const raw = vars[name];
  assert.ok(raw, `${name} is not defined`);
  const ref = /^var\((--[\w-]+)\)$/.exec(raw);
  if (ref) {
    assert.ok(depth < 8, `${name}: var() loop`);
    return value(vars, ref[1], depth + 1);
  }
  assert.match(raw, /^#[0-9a-f]{6}$/i, `${name} must be a #rrggbb colour so its contrast can be checked (got ${raw})`);
  return raw;
}

function luminance(hex) {
  const c = [1, 3, 5].map((i) => Number.parseInt(hex.slice(i, i + 2), 16) / 255);
  const [r, g, b] = c.map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function ratio(a, b) {
  const [x, y] = [luminance(a), luminance(b)].sort((m, n) => n - m);
  return (x + 0.05) / (y + 0.05);
}

const TONES = ["success", "warning", "danger", "critical", "info", "subtle"];
const CATEGORIES = [1, 2, 3, 4, 5, 6, 7, 8].map((n) => `cat-${n}`);

const textPairs = [
  ["--foreground", "--background"],
  ["--foreground", "--muted"],
  ["--card-foreground", "--card"],
  ["--popover-foreground", "--popover"],
  ["--secondary-foreground", "--secondary"],
  ["--muted-foreground", "--background"],
  ["--muted-foreground", "--card"],
  ["--muted-foreground", "--muted"],
  ["--accent-foreground", "--accent"],
  ["--primary-foreground", "--primary"],
  ["--brand", "--card"],
  ["--brand", "--background"],
  ["--brand-strong", "--brand-subtle"],
  ["--brand-strong", "--brand-soft"],
  ["--brand-foreground", "--brand"],
  ["--destructive", "--card"],
  ["--destructive-foreground", "--destructive"],
  ["--sidebar-foreground", "--sidebar"],
  ["--sidebar-accent-foreground", "--sidebar-accent"],
  ["--sidebar-primary-foreground", "--sidebar-primary"],
  ...CATEGORIES.flatMap((c) => [
    [`--${c}`, "--card"],
    [`--${c}`, "--background"],
    [`--${c}`, `--${c}-soft`],
    [`--${c}-foreground`, `--${c}`],
  ]),
  ...TONES.flatMap((t) => [
    [`--${t}`, "--card"],
    [`--${t}`, "--background"],
    [`--${t}`, `--${t}-soft`],
    [`--${t}-foreground`, `--${t}`],
  ]),
];

const controlPairs = [
  ["--control-border", "--card"],
  ["--control-border", "--background"],
  ["--switch-off", "--card"],
  ["--switch-off", "--background"],
  ["--brand", "--card"],
];

for (const [mode, vars] of [
  ["light", light],
  ["dark", dark],
]) {
  test(`${mode}: text reaches 4.5:1 on its surface`, () => {
    const failures = textPairs
      .map(([fg, bg]) => [fg, bg, ratio(value(vars, fg), value(vars, bg))])
      .filter(([, , r]) => r < 4.5)
      .map(([fg, bg, r]) => `${fg} on ${bg}: ${r.toFixed(2)}:1`);
    assert.deepEqual(failures, []);
  });

  test(`${mode}: control boundaries reach 3:1`, () => {
    const failures = controlPairs
      .map(([fg, bg]) => [fg, bg, ratio(value(vars, fg), value(vars, bg))])
      .filter(([, , r]) => r < 3)
      .map(([fg, bg, r]) => `${fg} on ${bg}: ${r.toFixed(2)}:1`);
    assert.deepEqual(failures, []);
  });
}

test("every tone the components use is defined in both modes", () => {
  for (const vars of [light, dark]) {
    for (const t of [...TONES, ...CATEGORIES])
      for (const suffix of ["", "-foreground", "-soft"]) value(vars, `--${t}${suffix}`);
    value(vars, "--canvas");
    for (const name of [
      "--brand",
      "--brand-strong",
      "--brand-soft",
      "--brand-subtle",
      "--brand-foreground",
      "--switch-off",
      "--control-border",
    ])
      value(vars, name);
  }
});
