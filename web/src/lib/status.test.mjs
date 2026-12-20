// Guards the backend contract of src/lib/status.ts. The keys of each domain map
// are the server's own values (Go constants and database states), so a visual
// change must never rename or drop one; and every tone a map names must be one
// the theme defines.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const src = readFileSync(new URL("./status.ts", import.meta.url), "utf8");

// The server's values for each domain. Add a key here only together with the
// server change that introduces it.
const SERVER_VALUES = {
  intent: ["open", "running", "paused", "done", "blocked", "exhausted", "stopped", "deleted"],
  task: ["created", "queued", "running", "paused", "done", "failed", "timeout"],
  severity: ["critical", "high", "medium", "low"],
  finding: [
    "pending",
    "in_progress",
    "confirmed",
    "resolved",
    "fixed",
    "false_positive",
    "ignored",
    "duplicate",
    "risk_accepted",
  ],
  engine: ["exploring", "paused", "stalled", "idle"],
  goal: ["open", "met", "abandoned"],
  audit: ["allow", "block"],
  node: ["observed", "confirmed", "tombstoned"],
  delivery: ["pending", "sending", "sent", "failed", "skipped"],
  planning: ["stalled", "retrying", "needs_attention"],
};

function domainEntries(name) {
  const m = new RegExp(`const ${name}: Record<string, StatusMeta> = \\{([\\s\\S]*?)\\n\\};`).exec(src);
  assert.ok(m, `no ${name} map in status.ts`);
  return [...m[1].matchAll(/^\s+(\w+): \{ label: t\("[^"]*"\), tone: "(\w+)" \},?$/gm)].map((e) => [e[1], e[2]]);
}

const toneUnion = /export type Tone =([^;]+);/.exec(src);
const TONES = toneUnion ? [...toneUnion[1].matchAll(/"(\w+)"/g)].map((m) => m[1]) : [];

test("each domain map keeps exactly the server's values", () => {
  for (const [domain, values] of Object.entries(SERVER_VALUES)) {
    const keys = domainEntries(domain).map(([k]) => k);
    assert.deepEqual([...keys].sort(), [...values].sort(), `${domain} keys changed`);
  }
});

test("every map names a tone the theme defines", () => {
  assert.ok(TONES.length > 0, "Tone union not found");
  for (const domain of Object.keys(SERVER_VALUES)) {
    for (const [key, tone] of domainEntries(domain))
      assert.ok(TONES.includes(tone), `${domain}.${key}: unknown tone ${tone}`);
  }
});

test("every tone has a class in each tone table", () => {
  for (const table of ["toneClasses", "toneDot", "toneText", "toneFill", "toneVar"]) {
    const m = new RegExp(`export const ${table}: Record<Tone, string> = \\{([\\s\\S]*?)\\n\\};`).exec(src);
    assert.ok(m, `no ${table} in status.ts`);
    const keys = [...m[1].matchAll(/^\s+(\w+):/gm)].map((e) => e[1]);
    assert.deepEqual([...keys].sort(), [...TONES].sort(), `${table} does not cover every tone`);
  }
});
