import { jsonTokens, markupTags } from "./http-highlight.ts";
import assert from "node:assert/strict";
import test from "node:test";

const tokens = (re, s) => [...s.matchAll(re)].map((m) => m[0]);

test("jsonTokens finds keys, strings, keywords and numbers", () => {
  assert.deepEqual(tokens(jsonTokens(), '{"a": "b\\"c", "n": -1.5e3, "t": true}'), [
    '"a":',
    '"b\\"c"',
    '"n":',
    "-1.5e3",
    '"t":',
    "true",
  ]);
});

test("markupTags finds tags and comments", () => {
  assert.deepEqual(tokens(markupTags(), '<div class="x"><!-- note --></div>'), [
    '<div class="x">',
    "<!-- note -->",
    "</div>",
  ]);
});

// Bodies come from the target: adversarial input the size of the inline body
// cap must not take seconds (the old patterns took about 8 s on 256 KiB).
test("hostile bodies are tokenized in linear time", () => {
  const size = 256 * 1024;
  const cases = [
    ["unclosed JSON strings", jsonTokens(), '{"' + '\\"'.repeat(size / 2)],
    ["unclosed tags", markupTags(), "<a".repeat(size / 2)],
    ["unclosed comments", markupTags(), "<!--".repeat(size / 4)],
  ];
  for (const [name, re, body] of cases) {
    const start = performance.now();
    tokens(re, body);
    const ms = performance.now() - start;
    assert.ok(ms < 500, `${name}: ${ms.toFixed(0)} ms`);
  }
});
