import { isConsolePath, linkifyChatRefs } from "./chat-links.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("explicit finding and engagement references become console links", () => {
  assert.equal(
    linkifyChatRefs("See finding #8 on engagement #4."),
    "See [finding #8](/function/findings/detail?id=8) on [engagement #4](/function/tasks/detail?id=4).",
  );
  assert.equal(linkifyChatRefs("Task #12 paused"), "[Task #12](/function/tasks/detail?id=12) paused");
});

test("a list item led by a bold #id links the engagement", () => {
  assert.equal(
    linkifyChatRefs("- **#3 Asterxa**: two questions"),
    "- **[#3 Asterxa](/function/tasks/detail?id=3)**: two questions",
  );
});

test("code, existing links and bare #ids are left alone", () => {
  const text = "Run `finding #9` and ```\nfinding #9\n``` or [finding #9](/x), not #7 alone.";
  assert.equal(linkifyChatRefs(text), text);
});

test("only console paths count as internal", () => {
  assert.equal(isConsolePath("/function/tasks"), true);
  assert.equal(isConsolePath("//evil.example"), false);
  assert.equal(isConsolePath("/\\evil.example"), false);
  assert.equal(isConsolePath("https://example.com"), false);
  assert.equal(isConsolePath(undefined), false);
});
