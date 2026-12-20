import { matchesLive } from "./live-match.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("hello and resync match every listener", () => {
  assert.equal(matchesLive({ type: "hello" }, ["approval.*"]), true);
  assert.equal(matchesLive({ type: "resync" }, ["finding.created"], { task: "7" }), true);
});

test("types match exactly or by prefix", () => {
  assert.equal(matchesLive({ type: "approval.created" }, ["approval.*"]), true);
  assert.equal(matchesLive({ type: "approval.decided" }, ["approval.created"]), false);
  assert.equal(matchesLive({ type: "approvals" }, ["approval.*"]), false);
});

test("a task or conversation scope filters notices that name another one", () => {
  assert.equal(matchesLive({ type: "approval.created", task: "7" }, ["approval.*"], { task: "7" }), true);
  assert.equal(matchesLive({ type: "approval.created", task: "8" }, ["approval.*"], { task: "7" }), false);
  // A notice without a task (a chat approval) still refreshes a task view.
  assert.equal(matchesLive({ type: "approval.created" }, ["approval.*"], { task: "7" }), true);
  assert.equal(matchesLive({ type: "conversation.activity", conv: 3 }, ["conversation.*"], { conv: 4 }), false);
});
