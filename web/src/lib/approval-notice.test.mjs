import { APPROVAL_NOTICE_SETTLE_MS, approvalStillPending } from "./approval-notice.ts";
import assert from "node:assert/strict";
import test from "node:test";

const noWait = async () => {
  // The settle delay is not under test here.
};

test("auto-allowed and auto-denied approvals do not raise a notice", async () => {
  for (const status of ["allowed", "denied", "timeout"]) {
    const pending = await approvalStillPending(7, async () => ({ status }), noWait);
    assert.equal(pending, false, `status ${status}`);
  }
});

test("a request still pending after the settle wait raises the notice", async () => {
  const calls = [];
  const pending = await approvalStillPending(
    7,
    async () => {
      calls.push("lookup");
      return { status: "pending" };
    },
    async (ms) => {
      calls.push(`wait:${ms}`);
    },
  );
  assert.equal(pending, true);
  assert.deepEqual(calls, [`wait:${APPROVAL_NOTICE_SETTLE_MS}`, "lookup"]);
});

test("a deleted request is not announced", async () => {
  assert.equal(await approvalStillPending(7, async () => null, noWait), false);
  assert.equal(
    await approvalStillPending(
      7,
      async () => {
        throw Object.assign(new Error("not found"), { status: 404 });
      },
      noWait,
    ),
    false,
  );
});

test("a transient lookup failure keeps the old announce behaviour", async () => {
  const pending = await approvalStillPending(
    7,
    async () => {
      throw new Error("network error");
    },
    noWait,
  );
  assert.equal(pending, true);
});

test("a notice without an id keeps the old behaviour", async () => {
  let looked = false;
  const pending = await approvalStillPending(
    0,
    async () => {
      looked = true;
      return { status: "pending" };
    },
    noWait,
  );
  assert.equal(pending, true);
  assert.equal(looked, false);
});
