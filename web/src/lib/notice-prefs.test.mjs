import { DEFAULT_NOTICE_PREFS, inQuietHours, isTaskFinish, parseNoticePrefs } from "./notice-prefs.ts";
import assert from "node:assert/strict";
import test from "node:test";

const at = (h, m = 0) => new Date(2026, 11, 20, h, m);

test("quiet hours wrap around midnight and equal bounds mean none", () => {
  const prefs = { ...DEFAULT_NOTICE_PREFS, quietFrom: "22:00", quietTo: "07:00" };
  assert.equal(inQuietHours(prefs, at(23)), true);
  assert.equal(inQuietHours(prefs, at(6, 59)), true);
  assert.equal(inQuietHours(prefs, at(7)), false);
  assert.equal(inQuietHours(prefs, at(12)), false);
  assert.equal(inQuietHours({ ...prefs, quietFrom: "12:00", quietTo: "13:00" }, at(12, 30)), true);
  assert.equal(inQuietHours({ ...prefs, quietFrom: "09:00", quietTo: "09:00" }, at(9)), false);
});

test("stored preferences are validated field by field", () => {
  assert.deepEqual(parseNoticePrefs(null), DEFAULT_NOTICE_PREFS);
  assert.deepEqual(parseNoticePrefs("not json"), DEFAULT_NOTICE_PREFS);
  const p = parseNoticePrefs(JSON.stringify({ enabled: false, quietFrom: "25:00", quietTo: "06:30", system: "yes" }));
  assert.equal(p.enabled, false);
  assert.equal(p.quietFrom, DEFAULT_NOTICE_PREFS.quietFrom);
  assert.equal(p.quietTo, "06:30");
  assert.equal(p.system, false);
});

test("only a move into a terminal state is a finish", () => {
  assert.equal(isTaskFinish("running", "done"), true);
  assert.equal(isTaskFinish("paused", "timeout"), true);
  assert.equal(isTaskFinish("done", "done"), false); // renamed after it finished
  assert.equal(isTaskFinish(undefined, "done"), false); // never seen running here
  assert.equal(isTaskFinish("running", "paused"), false);
});

test("no quiet hours by default", () => {
  for (const hour of [0, 3, 12, 23]) {
    const at = new Date(2026, 0, 1, hour, 30);
    assert.equal(inQuietHours(DEFAULT_NOTICE_PREFS, at), false);
  }
});
