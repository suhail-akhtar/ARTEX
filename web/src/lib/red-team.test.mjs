// Author: Suhail Akhtar
// Enhancement: tests for the pure Red Team console helpers (lib/red-team.ts).
import {
  actionOps,
  actionStateTone,
  canActivate,
  canProposeAction,
  canRevoke,
  datetimeLocalToRFC3339,
  emptyActionForm,
  emptyRoEForm,
  isValidCIDR,
  isValidDomain,
  isValidIP,
  newestFirst,
  normalizeStatus,
  parseScopeLines,
  riskNeedsCleanup,
  riskTone,
  roeStatusTone,
  serializeScope,
  summarizeAuditDetail,
  ttlSeconds,
  validateActionForm,
  validateRoEForm,
} from "./red-team.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("scope lines parse kind:value entries and skip blanks and comments", () => {
  const out = parseScopeLines(
    "domain:Lab.Example.Test\n\n# a note\r\nip:198.51.100.10\n  cidr:10.10.10.0/24  \nip:2001:db8::1\n",
  );
  assert.deepEqual(out.errors, []);
  assert.deepEqual(out.entries, [
    { kind: "domain", value: "lab.example.test" },
    { kind: "ip", value: "198.51.100.10" },
    { kind: "cidr", value: "10.10.10.0/24" },
    { kind: "ip", value: "2001:db8::1" },
  ]);
});

test("scope lines drop repeats and report every bad line with its number", () => {
  const out = parseScopeLines(
    [
      "domain:a.example.test",
      "domain:A.example.test",
      "nonsense",
      "host:example.test",
      "ip:999.1.1.1",
      "cidr:10.0.0.0/33",
      "domain:not_a_host",
      "ip:",
    ].join("\n"),
  );
  assert.equal(out.entries.length, 1);
  assert.deepEqual(
    out.errors.map((e) => [e.line, e.code]),
    [
      [3, "format"],
      [4, "kind"],
      [5, "ip"],
      [6, "cidr"],
      [7, "domain"],
      [8, "format"],
    ],
  );
});

test("scope serialization round-trips through the parser", () => {
  const entries = [
    { kind: "domain", value: "lab.example.test" },
    { kind: "cidr", value: "10.10.10.0/24" },
  ];
  assert.equal(serializeScope(entries), "domain:lab.example.test\ncidr:10.10.10.0/24");
  assert.deepEqual(parseScopeLines(serializeScope(entries)).entries, entries);
  assert.equal(serializeScope(undefined), "");
});

test("address validators accept real values and reject near misses", () => {
  assert.equal(isValidDomain("lab.example.test"), true);
  assert.equal(isValidDomain("*.example.test"), false);
  assert.equal(isValidDomain("bad_host.example.test"), false);
  assert.equal(isValidDomain("127.1"), false);
  assert.equal(isValidDomain("0x7f.0.0.1"), false);
  assert.equal(isValidDomain("localhost"), false);
  assert.equal(isValidDomain("10.0.0.1"), false);
  assert.equal(isValidDomain("-bad.example.test"), false);
  assert.equal(isValidIP("198.51.100.10"), true);
  assert.equal(isValidIP("::1"), true);
  assert.equal(isValidIP("::ffff:192.0.2.1"), true);
  assert.equal(isValidIP("1:2:3:4:5:6:7:8:9"), false);
  assert.equal(isValidIP("01.2.3.4"), false);
  assert.equal(isValidIP("1.2.3"), false);
  assert.equal(isValidCIDR("10.10.10.0/24"), true);
  assert.equal(isValidCIDR("2001:db8::/32"), true);
  assert.equal(isValidCIDR("10.10.10.0/33"), false);
  assert.equal(isValidCIDR("10.10.10.0"), false);
});

test("datetime-local converts to RFC3339 UTC and rejects impossible dates", () => {
  const local = new Date(2026, 4, 1, 9, 30, 0);
  assert.equal(datetimeLocalToRFC3339("2026-05-01T09:30"), local.toISOString().replace(".000Z", "Z"));
  assert.equal(Date.parse(datetimeLocalToRFC3339("2026-05-01T09:30:15")), new Date(2026, 4, 1, 9, 30, 15).getTime());
  assert.equal(datetimeLocalToRFC3339("2026-02-30T10:00"), null);
  assert.equal(datetimeLocalToRFC3339("2026-05-01"), null);
  assert.equal(datetimeLocalToRFC3339(""), null);
  assert.match(datetimeLocalToRFC3339("2026-05-01T09:30"), /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
});

function validRoEForm() {
  return {
    ...emptyRoEForm(),
    name: "Lab sweep",
    authorization_ref: "AUTH-42",
    targets: "domain:lab.example.test\nip:198.51.100.10",
  };
}

test("a valid RoE form becomes a draft with defaults", () => {
  const out = validateRoEForm(validRoEForm());
  assert.equal(out.ok, true);
  assert.deepEqual(out.value, {
    name: "Lab sweep",
    authorization_ref: "AUTH-42",
    lab: true,
    targets: [
      { kind: "domain", value: "lab.example.test" },
      { kind: "ip", value: "198.51.100.10" },
    ],
    exclusions: [],
    allowed_risks: ["R0", "R1"],
    autonomy: "L1_assist",
    max_hosts: 64,
    max_hops: 4,
  });
});

test("an RoE form reports required fields, scope errors, risks and numbers", () => {
  const out = validateRoEForm({
    ...emptyRoEForm(),
    name: "  ",
    targets: "bogus",
    exclusions: "ip:1.2.3",
    risks: [],
    max_hosts: "0",
    max_hops: "-1",
  });
  assert.equal(out.ok, false);
  const byField = Object.fromEntries(out.errors.map((e) => [e.field, e]));
  assert.equal(byField.name.code, "required");
  assert.equal(byField.authorization_ref.code, "required");
  assert.equal(byField.targets.code, "scope_invalid");
  assert.equal(byField.targets.scope[0].line, 1);
  assert.equal(byField.exclusions.code, "scope_invalid");
  assert.equal(byField.risks.code, "risk_required");
  assert.equal(byField.max_hosts.code, "invalid_number");
  assert.equal(byField.max_hops.code, "invalid_number");

  const empty = validateRoEForm({ ...validRoEForm(), targets: "# nothing" });
  assert.equal(empty.ok, false);
  assert.equal(empty.errors[0].code, "scope_required");
});

test("an RoE window needs real dates in order", () => {
  const ok = validateRoEForm({ ...validRoEForm(), window_start: "2026-05-01T09:00", window_end: "2026-05-01T17:00" });
  assert.equal(ok.ok, true);
  assert.ok(Date.parse(ok.value.window_end) > Date.parse(ok.value.window_start));

  const reversed = validateRoEForm({
    ...validRoEForm(),
    window_start: "2026-05-01T17:00",
    window_end: "2026-05-01T09:00",
  });
  assert.equal(reversed.ok, false);
  assert.equal(reversed.errors[0].field, "window_end");
  assert.equal(reversed.errors[0].code, "window_order");

  const bad = validateRoEForm({ ...validRoEForm(), window_start: "2026-13-01T09:00" });
  assert.equal(bad.errors[0].code, "invalid_date");
});

test("an action needs a target and technique; R3 also needs a cleanup plan and expiry", () => {
  const blank = validateActionForm(emptyActionForm());
  assert.equal(blank.ok, false);
  assert.deepEqual(blank.errors.map((e) => e.field).sort(), ["target", "technique"]);

  const ok = validateActionForm({ ...emptyActionForm(), target: " 198.51.100.10 ", technique: "T1046", risk: "R1" });
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.value, { target: "198.51.100.10", risk: "R1", technique: "T1046", hop: 0 });

  const r3 = validateActionForm({ ...emptyActionForm(), target: "h", technique: "T1059", risk: "R3" });
  assert.equal(r3.ok, false);
  assert.deepEqual(r3.errors.map((e) => e.field).sort(), ["cleanup_expires_at", "cleanup_plan"]);

  const r3ok = validateActionForm({
    ...emptyActionForm(),
    target: "h",
    technique: "T1059",
    risk: "R3",
    hop: "2",
    description: " drop a marker ",
    cleanup_plan: "remove the marker",
    cleanup_expires_at: "2026-05-01T18:00",
  });
  assert.equal(r3ok.ok, true);
  assert.equal(r3ok.value.hop, 2);
  assert.equal(r3ok.value.description, "drop a marker");
  assert.equal(r3ok.value.cleanup_plan, "remove the marker");
  assert.match(r3ok.value.cleanup_expires_at, /Z$/);

  assert.equal(validateActionForm({ ...emptyActionForm(), target: "h", technique: "t", hop: "x" }).ok, false);
  assert.equal(riskNeedsCleanup("R3"), true);
  assert.equal(riskNeedsCleanup("R2"), false);
});

test("tones map risks, statuses and states", () => {
  assert.equal(riskTone("R0"), "neutral");
  assert.equal(riskTone("R2"), "warning");
  assert.equal(riskTone("R3"), "danger");
  assert.equal(riskTone("R4"), "critical");
  assert.equal(roeStatusTone("draft"), "neutral");
  assert.equal(roeStatusTone("active"), "success");
  assert.equal(roeStatusTone("revoked"), "danger");
  assert.equal(actionStateTone("approved"), "success");
  assert.equal(actionStateTone("awaiting_approval"), "warning");
  assert.equal(actionStateTone("denied"), "danger");
});

test("RoE and action operations follow their state", () => {
  assert.equal(canActivate({ status: "draft" }), true);
  assert.equal(canActivate({ status: "active" }), false);
  assert.equal(canRevoke({ status: "active" }), true);
  assert.equal(canRevoke({ status: "revoked" }), false);
  assert.equal(canProposeAction({ status: "revoked" }), false);
  assert.equal(canProposeAction({ status: "active" }), true);

  assert.deepEqual(actionOps({ state: "awaiting_approval" }), { approve: true, cancel: true, revokeApproval: false });
  assert.deepEqual(actionOps({ state: "approved", approval_id: 9 }), {
    approve: false,
    cancel: true,
    revokeApproval: true,
  });
  assert.deepEqual(actionOps({ state: "approved" }), { approve: false, cancel: true, revokeApproval: false });
  assert.deepEqual(actionOps({ state: "denied", approval_id: 9 }), {
    approve: false,
    cancel: false,
    revokeApproval: false,
  });
});

test("approval lifetimes map to seconds", () => {
  assert.equal(ttlSeconds("5m"), 300);
  assert.equal(ttlSeconds("1h"), 3600);
  assert.equal(ttlSeconds("24h"), 86400);
  assert.equal(ttlSeconds("nope"), 900);
});

test("lists sort newest first without mutating the input", () => {
  const items = [{ id: 1 }, { id: 3 }, { id: 2 }];
  assert.deepEqual(
    newestFirst(items).map((i) => i.id),
    [3, 2, 1],
  );
  assert.deepEqual(
    items.map((i) => i.id),
    [1, 3, 2],
  );
  assert.deepEqual(newestFirst(null), []);
});

test("audit detail is a short sorted key=value line", () => {
  assert.equal(summarizeAuditDetail(undefined), "");
  assert.equal(
    summarizeAuditDetail({ risk: "R1", action_id: 4, nested: { a: 1 } }),
    'action_id=4, nested={"a":1}, risk=R1',
  );
  const long = summarizeAuditDetail({ a: "x".repeat(500), b: "y".repeat(500), c: "z".repeat(500) });
  assert.ok(long.length <= 200);
  assert.ok(long.endsWith("…"));
});

test("status normalization treats anything but a clean enabled answer as off", () => {
  assert.equal(normalizeStatus({ module: "artex-red", enabled: true, mode: "on" }).enabled, true);
  assert.equal(normalizeStatus({ module: "artex-red", enabled: false, mode: "off" }).enabled, false);
  assert.equal(normalizeStatus({ enabled: true, mode: "on", error: "bad value" }).enabled, false);
  assert.equal(normalizeStatus({}).enabled, false);
  assert.equal(normalizeStatus(null).module, "artex-red");
});
