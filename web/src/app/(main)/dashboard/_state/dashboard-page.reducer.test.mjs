import { dashboardPageReducer, initialDashboardPageState } from "./dashboard-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const live = { ...initialDashboardPageState.live, findings: [{ id: 1, severity: "high" }], pending: [{ id: 9 }] };
const system = { ...initialDashboardPageState.system, assetCounts: { domain: 3 } };

test("unchanged live and system polls keep the same state", () => {
  const s = [
    { type: "liveLoaded", live },
    { type: "systemLoaded", system },
  ].reduce(dashboardPageReducer, initialDashboardPageState);
  const again = [
    { type: "liveLoaded", live: structuredClone(live) },
    { type: "systemLoaded", system: structuredClone(system) },
  ].reduce(dashboardPageReducer, s);
  assert.equal(again, s);
});

test("a poll that changes one nested field updates it", () => {
  const s = dashboardPageReducer(initialDashboardPageState, { type: "liveLoaded", live });
  const next = structuredClone(live);
  next.findings[0].severity = "low";
  assert.equal(dashboardPageReducer(s, { type: "liveLoaded", live: next }).live.findings[0].severity, "low");
});

// Author: Suhail Akhtar — bug fix: per-source first-load flag and error for the dashboard.
test("every source starts unloaded with no error", () => {
  for (const source of ["tasks", "live", "system"]) {
    assert.deepEqual(initialDashboardPageState.status[source], { loaded: false, error: null });
  }
});

test("an empty first response still marks the source loaded", () => {
  const emptyLive = structuredClone(initialDashboardPageState.live);
  const s = dashboardPageReducer(initialDashboardPageState, { type: "liveLoaded", live: emptyLive });
  assert.equal(s.status.live.loaded, true);
  assert.equal(s.status.tasks.loaded, false);
  const t = dashboardPageReducer(initialDashboardPageState, { type: "tasksLoaded", tasks: [] });
  assert.equal(t.status.tasks.loaded, true);
  const sys = structuredClone(initialDashboardPageState.system);
  assert.equal(
    dashboardPageReducer(initialDashboardPageState, { type: "systemLoaded", system: sys }).status.system.loaded,
    true,
  );
});

test("a failed poll records the error, keeps stale data, and the next success clears it", () => {
  const loaded = dashboardPageReducer(initialDashboardPageState, { type: "liveLoaded", live });
  const failed = dashboardPageReducer(loaded, { type: "sourceFailed", source: "live", error: "offline" });
  assert.equal(failed.status.live.error, "offline");
  assert.equal(failed.status.live.loaded, true);
  assert.equal(failed.live, loaded.live);
  assert.equal(dashboardPageReducer(failed, { type: "sourceFailed", source: "live", error: "offline" }), failed);
  const recovered = dashboardPageReducer(failed, { type: "liveLoaded", live: structuredClone(live) });
  assert.equal(recovered.status.live.error, null);
});

test("a first-load failure leaves the source unloaded so the page keeps its skeleton and shows the error", () => {
  const s = dashboardPageReducer(initialDashboardPageState, { type: "sourceFailed", source: "system", error: "5xx" });
  assert.equal(s.status.system.loaded, false);
  assert.equal(s.status.system.error, "5xx");
});
