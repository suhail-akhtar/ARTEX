// Author: Suhail Akhtar
// Enhancement: pure types and helpers for the opt-in ARTEX Red control plane page
// (/system/red). The module only records authorizations (rules of engagement,
// policy decisions, approvals, kill switch, audit); nothing here runs an action.
// This file has no imports so node:test can load it directly.

export type RedScopeKind = "domain" | "ip" | "cidr";
export type RedRisk = "R0" | "R1" | "R2" | "R3" | "R4";
export type RedRoERisk = "R0" | "R1" | "R2" | "R3" | "R4";
export type RedAutonomy = "L0_manual" | "L1_assist" | "L2_gated" | "L3_bounded";
export type RedRoEStatus = "draft" | "active" | "revoked";
export type RedActionState = "awaiting_approval" | "approved" | "running" | "succeeded" | "failed" | "denied";
export type RedOutcome = "allow" | "require_approval" | "deny";

export interface RedScopeEntry {
  kind: RedScopeKind;
  value: string;
}

export interface RedStatus {
  module: string;
  enabled: boolean;
  mode: "off" | "on" | "";
  error?: string;
}

export interface RedRoE {
  id: number;
  name: string;
  authorization_ref: string;
  lab: boolean;
  targets: RedScopeEntry[];
  exclusions?: RedScopeEntry[];
  allowed_risks: RedRoERisk[];
  autonomy: RedAutonomy;
  window_start?: string;
  window_end?: string;
  max_hosts: number;
  max_hops: number;
  status: RedRoEStatus;
  acknowledged_by?: string;
  acknowledged_at?: string;
  kill_switch: boolean;
  kill_switch_reason?: string;
  kill_switch_at?: string;
  revoked_by?: string;
  revoked_at?: string;
  revoked_reason?: string;
  created_at?: string;
  updated_at?: string;
}

export interface RedRoEDraft {
  name: string;
  authorization_ref: string;
  lab: boolean;
  targets: RedScopeEntry[];
  exclusions: RedScopeEntry[];
  allowed_risks: RedRoERisk[];
  autonomy: RedAutonomy;
  window_start?: string;
  window_end?: string;
  max_hosts: number;
  max_hops: number;
}

export interface RedDecision {
  outcome: RedOutcome;
  code: string;
  reason: string;
}

export interface RedAction {
  id: number;
  roe_id: number;
  target: string;
  risk: RedRisk;
  technique: string;
  description?: string;
  params?: Record<string, string>;
  hop: number;
  cleanup_plan?: string;
  cleanup_expires_at?: string;
  state: RedActionState;
  decision: RedDecision;
  approval_id?: number;
  exit_code?: number;
  output?: string;
  evidence?: Record<string, unknown>;
  started_at?: string;
  finished_at?: string;
  cleaned_at?: string;
  cleanup_output?: string;
  created_at?: string;
  updated_at?: string;
}

export interface RedActionInput {
  target: string;
  risk: RedRisk;
  technique: string;
  description?: string;
  params?: Record<string, string>;
  hop?: number;
  cleanup_plan?: string;
  cleanup_expires_at?: string;
}

export interface RedTechniqueParam {
  name: string;
  description: string;
  required?: boolean;
  default?: string;
  example?: string;
}

export interface RedTechnique {
  id: string;
  name: string;
  tactic: string;
  tactic_name: string;
  risk: RedRisk;
  summary: string;
  params?: RedTechniqueParam[];
  timeout_seconds: number;
  cleanup?: string;
  reference: string;
}

export interface RedAuditEntry {
  id: number;
  roe_id: number;
  actor: string;
  kind: string;
  detail?: Record<string, unknown>;
  created_at?: string;
}

export const RED_ROE_RISKS: readonly RedRoERisk[] = ["R0", "R1", "R2", "R3", "R4"];
export const RED_ACTION_RISKS: readonly RedRisk[] = ["R0", "R1", "R2", "R3", "R4"];
export const RED_AUTONOMY_LEVELS: readonly RedAutonomy[] = ["L0_manual", "L1_assist", "L2_gated", "L3_bounded"];
export const RED_DEFAULT_MAX_HOSTS = 64;
export const RED_DEFAULT_MAX_HOPS = 4;
export const RED_AUDIT_LIMIT = 100;

export const RED_APPROVAL_TTLS: readonly { id: string; seconds: number }[] = [
  { id: "5m", seconds: 5 * 60 },
  { id: "15m", seconds: 15 * 60 },
  { id: "1h", seconds: 60 * 60 },
  { id: "4h", seconds: 4 * 60 * 60 },
  { id: "24h", seconds: 24 * 60 * 60 },
];
export const RED_DEFAULT_TTL_ID = "15m";

export type RedTone = "neutral" | "info" | "success" | "warning" | "danger" | "critical";

// ---------------------------------------------------------------------------
// Scope lines: one `kind:value` entry per line.
// ---------------------------------------------------------------------------

export type RedScopeErrorCode = "format" | "kind" | "domain" | "ip" | "cidr";

export interface RedScopeError {
  line: number; // 1-based line number in the text
  text: string;
  code: RedScopeErrorCode;
}

export interface RedScopeParse {
  entries: RedScopeEntry[];
  errors: RedScopeError[];
}

const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

export function isValidDomain(value: string): boolean {
  const host = value;
  if (!host || host.length > 253 || host.endsWith(".") || /[*_]/.test(host)) return false;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  if (!labels.every((l) => DOMAIN_LABEL.test(l))) return false;
  // A dotted number such as 10.0.0 is never a hostname; the last label must hold a letter.
  return /[a-z]/i.test(labels[labels.length - 1] ?? "");
}

export function isValidIPv4(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255 && (p === "0" || !p.startsWith("0")));
}

export function isValidIPv6(value: string): boolean {
  if (!value.includes(":") || /[^0-9a-f:.]/i.test(value) || value.includes(":::")) return false;
  let v = value;
  const lastColon = v.lastIndexOf(":");
  const tail = v.slice(lastColon + 1);
  if (tail.includes(".")) {
    // An embedded IPv4 tail stands for the last two groups.
    if (!isValidIPv4(tail)) return false;
    v = `${v.slice(0, lastColon + 1)}0:0`;
  }
  const halves = v.split("::");
  if (halves.length > 2) return false;
  const groups = halves.flatMap((h) => (h === "" ? [] : h.split(":")));
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return false;
  return halves.length === 2 ? groups.length < 8 : groups.length === 8;
}

export function isValidIP(value: string): boolean {
  return isValidIPv4(value) || isValidIPv6(value);
}

export function isValidCIDR(value: string): boolean {
  const slash = value.indexOf("/");
  if (slash <= 0 || slash !== value.lastIndexOf("/")) return false;
  const addr = value.slice(0, slash);
  const bits = value.slice(slash + 1);
  if (!/^\d{1,3}$/.test(bits)) return false;
  const n = Number(bits);
  if (isValidIPv4(addr)) return n <= 32;
  if (isValidIPv6(addr)) return n <= 128;
  return false;
}

function validateScopeValue(kind: RedScopeKind, value: string): boolean {
  if (kind === "domain") return isValidDomain(value);
  if (kind === "ip") return isValidIP(value);
  return isValidCIDR(value);
}

function isScopeKind(value: string): value is RedScopeKind {
  return value === "domain" || value === "ip" || value === "cidr";
}

// parseScopeLines turns the textarea content into scope entries. Blank lines and
// `#` comment lines are skipped; repeated entries are kept once; every bad line
// is reported with its 1-based number so the form can point at it.
export function parseScopeLines(text: string): RedScopeParse {
  const entries: RedScopeEntry[] = [];
  const errors: RedScopeError[] = [];
  const seen = new Set<string>();
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const line1 = index + 1;
    const colon = line.indexOf(":");
    if (colon <= 0 || colon === line.length - 1) {
      errors.push({ line: line1, text: line, code: "format" });
      return;
    }
    const kind = line.slice(0, colon).trim().toLowerCase();
    let value = line.slice(colon + 1).trim();
    if (!isScopeKind(kind)) {
      errors.push({ line: line1, text: line, code: "kind" });
      return;
    }
    if (kind === "domain") value = value.toLowerCase();
    if (!validateScopeValue(kind, value)) {
      errors.push({ line: line1, text: line, code: kind });
      return;
    }
    const key = `${kind}:${value.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    entries.push({ kind, value });
  });
  return { entries, errors };
}

export function serializeScope(entries: readonly RedScopeEntry[] | undefined): string {
  return (entries ?? []).map((e) => `${e.kind}:${e.value}`).join("\n");
}

// ---------------------------------------------------------------------------
// Dates: <input type="datetime-local"> <-> RFC3339.
// ---------------------------------------------------------------------------

const DATETIME_LOCAL = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/;

// datetimeLocalToRFC3339 reads a browser-local "YYYY-MM-DDTHH:mm" value and
// returns the instant as an RFC3339 UTC string, or null when it is not a real date.
export function datetimeLocalToRFC3339(value: string): string | null {
  const m = DATETIME_LOCAL.exec(value.trim());
  if (!m) return null;
  const part = (i: number) => Number(m[i] ?? 0);
  const [year, month, day, hour, minute, second] = [part(1), part(2), part(3), part(4), part(5), part(6)];
  const date = new Date(year, month - 1, day, hour, minute, second);
  if (
    Number.isNaN(date.getTime()) ||
    date.getFullYear() !== year ||
    date.getMonth() !== month - 1 ||
    date.getDate() !== day ||
    date.getHours() !== hour ||
    date.getMinutes() !== minute
  ) {
    return null;
  }
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

// ---------------------------------------------------------------------------
// Create-RoE form validation.
// ---------------------------------------------------------------------------

export interface RedRoEForm {
  name: string;
  authorization_ref: string;
  lab: boolean;
  targets: string;
  exclusions: string;
  risks: readonly RedRoERisk[];
  autonomy: RedAutonomy;
  window_start: string;
  window_end: string;
  max_hosts: string;
  max_hops: string;
}

export type RedRoEField =
  | "name"
  | "authorization_ref"
  | "targets"
  | "exclusions"
  | "risks"
  | "window_start"
  | "window_end"
  | "max_hosts"
  | "max_hops";

export type RedFormErrorCode =
  | "required"
  | "invalid_date"
  | "window_order"
  | "invalid_number"
  | "scope_required"
  | "scope_invalid"
  | "params_invalid"
  | "risk_required";

export interface RedFormError {
  field: string;
  code: RedFormErrorCode;
  // Scope parse errors for the targets / exclusions fields.
  scope?: RedScopeError[];
  // Parameter parse errors for the params field.
  params?: RedParamError[];
}

export type RedValidation<T> = { ok: true; value: T } | { ok: false; errors: RedFormError[] };

export function emptyRoEForm(): RedRoEForm {
  return {
    name: "",
    authorization_ref: "",
    lab: true,
    targets: "",
    exclusions: "",
    risks: ["R0", "R1"],
    autonomy: "L1_assist",
    window_start: "",
    window_end: "",
    max_hosts: String(RED_DEFAULT_MAX_HOSTS),
    max_hops: String(RED_DEFAULT_MAX_HOPS),
  };
}

function parseInteger(raw: string, min: number): number | null {
  const s = raw.trim();
  if (!/^\d{1,9}$/.test(s)) return null;
  const n = Number(s);
  return n >= min ? n : null;
}

export function validateRoEForm(form: RedRoEForm): RedValidation<RedRoEDraft> {
  const errors: RedFormError[] = [];
  const name = form.name.trim();
  const authorizationRef = form.authorization_ref.trim();
  if (!name) errors.push({ field: "name", code: "required" });
  if (!authorizationRef) errors.push({ field: "authorization_ref", code: "required" });

  const targets = parseScopeLines(form.targets);
  if (targets.errors.length > 0) errors.push({ field: "targets", code: "scope_invalid", scope: targets.errors });
  else if (targets.entries.length === 0) errors.push({ field: "targets", code: "scope_required" });

  const exclusions = parseScopeLines(form.exclusions);
  if (exclusions.errors.length > 0) {
    errors.push({ field: "exclusions", code: "scope_invalid", scope: exclusions.errors });
  }

  const risks = RED_ROE_RISKS.filter((r) => form.risks.includes(r));
  if (risks.length === 0) errors.push({ field: "risks", code: "risk_required" });

  let windowStart: string | undefined;
  let windowEnd: string | undefined;
  if (form.window_start.trim()) {
    const iso = datetimeLocalToRFC3339(form.window_start);
    if (iso === null) errors.push({ field: "window_start", code: "invalid_date" });
    else windowStart = iso;
  }
  if (form.window_end.trim()) {
    const iso = datetimeLocalToRFC3339(form.window_end);
    if (iso === null) errors.push({ field: "window_end", code: "invalid_date" });
    else windowEnd = iso;
  }
  if (windowStart && windowEnd && Date.parse(windowEnd) <= Date.parse(windowStart)) {
    errors.push({ field: "window_end", code: "window_order" });
  }

  const maxHosts = parseInteger(form.max_hosts, 1);
  if (maxHosts === null) errors.push({ field: "max_hosts", code: "invalid_number" });
  const maxHops = parseInteger(form.max_hops, 0);
  if (maxHops === null) errors.push({ field: "max_hops", code: "invalid_number" });

  if (errors.length > 0 || maxHosts === null || maxHops === null) return { ok: false, errors };

  const draft: RedRoEDraft = {
    name,
    authorization_ref: authorizationRef,
    lab: form.lab,
    targets: targets.entries,
    exclusions: exclusions.entries,
    allowed_risks: risks,
    autonomy: form.autonomy,
    max_hosts: maxHosts,
    max_hops: maxHops,
  };
  if (windowStart) draft.window_start = windowStart;
  if (windowEnd) draft.window_end = windowEnd;
  return { ok: true, value: draft };
}

// ---------------------------------------------------------------------------
// Technique parameters: one `key=value` entry per line.
// ---------------------------------------------------------------------------

export type RedParamErrorCode = "format" | "key" | "duplicate" | "value";

export interface RedParamError {
  line: number; // 1-based line number in the text
  text: string;
  code: RedParamErrorCode;
}

export interface RedParamParse {
  params: Record<string, string>;
  errors: RedParamError[];
}

const PARAM_KEY = /^[a-z][a-z0-9_]{0,39}$/;
const PARAM_VALUE_MAX = 2000;
const PARAM_COUNT_MAX = 20;

// parseParamLines turns the parameters textarea into the params object the API
// takes. One `key=value` per line; blank lines and `#` comments are skipped;
// keys are lower-cased.
export function parseParamLines(text: string): RedParamParse {
  const params: Record<string, string> = {};
  const errors: RedParamError[] = [];
  let count = 0;
  text.split(/\r?\n/).forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const line1 = index + 1;
    const eq = line.indexOf("=");
    if (eq <= 0) {
      errors.push({ line: line1, text: line, code: "format" });
      return;
    }
    const key = line.slice(0, eq).trim().toLowerCase();
    const value = line.slice(eq + 1).trim();
    if (!PARAM_KEY.test(key)) {
      errors.push({ line: line1, text: line, code: "key" });
      return;
    }
    if (value.length > PARAM_VALUE_MAX) {
      errors.push({ line: line1, text: line, code: "value" });
      return;
    }
    if (Object.hasOwn(params, key)) {
      errors.push({ line: line1, text: line, code: "duplicate" });
      return;
    }
    count += 1;
    if (count > PARAM_COUNT_MAX) {
      errors.push({ line: line1, text: line, code: "value" });
      return;
    }
    params[key] = value;
  });
  return { params, errors };
}

// formatParams renders a params record as sorted `key=value` lines (for the
// edit textarea and the action table).
export function formatParams(params: Record<string, string> | null | undefined): string {
  if (!params) return "";
  return Object.keys(params)
    .sort()
    .map((key) => `${key}=${params[key]}`)
    .join("\n");
}

const SECRET_PARAMS = new Set(["password", "passwords", "secret", "token"]);

// redactParams masks credential-looking parameter values (password, secret,
// token) so the action table never shows them on screen.
export function redactParams(params: Record<string, string> | null | undefined): Record<string, string> {
  if (!params) return {};
  const out: Record<string, string> = {};
  for (const key of Object.keys(params)) {
    out[key] = SECRET_PARAMS.has(key.toLowerCase()) ? "•••" : params[key];
  }
  return out;
}

// formatParamsDisplay is formatParams with credential values masked, for the
// action row.
export function formatParamsDisplay(params: Record<string, string> | null | undefined): string {
  return formatParams(redactParams(params));
}

// findTechnique looks up a catalog entry by ATT&CK id (case-insensitive).
export function findTechnique(catalog: readonly RedTechnique[] | null | undefined, id: string): RedTechnique | undefined {
  const want = id.trim().toUpperCase();
  return (catalog ?? []).find((t) => t.id.toUpperCase() === want);
}

// ---------------------------------------------------------------------------
// Propose-action form validation.
// ---------------------------------------------------------------------------

export interface RedActionForm {
  target: string;
  risk: RedRisk;
  technique: string;
  description: string;
  params: string;
  hop: string;
  cleanup_plan: string;
  cleanup_expires_at: string;
}

export function emptyActionForm(): RedActionForm {
  return {
    target: "",
    risk: "R0",
    technique: "",
    description: "",
    params: "",
    hop: "0",
    cleanup_plan: "",
    cleanup_expires_at: "",
  };
}

// riskNeedsCleanup: an R3 or R4 action changes the target (or extracts from
// it), so it must say how it is undone and by when.
export function riskNeedsCleanup(risk: RedRisk): boolean {
  return risk === "R3" || risk === "R4";
}

export function validateActionForm(form: RedActionForm): RedValidation<RedActionInput> {
  const errors: RedFormError[] = [];
  const target = form.target.trim();
  const technique = form.technique.trim();
  if (!target) errors.push({ field: "target", code: "required" });
  if (!technique) errors.push({ field: "technique", code: "required" });

  const hop = form.hop.trim() === "" ? 0 : parseInteger(form.hop, 0);
  if (hop === null) errors.push({ field: "hop", code: "invalid_number" });

  const parsedParams = parseParamLines(form.params);
  if (parsedParams.errors.length > 0) {
    errors.push({ field: "params", code: "params_invalid", params: parsedParams.errors });
  }

  const needsCleanup = riskNeedsCleanup(form.risk);
  const cleanupPlan = form.cleanup_plan.trim();
  let cleanupExpires: string | undefined;
  if (needsCleanup && !cleanupPlan) errors.push({ field: "cleanup_plan", code: "required" });
  if (form.cleanup_expires_at.trim()) {
    const iso = datetimeLocalToRFC3339(form.cleanup_expires_at);
    if (iso === null) errors.push({ field: "cleanup_expires_at", code: "invalid_date" });
    else cleanupExpires = iso;
  } else if (needsCleanup) {
    errors.push({ field: "cleanup_expires_at", code: "required" });
  }

  if (errors.length > 0 || hop === null) return { ok: false, errors };

  const input: RedActionInput = { target, risk: form.risk, technique, hop };
  const description = form.description.trim();
  if (description) input.description = description;
  if (Object.keys(parsedParams.params).length > 0) input.params = parsedParams.params;
  if (cleanupPlan) input.cleanup_plan = cleanupPlan;
  if (cleanupExpires) input.cleanup_expires_at = cleanupExpires;
  return { ok: true, value: input };
}

// ---------------------------------------------------------------------------
// Tones and operation rules.
// ---------------------------------------------------------------------------

export function riskTone(risk: RedRisk): RedTone {
  switch (risk) {
    case "R0":
      return "neutral";
    case "R1":
      return "info";
    case "R2":
      return "warning";
    case "R3":
      return "danger";
    default:
      return "critical";
  }
}

export function roeStatusTone(status: RedRoEStatus): RedTone {
  if (status === "active") return "success";
  if (status === "revoked") return "danger";
  return "neutral";
}

export function actionStateTone(state: RedActionState): RedTone {
  if (state === "approved" || state === "succeeded") return "success";
  if (state === "awaiting_approval") return "warning";
  if (state === "running") return "info";
  return "danger";
}

export function outcomeTone(outcome: RedOutcome): RedTone {
  if (outcome === "allow") return "success";
  if (outcome === "require_approval") return "warning";
  return "danger";
}

export function canActivate(roe: Pick<RedRoE, "status">): boolean {
  return roe.status === "draft";
}

export function canRevoke(roe: Pick<RedRoE, "status">): boolean {
  return roe.status !== "revoked";
}

// canProposeAction: a revoked RoE accepts nothing. Draft and kill-switched RoEs
// still take proposals, because the policy answers with a recorded denial.
export function canProposeAction(roe: Pick<RedRoE, "status">): boolean {
  return roe.status !== "revoked";
}

export interface RedActionOps {
  approve: boolean;
  cancel: boolean;
  revokeApproval: boolean;
  execute: boolean;
  cleanup: boolean;
}

// actionOps derives the row operations from an action's state: approve and
// cancel before execution, revoke its approval while it is still approved,
// execute an approved action, and clean up an executed action once (when the
// technique has a cleanup script; the page suppresses cleanup otherwise).
export function actionOps(action: Pick<RedAction, "state" | "approval_id" | "cleaned_at">): RedActionOps {
  const hasApproval = typeof action.approval_id === "number" && action.approval_id > 0;
  const executed = action.state === "succeeded" || action.state === "failed";
  return {
    approve: action.state === "awaiting_approval",
    cancel: action.state === "awaiting_approval" || action.state === "approved",
    revokeApproval: action.state === "approved" && hasApproval,
    execute: action.state === "approved",
    cleanup: executed && !action.cleaned_at,
  };
}

export function ttlSeconds(id: string): number {
  const found = RED_APPROVAL_TTLS.find((o) => o.id === id);
  return found ? found.seconds : (RED_APPROVAL_TTLS.find((o) => o.id === RED_DEFAULT_TTL_ID)?.seconds ?? 900);
}

// ---------------------------------------------------------------------------
// Lists and audit detail.
// ---------------------------------------------------------------------------

export function newestFirst<T extends { id: number }>(items: readonly T[] | null | undefined): T[] {
  return [...(items ?? [])].sort((a, b) => b.id - a.id);
}

const DETAIL_VALUE_MAX = 60;
const DETAIL_TOTAL_MAX = 200;

function formatDetailValue(value: unknown): string {
  let text: string;
  if (typeof value === "string") text = value;
  else if (value === null || value === undefined) text = "";
  else if (typeof value === "object") text = JSON.stringify(value);
  else text = String(value);
  return text.length > DETAIL_VALUE_MAX ? `${text.slice(0, DETAIL_VALUE_MAX - 1)}…` : text;
}

// summarizeAuditDetail renders an audit entry's detail as a short `key=value`
// line (keys sorted so it is stable), cut at 200 characters.
export function summarizeAuditDetail(detail: Record<string, unknown> | null | undefined): string {
  if (!detail) return "";
  const parts = Object.keys(detail)
    .sort()
    .map((key) => `${key}=${formatDetailValue(detail[key])}`);
  const joined = parts.join(", ");
  return joined.length > DETAIL_TOTAL_MAX ? `${joined.slice(0, DETAIL_TOTAL_MAX - 1)}…` : joined;
}

export function normalizeStatus(raw: Partial<RedStatus> | null | undefined): RedStatus {
  return {
    module: raw?.module || "artex-red",
    enabled: raw?.enabled === true && !raw?.error,
    mode: raw?.mode === "on" || raw?.mode === "off" ? raw.mode : "",
    error: raw?.error || undefined,
  };
}
