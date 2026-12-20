// Centralised status → colour/label semantics, reused across the whole app.
// Spec §8.3: intent / coverage / task / severity each have a consistent colour set.
//
// Each backend value maps to a tone, a role rather than a colour. The colours
// of each tone are theme variables (src/styles/theme/artex.css), so a rebrand
// or preset changes them everywhere without touching this map. The keys of
// every domain map are the server's own values and must stay as they are.

import { t } from "@/i18n";

// info: in motion (running, sending). success: done or good. warning: waiting
// or needs a look. danger: failed or bad. critical: the highest severity, a
// solid fill above danger's tint. brand: the product's own states (adopted,
// risk accepted, budget used). subtle: settled or low (open, low severity).
// neutral: no meaning (ignored, idle).
export type Tone = "neutral" | "info" | "success" | "warning" | "danger" | "critical" | "brand" | "subtle";

export const TONES: readonly Tone[] = [
  "neutral",
  "info",
  "success",
  "warning",
  "danger",
  "critical",
  "brand",
  "subtle",
];

// A tinted badge: background, text and border.
export const toneClasses: Record<Tone, string> = {
  neutral: "bg-muted text-muted-foreground border-transparent",
  info: "bg-info-soft text-info border-info/20",
  success: "bg-success-soft text-success border-success/20",
  warning: "bg-warning-soft text-warning border-warning/25",
  danger: "bg-danger-soft text-danger border-danger/20",
  // "Critical" is a solid high-emphasis fill, clearly above the tinted "High".
  critical: "bg-critical text-critical-foreground border-critical",
  brand: "bg-brand-subtle text-brand-strong border-brand-soft",
  subtle: "bg-subtle-soft text-subtle border-subtle/20",
};

// The solid dot shown beside a badge's label, or alone.
export const toneDot: Record<Tone, string> = {
  neutral: "bg-muted-foreground",
  info: "bg-info",
  success: "bg-success",
  warning: "bg-warning",
  danger: "bg-danger",
  critical: "bg-critical-foreground",
  brand: "bg-brand",
  subtle: "bg-subtle",
};

// The tone's colour for text or an icon on an ordinary surface.
export const toneText: Record<Tone, string> = {
  neutral: "text-muted-foreground",
  info: "text-info",
  success: "text-success",
  warning: "text-warning",
  danger: "text-danger",
  critical: "text-critical",
  brand: "text-brand",
  subtle: "text-subtle",
};

// A solid dot or bar of the tone on an ordinary surface (legends, meters).
export const toneFill: Record<Tone, string> = {
  neutral: "bg-muted-foreground",
  info: "bg-info",
  success: "bg-success",
  warning: "bg-warning",
  danger: "bg-danger",
  critical: "bg-critical",
  brand: "bg-brand",
  subtle: "bg-subtle",
};

// The tone as a CSS colour, for inline styles and canvases (graphs, charts).
export const toneVar: Record<Tone, string> = {
  neutral: "var(--muted-foreground)",
  info: "var(--info)",
  success: "var(--success)",
  warning: "var(--warning)",
  danger: "var(--danger)",
  critical: "var(--critical)",
  brand: "var(--brand)",
  subtle: "var(--subtle)",
};

interface StatusMeta {
  label: string;
  tone: Tone;
}

const intent: Record<string, StatusMeta> = {
  open: { label: t("Open"), tone: "subtle" },
  running: { label: t("Running"), tone: "info" },
  paused: { label: t("Paused"), tone: "warning" },
  done: { label: t("Completed"), tone: "success" },
  // blocked = model/API/network failures exhausted the retries; this intent barely explored anything (not an interception).
  blocked: { label: t("Error"), tone: "danger" },
  // exhausted = the step/time budget cut the run short midway, only partial results written back (not "direction exhausted").
  exhausted: { label: t("Budget exhausted"), tone: "brand" },
  // stopped = legacy soft-deleted state (kept for historical data).
  stopped: { label: t("Stopped"), tone: "subtle" },
  // deleted = the user soft-deleted this intent (nodes and lineage kept; see delete_reason for the reason).
  deleted: { label: t("Deleted"), tone: "subtle" },
};

const task: Record<string, StatusMeta> = {
  created: { label: t("Created"), tone: "subtle" },
  queued: { label: t("Queued"), tone: "warning" },
  running: { label: t("Running"), tone: "info" },
  paused: { label: t("Paused"), tone: "warning" },
  done: { label: t("Completed"), tone: "success" },
  failed: { label: t("Failed"), tone: "danger" },
  timeout: { label: t("Timed out"), tone: "warning" },
};

const severity: Record<string, StatusMeta> = {
  critical: { label: t("Critical"), tone: "critical" },
  high: { label: t("High"), tone: "danger" },
  medium: { label: t("Medium"), tone: "warning" },
  low: { label: t("Low"), tone: "subtle" },
};

const finding: Record<string, StatusMeta> = {
  pending: { label: t("Pending"), tone: "warning" },
  in_progress: { label: t("In progress"), tone: "info" },
  confirmed: { label: t("Confirmed"), tone: "danger" },
  resolved: { label: t("Resolved"), tone: "success" },
  fixed: { label: t("Fixed"), tone: "success" },
  false_positive: { label: t("False positive"), tone: "subtle" },
  ignored: { label: t("Ignored"), tone: "neutral" },
  duplicate: { label: t("Duplicate"), tone: "neutral" },
  risk_accepted: { label: t("Risk accepted"), tone: "brand" },
};

const engine: Record<string, StatusMeta> = {
  exploring: { label: t("Exploring"), tone: "info" },
  paused: { label: t("Paused"), tone: "warning" },
  stalled: { label: t("Stalled"), tone: "danger" },
  idle: { label: t("Idle"), tone: "neutral" },
};

const goal: Record<string, StatusMeta> = {
  open: { label: t("In progress"), tone: "info" },
  met: { label: t("Met"), tone: "success" },
  abandoned: { label: t("Abandoned"), tone: "subtle" },
};

const audit: Record<string, StatusMeta> = {
  allow: { label: t("Allow"), tone: "success" },
  block: { label: t("Block"), tone: "danger" },
};

const node: Record<string, StatusMeta> = {
  observed: { label: t("Observed"), tone: "subtle" },
  confirmed: { label: t("Confirmed"), tone: "success" },
  tombstoned: { label: t("Tombstoned"), tone: "neutral" },
};

// Notification delivery states. sending uses info rather than warning: it is not "a problem"
// but "claimed and sending now", which must stay distinguishable from pending's waiting.
const delivery: Record<string, StatusMeta> = {
  pending: { label: t("Pending"), tone: "warning" },
  sending: { label: t("Sending"), tone: "info" },
  sent: { label: t("Sent"), tone: "success" },
  failed: { label: t("Failed"), tone: "danger" },
  skipped: { label: t("Skipped"), tone: "neutral" },
};

// Planner recovery states shown on the task detail page (planner_progress).
const planning: Record<string, StatusMeta> = {
  stalled: { label: t("Planning stalled"), tone: "warning" },
  retrying: { label: t("Planning retrying"), tone: "warning" },
  needs_attention: { label: t("Planning needs attention"), tone: "danger" },
};

const maps = {
  intent,
  task,
  severity,
  finding,
  engine,
  goal,
  audit,
  node,
  delivery,
  planning,
} as const;

export type StatusDomain = keyof typeof maps;

export function statusMeta(domain: StatusDomain, key: string): StatusMeta {
  return maps[domain][key] ?? { label: t(key), tone: "neutral" };
}

// HTTP response status code → tone (5xx danger, 4xx warning, 3xx info, 2xx success).
export function httpStatusToneOf(code: number): Tone {
  if (code >= 500) return "danger";
  if (code >= 400) return "warning";
  if (code >= 300) return "info";
  if (code >= 200) return "success";
  return "neutral";
}

// HTTP response status code → text colour class.
export function httpStatusTone(code: number): string {
  return toneText[httpStatusToneOf(code)];
}
