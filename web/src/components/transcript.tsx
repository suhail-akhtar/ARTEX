"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  CheckIcon,
  ChevronDown,
  ChevronRight,
  CrosshairIcon,
  Flag,
  MessageSquare,
  PaperclipIcon,
  ShieldAlertIcon,
  SparklesIcon,
  Terminal,
  UserIcon,
  Wrench,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import {
  type InterceptDecision,
  initialInterceptCardState,
  interceptCardReducer,
} from "@/components/_state/intercept-card.reducer";
import { ApprovalDetail } from "@/components/approval-records";
import { toolLabel } from "@/components/assistant-tool-labels";
import { CopyButton } from "@/components/copy-button";
import { Markdown } from "@/components/markdown";
import { ProposalCard } from "@/components/proposal-card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { intlLocale, t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { reportsBashExit127 } from "@/lib/bash-exit-status";
import { categoryFill, categoryOnFill, workerCategory } from "@/lib/categories";
import { formatBytes } from "@/lib/format";
import type { Activity } from "@/lib/types";

// ---- per-agent lane color (planner + work#1/#2/#3 …) ---------------------------
// The same worker keeps the same category colour here and on the dashboard.
function workerColor(name: string): string {
  const m = /#(\d+)/.exec(name);
  const c = workerCategory(name, m ? parseInt(m[1], 10) - 1 : 0);
  return `${categoryFill[c]} ${categoryOnFill[c]}`;
}

const chip = (worker: string) => "mt-0.5 shrink-0 rounded px-1 text-[9px] font-medium " + workerColor(worker);

// useInView latches true when the ref'd element first comes within `rootMargin` of
// the enclosing scroll viewport. Blocks that always show their full body (user
// bubbles, answers) use it to defer fetching that body until they're about to be
// seen — so opening a long thread doesn't fire a detail request for every off-
// screen step. Observes the ScrollArea viewport (falls back to eager load when
// IntersectionObserver is unavailable, e.g. SSR).
function useInView(rootMargin = "400px"): [React.RefObject<HTMLDivElement | null>, boolean] {
  const ref = React.useRef<HTMLDivElement | null>(null);
  const [inView, setInView] = React.useState(false);
  React.useEffect(() => {
    if (inView) return; // latch: once seen, stop observing
    const el = ref.current;
    if (!el) return;
    if (typeof IntersectionObserver === "undefined") {
      setInView(true);
      return;
    }
    const root = el.closest('[data-slot="scroll-area-viewport"]') as HTMLElement | null;
    const ob = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) setInView(true);
      },
      { root, rootMargin },
    );
    ob.observe(el);
    return () => ob.disconnect();
  }, [inView, rootMargin]);
  return [ref, inView];
}

// A tool group pairs a tool_use with its matching tool_result (by tool_use_id);
// a run of consecutive conversational steps (text/thinking/result) from the same
// agent is one "message".
type Group =
  | { type: "user"; key: number; step: Activity; intent?: boolean }
  | { type: "answer"; key: number; step: Activity }
  | { type: "round"; key: number; label: string }
  | { type: "tool"; key: number; worker: string; use?: Activity; result?: Activity }
  | { type: "msg"; key: number; worker: string; steps: Activity[] }
  | { type: "intercept"; key: number; step: Activity }
  // chat only: the thinking and tool steps between a message and its answer
  | { type: "work"; key: number; items: Extract<Group, { type: "tool" | "msg" }>[] };

function groupSteps(steps: Activity[], chat: boolean): Group[] {
  const out: Group[] = [];
  const byToolId = new Map<string, Extract<Group, { type: "tool" }>>();
  for (const s of steps) {
    // Usage markers and defender handoff metadata have no transcript body.
    if (s.kind === "usage" || s.kind === "native_http_response_id") continue;
    if (s.kind === "round") {
      out.push({ type: "round", key: s.seq, label: s.summary || t("New round") }); // planner round boundary
      continue;
    }
    if (s.kind === "intercept_request") {
      out.push({ type: "intercept", key: s.seq, step: s });
      continue;
    }
    if (s.kind === "user" || s.kind === "intent") {
      // human turn OR the LLM-generated intent leading a worker session — both are
      // right-aligned bubbles; `intent` swaps the avatar to a non-human icon.
      out.push({ type: "user", key: s.seq, step: s, intent: s.kind === "intent" });
      continue;
    }
    // In a chat (main agent) the assistant's text/result IS the answer — render it
    // full (markdown), never collapsed. thinking still folds into a compact block.
    if (s.kind === "result" || (chat && s.kind === "text")) {
      out.push({ type: "answer", key: s.seq, step: s });
      continue;
    }
    if (s.kind === "tool_use") {
      const g: Extract<Group, { type: "tool" }> = { type: "tool", key: s.seq, worker: s.worker, use: s };
      if (s.tool_use_id) byToolId.set(s.tool_use_id, g);
      out.push(g);
      continue;
    }
    if (s.kind === "tool_result") {
      // bind to its tool_use by id (NOT adjacency — tools can run in parallel)
      const g = s.tool_use_id ? byToolId.get(s.tool_use_id) : undefined;
      if (g && !g.result) g.result = s;
      else out.push({ type: "tool", key: s.seq, worker: s.worker, result: s }); // orphan result
      continue;
    }
    const last = out[out.length - 1];
    if (last && last.type === "msg" && last.worker === s.worker) last.steps.push(s);
    else out.push({ type: "msg", key: s.seq, worker: s.worker, steps: [s] });
  }
  return chat ? foldWork(out) : out;
}

// foldWork gathers, in a chat, each run of thinking and tool steps into one
// "work" group, so the conversation reads as question → answer with the steps
// one click away. Cards (links, proposals) and approval requests stay visible.
function foldWork(groups: Group[]): Group[] {
  const out: Group[] = [];
  let work: Extract<Group, { type: "work" }> | null = null;
  for (const g of groups) {
    const foldable = g.type === "msg" || (g.type === "tool" && !assistantCardOf(g));
    if (foldable) {
      if (!work) {
        work = { type: "work", key: g.key, items: [] };
        out.push(work);
      }
      work.items.push(g);
      continue;
    }
    work = null;
    out.push(g);
  }
  return out;
}

const kindLabel = (k: string) => (k === "thinking" ? t("Thinking") : k === "result" ? t("Summary") : t("Note"));

function ActivityTime({ ts }: { ts: string }) {
  const date = new Date(ts);
  if (!ts || Number.isNaN(date.getTime())) return null;
  return (
    <time
      dateTime={date.toISOString()}
      title={date.toLocaleString(intlLocale)}
      className="text-[10px] text-muted-foreground tabular-nums"
      suppressHydrationWarning
    >
      {date.toLocaleString(intlLocale, {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      })}
    </time>
  );
}

// toolInputText renders a tool_use input for display. For Bash it pulls the shell
// command out of the raw input JSON ({"command":…,"description":…}) so the UI shows
// the command itself instead of JSON; other tools fall back to the raw text.
function toolInputText(tool: string, raw: string): string {
  if (tool !== "Bash") return raw;
  // full input (expanded detail): parse and pull the command out.
  try {
    const o = JSON.parse(raw);
    if (o && typeof o.command === "string") return o.command;
  } catch {
    // collapsed-row summaries are truncated to ~200 chars by the backend, so the
    // JSON tail is cut off and JSON.parse fails — fall through and extract the
    // "command" field by hand, tolerating the missing closing quote.
  }
  const m = raw.match(/"command"\s*:\s*"((?:\\.|[^"\\])*)/);
  if (m) {
    try {
      // re-wrap the captured body and parse to unescape \n, \", \\, etc.
      return JSON.parse('"' + m[1] + '"');
    } catch {
      // truncated mid-escape — unescape the common sequences best-effort.
      return m[1].replace(/\\(["\\/nrt])/g, (_s, c) => (c === "n" ? "\n" : c === "r" ? "\r" : c === "t" ? "\t" : c));
    }
  }
  return raw;
}

// InterceptCard renders an inline intercept_request approval card. The pending_id
// is extracted from the summary (format: "tool X requests approval (#N)") so buttons are
// available immediately without waiting for the detail load.
function InterceptCard({ step, getDetail }: { step: Activity; getDetail: (seq: number) => Promise<string> }) {
  // extract pending_id from summary: "tool Bash requests approval (#42)"
  const pendingId = React.useMemo(() => {
    const m = /\(#(\d+)\)/.exec(step.summary);
    return m ? parseInt(m[1], 10) : null;
  }, [step.summary]);

  const toolName = React.useMemo(() => {
    const m = /tool\s+(\S+)\s+requests/.exec(step.summary);
    return m ? m[1] : step.summary;
  }, [step.summary]);

  const [state, dispatch] = React.useReducer(interceptCardReducer, initialInterceptCardState);
  const { detail, expanded } = state;
  const { pending, decided, statusError, retry } = state.approval;
  const deciding = state.requests.decide.pending;
  // Stable: ApprovalDetail reloads whenever onResolved changes.
  const onResolved = React.useCallback((decision: InterceptDecision) => dispatch({ type: "decided", decision }), []);

  // Load persisted detail JSON + check the real current status from the backend
  // so that a page refresh shows the already-decided state instead of re-offering buttons.
  React.useEffect(() => {
    let live = true;
    getDetail(step.seq)
      .then((raw) => {
        if (!live || !raw) return;
        try {
          dispatch({ type: "detailLoaded", detail: JSON.parse(raw) });
        } catch {
          /* ignore */
        }
      })
      .catch(() => {
        /* ignore */
      });
    return () => {
      live = false;
    };
  }, [step.seq, getDetail]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: Retry explicitly reloads the same approval after a failed request.
  React.useEffect(() => {
    if (!pendingId) return;
    let live = true;
    api
      .interceptGetOne(pendingId)
      .then((p) => {
        if (live) dispatch({ type: "approvalLoaded", pending: p });
      })
      .catch((error) => {
        if (live)
          dispatch({
            type: "approvalLoadFailed",
            error: (error as Error).message || t("Failed to load approval details"),
          });
      });
    return () => {
      live = false;
    };
  }, [pendingId, retry]);

  async function decide(decision: "allowed" | "denied") {
    if (step.inherited || !pendingId || deciding) return;
    dispatch({ type: "request/started", key: "decide" });
    try {
      await api.interceptDecide(pendingId, decision);
      dispatch({ type: "decided", decision });
      toast.success(decision === "allowed" ? t("Execution allowed") : t("Execution denied"));
    } catch (e) {
      toast.error((e as Error).message);
      // 409: the request was already decided, possibly by the system. Reload
      // it so the card shows that decision instead of the buttons.
      if (e instanceof ApiError && e.status === 409) dispatch({ type: "retryRequested" });
    } finally {
      dispatch({ type: "request/finished", key: "decide" });
    }
  }

  // The whole input, not a cut: the card's Allow approves all of it.
  const inputStr = detail?.input ? JSON.stringify(detail.input, null, 2) : null;

  const row = pending
    ? { ...pending, status: decided || pending.status, conv_title: "", conv_agent_key: "", rule_name: "" }
    : null;

  return (
    <div className="my-2 rounded-lg border border-warning/50 bg-warning-soft/40 p-3 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-2 min-w-0">
          <ShieldAlertIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warning" />
          <div className="min-w-0 space-y-0.5">
            <div className="flex items-center gap-1.5 font-medium">
              <span className="text-warning">{t("Approval request")}</span>
              <code className="rounded bg-warning-soft px-1 font-mono text-warning">{toolName}</code>
              {pendingId && <span className="text-muted-foreground">#{pendingId}</span>}
            </div>
            {inputStr && (
              <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all font-mono text-muted-foreground">
                {inputStr}
              </pre>
            )}
          </div>
        </div>

        {step.inherited ? (
          <Badge variant="outline">{t("History · Read-only")}</Badge>
        ) : decided ? (
          <span
            className={
              "shrink-0 rounded px-2 py-0.5 text-[11px] font-medium " +
              (decided === "allowed"
                ? "bg-success-soft text-success"
                : decided === "timeout"
                  ? "bg-muted text-muted-foreground"
                  : "bg-danger-soft text-danger")
            }
          >
            {decided === "allowed" ? t("Allowed") : decided === "timeout" ? t("Timed out") : t("Denied")}
          </span>
        ) : (
          <div className="flex shrink-0 gap-1.5">
            <Button
              size="sm"
              className="h-6 px-2 text-xs"
              disabled={deciding || !pendingId}
              onClick={() => decide("allowed")}
            >
              <CheckIcon className="h-3 w-3" />
              {t("Allow")}
            </Button>
            <Button
              size="sm"
              variant="destructive"
              className="h-6 px-2 text-xs"
              disabled={deciding || !pendingId}
              onClick={() => decide("denied")}
            >
              <XIcon className="h-3 w-3" />
              {t("Deny")}
            </Button>
          </div>
        )}
      </div>
      {pendingId ? (
        <Collapsible
          open={expanded}
          onOpenChange={(open) => dispatch({ type: "expandedChanged", expanded: open })}
          className="mt-2 min-w-0"
        >
          <CollapsibleTrigger asChild>
            <Button
              variant="ghost"
              size="sm"
              aria-label={expanded ? t("Collapse approval details") : t("Expand approval details")}
            >
              {expanded ? <ChevronDown data-icon="inline-start" /> : <ChevronRight data-icon="inline-start" />}
              {expanded ? t("Collapse approval details") : t("Expand approval details")}
            </Button>
          </CollapsibleTrigger>
          <CollapsibleContent>
            {expanded && row ? (
              <ApprovalDetail
                row={row}
                busy={deciding}
                decide={(_id, decision) => decide(decision)}
                revision={retry}
                readOnly={Boolean(step.inherited)}
                defaultExpanded
                onResolved={onResolved}
              />
            ) : statusError ? (
              <div className="flex flex-wrap items-center gap-2 p-3" role="alert">
                <span>{statusError}</span>
                <Button variant="outline" size="sm" onClick={() => dispatch({ type: "retryRequested" })}>
                  {t("Retry details")}
                </Button>
              </div>
            ) : (
              <p className="p-3 text-muted-foreground">{t("Loading approval details…")}</p>
            )}
          </CollapsibleContent>
        </Collapsible>
      ) : null}
    </div>
  );
}

// ToolBlock renders ONE tool call: the command and its result bound into a single
// row (collapsed shows the command + a status/result preview; expand shows the
// full input AND output together). Lazy-loads both details on expand.
function ToolBlock({
  group,
  getDetail,
  showWorker,
  focused = false,
  friendly = false,
}: {
  group: Extract<Group, { type: "tool" }>;
  getDetail: (seq: number) => Promise<string>;
  showWorker?: boolean;
  focused?: boolean;
  // chat: lead with the plain-language label, the tool id after it
  friendly?: boolean;
}) {
  const [open, setOpen] = React.useState(focused);
  const targetRef = React.useRef<HTMLElement>(null);
  const [detail, setDetail] = React.useState<{ text: string; bashExit127: boolean } | null>(null);
  // what we last loaded, keyed by the underlying step seqs. When the tool result
  // arrives after we expanded mid-run (command only), this key changes and the
  // effect below re-fetches — so the output shows up instead of being cached out.
  const loadedKey = React.useRef<string | null>(null);
  const { use, result } = group;
  const rawToolName = use?.tool || result?.tool || "";
  const toolName = rawToolName || "Tool";
  const ToolIcon = toolName === "Bash" ? Terminal : Wrench;
  const running = !result;
  const ok = !!result && !result.is_error;
  const statusTone = running ? "text-muted-foreground" : ok ? "text-success" : "text-danger";
  const rawCmd =
    use && use.summary.startsWith(toolName) ? use.summary.slice(toolName.length).trimStart() : (use?.summary ?? "");
  const cmd = toolInputText(toolName, rawCmd);
  // status only — the full result lives behind the expand ([Output]), not previewed inline
  const statusText = running ? t("Running…") : ok ? "✓" : t("✕ Failed");

  // key over the seqs we'd load; changes when the result (or command) arrives.
  const detailKey = `${use?.seq ?? ""}:${result?.seq ?? ""}`;
  React.useEffect(() => {
    if (!open || loadedKey.current === detailKey) return;
    let live = true;
    const segs: { label: string; seq: number; command: boolean }[] = [];
    if (use) segs.push({ label: t("Command"), seq: use.seq, command: true });
    if (result) segs.push({ label: t("Output") + (result.is_error ? " ✕" : " ✓"), seq: result.seq, command: false });
    void Promise.all(
      segs.map((x) =>
        getDetail(x.seq)
          .then((d) => d || t("(empty)"))
          .catch(() => t("(failed to load)")),
      ),
    ).then((parts) => {
      if (!live) return;
      const resultText = result ? parts[parts.length - 1] : undefined;
      setDetail({
        text: segs
          .map((x, i) => `[${x.label}]\n${x.command ? toolInputText(toolName, parts[i]) : parts[i]}`)
          .join("\n\n"),
        bashExit127:
          toolName === "Bash" &&
          result?.is_error === true &&
          resultText !== undefined &&
          reportsBashExit127(resultText),
      });
      loadedKey.current = detailKey;
    });
    return () => {
      live = false;
    };
  }, [open, detailKey, use, result, getDetail, toolName]);

  const scrolledRef = React.useRef(false);
  React.useEffect(() => {
    scrolledRef.current = false;
    if (focused) setOpen(true);
  }, [focused]);
  React.useEffect(() => {
    if (!focused || !open || detail === null || scrolledRef.current) return;
    const el = targetRef.current;
    const viewport = el?.closest('[data-slot="scroll-area-viewport"]');
    if (!el || !viewport) return;
    scrolledRef.current = true;
    const center = () => {
      const rect = el.getBoundingClientRect();
      const bounds = viewport.getBoundingClientRect();
      viewport.scrollTop += rect.top + rect.height / 2 - bounds.top - bounds.height / 2;
    };
    // User bubbles load their full text lazily. Allow their initial layout to
    // settle, but stop anchoring immediately if the user interacts or after 2s.
    const observer = new ResizeObserver(center);
    observer.observe(el.parentElement ?? el);
    observer.observe(viewport);
    const stop = () => observer.disconnect();
    viewport.addEventListener("wheel", stop, { passive: true, once: true });
    viewport.addEventListener("touchstart", stop, { passive: true, once: true });
    viewport.addEventListener("pointerdown", stop, { once: true });
    const frame = requestAnimationFrame(center);
    const timer = setTimeout(stop, 2000);
    return () => {
      cancelAnimationFrame(frame);
      clearTimeout(timer);
      stop();
      viewport.removeEventListener("wheel", stop);
      viewport.removeEventListener("touchstart", stop);
      viewport.removeEventListener("pointerdown", stop);
    };
  }, [focused, open, detail]);

  function toggle() {
    setOpen((o) => !o);
  }

  return (
    <section
      ref={targetRef}
      aria-label={focused ? t("Focused tool call #{seq}", { seq: use?.seq ?? "" }) : undefined}
      className={focused ? "rounded-lg border-2 border-primary bg-primary/5 p-3 text-xs" : "text-xs"}
    >
      <button type="button" onClick={toggle} className="flex w-full items-start gap-2 py-1 text-left hover:bg-muted/40">
        <span className="mt-0.5 text-muted-foreground">
          {open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}
        </span>
        <ToolIcon className={"mt-0.5 size-3.5 shrink-0 " + (running ? "text-info" : statusTone)} />
        {showWorker && <span className={chip(group.worker)}>{group.worker}</span>}
        {friendly ? (
          <>
            <span className="shrink-0 font-medium text-foreground">{toolLabel(rawToolName)}</span>
            <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{rawToolName}</span>
            {cmd && cmd !== "{}" && (
              <span className="min-w-0 flex-1 truncate font-mono text-muted-foreground">{cmd}</span>
            )}
          </>
        ) : (
          <>
            <span className="shrink-0 font-medium text-info">{rawToolName || t("Tool")}</span>
            {cmd && <span className="min-w-0 flex-1 truncate font-mono text-muted-foreground">{cmd}</span>}
          </>
        )}
        <span className={"ml-auto shrink-0 font-medium " + statusTone}>{statusText}</span>
      </button>
      {open && detail?.bashExit127 && (
        <p className="ml-7 mb-1 text-muted-foreground" role="status">
          {t("Bash reported exit code 127. Check whether the command or its interpreter is available in this runtime.")}
        </p>
      )}
      {open && (
        <pre className="ml-7 mb-1 max-h-72 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/50 p-2 font-mono text-[11px] leading-relaxed">
          {detail?.text ?? t("Loading…")}
        </pre>
      )}
    </section>
  );
}

// MessageBlock renders a coalesced agent message (merged streaming text/thinking/
// result fragments into one block) so the conversation reads as messages, not rows.
function MessageBlock({
  group,
  getDetail,
  showWorker,
}: {
  group: Extract<Group, { type: "msg" }>;
  getDetail: (seq: number) => Promise<string>;
  showWorker?: boolean;
}) {
  const [open, setOpen] = React.useState(false);
  const [detail, setDetail] = React.useState<string | null>(null);
  // like ToolBlock: keyed by the group's step seqs so streamed steps arriving
  // after an early expand re-fetch instead of being cached out.
  const loadedKey = React.useRef<string | null>(null);
  const speak = group.steps.filter((s) => s.kind !== "thinking");
  const hasThinking = group.steps.some((s) => s.kind === "thinking");
  const isError = group.steps.some((s) => s.is_error);
  const body = (speak.length ? speak : group.steps).map((s) => s.summary).join("  ") || "…";
  const Icon = isError ? Flag : MessageSquare;
  const tone = isError ? "text-danger" : "text-foreground";

  const detailKey = group.steps.map((s) => s.seq).join(",");
  React.useEffect(() => {
    if (!open || loadedKey.current === detailKey) return;
    let live = true;
    void Promise.all(
      group.steps.map((s) =>
        getDetail(s.seq)
          .then((d) => d || s.summary)
          .catch(() => s.summary),
      ),
    ).then((parts) => {
      if (!live) return;
      setDetail(group.steps.map((s, i) => `[${kindLabel(s.kind)}]\n${parts[i]}`).join("\n\n"));
      loadedKey.current = detailKey;
    });
    return () => {
      live = false;
    };
  }, [open, detailKey, group.steps, getDetail]);

  function toggle() {
    setOpen((o) => !o);
  }

  return (
    <div className="text-xs">
      <button type="button" onClick={toggle} className="flex w-full items-start gap-2 py-1 text-left hover:bg-muted/40">
        <span className="mt-0.5 text-muted-foreground">
          {open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}
        </span>
        <Icon className={"mt-0.5 size-3.5 shrink-0 " + tone} />
        {showWorker && <span className={chip(group.worker)}>{group.worker}</span>}
        <span className={"min-w-0 flex-1 truncate " + tone}>
          {body}
          {hasThinking && <span className="ml-1 text-[10px] text-muted-foreground">· {t("includes thinking")}</span>}
        </span>
      </button>
      {open && (
        <pre className="ml-7 mb-1 max-h-72 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/50 p-2 font-mono text-[11px] leading-relaxed">
          {detail ?? t("Loading…")}
        </pre>
      )}
    </div>
  );
}

type MsgAttachment = { name: string; path: string; size: number };

// parseUserBody splits a user turn's body into text + attachments. The backend stores
// Detail as JSON {text, attachments} when files were uploaded, else plain text — so we
// parse defensively and fall back to treating the whole body as text. An ask_operator
// request that names hosts outside the task goal also carries target_derived_hosts (F12).
function parseUserBody(body: string): { text: string; attachments: MsgAttachment[]; targetDerivedHosts?: string[] } {
  if (body.startsWith("{")) {
    try {
      const p = JSON.parse(body);
      if (p && Array.isArray(p.attachments)) {
        const hosts = Array.isArray(p.target_derived_hosts) ? (p.target_derived_hosts as string[]) : undefined;
        return {
          text: typeof p.text === "string" ? p.text : "",
          attachments: p.attachments,
          targetDerivedHosts: hosts,
        };
      }
    } catch {
      /* plain text that merely starts with "{" */
    }
  }
  return { text: body, attachments: [] };
}

// UserRow renders a right-aligned chat bubble: either a human turn (the message you
// sent the main agent) or, in a worker session, the LLM-generated intent that leads
// it (intent=true) — same bubble, but a target icon instead of the human avatar.
// summary is a truncated first line, so the full message is pulled from the detail
// and shown in full (bubble is whitespace-pre-wrap, so long/multi-line text wraps).
function UserRow({
  step,
  intent,
  getDetail,
}: {
  step: Activity;
  intent?: boolean;
  getDetail: (seq: number) => Promise<string>;
}) {
  const Icon = intent ? CrosshairIcon : UserIcon;
  const [ref, inView] = useInView();
  // Optimistic echoes carry their detail inline; persisted rows lazy-load it on scroll.
  const inline = step.detail && step.detail.length > 0 ? step.detail : null;
  const [full, setFull] = React.useState<string | null>(inline);
  React.useEffect(() => {
    if (inline) return; // already have the body (optimistic echo)
    if (!inView) return; // fetch the full message only when the bubble nears view
    let live = true;
    getDetail(step.seq)
      .then((d) => {
        if (live) setFull(d || step.summary);
      })
      .catch(() => {
        if (live) setFull(step.summary);
      });
    return () => {
      live = false;
    };
  }, [inView, step.seq, getDetail, step.summary, inline]);
  const { text, attachments, targetDerivedHosts } = parseUserBody(full ?? step.summary);
  return (
    <div ref={ref} className="mt-3 mb-2 flex min-w-0 justify-end gap-2">
      <div className="flex min-w-0 max-w-[85%] flex-col items-end gap-1.5">
        {targetDerivedHosts && targetDerivedHosts.length > 0 && (
          <span
            className="rounded-md border border-warning/50 bg-warning-soft px-2 py-0.5 text-warning text-xs [overflow-wrap:anywhere]"
            title={t("This request names hosts that are not in the task goal; they may come from target content.")}
          >
            {t("Contains target-derived text: {hosts}", { hosts: targetDerivedHosts.join(", ") })}
          </span>
        )}
        {attachments.length > 0 && (
          <div className="flex min-w-0 max-w-full flex-wrap justify-end gap-1.5">
            {attachments.map((a) => (
              <div
                key={a.path}
                className="flex min-w-0 max-w-full items-center gap-1.5 rounded-md border bg-card px-2 py-1 text-xs shadow-sm"
                title={a.path}
              >
                <PaperclipIcon className="size-3 shrink-0 text-primary" />
                <span className="max-w-[180px] truncate font-medium">{a.name}</span>
                <span className="shrink-0 text-muted-foreground">{formatBytes(a.size)}</span>
              </div>
            ))}
          </div>
        )}
        {text && (
          <div className="min-w-0 max-w-full whitespace-pre-wrap rounded-lg rounded-tr-sm bg-primary px-3 py-1.5 text-sm text-primary-foreground [overflow-wrap:anywhere]">
            {text}
          </div>
        )}
        <ActivityTime ts={step.ts} />
      </div>
      <div className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full bg-primary/10">
        <Icon className="size-3.5 text-primary" />
      </div>
    </div>
  );
}

// AnswerBlock renders the agent's FINAL answer (kind="result") in full — never
// collapsed. The summary is a truncated first line, so the full text is pulled
// from the detail and shown inline.
function AnswerBlock({
  step,
  getDetail,
  chat,
}: {
  step: Activity;
  getDetail: (seq: number) => Promise<string>;
  chat?: boolean;
}) {
  const [ref, inView] = useInView();
  const [full, setFull] = React.useState<string | null>(null);
  React.useEffect(() => {
    if (!inView) return; // fetch the full answer only when it nears view
    let live = true;
    getDetail(step.seq)
      .then((d) => {
        if (live) setFull(d || step.summary);
      })
      .catch(() => {
        if (live) setFull(step.summary);
      });
    return () => {
      live = false;
    };
  }, [inView, step.seq, getDetail, step.summary]);
  if (chat) {
    const text = full ?? step.summary;
    return (
      <div ref={ref} className="group/answer mt-1 mb-3 flex min-w-0 gap-2.5">
        <div className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full bg-brand-subtle">
          <SparklesIcon className="size-3.5 text-brand-strong" />
        </div>
        <div className="flex min-w-0 flex-1 flex-col gap-1">
          <div className={"min-w-0 break-words " + (step.is_error ? "text-danger text-sm" : "")}>
            {step.is_error ? (
              <span className="whitespace-pre-wrap">{text}</span>
            ) : (
              <Markdown text={text} variant="chat" />
            )}
          </div>
          <div className="flex items-center gap-1">
            <ActivityTime ts={step.ts} />
            <CopyButton
              text={text}
              variant="ghost"
              size="xs"
              label={t("Copy answer")}
              className="h-5 px-1.5 text-[10px] text-muted-foreground opacity-0 transition-opacity focus-visible:opacity-100 group-hover/answer:opacity-100 max-md:opacity-100"
            />
          </div>
        </div>
      </div>
    );
  }
  return (
    <div ref={ref} className="mb-2 mt-1 flex min-w-0 flex-col gap-1">
      <div
        className={
          "min-w-0 flex-1 break-words rounded-lg bg-muted px-3 py-2 " + (step.is_error ? "text-sm text-danger" : "")
        }
      >
        {step.is_error ? (
          <span className="whitespace-pre-wrap">{full ?? step.summary}</span>
        ) : (
          <Markdown text={full ?? step.summary} />
        )}
      </div>
      <ActivityTime ts={step.ts} />
    </div>
  );
}

// Assistant tools return a card instead of text: a proposal the operator
// confirms, or a button to a console page. The id sits in the result's
// one-line summary (server/assistant_proposals.go proposalCard).
type AssistantCardRef = { card: "proposal"; id: number } | { card: "navigate"; href: string; label: string };

function assistantCardOf(g: Extract<Group, { type: "tool" }>): AssistantCardRef | null {
  const tool = g.use?.tool || g.result?.tool || "";
  if (!g.result || g.result.is_error) return null;
  if (tool !== "navigate" && !tool.startsWith("propose_")) return null;
  const text = g.result.summary || "";
  if (tool === "navigate") {
    try {
      const v = JSON.parse(text.slice(text.indexOf("{")));
      if (v?.card === "navigate" && typeof v.href === "string" && /^\/(?!\/)/.test(v.href)) {
        return { card: "navigate", href: v.href, label: String(v.label || v.href) };
      }
    } catch {
      /* fall through: not a card */
    }
    return null;
  }
  const m = /"card":"proposal","proposal_id":(\d+)/.exec(text);
  return m ? { card: "proposal", id: Number(m[1]) } : null;
}

function AssistantCard({
  group,
}: {
  group: Extract<Group, { type: "tool" }>;
  getDetail: (seq: number) => Promise<string>;
}) {
  const ref = assistantCardOf(group);
  if (!ref) return null;
  if (ref.card === "navigate") {
    return (
      <div className="my-1.5">
        <Link
          href={ref.href}
          className="inline-flex items-center gap-1.5 rounded-md border bg-background px-2.5 py-1 font-medium text-primary text-xs hover:bg-muted"
        >
          <ArrowUpRightIcon className="size-3.5" />
          {ref.label}
        </Link>
      </div>
    );
  }
  return <ProposalCard id={ref.id} />;
}

// WorkBlock is one folded run of thinking and tool steps in a chat: a quiet
// summary line ("Checked what needs you · thought"), open to see each step
// with its input and output. While the turn is live it says what runs now.
function WorkBlock({
  group,
  getDetail,
  showWorker,
  running,
  focusedSeq,
}: {
  group: Extract<Group, { type: "work" }>;
  getDetail: (seq: number) => Promise<string>;
  showWorker?: boolean;
  running?: boolean;
  focusedSeq?: number;
}) {
  const tools = group.items.filter((g): g is Extract<Group, { type: "tool" }> => g.type === "tool");
  const hasFocus = focusedSeq != null && tools.some((g) => g.use?.seq === focusedSeq);
  const [open, setOpen] = React.useState(hasFocus);
  React.useEffect(() => {
    if (hasFocus) setOpen(true);
  }, [hasFocus]);
  const thought = group.items.some((g) => g.type === "msg" && g.steps.some((s) => s.kind === "thinking"));
  const failed = tools.filter((g) => g.result?.is_error).length;
  const labels = [...new Set(tools.map((g) => toolLabel(g.use?.tool || g.result?.tool || "")))];
  const current = running ? tools.findLast((g) => !g.result) : undefined;
  let summary: string;
  if (current) summary = t("{label}…", { label: toolLabel(current.use?.tool || "") });
  else if (labels.length === 0) summary = running ? t("Thinking…") : t("Thought it through");
  else if (labels.length <= 2) summary = labels.join(" · ");
  else summary = t("{first} and {count} more steps", { first: labels[0], count: labels.length - 1 });
  return (
    <div className="my-1 min-w-0 text-xs">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="inline-flex max-w-full items-center gap-1.5 rounded-full border bg-card px-2.5 py-1 text-left text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
      >
        {running ? (
          <span className="size-1.5 shrink-0 animate-pulse rounded-full bg-info" />
        ) : failed > 0 ? (
          <XIcon className="size-3 shrink-0 text-danger" />
        ) : (
          <CheckIcon className="size-3 shrink-0 text-success" />
        )}
        <span className="min-w-0 truncate font-medium">{summary}</span>
        {thought && labels.length > 0 && <span className="shrink-0">· {t("thought")}</span>}
        {failed > 0 && <span className="shrink-0 text-danger">· {t("{count} failed", { count: failed })}</span>}
        {open ? <ChevronDown className="size-3 shrink-0" /> : <ChevronRight className="size-3 shrink-0" />}
      </button>
      {open && (
        <div className="mt-1 ml-2 flex flex-col border-l pl-3">
          {group.items.map((g) =>
            g.type === "tool" ? (
              <ToolBlock
                key={"t" + g.key}
                group={g}
                getDetail={getDetail}
                showWorker={showWorker}
                focused={focusedSeq != null && g.use?.seq === focusedSeq}
                friendly
              />
            ) : (
              <MessageBlock key={"m" + g.key} group={g} getDetail={getDetail} showWorker={showWorker} />
            ),
          )}
        </div>
      )}
    </div>
  );
}

// ExecView renders an agent execution replay (planner / worker / main agent) in
// the compact, grouped, expand-to-detail format — thinking, tool calls/results,
// and (for the main agent) the human turns. Worker lane chips show only when the
// view actually mixes agents.
function ExecView({
  activity,
  taskId,
  chat,
  fetchDetail,
  focusedSeq,
  live,
}: {
  activity: Activity[];
  taskId?: string;
  chat?: boolean;
  fetchDetail?: (seq: number) => Promise<string>;
  focusedSeq?: number;
  live?: boolean;
}) {
  // Chips only when several agents share the view; the human side of a chat
  // ("user" turns) does not count as an agent.
  const showWorker = new Set(activity.filter((a) => a.kind !== "user").map((a) => a.worker)).size > 1;
  // default detail fetcher: the task-scoped activity endpoint. The chat page passes
  // its own (conversation-scoped) fetcher instead.
  const getDetail = React.useCallback(
    (seq: number) => (fetchDetail ? fetchDetail(seq) : api.activityDetail(seq, taskId).then((r) => r.detail ?? "")),
    [fetchDetail, taskId],
  );
  const groups = groupSteps(activity, !!chat);
  const lastKey = groups.length ? groups[groups.length - 1].key : -1;
  return (
    <div className="flex flex-col">
      {groups.map((g) =>
        g.type === "round" ? (
          <div key={"r" + g.key} className="my-2 flex items-center gap-2 text-[10px] font-medium text-muted-foreground">
            <span className="h-px flex-1 bg-border" />
            {g.label}
            <span className="h-px flex-1 bg-border" />
          </div>
        ) : g.type === "user" ? (
          <UserRow key={"u" + g.key} step={g.step} intent={g.intent} getDetail={getDetail} />
        ) : g.type === "answer" ? (
          <AnswerBlock key={"a" + g.key} step={g.step} getDetail={getDetail} chat={chat} />
        ) : g.type === "work" ? (
          <WorkBlock
            key={"w" + g.key}
            group={g}
            getDetail={getDetail}
            showWorker={showWorker}
            running={!!live && g.key === lastKey}
            focusedSeq={focusedSeq}
          />
        ) : g.type === "tool" && assistantCardOf(g) ? (
          <AssistantCard key={"ac" + g.key} group={g} getDetail={getDetail} />
        ) : g.type === "tool" ? (
          <ToolBlock
            key={"t" + g.key}
            group={g}
            getDetail={getDetail}
            showWorker={showWorker}
            focused={focusedSeq != null && g.use?.seq === focusedSeq}
          />
        ) : g.type === "intercept" ? (
          <InterceptCard key={"ic" + g.key} step={g.step} getDetail={getDetail} />
        ) : (
          <MessageBlock key={"m" + g.key} group={g} getDetail={getDetail} showWorker={showWorker} />
        ),
      )}
    </div>
  );
}

// Transcript renders a session's activity as a compact grouped execution replay:
// human turns, thinking, tool calls (command+result paired), and messages — for
// the main agent (interactive) and worker/planner (read-only) alike.
export function Transcript({
  activity,
  live,
  taskId,
  chat,
  fetchDetail,
  focusedSeq,
}: {
  activity: Activity[];
  live?: boolean;
  taskId?: string;
  chat?: boolean;
  fetchDetail?: (seq: number) => Promise<string>;
  focusedSeq?: number;
}) {
  const transcriptRef = React.useRef<HTMLDivElement>(null);
  const [focusPadding, setFocusPadding] = React.useState(0);
  React.useLayoutEffect(() => {
    if (focusedSeq == null) {
      setFocusPadding(0);
      return;
    }
    const viewport = transcriptRef.current?.closest('[data-slot="scroll-area-viewport"]');
    if (!viewport) return;
    const measure = () => setFocusPadding(viewport.clientHeight / 2);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(viewport);
    return () => observer.disconnect();
  }, [focusedSeq]);
  return (
    <div
      ref={transcriptRef}
      className="flex flex-col gap-1"
      style={focusPadding ? { paddingBlock: focusPadding } : undefined}
    >
      <ExecView
        activity={activity}
        taskId={taskId}
        chat={chat}
        fetchDetail={fetchDetail}
        focusedSeq={focusedSeq}
        live={live}
      />
      {live && (
        <div className="flex items-center gap-2 pl-2 pt-1 text-xs text-muted-foreground">
          <span className="flex gap-1">
            <span className="size-1.5 animate-bounce rounded-full bg-info [animation-delay:-0.3s]" />
            <span className="size-1.5 animate-bounce rounded-full bg-info [animation-delay:-0.15s]" />
            <span className="size-1.5 animate-bounce rounded-full bg-info" />
          </span>
          {t("Live streaming…")}
        </div>
      )}
    </div>
  );
}
