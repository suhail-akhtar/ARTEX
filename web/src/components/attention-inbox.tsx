"use client";

import * as React from "react";

import Link from "next/link";

import {
  CheckIcon,
  CircleHelpIcon,
  CrosshairIcon,
  Loader2Icon,
  PartyPopperIcon,
  SendIcon,
  ShieldAlertIcon,
  SparklesIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ProposalCard } from "@/components/proposal-card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { useAttention } from "@/hooks/use-attention";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { ApiError } from "@/lib/api-fetch";
import { openAssistant } from "@/lib/assistant-events";
import { formatShortDateTime } from "@/lib/format";
import { pendingScopeApprovals, type ScopeApproval } from "@/lib/scope-approval";
import { type Tone, toneText } from "@/lib/status";
import type { AttentionApproval, OperatorQuestion, ScopeRequestCount } from "@/lib/types";
import { cn } from "@/lib/utils";

// AttentionInbox lists everything that waits for an operator, across every
// engagement and chat, and lets each item be answered in place.
export function AttentionInbox({ onNavigate, className }: { onNavigate?: () => void; className?: string }) {
  const { data, error, refresh } = useAttention();

  if (!data) {
    return (
      <div className={cn("flex items-center gap-2 p-6 text-muted-foreground text-sm", className)}>
        {error ? (
          <span>{t("Could not load what needs you: {error}", { error })}</span>
        ) : (
          <>
            <Loader2Icon className="size-4 animate-spin" />
            {t("Loading…")}
          </>
        )}
      </div>
    );
  }

  if (data.counts.total === 0) {
    return (
      <div className={cn("flex flex-col items-center gap-2 px-6 py-12 text-center", className)}>
        <PartyPopperIcon className="size-8 text-muted-foreground" />
        <div className="font-medium">{t("Nothing needs you right now")}</div>
        <p className="max-w-sm text-muted-foreground text-sm">
          {t(
            "Approvals, worker questions, scope requests and the assistant's proposals show up here the moment they arrive.",
          )}
        </p>
      </div>
    );
  }

  return (
    <div className={cn("space-y-5", className)}>
      {data.approvals.length > 0 && (
        <Section
          icon={ShieldAlertIcon}
          tone="warning"
          title={t("Approvals")}
          count={data.approvals.length}
          action={
            <Link
              href="/system/intercept/approvals"
              onClick={onNavigate}
              className="text-muted-foreground text-xs hover:underline"
            >
              {t("All approval records")}
            </Link>
          }
        >
          {data.approvals.map((a) => (
            <ApprovalItem key={a.id} item={a} onDone={refresh} onNavigate={onNavigate} />
          ))}
        </Section>
      )}

      {data.questions.length > 0 && (
        <Section icon={CircleHelpIcon} tone="brand" title={t("Worker questions")} count={data.questions.length}>
          {data.questions.map((q) => (
            <QuestionItem key={`${q.task_id}:${q.intent_id}`} item={q} onDone={refresh} onNavigate={onNavigate} />
          ))}
        </Section>
      )}

      {data.scope.length > 0 && (
        <Section icon={CrosshairIcon} tone="warning" title={t("Scope requests")} count={data.counts.scope}>
          {data.scope.map((s) => (
            <ScopeItem key={s.task_id} item={s} onDone={refresh} onNavigate={onNavigate} />
          ))}
        </Section>
      )}

      {data.proposals.length > 0 && (
        <Section icon={SparklesIcon} tone="info" title={t("Assistant proposals")} count={data.proposals.length}>
          {data.proposals.map((p) => (
            <ProposalCard key={p.id} proposal={p} showSource onDecided={() => void refresh()} className="my-0" />
          ))}
        </Section>
      )}
    </div>
  );
}

function Section({
  icon: Icon,
  tone,
  title,
  count,
  action,
  children,
}: {
  icon: React.ComponentType<{ className?: string }>;
  tone: Tone;
  title: string;
  count: number;
  action?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <section className="space-y-2">
      <div className="flex items-center gap-2">
        <Icon className={cn("size-4", toneText[tone])} />
        <h3 className="font-semibold text-sm">{title}</h3>
        <Badge variant="secondary">{count}</Badge>
        <div className="ml-auto">{action}</div>
      </div>
      <div className="space-y-2">{children}</div>
    </section>
  );
}

// useNow ticks once a second while enabled, for countdowns.
function useNow(enabled: boolean) {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    if (!enabled) return;
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [enabled]);
  return now;
}

function clock(ms: number) {
  const s = Math.max(0, Math.round(ms / 1000));
  const m = Math.floor(s / 60);
  return m >= 60
    ? `${Math.floor(m / 60)}h${String(m % 60).padStart(2, "0")}`
    : `${m}:${String(s % 60).padStart(2, "0")}`;
}

const RISK = {
  low: "bg-success-soft text-success",
  medium: "bg-warning-soft text-warning",
  high: "bg-danger-soft text-danger",
} as const;

function sourceHref(a: AttentionApproval) {
  const q = new URLSearchParams({ approval: String(a.id) });
  if (a.conversation_id) {
    q.set("c", String(a.conversation_id));
    return `/chat?${q}`;
  }
  if (a.task_id) {
    q.set("id", a.task_id);
    return `/function/tasks/detail?${q}`;
  }
  return `/system/intercept/approvals`;
}

function ApprovalItem({
  item,
  onDone,
  onNavigate,
}: {
  item: AttentionApproval;
  onDone: () => unknown;
  onNavigate?: () => void;
}) {
  const [busy, setBusy] = React.useState<"" | "allowed" | "denied">("");
  const [expanded, setExpanded] = React.useState(false);
  const expires = item.expires_at ? Date.parse(item.expires_at) : 0;
  const now = useNow(expires > 0);
  const left = expires ? expires - now : 0;

  async function decide(decision: "allowed" | "denied") {
    if (busy) return;
    setBusy(decision);
    try {
      await api.interceptDecide(item.id, decision);
      toast.success(decision === "allowed" ? t("Execution allowed") : t("Execution denied"));
    } catch (e) {
      toast.error((e as Error).message);
      if (!(e instanceof ApiError && e.status === 409)) {
        setBusy("");
        return;
      }
    }
    await onDone();
    setBusy("");
  }

  const where = item.task_name ?? item.conversation_title;
  return (
    <div className="rounded-lg border border-warning/40 bg-warning-soft/30 p-3 text-xs">
      <div className="flex flex-wrap items-center gap-1.5">
        <code className="rounded bg-warning-soft px-1 font-mono text-warning">{item.tool}</code>
        <span className={cn("rounded px-1.5 py-0.5 font-medium text-[10px] uppercase", RISK[item.risk.level])}>
          {t("{level} risk", { level: item.risk.level })}
        </span>
        {item.human_only ? <Badge variant="outline">{t("Needs a human")}</Badge> : null}
        <span className="text-muted-foreground">
          {item.agent || t("agent")}
          {where ? ` · ${where}` : ""}
        </span>
        <button
          type="button"
          onClick={() =>
            openAssistant({
              prompt: t("Explain approval #{id}: what would it do, and should I allow it?", { id: item.id }),
              send: true,
            })
          }
          className="ml-auto inline-flex items-center gap-1 text-muted-foreground hover:text-foreground"
        >
          <SparklesIcon className="size-3" />
          {t("Ask")}
        </button>
        <Link href={sourceHref(item)} onClick={onNavigate} className="text-primary hover:underline">
          {t("Open")} →
        </Link>
      </div>
      {item.target ? (
        <div className="mt-1 text-muted-foreground">{t("Target: {target}", { target: item.target })}</div>
      ) : null}
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        className={cn(
          "mt-1.5 block w-full whitespace-pre-wrap break-all text-left font-mono text-[11px] text-foreground/80",
          !expanded && "line-clamp-3",
        )}
        title={expanded ? t("Show less") : t("Show all")}
      >
        {item.preview}
      </button>
      {item.reason ? <p className="mt-1 text-muted-foreground">{item.reason}</p> : null}
      {item.risk.reasons?.length ? <p className="mt-1 text-muted-foreground">{item.risk.reasons.join(" · ")}</p> : null}
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <span className={cn("text-muted-foreground", expires && left < 60000 && "font-medium text-danger")}>
          {expires
            ? left > 0
              ? item.on_timeout === "allow"
                ? t("Allowed automatically in {time}", { time: clock(left) })
                : t("Denied automatically in {time}", { time: clock(left) })
              : t("Timing out…")
            : item.wait_note}
        </span>
        <div className="ml-auto flex gap-1.5">
          <Button size="xs" variant="outline" onClick={() => void decide("denied")} disabled={!!busy}>
            {busy === "denied" ? <Loader2Icon className="animate-spin" /> : <XIcon />}
            {t("Deny")}
          </Button>
          <Button size="xs" onClick={() => void decide("allowed")} disabled={!!busy}>
            {busy === "allowed" ? <Loader2Icon className="animate-spin" /> : <CheckIcon />}
            {t("Allow")}
          </Button>
        </div>
      </div>
    </div>
  );
}

function newRequestID() {
  return globalThis.crypto?.randomUUID?.() ?? `q${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
}

function QuestionItem({
  item,
  onDone,
  onNavigate,
}: {
  item: OperatorQuestion;
  onDone: () => unknown;
  onNavigate?: () => void;
}) {
  const [answer, setAnswer] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [confirmStop, setConfirmStop] = React.useState(false);
  const requestID = React.useRef(newRequestID());

  // A question stays open until it is answered or its worker stops; stopping
  // ends the intent (soft delete, as Cancel intent does in the session view).
  async function stopWorker() {
    if (busy) return;
    setBusy(true);
    try {
      await api.controlIntent(String(item.task_id), String(item.intent_id), "cancel", t("Stopped from Needs you"));
      toast.success(t("Worker stopped. The question is closed."));
      await onDone();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
      setConfirmStop(false);
    }
  }

  async function send() {
    const message = answer.trim();
    if (!message || busy) return;
    setBusy(true);
    try {
      await api.sendWorkerMessage(String(item.task_id), String(item.intent_id), message, requestID.current);
      toast.success(t("Answer sent. The worker continues with it."));
      setAnswer("");
      requestID.current = newRequestID();
      await onDone();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-lg border border-brand/40 bg-brand-subtle/30 p-3 text-xs">
      <div className="flex flex-wrap items-center gap-1.5 text-muted-foreground">
        <span>
          {item.task_name || t("Engagement #{id}", { id: String(item.task_id) })} ·{" "}
          {t("worker #{id}", { id: item.intent_id })}
        </span>
        <span title={item.asked_at}>· {formatShortDateTime(item.asked_at, { seconds: false })}</span>
        <Link
          href={`/function/tasks/detail?id=${item.task_id}&tab=sessions&worker=${item.intent_id}`}
          onClick={onNavigate}
          className="ml-auto text-primary hover:underline"
        >
          {t("Open worker")} →
        </Link>
      </div>
      <p className="mt-1 whitespace-pre-wrap text-foreground text-sm">{item.question}</p>
      <div className="mt-2 flex items-end gap-1.5">
        <Textarea
          value={answer}
          onChange={(e) => setAnswer(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
              e.preventDefault();
              void send();
            }
          }}
          placeholder={t("Answer the worker… (Ctrl+Enter to send)")}
          rows={2}
          className="min-h-0 text-xs"
        />
        <Button size="icon-sm" onClick={() => void send()} disabled={busy || !answer.trim()} aria-label={t("Send")}>
          {busy ? <Loader2Icon className="animate-spin" /> : <SendIcon />}
        </Button>
      </div>
      <div className="mt-2 flex flex-wrap items-center justify-end gap-2 text-muted-foreground">
        {confirmStop ? (
          <>
            <span>{t("Stop this worker? Its intent ends without an answer.")}</span>
            <Button size="xs" variant="ghost" onClick={() => setConfirmStop(false)} disabled={busy}>
              {t("Cancel")}
            </Button>
            <Button size="xs" variant="destructive" onClick={() => void stopWorker()} disabled={busy}>
              {t("Stop worker")}
            </Button>
          </>
        ) : (
          <Button size="xs" variant="ghost" onClick={() => setConfirmStop(true)} disabled={busy}>
            {t("Stop worker instead")}
          </Button>
        )}
      </div>
    </div>
  );
}

function ScopeItem({
  item,
  onDone,
  onNavigate,
}: {
  item: ScopeRequestCount;
  onDone: () => unknown;
  onNavigate?: () => void;
}) {
  const taskId = String(item.task_id);
  const [rows, setRows] = React.useState<ScopeApproval[] | null>(null);
  const [busy, setBusy] = React.useState("");

  async function load() {
    try {
      const r = await api.taskScope(taskId);
      setRows(pendingScopeApprovals(r.scope ?? [], taskId, r.egress ?? []));
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function approve(targets: ScopeApproval[]) {
    if (busy) return;
    setBusy(targets.length === 1 ? targets[0].key : "*");
    try {
      for (const target of targets) await api.addTaskScope(taskId, target.kind, target.value);
      toast.success(t("Scope approved. Worker egress opens on the task's next command."));
      await load();
      await onDone();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="rounded-lg border border-warning/40 bg-warning-soft/30 p-3 text-xs">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="font-medium text-sm">{item.task_name || t("Engagement #{id}", { id: taskId })}</span>
        <span className="text-muted-foreground">{t("{count} waiting", { count: item.pending })}</span>
        <div className="ml-auto flex gap-1.5">
          {rows === null ? (
            <Button size="xs" variant="outline" onClick={() => void load()}>
              {t("Review")}
            </Button>
          ) : rows.length > 1 ? (
            <Button size="xs" onClick={() => void approve(rows)} disabled={!!busy}>
              {busy === "*" ? <Loader2Icon className="animate-spin" /> : <CheckIcon />}
              {t("Approve all")}
            </Button>
          ) : null}
          <Link
            href={`/function/tasks/detail?id=${taskId}`}
            onClick={onNavigate}
            className="self-center text-primary hover:underline"
          >
            {t("Open")} →
          </Link>
        </div>
      </div>
      {rows !== null ? (
        rows.length === 0 ? (
          <p className="mt-1 text-muted-foreground">{t("Scope was already approved or is no longer pending.")}</p>
        ) : (
          <ul className="mt-2 space-y-1">
            {rows.map((r) => (
              <li key={r.key} className="flex items-center gap-2">
                <code className="min-w-0 flex-1 truncate font-mono">{r.label}</code>
                <Button size="xs" variant="outline" onClick={() => void approve([r])} disabled={!!busy}>
                  {busy === r.key ? <Loader2Icon className="animate-spin" /> : <CheckIcon />}
                  {t("Approve")}
                </Button>
              </li>
            ))}
          </ul>
        )
      ) : null}
    </div>
  );
}
