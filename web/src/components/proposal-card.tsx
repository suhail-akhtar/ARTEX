"use client";

import * as React from "react";

import Link from "next/link";

import {
  BookmarkIcon,
  CheckIcon,
  CrosshairIcon,
  FlaskConicalIcon,
  Loader2Icon,
  MessageSquareReplyIcon,
  PencilIcon,
  PlayIcon,
  RocketIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
  TimerIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useLiveRefresh } from "@/hooks/use-live-refresh";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { ApiError } from "@/lib/api-fetch";
import type { AssistantProposal, ProposalKind } from "@/lib/types";
import { cn } from "@/lib/utils";

const KIND: Record<ProposalKind, { label: () => string; icon: React.ComponentType<{ className?: string }> }> = {
  start_task: { label: () => t("Start engagement"), icon: RocketIcon },
  resume_task: { label: () => t("Resume engagement"), icon: PlayIcon },
  rerun_intent: { label: () => t("Rerun worker"), icon: RotateCcwIcon },
  retest_finding: { label: () => t("Retest finding"), icon: FlaskConicalIcon },
  message_worker: { label: () => t("Message worker"), icon: MessageSquareReplyIcon },
  decide_approval: { label: () => t("Approval decision"), icon: ShieldCheckIcon },
  approve_scope: { label: () => t("Approve scope"), icon: CrosshairIcon },
  extend_task: { label: () => t("More time"), icon: TimerIcon },
  remember: { label: () => t("Remember"), icon: BookmarkIcon },
};

// Fields an operator may change before confirming; the server accepts edits to
// these only (proposalKinds in server/assistant_proposals.go).
const EDITABLE: Partial<Record<ProposalKind, { key: string; label: () => string; multiline?: boolean }[]>> = {
  start_task: [
    { key: "name", label: () => t("Name") },
    { key: "goal", label: () => t("Goal"), multiline: true },
  ],
  message_worker: [{ key: "message", label: () => t("Message"), multiline: true }],
  retest_finding: [{ key: "notes", label: () => t("Notes"), multiline: true }],
  remember: [{ key: "text", label: () => t("Note"), multiline: true }],
};

function resultLink(p: AssistantProposal): { href: string; label: string } | null {
  const resp = p.result?.response as Record<string, unknown> | undefined;
  if (!resp) return null;
  if (p.kind === "start_task" && typeof resp.id === "string") {
    return {
      href: `/function/tasks/detail?id=${encodeURIComponent(resp.id)}`,
      label: t("Open engagement #{id}", { id: resp.id }),
    };
  }
  if (p.kind === "retest_finding" && typeof resp.conversation_id === "number") {
    return { href: `/chat?c=${resp.conversation_id}`, label: t("Open the retest") };
  }
  if (p.task_id) {
    return {
      href: `/function/tasks/detail?id=${p.task_id}`,
      label: t("Open engagement #{id}", { id: String(p.task_id) }),
    };
  }
  return null;
}

interface ProposalCardProps {
  proposal?: AssistantProposal;
  // Load the proposal by id when the card comes from a chat tool result.
  id?: number;
  // Show the conversation it came from (in the inbox).
  showSource?: boolean;
  onDecided?: (p: AssistantProposal) => void;
  readOnly?: boolean;
  className?: string;
}

export function ProposalCard({ proposal, id, showSource, onDecided, readOnly, className }: ProposalCardProps) {
  const [p, setP] = React.useState<AssistantProposal | null>(proposal ?? null);
  const [busy, setBusy] = React.useState<"" | "confirm" | "dismiss">("");
  const [editing, setEditing] = React.useState(false);
  const [edits, setEdits] = React.useState<Record<string, string>>({});
  const pid = proposal?.id ?? id ?? 0;

  React.useEffect(() => {
    if (proposal) setP(proposal);
  }, [proposal]);

  const reload = React.useCallback(async () => {
    if (!pid) return;
    try {
      setP(await api.proposal(pid));
    } catch {
      /* keep the last copy */
    }
  }, [pid]);

  React.useEffect(() => {
    if (!proposal && pid) void reload();
  }, [proposal, pid, reload]);

  // Another tab or the inbox may decide it: follow its changes live.
  useLiveRefresh(["proposal.changed"], reload, { enabled: !!pid && !proposal, fallbackMs: 0 });

  if (!p) {
    return (
      <div className={cn("my-2 rounded-lg border p-3 text-muted-foreground text-xs", className)}>
        <Loader2Icon className="mr-1 inline size-3.5 animate-spin" />
        {t("Loading proposal…")}
      </div>
    );
  }

  const kind = KIND[p.kind] ?? { label: () => p.kind, icon: CheckIcon };
  const Icon = kind.icon;
  const fields = EDITABLE[p.kind] ?? [];
  const body = (p.request.body ?? {}) as Record<string, unknown>;
  const open = p.status === "open";

  async function decide(action: "confirm" | "dismiss") {
    if (!p || busy) return;
    setBusy(action);
    try {
      const changed = Object.fromEntries(Object.entries(edits).filter(([k, v]) => String(body[k] ?? "") !== v));
      const next =
        action === "confirm"
          ? await api.confirmProposal(p.id, Object.keys(changed).length ? changed : undefined)
          : await api.dismissProposal(p.id);
      setP(next);
      setEditing(false);
      onDecided?.(next);
      if (action === "confirm") {
        if (next.status === "failed") toast.error(next.result?.error || t("The action failed"));
        else toast.success(t("Done: {title}", { title: next.title }));
      }
    } catch (e) {
      toast.error((e as Error).message);
      if (e instanceof ApiError && e.status === 409) void reload();
    } finally {
      setBusy("");
    }
  }

  const link = p.status === "confirmed" ? resultLink(p) : null;

  return (
    <div
      className={cn(
        "my-2 rounded-lg border p-3 text-xs",
        open ? "border-sky-400/50 bg-sky-50/40 dark:bg-sky-950/15" : "bg-muted/30",
        className,
      )}
    >
      <div className="flex items-start gap-2">
        <Icon className={cn("mt-0.5 size-3.5 shrink-0", open ? "text-sky-500" : "text-muted-foreground")} />
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-medium text-sky-700 dark:text-sky-400">{kind.label()}</span>
            <span className="text-muted-foreground">#{p.id}</span>
            <StatusChip status={p.status} />
            {showSource && p.conversation_id ? (
              <Link href={`/chat?c=${p.conversation_id}`} className="text-muted-foreground hover:underline">
                {t("from chat #{id}", { id: p.conversation_id })}
              </Link>
            ) : null}
          </div>
          <div className="font-medium text-foreground text-sm leading-snug">{p.title}</div>
          {p.summary ? <p className="whitespace-pre-wrap text-muted-foreground">{p.summary}</p> : null}

          {editing && open ? (
            <div className="space-y-2 pt-1">
              {fields.map((f) => {
                const value = edits[f.key] ?? String(body[f.key] ?? "");
                const set = (v: string) => setEdits((e) => ({ ...e, [f.key]: v }));
                const inputId = `proposal-${p.id}-${f.key}`;
                return (
                  <div key={f.key} className="space-y-1">
                    <label htmlFor={inputId} className="block text-muted-foreground">
                      {f.label()}
                    </label>
                    {f.multiline ? (
                      <Textarea
                        id={inputId}
                        value={value}
                        onChange={(e) => set(e.target.value)}
                        rows={3}
                        className="text-xs"
                      />
                    ) : (
                      <Input id={inputId} value={value} onChange={(e) => set(e.target.value)} className="h-7 text-xs" />
                    )}
                  </div>
                );
              })}
            </div>
          ) : null}

          <details className="group pt-0.5">
            <summary className="cursor-pointer select-none text-muted-foreground hover:text-foreground">
              {t("What runs when you confirm")}
            </summary>
            <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/60 p-2 font-mono text-[11px]">
              {`${p.request.method} ${p.request.path}\n${JSON.stringify(p.request.body ?? {}, null, 2)}`}
            </pre>
          </details>

          {p.status === "failed" && p.result?.error ? (
            <p className="text-destructive">{t("Failed: {error}", { error: p.result.error })}</p>
          ) : null}
          {p.decided_by && !open ? (
            <p className="text-muted-foreground">
              {p.status === "dismissed"
                ? t("Dismissed by {who}", { who: p.decided_by })
                : t("Confirmed by {who}", { who: p.decided_by })}
            </p>
          ) : null}
          {link ? (
            <Link href={link.href} className="inline-block font-medium text-primary hover:underline">
              {link.label} →
            </Link>
          ) : null}
        </div>
      </div>

      {open && !readOnly ? (
        <div className="mt-2 flex flex-wrap items-center justify-end gap-1.5">
          {fields.length ? (
            <Button size="xs" variant="ghost" onClick={() => setEditing((v) => !v)} disabled={!!busy}>
              <PencilIcon />
              {editing ? t("Done editing") : t("Edit")}
            </Button>
          ) : null}
          <Button size="xs" variant="outline" onClick={() => void decide("dismiss")} disabled={!!busy}>
            {busy === "dismiss" ? <Loader2Icon className="animate-spin" /> : <XIcon />}
            {t("Dismiss")}
          </Button>
          <Button size="xs" onClick={() => void decide("confirm")} disabled={!!busy}>
            {busy === "confirm" ? <Loader2Icon className="animate-spin" /> : <CheckIcon />}
            {t("Confirm")}
          </Button>
        </div>
      ) : null}
    </div>
  );
}

function StatusChip({ status }: { status: AssistantProposal["status"] }) {
  switch (status) {
    case "open":
      return <Badge variant="outline">{t("Waiting for you")}</Badge>;
    case "running":
      return (
        <Badge variant="secondary">
          <Loader2Icon className="animate-spin" />
          {t("Running")}
        </Badge>
      );
    case "confirmed":
      return (
        <Badge className="bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-400">
          {t("Done")}
        </Badge>
      );
    case "dismissed":
      return <Badge variant="secondary">{t("Dismissed")}</Badge>;
    case "failed":
      return <Badge variant="destructive">{t("Failed")}</Badge>;
  }
}
