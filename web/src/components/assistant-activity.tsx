"use client";

import * as React from "react";

import Link from "next/link";

import { HistoryIcon, Loader2Icon, RefreshCwIcon, Undo2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { actionLabel } from "@/lib/action-labels";
import { api } from "@/lib/api";
import type { OperatorAction } from "@/lib/types";
import { cn } from "@/lib/utils";

type Filter = "" | "assistant" | "proposal" | "ui";

const FILTERS: { value: Filter; label: () => string }[] = [
  { value: "", label: () => t("All") },
  { value: "assistant", label: () => t("Assistant") },
  { value: "proposal", label: () => t("Confirmed proposals") },
  { value: "ui", label: () => t("Console") },
];

function sourceLabel(source: OperatorAction["source"]): string {
  switch (source) {
    case "assistant":
      return t("Assistant");
    case "proposal":
      return t("Proposal");
    case "telegram":
      return t("Chat bridge");
    default:
      return t("Console");
  }
}

function when(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const today = new Date();
  return d.toDateString() === today.toDateString()
    ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
    : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

// AssistantActivity lists the changes made on the platform, newest first: the
// assistant's own steps, the proposals an operator confirmed, and console
// edits. A step the assistant took that can be reversed has an Undo.
export function AssistantActivity({ onNavigate }: { onNavigate?: () => void }) {
  const [filter, setFilter] = React.useState<Filter>("");
  const [rows, setRows] = React.useState<OperatorAction[] | null>(null);
  const [busy, setBusy] = React.useState(0);

  const load = React.useCallback(async () => {
    try {
      setRows(await api.operatorActions(filter, 0, 50));
    } catch (e) {
      toast.error((e as Error).message);
      setRows((r) => r ?? []);
    }
  }, [filter]);
  React.useEffect(() => {
    setRows(null);
    void load();
  }, [load]);

  async function undo(a: OperatorAction) {
    if (busy) return;
    setBusy(a.id);
    try {
      await api.undoOperatorAction(a.id);
      toast.success(t("Undone"));
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(0);
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2">
        <HistoryIcon className="size-4 text-muted-foreground" />
        <h3 className="flex-1 font-semibold text-sm">{t("What changed")}</h3>
        <Button size="icon-xs" variant="ghost" onClick={() => void load()} aria-label={t("Refresh")}>
          <RefreshCwIcon />
        </Button>
      </div>
      <div className="flex flex-wrap gap-1">
        {FILTERS.map((f) => (
          <button
            key={f.value}
            type="button"
            onClick={() => setFilter(f.value)}
            className={cn(
              "rounded-full border px-2 py-0.5 text-[11px]",
              filter === f.value ? "border-primary bg-primary/10 text-primary" : "text-muted-foreground hover:bg-muted",
            )}
          >
            {f.label()}
          </button>
        ))}
      </div>
      {rows === null && <Loader2Icon className="size-4 animate-spin text-muted-foreground" />}
      {rows?.length === 0 && <p className="text-muted-foreground text-xs">{t("Nothing recorded yet.")}</p>}
      {rows && rows.length > 0 && (
        <ul className="space-y-1.5">
          {rows.map((a) => (
            <li
              key={a.id}
              className={cn(
                "rounded-md border px-2.5 py-2 text-xs",
                !a.ok && "border-red-400/40",
                a.undone_at && "opacity-60",
              )}
            >
              <div className="flex items-center gap-1.5">
                <Badge variant="outline" className="h-4 px-1 text-[10px]">
                  {sourceLabel(a.source)}
                </Badge>
                <span className="text-muted-foreground">{a.actor}</span>
                <span className="ml-auto text-muted-foreground tabular-nums">{when(a.created_at)}</span>
              </div>
              <p className="mt-1 break-words">{actionLabel(a.action, a.summary)}</p>
              <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px]">
                {a.task_id ? (
                  <Link
                    href={`/function/tasks/detail?id=${a.task_id}`}
                    onClick={onNavigate}
                    className="text-primary hover:underline"
                  >
                    {t("Engagement #{id}", { id: a.task_id })}
                  </Link>
                ) : null}
                {a.conversation_id ? (
                  <Link
                    href={`/chat?c=${a.conversation_id}`}
                    onClick={onNavigate}
                    className="text-primary hover:underline"
                  >
                    {t("Conversation")}
                  </Link>
                ) : null}
                {!a.ok && <span className="text-red-500">{t("Failed ({status})", { status: a.status })}</span>}
                {a.undone_at && <span className="text-muted-foreground">{t("Undone")}</span>}
                {a.undo && !a.undone_at && a.ok ? (
                  <Button
                    size="xs"
                    variant="outline"
                    className="ml-auto"
                    onClick={() => void undo(a)}
                    disabled={busy !== 0}
                  >
                    {busy === a.id ? <Loader2Icon className="animate-spin" /> : <Undo2Icon />}
                    {a.undo.label}
                  </Button>
                ) : null}
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
