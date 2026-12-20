"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import {
  ArrowRightIcon,
  BugIcon,
  CheckIcon,
  CircleIcon,
  HelpCircleIcon,
  InfoIcon,
  LightbulbIcon,
  ShieldQuestionIcon,
  TriangleAlertIcon,
} from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { useAssistantState } from "@/hooks/use-assistant-state";
import { useAttention } from "@/hooks/use-attention";
import { type ReadinessCheck, useReadiness } from "@/hooks/use-readiness";
import { t } from "@/i18n";
import type { EngagementBrief } from "@/lib/types";
import { cn } from "@/lib/utils";

function CardTitle({ children, action }: { children: React.ReactNode; action?: React.ReactNode }) {
  return (
    <CardHeader className="flex flex-row items-center justify-between gap-2 pb-0">
      <h2 className="font-semibold text-sm">{children}</h2>
      {action}
    </CardHeader>
  );
}

function ViewLink({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <Link href={href} className="font-medium text-brand-strong text-xs hover:underline">
      {children}
    </Link>
  );
}

// StartTesting is the target box: it opens the new-engagement wizard with the
// target filled in. Nothing is sent to the target from here.
function StartTesting() {
  const router = useRouter();
  const [target, setTarget] = React.useState("");
  function start(e: React.FormEvent) {
    e.preventDefault();
    const value = target.trim();
    if (!value) return;
    router.push(`/function/tasks?new=${encodeURIComponent(value)}`);
  }
  return (
    <Card className="gap-3 border-brand/30 bg-gradient-to-br from-brand-subtle/70 to-card">
      <CardContent className="grid gap-3">
        <div>
          <div className="font-semibold text-[10.5px] text-brand-strong uppercase tracking-wider">
            {t("Start testing")}
          </div>
          <h2 className="mt-1 font-semibold text-lg tracking-tight">{t("What would you like to test?")}</h2>
          <p className="text-muted-foreground text-sm">
            {t(
              "Enter a domain or URL. You confirm the targets and safety options next — nothing is sent to the target until you press Start.",
            )}
          </p>
        </div>
        <form onSubmit={start} className="flex flex-col gap-2 sm:flex-row">
          <Input
            aria-label={t("Target")}
            placeholder="https://"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            className="h-10 bg-card"
          />
          <Button type="submit" size="lg" className="shrink-0" disabled={!target.trim()}>
            {t("Set up engagement")} <ArrowRightIcon />
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

interface AttentionItem {
  key: string;
  tone: "danger" | "warning" | "info";
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  detail: string;
  href: string;
  action: string;
}

function toneBox(tone: AttentionItem["tone"]) {
  return tone === "danger"
    ? "bg-danger-soft text-danger"
    : tone === "warning"
      ? "bg-warning-soft text-warning"
      : "bg-info-soft text-info";
}

function NeedsAttention({ checks }: { checks: ReadinessCheck[] }) {
  const { data: attention } = useAttention();
  const { data: state } = useAssistantState();
  const items: AttentionItem[] = [];
  const triage = state?.findings.need_triage ?? 0;
  if (triage > 0) {
    const n = state?.findings.new_by_severity ?? {};
    items.push({
      key: "triage",
      tone: (n.critical ?? 0) + (n.high ?? 0) > 0 ? "danger" : "warning",
      icon: BugIcon,
      title: t("{count} findings are waiting for triage", { count: triage }),
      detail: t("Confirm or dismiss each from its evidence before it goes in the report."),
      href: "/function/findings",
      action: t("Review findings"),
    });
  }
  const c = attention?.counts;
  if (c && c.approvals > 0)
    items.push({
      key: "approvals",
      tone: "warning",
      icon: ShieldQuestionIcon,
      title: t("{count} approval requests are waiting", { count: c.approvals }),
      detail: t("An agent is paused until you allow or deny its call."),
      href: "/inbox",
      action: t("Decide"),
    });
  if (c && c.scope > 0)
    items.push({
      key: "scope",
      tone: "warning",
      icon: ShieldQuestionIcon,
      title: t("{count} scope requests are waiting", { count: c.scope }),
      detail: t("Agents asked to contact targets outside the approved scope."),
      href: "/inbox",
      action: t("Review"),
    });
  if (c && c.questions > 0)
    items.push({
      key: "questions",
      tone: "info",
      icon: HelpCircleIcon,
      title: t("{count} worker questions are waiting", { count: c.questions }),
      detail: t("A worker asked you something it cannot decide alone."),
      href: "/inbox",
      action: t("Answer"),
    });
  if (c && c.proposals > 0)
    items.push({
      key: "proposals",
      tone: "info",
      icon: LightbulbIcon,
      title: t("{count} assistant proposals are open", { count: c.proposals }),
      detail: t("The assistant prepared actions that wait for your go-ahead."),
      href: "/inbox",
      action: t("Review"),
    });
  for (const check of checks) {
    if (check.state === "ok") continue;
    items.push({
      key: check.id,
      tone: check.state === "warn" ? "warning" : "info",
      icon: check.state === "warn" ? TriangleAlertIcon : InfoIcon,
      title: check.title,
      detail: check.detail,
      href: check.href,
      action: check.action,
    });
  }

  return (
    <Card className="gap-3">
      <CardTitle
        action={
          items.length > 0 ? (
            <span className="rounded-full bg-warning-soft px-2 py-0.5 font-semibold text-warning text-xs">
              {items.length}
            </span>
          ) : undefined
        }
      >
        {t("Needs your attention")}
      </CardTitle>
      <CardContent className="grid gap-2">
        {items.length === 0 ? (
          <p className="flex items-center gap-2 py-2 text-muted-foreground text-sm">
            <CheckIcon className="size-4 text-success" /> {t("Nothing needs you right now.")}
          </p>
        ) : (
          items.map((it) => (
            <div key={it.key} className="flex items-start gap-3 rounded-lg border p-3">
              <span className={cn("flex size-7 shrink-0 items-center justify-center rounded-md", toneBox(it.tone))}>
                <it.icon className="size-4" />
              </span>
              <div className="min-w-0 flex-1">
                <div className="font-medium text-sm">{it.title}</div>
                <div className="text-muted-foreground text-xs">{it.detail}</div>
              </div>
              <Button asChild size="sm" variant="outline" className="shrink-0">
                <Link href={it.href}>{it.action}</Link>
              </Button>
            </div>
          ))
        )}
      </CardContent>
    </Card>
  );
}

function ReadinessRow({ check }: { check: ReadinessCheck }) {
  return (
    <Link href={check.href} className="flex items-start gap-2.5 rounded-md px-1 py-2 hover:bg-muted/60">
      <span
        className={cn(
          "mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full",
          check.state === "ok"
            ? "bg-success text-success-foreground"
            : check.state === "warn"
              ? "bg-warning text-warning-foreground"
              : "border border-control-border",
        )}
      >
        {check.state === "ok" ? (
          <CheckIcon className="size-3" />
        ) : check.state === "warn" ? (
          <span className="font-bold text-[10px]">!</span>
        ) : (
          <CircleIcon className="size-2 opacity-0" />
        )}
      </span>
      <span className="min-w-0">
        <span className="block font-medium text-sm">{check.title}</span>
        <span className="block text-muted-foreground text-xs">{check.detail}</span>
      </span>
    </Link>
  );
}

function SystemReadiness({ checks }: { checks: ReadinessCheck[] }) {
  return (
    <Card className="gap-2">
      <CardTitle action={<ViewLink href="/system/health">{t("Open health →")}</ViewLink>}>
        {t("System readiness")}
      </CardTitle>
      <CardContent className="grid">
        {checks.length === 0 ? (
          <p className="py-2 text-muted-foreground text-sm">{t("Loading…")}</p>
        ) : (
          checks.map((c) => <ReadinessRow key={c.id} check={c} />)
        )}
      </CardContent>
    </Card>
  );
}

function durationLabel(e: EngagementBrief): string {
  const m = Math.round(e.run_seconds / 60);
  return m >= 60 ? `${Math.floor(m / 60)}h ${m % 60}m` : `${m}m`;
}

function RecentEngagements() {
  const { data } = useAssistantState();
  const rows = data ? [...data.engagements.active, ...data.engagements.finished].slice(0, 8) : [];
  return (
    <Card className="gap-3">
      <CardTitle action={<ViewLink href="/function/tasks">{t("View all →")}</ViewLink>}>
        {t("Recent engagements")}
      </CardTitle>
      <CardContent className="px-0">
        {rows.length === 0 ? (
          <p className="px-6 py-2 text-muted-foreground text-sm">
            {t("No engagement is running or finished in the last 24 hours.")}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left font-semibold text-muted-foreground text-xs uppercase tracking-wide">
                  <th className="px-6 py-2">{t("Engagement")}</th>
                  <th className="px-3 py-2">{t("Status")}</th>
                  <th className="px-3 py-2 text-right">{t("Findings")}</th>
                  <th className="px-3 py-2 text-right">{t("Workers")}</th>
                  <th className="px-6 py-2 text-right">{t("Duration")}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((e) => (
                  <tr key={e.id} className="border-b last:border-0 hover:bg-muted/50">
                    <td className="max-w-[18rem] px-6 py-2">
                      <Link
                        href={`/function/tasks/detail?id=${encodeURIComponent(e.id)}`}
                        className="block truncate font-medium hover:underline"
                      >
                        <span className="text-muted-foreground">#{e.id}</span> {e.name}
                      </Link>
                    </td>
                    <td className="px-3 py-2">
                      <StatusBadge domain="task" value={e.status} />
                    </td>
                    <td className="px-3 py-2 text-right tabular-nums">{e.findings}</td>
                    <td className="px-3 py-2 text-right tabular-nums">{e.running_intents}</td>
                    <td className="px-6 py-2 text-right text-muted-foreground tabular-nums">{durationLabel(e)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// CommandCenter is the top of the home page: what to test next, what waits for
// a decision, whether the system is ready, and the engagements of the last day.
export function CommandCenter() {
  const { checks } = useReadiness();
  return (
    <div className="grid gap-4">
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="grid gap-4 lg:col-span-2">
          <StartTesting />
          <NeedsAttention checks={checks} />
        </div>
        <SystemReadiness checks={checks} />
      </div>
      <RecentEngagements />
    </div>
  );
}
