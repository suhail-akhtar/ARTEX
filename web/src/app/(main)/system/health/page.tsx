"use client";

import * as React from "react";

import Link from "next/link";

import { CheckIcon, RefreshCwIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { refreshAssistantState } from "@/hooks/use-assistant-state";
import { type ReadinessCheck, useReadiness } from "@/hooks/use-readiness";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

function StateMark({ state }: { state: ReadinessCheck["state"] }) {
  return (
    <span
      className={cn(
        "flex size-6 shrink-0 items-center justify-center rounded-full font-bold text-xs",
        state === "ok"
          ? "bg-success text-success-foreground"
          : state === "warn"
            ? "bg-warning text-warning-foreground"
            : "border-2 border-control-border",
      )}
    >
      {state === "ok" ? <CheckIcon className="size-3.5" /> : state === "warn" ? "!" : null}
    </span>
  );
}

function stateLabel(state: ReadinessCheck["state"]) {
  return state === "ok" ? t("Ready") : state === "warn" ? t("Check") : t("To do");
}

const GLOSSARY: { term: () => string; meaning: () => string }[] = [
  {
    term: () => t("Target gate"),
    meaning: () => t("Ask before contacting a new target: every host an agent calls is pinned by you first."),
  },
  {
    term: () => t("Turbo"),
    meaning: () =>
      t(
        "Auto-approve: an engagement's approval requests are accepted without asking you. Off by default, set per engagement.",
      ),
  },
  {
    term: () => t("Egress allowlist"),
    meaning: () => t("The hosts the sandbox workers may connect to, approved per engagement."),
  },
  {
    term: () => t("Interception rule"),
    meaning: () => t("A rule that blocks, allows or asks about a tool call before it runs."),
  },
  { term: () => t("Intent"), meaning: () => t("One unit of work an agent picks up and completes.") },
  {
    term: () => t("Fact"),
    meaning: () => t("Something verified during testing, with its source: the raw material for findings."),
  },
  { term: () => t("Evidence"), meaning: () => t("The captured request and response that prove a finding.") },
  {
    term: () => t("Triage"),
    meaning: () => t("Confirming or dismissing a finding from its evidence; only confirmed findings go in the report."),
  },
];

export default function HealthPage() {
  const { checks, loaded, reload } = useReadiness();
  const [build, setBuild] = React.useState<string>("");

  React.useEffect(() => {
    api
      .health()
      .then((h) => {
        const commit = h.build?.commit ? ` (${h.build.commit.slice(0, 7)})` : "";
        setBuild(h.version ? `${h.version}${commit}` : "");
      })
      .catch(() => setBuild(""));
  }, []);

  const setup = checks.filter((c) => c.setup);
  const done = setup.filter((c) => c.state === "ok").length;

  return (
    <div className="flex flex-col gap-4 pb-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("Setup & health")}</h1>
          <p className="max-w-3xl text-muted-foreground text-sm">
            {t(
              "Everything that has to be true before an engagement can run, and the switches that change what the agents are allowed to do.",
            )}
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            void reload();
            void refreshAssistantState();
          }}
        >
          <RefreshCwIcon /> {t("Refresh")}
        </Button>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="gap-3">
          <CardHeader className="flex flex-row items-center justify-between gap-2 pb-0">
            <h2 className="font-semibold text-sm">{t("Get ARTEX ready")}</h2>
            <span className="font-medium text-muted-foreground text-xs">
              {t("{done} of {total} done", { done, total: setup.length })}
            </span>
          </CardHeader>
          <CardContent className="grid gap-3">
            <Progress value={setup.length ? (done / setup.length) * 100 : 0} className="h-1.5" />
            {!loaded && <p className="text-muted-foreground text-sm">{t("Loading…")}</p>}
            <ol className="grid gap-1">
              {setup.map((c) => (
                <li key={c.id} className="flex items-start gap-3 rounded-lg p-2 hover:bg-muted/50">
                  <StateMark state={c.state} />
                  <div className="min-w-0 flex-1">
                    <div className={cn("font-medium text-sm", c.state === "ok" && "text-muted-foreground")}>
                      {c.title}
                    </div>
                    <div className="text-muted-foreground text-xs">{c.detail}</div>
                  </div>
                  <Button asChild size="sm" variant={c.state === "ok" ? "ghost" : "outline"} className="shrink-0">
                    <Link href={c.href}>{c.action}</Link>
                  </Button>
                </li>
              ))}
            </ol>
          </CardContent>
        </Card>

        <Card className="gap-3">
          <CardHeader className="flex flex-row items-center justify-between gap-2 pb-0">
            <h2 className="font-semibold text-sm">{t("System health")}</h2>
            {build && <span className="font-mono text-muted-foreground text-xs">{build}</span>}
          </CardHeader>
          <CardContent>
            <div className="divide-y">
              {checks.map((c) => (
                <div key={c.id} className="flex items-center gap-3 py-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="font-medium text-sm">{c.title}</div>
                    <div className="text-muted-foreground text-xs">{c.detail}</div>
                  </div>
                  <Link
                    href={c.href}
                    className={cn(
                      "shrink-0 rounded-full px-2 py-0.5 font-semibold text-xs",
                      c.state === "ok"
                        ? "bg-success-soft text-success"
                        : c.state === "warn"
                          ? "bg-warning-soft text-warning"
                          : "bg-muted text-muted-foreground",
                    )}
                  >
                    {stateLabel(c.state)}
                  </Link>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card className="gap-3">
        <CardHeader className="pb-0">
          <h2 className="font-semibold text-sm">{t("Words, in plain language")}</h2>
          <p className="text-muted-foreground text-xs">{t("The terms the console uses, and what they mean.")}</p>
        </CardHeader>
        <CardContent>
          <dl className="grid divide-y text-sm">
            {GLOSSARY.map((g) => (
              <div key={g.term()} className="grid gap-1 py-2.5 sm:grid-cols-[12rem_1fr] sm:gap-4">
                <dt className="font-semibold">{g.term()}</dt>
                <dd className="text-muted-foreground">{g.meaning()}</dd>
              </div>
            ))}
          </dl>
        </CardContent>
      </Card>
    </div>
  );
}
