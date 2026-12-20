"use client";

import { ChevronRightIcon, TriangleAlertIcon } from "lucide-react";

import { t } from "@/i18n";
import { cn } from "@/lib/utils";

export type WizardStep = 1 | 2 | 3;

const STEPS: { step: WizardStep; label: () => string }[] = [
  { step: 1, label: () => t("Target & scope") },
  { step: 2, label: () => t("Access & model") },
  { step: 3, label: () => t("Safety & start") },
];

// WizardSteps is the new-engagement step bar. Every step can be revisited; the
// parent decides whether a step can be left (step 1 needs description + goal).
export function WizardSteps({ step, onStep }: { step: WizardStep; onStep: (step: WizardStep) => void }) {
  return (
    <ol className="mb-5 flex flex-wrap items-center gap-1.5 text-sm" aria-label={t("Steps")}>
      {STEPS.map((s, i) => {
        const active = s.step === step;
        const done = s.step < step;
        return (
          <li key={s.step} className="flex items-center gap-1.5">
            {i > 0 && <ChevronRightIcon aria-hidden className="size-4 text-muted-foreground" />}
            <button
              type="button"
              onClick={() => onStep(s.step)}
              aria-current={active ? "step" : undefined}
              className={cn(
                "inline-flex items-center gap-2 rounded-full px-2.5 py-1 font-medium transition-colors",
                active ? "bg-brand-subtle text-brand-strong" : "text-muted-foreground hover:text-foreground",
              )}
            >
              <span
                className={cn(
                  "flex size-5 items-center justify-center rounded-full font-semibold text-[11px]",
                  active || done ? "bg-brand text-brand-foreground" : "bg-muted text-muted-foreground",
                )}
              >
                {s.step}
              </span>
              {s.label()}
            </button>
          </li>
        );
      })}
    </ol>
  );
}

function Row({ label, value, warn }: { label: string; value: string; warn?: boolean }) {
  return (
    <div className="flex items-baseline justify-between gap-3 py-1.5">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className={cn("text-right font-medium", warn && "text-warning")}>{value}</dd>
    </div>
  );
}

// WizardSummary restates what the engagement will be started with, so the last
// step shows the safety choices before Start.
export function WizardSummary({
  name,
  profiles,
  timeoutMin,
  targetGateMode,
  turbo,
  accounts,
  companies,
  linkedTasks,
}: {
  name: string;
  profiles: string[];
  timeoutMin: string;
  targetGateMode: "auto" | "on" | "off";
  turbo: boolean;
  accounts: number;
  companies: number;
  linkedTasks: number;
}) {
  const minutes = Math.max(0, Math.floor(Number(timeoutMin) || 0));
  const gate =
    targetGateMode === "on"
      ? t("Ask before every new target")
      : targetGateMode === "off"
        ? t("Off — no target approvals")
        : t("Auto — on when the task is scoped");
  return (
    <section className="rounded-lg border bg-muted/40 p-4">
      <h3 className="mb-1 font-semibold text-sm">{t("Summary")}</h3>
      <dl className="divide-y text-sm">
        <Row label={t("Name")} value={name.trim() || t("Named from the goal")} />
        <Row label={t("Model")} value={profiles.length > 0 ? profiles.join(" → ") : t("Active profile")} />
        <Row label={t("Time")} value={minutes > 0 ? t("{count} min", { count: minutes }) : t("No limit")} />
        <Row label={t("Target approvals")} value={gate} warn={targetGateMode === "off"} />
        <Row label={t("Approvals")} value={turbo ? t("Auto-approve (Turbo)") : t("Ask me")} warn={turbo} />
        <Row label={t("Test accounts")} value={String(accounts)} />
        <Row label={t("Linked companies")} value={String(companies)} />
        <Row label={t("Linked tasks")} value={String(linkedTasks)} />
      </dl>
      {turbo && (
        <p className="mt-3 flex items-start gap-2 text-warning text-xs">
          <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
          {t("Turbo accepts this engagement's approval requests without asking you.")}
        </p>
      )}
    </section>
  );
}
