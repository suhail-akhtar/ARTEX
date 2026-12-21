"use client";

// Author: Suhail Akhtar
// Fix: keep long engagement names and status badges within the list column.

import { OctagonAlertIcon, PlusIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { newestFirst, type RedRoE, roeStatusTone } from "@/lib/red-team";
import { cn } from "@/lib/utils";

import { roeStatusLabel } from "./labels";
import { ToneBadge } from "./tone-badge";

export function RoeList({
  roes,
  selectedId,
  creating,
  onSelect,
  onNew,
}: {
  roes: RedRoE[];
  selectedId: number | null;
  creating: boolean;
  onSelect: (id: number) => void;
  onNew: () => void;
}) {
  const items = newestFirst(roes);
  return (
    <section aria-label={t("Rules of engagement")} className="grid min-w-0 content-start gap-2">
      <div className="flex min-w-0 items-center justify-between gap-2">
        <h2 className="min-w-0 truncate font-semibold text-sm">{t("Rules of engagement")}</h2>
        <Button size="sm" variant={creating ? "secondary" : "outline"} className="shrink-0" onClick={onNew}>
          <PlusIcon /> {t("New draft")}
        </Button>
      </div>
      {items.length === 0 ? (
        <p className="rounded-lg border border-dashed p-3 text-muted-foreground text-sm">
          {t("None yet. Create a draft to record what is authorized.")}
        </p>
      ) : (
        <ul className="grid min-w-0 gap-1.5">
          {items.map((roe) => {
            const selected = !creating && roe.id === selectedId;
            return (
              <li key={roe.id} className="min-w-0">
                <button
                  type="button"
                  onClick={() => onSelect(roe.id)}
                  aria-current={selected ? "true" : undefined}
                  className={cn(
                    "grid w-full min-w-0 grid-cols-1 gap-1 rounded-lg border p-2.5 text-left text-sm outline-none transition-colors hover:bg-muted/60 focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50",
                    selected && "border-ring bg-muted",
                  )}
                >
                  <span className="flex items-center gap-2">
                    <span className="min-w-0 flex-1 truncate font-medium" title={roe.name}>
                      {roe.name}
                    </span>
                    {roe.kill_switch && (
                      <OctagonAlertIcon
                        className="size-4 shrink-0 text-critical"
                        aria-label={t("Kill switch engaged")}
                      />
                    )}
                  </span>
                  <span className="flex flex-wrap items-center gap-1.5">
                    <ToneBadge tone={roeStatusTone(roe.status)}>{roeStatusLabel(roe.status)}</ToneBadge>
                    {roe.lab && <Badge variant="info">{t("Lab")}</Badge>}
                    <span className="ml-auto text-muted-foreground text-xs tabular-nums">#{roe.id}</span>
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
