"use client";

// Author: Suhail Akhtar
// Fix: wrap long engagement names and authorization references on narrow screens.
// Enhancement: one rules of engagement: header with activate / revoke / kill switch,
// scope summary, its actions and its audit log. Every mutation refreshes the RoE,
// the list, the actions and the audit log, and every failure is shown.

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckIcon, OctagonAlertIcon, RefreshCwIcon, ShieldOffIcon } from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { canActivate, canRevoke, type RedRoE, type RedScopeEntry, riskTone, roeStatusTone } from "@/lib/red-team";

import { ActionPanel } from "./action-panel";
import { AuditPanel } from "./audit-panel";
import { autonomyLabel, riskLabel, roeStatusLabel } from "./labels";
import { ReasonDialog } from "./reason-dialog";
import { ToneBadge } from "./tone-badge";

function when(value: string | undefined): string {
  return formatShortDateTime(value, { seconds: false, year: true });
}

function ScopeChips({ entries }: { entries: RedScopeEntry[] | undefined }) {
  if (!entries || entries.length === 0) return <span className="text-muted-foreground text-sm">{t("None")}</span>;
  return (
    <ul className="flex flex-wrap gap-1.5">
      {entries.map((e) => (
        <li
          key={`${e.kind}:${e.value}`}
          className="inline-flex max-w-full items-center gap-1 rounded-md border bg-muted/40 px-1.5 py-0.5 font-mono text-xs"
        >
          <span className="text-muted-foreground">{e.kind}</span>
          <span className="truncate" title={e.value}>
            {e.value}
          </span>
        </li>
      ))}
    </ul>
  );
}

function SummaryItem({ label, wide, children }: { label: string; wide?: boolean; children: React.ReactNode }) {
  return (
    <div className={wide ? "grid gap-1 sm:col-span-2" : "grid gap-1"}>
      <dt className="text-muted-foreground text-xs">{label}</dt>
      <dd className="min-w-0 break-words text-sm">{children}</dd>
    </div>
  );
}

function Summary({ roe }: { roe: RedRoE }) {
  const window =
    roe.window_start || roe.window_end
      ? `${roe.window_start ? when(roe.window_start) : "…"} → ${roe.window_end ? when(roe.window_end) : "…"}`
      : t("Not set");
  return (
    <Card>
      <CardContent>
        <dl className="grid gap-3 sm:grid-cols-2">
          <SummaryItem label={t("Targets")} wide>
            <ScopeChips entries={roe.targets} />
          </SummaryItem>
          <SummaryItem label={t("Exclusions")} wide>
            <ScopeChips entries={roe.exclusions} />
          </SummaryItem>
          <SummaryItem label={t("Allowed risks")}>
            <span className="flex flex-wrap gap-1.5">
              {roe.allowed_risks.length === 0 && t("None")}
              {roe.allowed_risks.map((risk) => (
                <ToneBadge key={risk} tone={riskTone(risk)}>
                  {riskLabel(risk)}
                </ToneBadge>
              ))}
            </span>
          </SummaryItem>
          <SummaryItem label={t("Window")}>{window}</SummaryItem>
          <SummaryItem label={t("Max hosts")}>
            <span className="tabular-nums">{roe.max_hosts}</span>
          </SummaryItem>
          <SummaryItem label={t("Max hops")}>
            <span className="tabular-nums">{roe.max_hops}</span>
          </SummaryItem>
          <SummaryItem label={t("Acknowledged by")}>
            {roe.acknowledged_by
              ? `${roe.acknowledged_by}${roe.acknowledged_at ? ` · ${when(roe.acknowledged_at)}` : ""}`
              : t("Not acknowledged")}
          </SummaryItem>
          <SummaryItem label={t("Created")}>{when(roe.created_at) || t("Unknown")}</SummaryItem>
          {roe.status === "revoked" && (
            <SummaryItem label={t("Revoked")} wide>
              {[roe.revoked_by, when(roe.revoked_at)].filter(Boolean).join(" · ")}
              {roe.revoked_reason && <span className="block text-muted-foreground">{roe.revoked_reason}</span>}
            </SummaryItem>
          )}
        </dl>
      </CardContent>
    </Card>
  );
}

export function RoeDetail({ summary }: { summary: RedRoE }) {
  const queryClient = useQueryClient();
  const roeId = summary.id;
  const query = useQuery({
    queryKey: queryKeys.redRoe(roeId),
    queryFn: () => api.redTeam.roe(roeId),
    placeholderData: summary,
  });
  const [dialog, setDialog] = React.useState<"revoke" | "kill" | null>(null);
  const roe = query.data ?? summary;

  const refreshAll = React.useCallback(async () => {
    await Promise.all([
      refreshQueries(queryClient, { queryKey: queryKeys.redRoes() }),
      refreshQueries(queryClient, { queryKey: queryKeys.redRoe(roeId) }),
      refreshQueries(queryClient, { queryKey: queryKeys.redActions(roeId) }),
      refreshQueries(queryClient, { queryKey: queryKeys.redAudit(roeId) }),
    ]);
  }, [queryClient, roeId]);

  const activate = useMutation({
    mutationFn: () => api.redTeam.activateRoe(roeId),
    onSuccess: () => toast.success(t("Rules of engagement activated.")),
    onError: (e) => toast.error(t("Failed: {error}", { error: e.message })),
    onSettled: () => refreshAll(),
  });

  async function revoke(reason: string) {
    try {
      await api.redTeam.revokeRoe(roeId, reason);
    } catch (e) {
      void refreshAll();
      throw e;
    }
    toast.success(t("Rules of engagement revoked."));
    await refreshAll();
  }

  async function setKillSwitch(reason: string) {
    const engaged = !roe.kill_switch;
    try {
      await api.redTeam.killSwitch(roeId, engaged, reason);
    } catch (e) {
      void refreshAll();
      throw e;
    }
    toast.success(engaged ? t("Kill switch engaged.") : t("Kill switch released."));
    await refreshAll();
  }

  if (query.isError && !query.data) {
    return <ReadErrorNotice error={query.error} onRetry={() => void query.refetch()} />;
  }

  return (
    <div className="grid gap-4">
      <Card>
        <CardContent className="grid gap-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="grid min-w-0 max-w-full grid-cols-1 gap-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="wrap-anywhere min-w-0 font-semibold text-lg tracking-tight" title={roe.name}>
                  {roe.name}
                </h2>
                <ToneBadge tone={roeStatusTone(roe.status)}>{roeStatusLabel(roe.status)}</ToneBadge>
                {roe.lab ? <Badge variant="info">{t("Lab")}</Badge> : <Badge variant="outline">{t("Not a lab")}</Badge>}
                <Badge variant="outline">{autonomyLabel(roe.autonomy)}</Badge>
              </div>
              <p className="wrap-anywhere text-muted-foreground text-sm">
                {t("Authorization")}: <span className="font-mono text-foreground text-xs">{roe.authorization_ref}</span>
                <span className="px-1.5">·</span>#{roe.id}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="ghost"
                size="icon"
                onClick={() => void refreshAll()}
                aria-label={t("Refresh")}
                title={t("Refresh")}
              >
                <RefreshCwIcon />
              </Button>
              {canActivate(roe) && (
                <Button onClick={() => activate.mutate()} disabled={activate.isPending}>
                  <CheckIcon /> {activate.isPending ? t("Working…") : t("Activate")}
                </Button>
              )}
              {roe.status !== "revoked" && (
                <Button variant={roe.kill_switch ? "outline" : "destructive"} onClick={() => setDialog("kill")}>
                  <OctagonAlertIcon /> {roe.kill_switch ? t("Release kill switch") : t("Engage kill switch")}
                </Button>
              )}
              {canRevoke(roe) && (
                <Button variant="outline" onClick={() => setDialog("revoke")}>
                  <ShieldOffIcon /> {t("Revoke")}
                </Button>
              )}
            </div>
          </div>
        </CardContent>
      </Card>

      {roe.kill_switch && (
        <Alert variant="danger">
          <OctagonAlertIcon />
          <AlertTitle>{t("Kill switch engaged")}</AlertTitle>
          <AlertDescription>
            <p>
              {roe.kill_switch_reason || t("No reason recorded.")}
              {roe.kill_switch_at && <span> · {when(roe.kill_switch_at)}</span>}
            </p>
            <p>{t("New actions stay blocked until the kill switch is released.")}</p>
          </AlertDescription>
        </Alert>
      )}
      {roe.status === "revoked" && (
        <Alert variant="warning">
          <ShieldOffIcon />
          <AlertTitle>{t("These rules of engagement are revoked")}</AlertTitle>
          <AlertDescription>
            {t("A revoked authorization cannot be activated again; create a new draft.")}
          </AlertDescription>
        </Alert>
      )}

      <Summary roe={roe} />
      <ActionPanel roe={roe} onChanged={refreshAll} />
      <AuditPanel roeId={roeId} />

      <ReasonDialog
        open={dialog === "revoke"}
        onOpenChange={(open) => setDialog(open ? "revoke" : null)}
        title={t("Revoke “{name}”", { name: roe.name })}
        description={t("Revoking ends this authorization for good. It cannot be activated again.")}
        confirmLabel={t("Revoke")}
        destructive
        onConfirm={revoke}
      />
      <ReasonDialog
        open={dialog === "kill"}
        onOpenChange={(open) => setDialog(open ? "kill" : null)}
        title={roe.kill_switch ? t("Release the kill switch") : t("Engage the kill switch")}
        description={
          roe.kill_switch
            ? t("Releasing it lets new actions be decided by policy again.")
            : t("Engaging it blocks every new action of this rules of engagement right away.")
        }
        confirmLabel={roe.kill_switch ? t("Release kill switch") : t("Engage kill switch")}
        destructive={!roe.kill_switch}
        onConfirm={setKillSwitch}
      />
    </div>
  );
}
