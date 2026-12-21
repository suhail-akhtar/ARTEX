"use client";

// Author: Suhail Akhtar
// Enhancement: proposed actions of one rules of engagement: the propose form, the
// policy decision it returns, approve / cancel / revoke-approval, and executing or
// cleaning up an approved action through the Red execution layer (the technique's
// embedded script runs on the panel host against the in-scope target).

import * as React from "react";

import { useMutation, useQuery } from "@tanstack/react-query";
import { RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { queryKeys } from "@/lib/query/keys";
import {
  actionOps,
  actionStateTone,
  canProposeAction,
  emptyActionForm,
  findTechnique,
  formatParamsDisplay,
  newestFirst,
  outcomeTone,
  RED_ACTION_RISKS,
  RED_APPROVAL_TTLS,
  RED_DEFAULT_TTL_ID,
  type RedAction,
  type RedActionForm,
  type RedFormError,
  type RedRoE,
  type RedTechnique,
  riskNeedsCleanup,
  riskTone,
  ttlSeconds,
  validateActionForm,
} from "@/lib/red-team";

import { actionStateLabel, formErrorMessages, outcomeLabel, riskHint, riskLabel, ttlLabel } from "./labels";
import { ReasonDialog } from "./reason-dialog";
import { FieldError, ToneBadge } from "./tone-badge";

type PendingOp = { kind: "approve" | "cancel" | "revoke" | "execute" | "cleanup"; action: RedAction };

function when(value: string | undefined): string {
  return formatShortDateTime(value, { seconds: false, year: true });
}

function DecisionResult({ action, onDismiss }: { action: RedAction; onDismiss: () => void }) {
  return (
    <div role="status" className="grid gap-1.5 rounded-lg border bg-muted/40 p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{t("Policy decision for action #{id}", { id: action.id })}</span>
        <ToneBadge tone={actionStateTone(action.state)}>{actionStateLabel(action.state)}</ToneBadge>
        <ToneBadge tone={outcomeTone(action.decision.outcome)}>{outcomeLabel(action.decision.outcome)}</ToneBadge>
        <Button variant="ghost" size="xs" className="ml-auto" onClick={onDismiss}>
          {t("Dismiss")}
        </Button>
      </div>
      <p className="text-muted-foreground">
        <code className="rounded bg-muted px-1 py-0.5 text-foreground text-xs">{action.decision.code}</code>{" "}
        {action.decision.reason}
      </p>
    </div>
  );
}

function ProposeForm({
  roe,
  catalog,
  onProposed,
}: {
  roe: RedRoE;
  catalog: RedTechnique[];
  onProposed: (action: RedAction) => Promise<void>;
}) {
  const [form, setForm] = React.useState<RedActionForm>(emptyActionForm);
  const [errors, setErrors] = React.useState<RedFormError[]>([]);
  const [serverError, setServerError] = React.useState("");
  const [catalogPick, setCatalogPick] = React.useState("");
  const uid = React.useId();
  const id = (name: string) => `${uid}-${name}`;
  const propose = useMutation({
    mutationFn: (input: Parameters<typeof api.redTeam.proposeAction>[1]) => api.redTeam.proposeAction(roe.id, input),
  });
  const needsCleanup = riskNeedsCleanup(form.risk);
  const allowed = canProposeAction(roe);
  const catalogTech = findTechnique(catalog, form.technique);
  const catalogTechId = catalogTech ? catalogTech.id : "";
  const catalogParamList: NonNullable<RedTechnique["params"]> = catalogTech ? (catalogTech.params ?? []) : [];

  function patch(next: Partial<RedActionForm>) {
    setForm((current) => ({ ...current, ...next }));
  }

  function pickCatalog(techId: string) {
    setCatalogPick(techId);
    const tech = findTechnique(catalog, techId);
    if (!tech) return;
    const required = (tech.params ?? [])
      .filter((p) => p.required)
      .map((p) => `${p.name}=`)
      .join("\n");
    patch({ technique: tech.id, risk: tech.risk, params: required });
  }
  const messages = (field: string) => errors.filter((e) => e.field === field).flatMap(formErrorMessages);
  const invalid = (field: string) => errors.some((e) => e.field === field);
  const describedBy = (field: string) => (invalid(field) ? id(`${field}-error`) : undefined);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setServerError("");
    const result = validateActionForm(form);
    if (!result.ok) {
      setErrors(result.errors);
      return;
    }
    setErrors([]);
    try {
      const action = await propose.mutateAsync(result.value);
      setForm(emptyActionForm());
      await onProposed(action);
    } catch (e) {
      setServerError(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <form onSubmit={submit} noValidate className="grid gap-3 rounded-lg border p-3">
      <h3 className="font-medium text-sm">{t("Propose an action")}</h3>
      {!allowed && (
        <p className="text-muted-foreground text-sm">
          {t("This rules of engagement is revoked and takes no new actions.")}
        </p>
      )}
      <fieldset disabled={!allowed || propose.isPending} className="grid gap-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="grid gap-1.5">
            <Label htmlFor={id("target")}>{t("Target")}</Label>
            <Input
              id={id("target")}
              value={form.target}
              onChange={(e) => patch({ target: e.target.value })}
              placeholder="198.51.100.10"
              aria-invalid={invalid("target")}
              aria-describedby={describedBy("target")}
              autoComplete="off"
            />
            <FieldError id={id("target-error")} messages={messages("target")} />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor={id("technique")}>{t("Technique")}</Label>
            <Input
              id={id("technique")}
              value={form.technique}
              onChange={(e) => patch({ technique: e.target.value })}
              placeholder="T1046"
              aria-invalid={invalid("technique")}
              aria-describedby={describedBy("technique")}
              autoComplete="off"
            />
            <FieldError id={id("technique-error")} messages={messages("technique")} />
          </div>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={id("catalog")}>{t("Catalog technique")}</Label>
          <NativeSelect
            id={id("catalog")}
            className="w-full"
            value={catalogPick}
            onChange={(e) => pickCatalog(e.target.value)}
          >
            <NativeSelectOption value="">
              {t("Pick a catalog technique (fills technique, risk and required parameters)")}
            </NativeSelectOption>
            {catalog.map((tech) => (
              <NativeSelectOption key={tech.id} value={tech.id}>
                {`${tech.id} · ${tech.name} · ${tech.risk}`}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </div>
        <div className="grid gap-3 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
          <div className="grid content-start gap-1.5">
            <Label htmlFor={id("risk")}>{t("Risk")}</Label>
            <NativeSelect
              id={id("risk")}
              className="w-full"
              value={form.risk}
              onChange={(e) => patch({ risk: e.target.value as RedActionForm["risk"] })}
            >
              {RED_ACTION_RISKS.map((risk) => (
                <NativeSelectOption key={risk} value={risk}>
                  {riskLabel(risk)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            <p className="text-muted-foreground text-xs">{riskHint(form.risk)}</p>
          </div>
          <div className="grid content-start gap-1.5">
            <Label htmlFor={id("hop")}>{t("Hop")}</Label>
            <Input
              id={id("hop")}
              inputMode="numeric"
              value={form.hop}
              onChange={(e) => patch({ hop: e.target.value })}
              aria-invalid={invalid("hop")}
              aria-describedby={describedBy("hop")}
            />
            <FieldError id={id("hop-error")} messages={messages("hop")} />
          </div>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={id("params")}>
            {t("Parameters")} <span className="font-normal text-muted-foreground">({t("optional")})</span>
          </Label>
          <Textarea
            id={id("params")}
            value={form.params}
            onChange={(e) => patch({ params: e.target.value })}
            placeholder={"ports=80,443\ntimeout_ms=1000"}
            className="min-h-16 font-mono text-xs"
            aria-invalid={invalid("params")}
            aria-describedby={describedBy("params")}
          />
          {catalogTech && (
            <p className="text-muted-foreground text-xs">
              {catalogTech.summary}{" "}
              <span className="whitespace-nowrap">
                ({t("Tactic")}: {catalogTech.tactic_name} · {riskLabel(catalogTech.risk)}
                {catalogTech.cleanup ? ` · ${t("Has cleanup script")}` : ""})
              </span>
            </p>
          )}
          {catalogParamList.length > 0 && (
            <p className="text-muted-foreground text-xs">
              {t("Parameters for {technique}: {params}", {
                technique: catalogTechId,
                params: catalogParamList.map((p) => (p.required ? `${p.name}*` : p.name)).join(", "),
              })}
            </p>
          )}
          <FieldError id={id("params-error")} messages={messages("params")} />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={id("description")}>
            {t("Description")} <span className="font-normal text-muted-foreground">({t("optional")})</span>
          </Label>
          <Textarea
            id={id("description")}
            value={form.description}
            onChange={(e) => patch({ description: e.target.value })}
            className="min-h-14"
          />
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="grid gap-1.5">
            <Label htmlFor={id("cleanup_plan")}>
              {t("Cleanup plan")}{" "}
              <span className="font-normal text-muted-foreground">
                ({needsCleanup ? t("required for R3 or R4") : t("optional")})
              </span>
            </Label>
            <Textarea
              id={id("cleanup_plan")}
              value={form.cleanup_plan}
              onChange={(e) => patch({ cleanup_plan: e.target.value })}
              className="min-h-14"
              aria-invalid={invalid("cleanup_plan")}
              aria-describedby={describedBy("cleanup_plan")}
            />
            <FieldError id={id("cleanup_plan-error")} messages={messages("cleanup_plan")} />
          </div>
          <div className="grid content-start gap-1.5">
            <Label htmlFor={id("cleanup_expires_at")}>
              {t("Cleanup deadline")}{" "}
              <span className="font-normal text-muted-foreground">
                ({needsCleanup ? t("required for R3 or R4") : t("optional")})
              </span>
            </Label>
            <Input
              id={id("cleanup_expires_at")}
              type="datetime-local"
              value={form.cleanup_expires_at}
              onChange={(e) => patch({ cleanup_expires_at: e.target.value })}
              aria-invalid={invalid("cleanup_expires_at")}
              aria-describedby={describedBy("cleanup_expires_at")}
            />
            <FieldError id={id("cleanup_expires_at-error")} messages={messages("cleanup_expires_at")} />
          </div>
        </div>
        {serverError && (
          <p role="alert" className="text-destructive text-sm">
            {t("Failed: {error}", { error: serverError })}
          </p>
        )}
        <div className="flex justify-end">
          <Button type="submit" disabled={!allowed || propose.isPending}>
            {propose.isPending ? t("Working…") : t("Submit for decision")}
          </Button>
        </div>
      </fieldset>
    </form>
  );
}

function ActionRow({
  action,
  catalog,
  busy,
  onOp,
}: {
  action: RedAction;
  catalog: RedTechnique[];
  busy: boolean;
  onOp: (op: PendingOp) => void;
}) {
  const ops = actionOps(action);
  const tech = findTechnique(catalog, action.technique);
  const hasCleanupScript = Boolean(tech?.cleanup);
  const params = formatParamsDisplay(action.params);
  const executed = action.state === "succeeded" || action.state === "failed" || action.state === "running";
  return (
    <li className="grid gap-1.5 rounded-lg border p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium tabular-nums">#{action.id}</span>
        <ToneBadge tone={actionStateTone(action.state)}>{actionStateLabel(action.state)}</ToneBadge>
        <ToneBadge tone={riskTone(action.risk)}>{action.risk}</ToneBadge>
        <code className="rounded bg-muted px-1 py-0.5 text-xs">{action.technique}</code>
        {tech && <span className="text-muted-foreground text-xs">{tech.name}</span>}
        <span className="min-w-0 max-w-full truncate font-mono text-xs" title={action.target}>
          {action.target}
        </span>
        <span className="text-muted-foreground text-xs">{t("hop {hop}", { hop: action.hop })}</span>
        <span className="ml-auto text-muted-foreground text-xs">{when(action.created_at)}</span>
      </div>
      {action.description && <p className="text-muted-foreground">{action.description}</p>}
      <p className="text-muted-foreground">
        <code className="rounded bg-muted px-1 py-0.5 text-foreground text-xs">{action.decision.code}</code>{" "}
        {action.decision.reason}
      </p>
      {params && (
        <p className="truncate font-mono text-muted-foreground text-xs" title={params}>
          {t("Parameters")}: {params.replace(/\n/g, " · ")}
        </p>
      )}
      {(Boolean(action.cleanup_plan) || Boolean(action.cleanup_expires_at)) && (
        <p className="text-muted-foreground text-xs">
          {t("Cleanup")}: {action.cleanup_plan}
          {action.cleanup_expires_at && <> · {t("by {time}", { time: when(action.cleanup_expires_at) })}</>}
        </p>
      )}
      {executed && (
        <div className="grid gap-1 rounded-md border bg-muted/30 p-2 text-xs">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-muted-foreground">
            {typeof action.exit_code === "number" && (
              <span>
                {t("Exit code")}: <span className="font-mono text-foreground">{action.exit_code}</span>
              </span>
            )}
            {action.finished_at && <span>{t("Finished {time}", { time: when(action.finished_at) })}</span>}
            {action.cleaned_at && <span>{t("Cleaned up {time}", { time: when(action.cleaned_at) })}</span>}
          </div>
          {action.output && (
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words font-mono text-foreground text-xs">
              {action.output}
            </pre>
          )}
          {action.evidence && Object.keys(action.evidence).length > 0 && (
            <details>
              <summary className="cursor-pointer text-muted-foreground">{t("Evidence")}</summary>
              <pre className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap break-words font-mono text-foreground text-xs">
                {JSON.stringify(action.evidence, null, 2)}
              </pre>
            </details>
          )}
          {action.cleanup_output && (
            <details>
              <summary className="cursor-pointer text-muted-foreground">{t("Cleanup output")}</summary>
              <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-words font-mono text-foreground text-xs">
                {action.cleanup_output}
              </pre>
            </details>
          )}
        </div>
      )}
      {(ops.approve || ops.cancel || ops.revokeApproval || ops.execute || (ops.cleanup && hasCleanupScript)) && (
        <div className="flex flex-wrap justify-end gap-2 pt-1">
          {ops.approve && (
            <Button variant="success" size="sm" onClick={() => onOp({ kind: "approve", action })}>
              {t("Approve")}
            </Button>
          )}
          {ops.execute && (
            <Button size="sm" disabled={busy} onClick={() => onOp({ kind: "execute", action })}>
              {busy ? t("Working…") : t("Execute")}
            </Button>
          )}
          {ops.cleanup && hasCleanupScript && (
            <Button variant="outline" size="sm" disabled={busy} onClick={() => onOp({ kind: "cleanup", action })}>
              {busy ? t("Working…") : t("Clean up")}
            </Button>
          )}
          {ops.revokeApproval && (
            <Button variant="outline" size="sm" onClick={() => onOp({ kind: "revoke", action })}>
              {t("Revoke approval")}
            </Button>
          )}
          {ops.cancel && (
            <Button variant="destructive" size="sm" onClick={() => onOp({ kind: "cancel", action })}>
              {t("Cancel action")}
            </Button>
          )}
        </div>
      )}
    </li>
  );
}

function dialogCopy(op: PendingOp): { title: string; description: string; confirmLabel: string } {
  const id = op.action.id;
  if (op.kind === "approve") {
    return {
      title: t("Approve action #{id}", { id }),
      description: t("Approves this one action for a limited time. The approval expires on its own."),
      confirmLabel: t("Approve"),
    };
  }
  if (op.kind === "cancel") {
    return {
      title: t("Cancel action #{id}", { id }),
      description: t("The action is denied and can no longer be approved."),
      confirmLabel: t("Cancel action"),
    };
  }
  return {
    title: t("Revoke the approval for action #{id}", { id }),
    description: t("The approval is withdrawn and the action becomes denied."),
    confirmLabel: t("Revoke approval"),
  };
}

function ActionList({
  query,
  actions,
  catalog,
  busyId,
  onOp,
}: {
  query: { isPending: boolean; isError: boolean; error: Error | null; refetch: () => unknown };
  actions: RedAction[];
  catalog: RedTechnique[];
  busyId: number | null;
  onOp: (op: PendingOp) => void;
}) {
  if (query.isPending) {
    return (
      <div className="grid gap-2">
        <Skeleton className="h-16 w-full" />
        <Skeleton className="h-16 w-full" />
      </div>
    );
  }
  if (query.isError) return <ReadErrorNotice error={query.error} onRetry={() => void query.refetch()} />;
  if (actions.length === 0) {
    return (
      <p className="rounded-lg border border-dashed p-4 text-center text-muted-foreground text-sm">
        {t("No actions proposed yet.")}
      </p>
    );
  }
  return (
    <ul className="grid gap-2">
      {actions.map((a) => (
        <ActionRow key={a.id} action={a} catalog={catalog} busy={busyId === a.id} onOp={onOp} />
      ))}
    </ul>
  );
}

export function ActionPanel({ roe, onChanged }: { roe: RedRoE; onChanged: () => Promise<void> }) {
  const actionsQuery = useQuery({
    queryKey: queryKeys.redActions(roe.id),
    queryFn: () => api.redTeam.actions(roe.id),
  });
  const techniquesQuery = useQuery({
    queryKey: queryKeys.redTechniques(),
    queryFn: api.redTeam.techniques,
  });
  const catalog = techniquesQuery.data ?? [];
  const [decision, setDecision] = React.useState<RedAction | null>(null);
  const [pending, setPending] = React.useState<PendingOp | null>(null);
  const [busyId, setBusyId] = React.useState<number | null>(null);
  const [ttlId, setTtlId] = React.useState(RED_DEFAULT_TTL_ID);
  const ttlUid = React.useId();
  const actions = newestFirst(actionsQuery.data);

  async function proposed(action: RedAction) {
    setDecision(action);
    await onChanged();
  }

  async function runOperation(kind: "execute" | "cleanup", action: RedAction) {
    setBusyId(action.id);
    try {
      const updated =
        kind === "execute"
          ? await api.redTeam.executeAction(roe.id, action.id)
          : await api.redTeam.cleanupAction(roe.id, action.id);
      setDecision(updated);
      if (kind === "execute") {
        toast.success(
          updated.state === "succeeded"
            ? t("Action #{id} executed.", { id: action.id })
            : t("Action #{id} ran but failed.", { id: action.id }),
        );
      } else {
        toast.success(t("Action #{id} cleaned up.", { id: action.id }));
      }
    } catch (e) {
      toast.error(t("Failed: {error}", { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setBusyId(null);
      await actionsQuery.refetch();
      await onChanged();
    }
  }

  function handleOp(op: PendingOp) {
    if (op.kind === "execute" || op.kind === "cleanup") {
      void runOperation(op.kind, op.action);
      return;
    }
    setPending(op);
  }

  async function confirm(reason: string) {
    if (!pending) return;
    const { kind, action } = pending;
    try {
      if (kind === "approve") {
        await api.redTeam.approveAction(roe.id, action.id, reason, ttlSeconds(ttlId));
        toast.success(t("Action #{id} approved.", { id: action.id }));
      } else if (kind === "cancel") {
        await api.redTeam.cancelAction(roe.id, action.id, reason);
        toast.success(t("Action #{id} cancelled.", { id: action.id }));
      } else if (action.approval_id) {
        await api.redTeam.revokeApproval(roe.id, action.approval_id, reason);
        toast.success(t("Approval for action #{id} revoked.", { id: action.id }));
      }
    } catch (e) {
      // A 404/409 usually means the action changed under us: show the current state, keep the error.
      void onChanged();
      throw e;
    }
    setDecision(null);
    await onChanged();
  }

  const dialog = pending ? dialogCopy(pending) : null;

  return (
    <Card className="gap-3">
      <CardHeader className="flex flex-row items-start justify-between gap-2">
        <div className="grid gap-1">
          <CardTitle className="text-base">{t("Actions")}</CardTitle>
          <CardDescription>
            {t(
              "Each proposal is judged by policy against the rules of engagement. Execute runs an approved action's technique and records its output; Clean up undoes its target changes.",
            )}
          </CardDescription>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => void actionsQuery.refetch()}
          disabled={actionsQuery.isFetching}
        >
          <RefreshCwIcon /> {t("Refresh")}
        </Button>
      </CardHeader>
      <CardContent className="grid gap-3">
        <ProposeForm roe={roe} catalog={catalog} onProposed={proposed} />
        {decision && <DecisionResult action={decision} onDismiss={() => setDecision(null)} />}
        <ActionList query={actionsQuery} actions={actions} catalog={catalog} busyId={busyId} onOp={handleOp} />
      </CardContent>
      {dialog && (
        <ReasonDialog
          open={pending !== null}
          onOpenChange={(open) => {
            if (!open) setPending(null);
          }}
          title={dialog.title}
          description={dialog.description}
          confirmLabel={dialog.confirmLabel}
          destructive={pending?.kind !== "approve"}
          onConfirm={confirm}
        >
          {pending?.kind === "approve" && (
            <div className="grid gap-1.5">
              <Label htmlFor={ttlUid}>{t("Approval lasts")}</Label>
              <NativeSelect id={ttlUid} className="w-full" value={ttlId} onChange={(e) => setTtlId(e.target.value)}>
                {RED_APPROVAL_TTLS.map((o) => (
                  <NativeSelectOption key={o.id} value={o.id}>
                    {ttlLabel(o.id)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </div>
          )}
        </ReasonDialog>
      )}
    </Card>
  );
}
