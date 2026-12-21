"use client";

// Author: Suhail Akhtar
// Enhancement: the "new rules of engagement" draft form of the Red team console.
// It validates on the client (lib/red-team.ts) and shows a server 400 inline.

import * as React from "react";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import {
  emptyRoEForm,
  RED_AUTONOMY_LEVELS,
  RED_ROE_RISKS,
  type RedFormError,
  type RedRoE,
  type RedRoEForm,
  validateRoEForm,
} from "@/lib/red-team";

import { autonomyHint, autonomyLabel, formErrorMessages, riskHint, riskLabel } from "./labels";
import { FieldError } from "./tone-badge";

export function RoeForm({
  canCancel,
  onCancel,
  onCreated,
}: {
  canCancel: boolean;
  onCancel: () => void;
  onCreated: (roe: RedRoE) => void;
}) {
  const queryClient = useQueryClient();
  const [form, setForm] = React.useState<RedRoEForm>(emptyRoEForm);
  const [errors, setErrors] = React.useState<RedFormError[]>([]);
  const [serverError, setServerError] = React.useState("");
  const uid = React.useId();
  const id = (name: string) => `${uid}-${name}`;

  const create = useMutation({ mutationFn: api.redTeam.createRoe });

  function patch(next: Partial<RedRoEForm>) {
    setForm((current) => ({ ...current, ...next }));
  }

  function messages(field: string): string[] {
    return errors.filter((e) => e.field === field).flatMap(formErrorMessages);
  }
  const invalid = (field: string) => errors.some((e) => e.field === field);
  const describedBy = (field: string) => (invalid(field) ? id(`${field}-error`) : undefined);

  function toggleRisk(risk: (typeof RED_ROE_RISKS)[number], on: boolean) {
    patch({ risks: on ? [...form.risks, risk] : form.risks.filter((r) => r !== risk) });
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setServerError("");
    const result = validateRoEForm(form);
    if (!result.ok) {
      setErrors(result.errors);
      return;
    }
    setErrors([]);
    try {
      const roe = await create.mutateAsync(result.value);
      await refreshQueries(queryClient, { queryKey: queryKeys.redRoes() });
      toast.success(t("Draft “{name}” created.", { name: roe.name }));
      setForm(emptyRoEForm());
      onCreated(roe);
    } catch (e) {
      setServerError(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <Card className="gap-3">
      <form onSubmit={submit} noValidate className="grid gap-3">
        <CardHeader className="gap-1">
          <CardTitle className="text-base">{t("New rules of engagement")}</CardTitle>
          <CardDescription>
            {t("A draft records what is authorized. It does nothing until it is activated.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor={id("name")}>{t("Name")}</Label>
              <Input
                id={id("name")}
                value={form.name}
                onChange={(e) => patch({ name: e.target.value })}
                aria-invalid={invalid("name")}
                aria-describedby={describedBy("name")}
                autoComplete="off"
              />
              <FieldError id={id("name-error")} messages={messages("name")} />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor={id("authorization_ref")}>{t("Authorization reference")}</Label>
              <Input
                id={id("authorization_ref")}
                value={form.authorization_ref}
                onChange={(e) => patch({ authorization_ref: e.target.value })}
                placeholder={t("Ticket, contract or sign-off ID")}
                aria-invalid={invalid("authorization_ref")}
                aria-describedby={describedBy("authorization_ref")}
                autoComplete="off"
              />
              <FieldError id={id("authorization_ref-error")} messages={messages("authorization_ref")} />
            </div>
          </div>

          <div className="flex items-start gap-3">
            <Switch id={id("lab")} checked={form.lab} onCheckedChange={(lab) => patch({ lab })} />
            <div className="grid gap-0.5">
              <Label htmlFor={id("lab")}>{t("Lab environment")}</Label>
              <p className="text-muted-foreground text-xs">
                {t("Turn on only when every target is an isolated lab you own.")}
              </p>
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor={id("targets")}>{t("Targets")}</Label>
              <Textarea
                id={id("targets")}
                value={form.targets}
                onChange={(e) => patch({ targets: e.target.value })}
                placeholder={"domain:lab.example.test\nip:198.51.100.10\ncidr:10.10.10.0/24"}
                className="min-h-24 font-mono text-xs"
                spellCheck={false}
                aria-invalid={invalid("targets")}
                aria-describedby={`${id("targets-hint")} ${describedBy("targets") ?? ""}`.trim()}
              />
              <p id={id("targets-hint")} className="text-muted-foreground text-xs">
                {t("One per line as kind:value, where kind is domain, ip or cidr.")}
              </p>
              <FieldError id={id("targets-error")} messages={messages("targets")} />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor={id("exclusions")}>
                {t("Exclusions")} <span className="font-normal text-muted-foreground">({t("optional")})</span>
              </Label>
              <Textarea
                id={id("exclusions")}
                value={form.exclusions}
                onChange={(e) => patch({ exclusions: e.target.value })}
                placeholder={"ip:198.51.100.99"}
                className="min-h-24 font-mono text-xs"
                spellCheck={false}
                aria-invalid={invalid("exclusions")}
                aria-describedby={`${id("exclusions-hint")} ${describedBy("exclusions") ?? ""}`.trim()}
              />
              <p id={id("exclusions-hint")} className="text-muted-foreground text-xs">
                {t("Anything listed here stays out of scope, even inside a target.")}
              </p>
              <FieldError id={id("exclusions-error")} messages={messages("exclusions")} />
            </div>
          </div>

          <fieldset className="grid gap-2" aria-describedby={describedBy("risks")}>
            <legend className="mb-1 font-medium text-sm">{t("Allowed risks")}</legend>
            <div className="grid gap-2 sm:grid-cols-2">
              {RED_ROE_RISKS.map((risk) => (
                <div key={risk} className="flex items-start gap-2 rounded-lg border p-2">
                  <Checkbox
                    id={id(`risk-${risk}`)}
                    checked={form.risks.includes(risk)}
                    onCheckedChange={(v) => toggleRisk(risk, v === true)}
                    className="mt-0.5"
                  />
                  <div className="grid gap-0.5">
                    <Label htmlFor={id(`risk-${risk}`)}>{riskLabel(risk)}</Label>
                    <p className="text-muted-foreground text-xs">{riskHint(risk)}</p>
                  </div>
                </div>
              ))}
            </div>
            <FieldError id={id("risks-error")} messages={messages("risks")} />
          </fieldset>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid content-start gap-1.5">
              <Label htmlFor={id("autonomy")}>{t("Autonomy")}</Label>
              <NativeSelect
                id={id("autonomy")}
                className="w-full"
                value={form.autonomy}
                onChange={(e) => patch({ autonomy: e.target.value as RedRoEForm["autonomy"] })}
              >
                {RED_AUTONOMY_LEVELS.map((level) => (
                  <NativeSelectOption key={level} value={level}>
                    {autonomyLabel(level)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
              <p className="text-muted-foreground text-xs">{autonomyHint(form.autonomy)}</p>
            </div>
            <div className="grid grid-cols-2 content-start gap-4">
              <div className="grid gap-1.5">
                <Label htmlFor={id("max_hosts")}>{t("Max hosts")}</Label>
                <Input
                  id={id("max_hosts")}
                  inputMode="numeric"
                  value={form.max_hosts}
                  onChange={(e) => patch({ max_hosts: e.target.value })}
                  aria-invalid={invalid("max_hosts")}
                  aria-describedby={describedBy("max_hosts")}
                />
                <FieldError id={id("max_hosts-error")} messages={messages("max_hosts")} />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor={id("max_hops")}>{t("Max hops")}</Label>
                <Input
                  id={id("max_hops")}
                  inputMode="numeric"
                  value={form.max_hops}
                  onChange={(e) => patch({ max_hops: e.target.value })}
                  aria-invalid={invalid("max_hops")}
                  aria-describedby={describedBy("max_hops")}
                />
                <FieldError id={id("max_hops-error")} messages={messages("max_hops")} />
              </div>
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor={id("window_start")}>
                {t("Window start")} <span className="font-normal text-muted-foreground">({t("optional")})</span>
              </Label>
              <Input
                id={id("window_start")}
                type="datetime-local"
                value={form.window_start}
                onChange={(e) => patch({ window_start: e.target.value })}
                aria-invalid={invalid("window_start")}
                aria-describedby={describedBy("window_start")}
              />
              <FieldError id={id("window_start-error")} messages={messages("window_start")} />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor={id("window_end")}>
                {t("Window end")} <span className="font-normal text-muted-foreground">({t("optional")})</span>
              </Label>
              <Input
                id={id("window_end")}
                type="datetime-local"
                value={form.window_end}
                onChange={(e) => patch({ window_end: e.target.value })}
                aria-invalid={invalid("window_end")}
                aria-describedby={describedBy("window_end")}
              />
              <FieldError id={id("window_end-error")} messages={messages("window_end")} />
            </div>
          </div>

          {serverError && (
            <p role="alert" className="text-destructive text-sm">
              {t("Failed: {error}", { error: serverError })}
            </p>
          )}
        </CardContent>
        <CardFooter className="flex flex-wrap justify-end gap-2">
          {canCancel && (
            <Button type="button" variant="outline" onClick={onCancel} disabled={create.isPending}>
              {t("Cancel")}
            </Button>
          )}
          <Button type="submit" disabled={create.isPending}>
            {create.isPending ? t("Working…") : t("Create draft")}
          </Button>
        </CardFooter>
      </form>
    </Card>
  );
}
