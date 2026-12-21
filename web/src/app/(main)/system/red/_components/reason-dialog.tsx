"use client";

// Author: Suhail Akhtar
// Enhancement: a confirmation dialog that asks for a written reason (revoke, cancel,
// approve, kill switch). It replaces window.prompt, keeps a server error inside the
// dialog, and closes only when the call succeeded.

import * as React from "react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";

import { FieldError } from "./tone-badge";

export interface ReasonDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  confirmLabel: string;
  destructive?: boolean;
  // Extra fields shown above the reason (for example the approval lifetime).
  children?: React.ReactNode;
  // Resolve to close the dialog; throw to keep it open and show the message.
  onConfirm: (reason: string) => Promise<void>;
}

export function ReasonDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel,
  destructive = false,
  children,
  onConfirm,
}: ReasonDialogProps) {
  const [reason, setReason] = React.useState("");
  const [missing, setMissing] = React.useState(false);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const reasonId = React.useId();

  React.useEffect(() => {
    if (open) {
      setReason("");
      setMissing(false);
      setError("");
      setBusy(false);
    }
  }, [open]);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    const text = reason.trim();
    if (!text) {
      setMissing(true);
      return;
    }
    setMissing(false);
    setError("");
    setBusy(true);
    try {
      await onConfirm(text);
      onOpenChange(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => (busy ? undefined : onOpenChange(next))}>
      <DialogContent>
        <form onSubmit={submit} className="grid gap-4" noValidate>
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription>{description}</DialogDescription>
          </DialogHeader>
          {children}
          <div className="grid gap-1.5">
            <Label htmlFor={reasonId}>{t("Reason")}</Label>
            <Textarea
              id={reasonId}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              aria-invalid={missing}
              aria-describedby={missing ? `${reasonId}-error` : undefined}
              placeholder={t("Why is this being done? It is written to the audit log.")}
              className="min-h-20"
              autoFocus
            />
            {missing && <FieldError id={`${reasonId}-error`} messages={[t("A reason is required.")]} />}
          </div>
          {error && (
            <p role="alert" className="text-destructive text-sm">
              {t("Failed: {error}", { error })}
            </p>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={busy} onClick={() => onOpenChange(false)}>
              {t("Cancel")}
            </Button>
            <Button type="submit" variant={destructive ? "destructive" : "default"} disabled={busy}>
              {busy ? t("Working…") : confirmLabel}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
