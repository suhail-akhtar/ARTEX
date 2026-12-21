"use client";

// Author: Suhail Akhtar
// Enhancement: what the Red team page shows while the module is off (the default)
// or its configuration is invalid. No other /red endpoint is called in this state.

import { PowerOffIcon, RefreshCwIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import type { RedStatus } from "@/lib/red-team";

export function RedDisabledCard({
  status,
  checking,
  onRecheck,
}: {
  status: RedStatus;
  checking: boolean;
  onRecheck: () => void;
}) {
  return (
    <Card>
      <CardHeader className="gap-1">
        <CardTitle className="flex items-center gap-2 text-base">
          <PowerOffIcon className="size-4 text-muted-foreground" />
          {t("The Red team module is off")}
        </CardTitle>
        <CardDescription>
          {t("ARTEX Red is an opt-in control plane for authorized engagements. It is disabled by default.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4 text-sm">
        {status.error && (
          <Alert variant="danger">
            <AlertTitle>{t("The module setting is not valid")}</AlertTitle>
            <AlertDescription>{status.error}</AlertDescription>
          </Alert>
        )}
        <div className="grid gap-1.5">
          <h3 className="font-medium">{t("How to turn it on")}</h3>
          <p className="text-muted-foreground">
            {t("Set this in the environment of the ARTEX panel, then restart the panel:")}
          </p>
          <pre className="overflow-x-auto rounded-lg border bg-muted/40 px-3 py-2 font-mono text-xs">
            ARTEX_RED_TEAM=on
          </pre>
        </div>
        <div className="grid gap-1.5">
          <h3 className="font-medium">{t("What it does")}</h3>
          <ul className="list-disc space-y-1 pl-5 text-muted-foreground">
            <li>{t("Rules of engagement: scope, exclusions, allowed risk levels, time window and limits.")}</li>
            <li>
              {t("Policy decisions: every proposed action is allowed, sent for approval or denied, with a reason.")}
            </li>
            <li>{t("Approvals, a kill switch and a full audit log.")}</li>
          </ul>
          <p className="text-muted-foreground">
            {t(
              "It records authorizations only. It does not run actions and it has no command-and-control; whoever performs the work stays responsible for staying inside the authorization.",
            )}
          </p>
        </div>
        <div>
          <Button variant="outline" size="sm" onClick={onRecheck} disabled={checking}>
            <RefreshCwIcon /> {checking ? t("Checking…") : t("Check again")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
