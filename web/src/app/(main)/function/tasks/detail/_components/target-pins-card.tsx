"use client";

import * as React from "react";

import { Loader2Icon, MapPinIcon, ShieldOffIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useLiveRefresh } from "@/hooks/use-live-refresh";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import type { TargetPin } from "@/lib/types";

// TargetPinsCard lists the target names an operator approved for this
// engagement and the addresses each approval covers. Revoking one makes the
// next call to that name ask again.
export function TargetPinsCard({ taskId, targetGate }: { taskId: string; targetGate: boolean }) {
  const [pins, setPins] = React.useState<TargetPin[] | null>(null);
  const [showHistory, setShowHistory] = React.useState(false);
  const [revoking, setRevoking] = React.useState(0);

  const load = React.useCallback(async () => {
    try {
      setPins(await api.taskTargetPins(taskId));
    } catch {
      setPins((p) => p ?? []);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);
  // A target approval decides a pending request: follow approvals of this task.
  useLiveRefresh(["approval.*"], load, { task: taskId, fallbackMs: 30000 });

  if (pins === null) return null;
  if (!targetGate && pins.length === 0) return null;

  const active = pins.filter((p) => p.status === "active");
  const history = pins.filter((p) => p.status !== "active");

  async function revoke(pin: TargetPin) {
    if (revoking) return;
    setRevoking(pin.id);
    try {
      await api.revokeTaskTargetPin(taskId, pin.id);
      toast.success(t("Approval of {host} revoked. The next call to it asks again.", { host: pin.host }));
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setRevoking(0);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          <MapPinIcon className="size-4 text-emerald-500" /> {t("Approved targets")}
          <span className="font-normal text-muted-foreground text-xs">
            {t("(names an operator approved for this engagement and the addresses they resolved to)")}
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        {active.length === 0 ? (
          <p className="text-muted-foreground text-sm">
            {t("No approved targets yet. The first call to a new name asks for approval in Needs you.")}
          </p>
        ) : (
          <PinTable pins={active} revoking={revoking} onRevoke={revoke} />
        )}
        {history.length > 0 && (
          <div>
            <Button size="xs" variant="ghost" onClick={() => setShowHistory((v) => !v)}>
              {showHistory ? t("Hide history") : t("Show history ({count})", { count: history.length })}
            </Button>
            {showHistory && <PinTable pins={history} />}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function PinTable({
  pins,
  revoking,
  onRevoke,
}: {
  pins: TargetPin[];
  revoking?: number;
  onRevoke?: (pin: TargetPin) => void;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs">
        <thead className="text-left text-muted-foreground">
          <tr>
            <th className="py-1 pr-3 font-medium">{t("Target")}</th>
            <th className="py-1 pr-3 font-medium">{t("Addresses")}</th>
            <th className="py-1 pr-3 font-medium">{t("Approved")}</th>
            <th className="py-1 pr-3 font-medium">{t("Status")}</th>
            {onRevoke ? <th className="py-1" /> : null}
          </tr>
        </thead>
        <tbody>
          {pins.map((p) => (
            <tr key={p.id} className="border-t align-top">
              <td className="py-1.5 pr-3 font-mono">
                {p.host}
                {p.port ? `:${p.port}` : ""}
              </td>
              <td className="py-1.5 pr-3 font-mono text-muted-foreground">
                {p.name_only_effective ? t("any (through a proxy)") : (p.pinned_ips ?? []).join(", ") || "—"}
              </td>
              <td className="py-1.5 pr-3 text-muted-foreground">
                {p.decided_by || "—"}
                {p.decided_from ? ` · ${p.decided_from}` : ""}
                <div>{formatShortDateTime(p.created_at)}</div>
              </td>
              <td className="py-1.5 pr-3">
                <Badge variant={p.status === "active" ? "secondary" : "outline"}>{p.status}</Badge>
                {p.revoked_reason ? <div className="text-muted-foreground">{p.revoked_reason}</div> : null}
              </td>
              {onRevoke ? (
                <td className="py-1.5 text-right">
                  <Button size="xs" variant="outline" onClick={() => onRevoke(p)} disabled={!!revoking}>
                    {revoking === p.id ? <Loader2Icon className="animate-spin" /> : <ShieldOffIcon />}
                    {t("Revoke")}
                  </Button>
                </td>
              ) : null}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
