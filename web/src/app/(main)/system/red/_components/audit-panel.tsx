"use client";

// Author: Suhail Akhtar
// Enhancement: the audit trail of one rules of engagement, newest first.

import { useQuery } from "@tanstack/react-query";
import { RefreshCwIcon } from "lucide-react";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { queryKeys } from "@/lib/query/keys";
import { newestFirst, RED_AUDIT_LIMIT, type RedAuditEntry, summarizeAuditDetail } from "@/lib/red-team";

function AuditList({
  query,
  entries,
}: {
  query: { isPending: boolean; isError: boolean; error: Error | null; refetch: () => unknown };
  entries: RedAuditEntry[];
}) {
  if (query.isPending) {
    return (
      <div className="grid gap-2">
        <Skeleton className="h-9 w-full" />
        <Skeleton className="h-9 w-full" />
        <Skeleton className="h-9 w-full" />
      </div>
    );
  }
  if (query.isError) return <ReadErrorNotice error={query.error} onRetry={() => void query.refetch()} />;
  if (entries.length === 0) {
    return (
      <p className="rounded-lg border border-dashed p-4 text-center text-muted-foreground text-sm">
        {t("No audit entries yet.")}
      </p>
    );
  }
  return (
    <ol className="grid divide-y rounded-lg border text-sm">
      {entries.map((entry) => {
        const detail = summarizeAuditDetail(entry.detail);
        return (
          <li key={entry.id} className="grid gap-1 px-3 py-2 sm:grid-cols-[9rem_11rem_minmax(0,1fr)] sm:gap-3">
            <span className="text-muted-foreground text-xs tabular-nums sm:pt-0.5">
              {formatShortDateTime(entry.created_at, { seconds: true, year: true })}
            </span>
            <span className="flex min-w-0 items-center gap-2">
              <Badge variant="outline" className="max-w-full truncate" title={entry.kind}>
                {entry.kind}
              </Badge>
            </span>
            <span className="min-w-0 break-words text-xs">
              <span className="font-medium">{entry.actor}</span>
              {detail && (
                <span className="text-muted-foreground" title={detail}>
                  {" "}
                  · {detail}
                </span>
              )}
            </span>
          </li>
        );
      })}
    </ol>
  );
}

export function AuditPanel({ roeId }: { roeId: number }) {
  const query = useQuery({
    queryKey: queryKeys.redAudit(roeId),
    queryFn: () => api.redTeam.audit(roeId, RED_AUDIT_LIMIT),
  });
  const entries = newestFirst(query.data);

  return (
    <Card className="gap-3">
      <CardHeader className="flex flex-row items-start justify-between gap-2">
        <div className="grid gap-1">
          <CardTitle className="text-base">{t("Audit log")}</CardTitle>
          <CardDescription>
            {t("Every change to this rules of engagement and its actions, newest first.")}
          </CardDescription>
        </div>
        <Button variant="outline" size="sm" onClick={() => void query.refetch()} disabled={query.isFetching}>
          <RefreshCwIcon /> {t("Refresh")}
        </Button>
      </CardHeader>
      <CardContent>
        <AuditList query={query} entries={entries} />
      </CardContent>
    </Card>
  );
}
