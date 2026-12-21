"use client";

// Author: Suhail Akhtar
// Enhancement: the Red team console (/system/red) for the opt-in ARTEX Red module.
// It manages rules of engagement, policy decisions, approvals, the kill switch, the
// audit log, and execution of approved actions (technique scripts run on the panel
// host against in-scope targets).

import * as React from "react";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { InfoIcon, RefreshCwIcon } from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { newestFirst, normalizeStatus } from "@/lib/red-team";

import { RedDisabledCard } from "./_components/disabled-card";
import { RoeDetail } from "./_components/roe-detail";
import { RoeForm } from "./_components/roe-form";
import { RoeList } from "./_components/roe-list";

function PageHeader({ children }: { children?: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">{t("Red team")}</h1>
        <p className="max-w-3xl text-muted-foreground text-sm">
          {t(
            "Authorized engagements: rules of engagement, policy decisions, approvals, a kill switch, an audit log and execution of approved ATT&CK techniques.",
          )}
        </p>
      </div>
      {children}
    </div>
  );
}

function LoadingState() {
  return (
    <div className="flex flex-col gap-4 pb-6" role="status" aria-busy="true" aria-label={t("Loading…")}>
      <PageHeader />
      <div className="grid gap-4 lg:grid-cols-[18rem_minmax(0,1fr)]">
        <div className="grid content-start gap-2">
          <Skeleton className="h-7 w-full" />
          <Skeleton className="h-16 w-full" />
          <Skeleton className="h-16 w-full" />
        </div>
        <div className="grid content-start gap-3">
          <Skeleton className="h-20 w-full" />
          <Skeleton className="h-40 w-full" />
          <Skeleton className="h-56 w-full" />
        </div>
      </div>
    </div>
  );
}

function RedConsole() {
  const queryClient = useQueryClient();
  const roesQuery = useQuery({ queryKey: queryKeys.redRoes(), queryFn: api.redTeam.roes });
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [creating, setCreating] = React.useState(false);

  const roes = roesQuery.data ?? [];
  // The newest RoE opens first; a vanished selection falls back to it too.
  const selected =
    roes.find((r) => r.id === selectedId) ?? (selectedId === null ? (newestFirst(roes)[0] ?? null) : null);
  const showForm = creating || (roesQuery.isSuccess && roes.length === 0);

  let main: React.ReactNode;
  if (showForm) {
    main = (
      <RoeForm
        canCancel={roes.length > 0}
        onCancel={() => setCreating(false)}
        onCreated={(roe) => {
          setCreating(false);
          setSelectedId(roe.id);
        }}
      />
    );
  } else if (selected) {
    main = <RoeDetail key={selected.id} summary={selected} />;
  } else {
    main = (
      <p className="rounded-lg border border-dashed p-6 text-center text-muted-foreground text-sm">
        {t("Select rules of engagement to see its scope, actions and audit log.")}
      </p>
    );
  }

  if (roesQuery.isPending) return <LoadingState />;
  if (roesQuery.isError) {
    return (
      <div className="flex flex-col gap-4 pb-6">
        <PageHeader />
        <Alert variant="danger">
          <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
            <span>{t("Load failed: {error}", { error: roesQuery.error.message })}</span>
            <Button variant="outline" size="sm" onClick={() => void roesQuery.refetch()}>
              {t("Retry")}
            </Button>
          </AlertDescription>
        </Alert>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4 pb-6">
      <PageHeader>
        <div className="flex items-center gap-2">
          <Badge variant="success">{t("Module on")}</Badge>
          <Button
            variant="outline"
            size="sm"
            onClick={() => void refreshQueries(queryClient, { queryKey: queryKeys.redRoes() })}
            disabled={roesQuery.isFetching}
          >
            <RefreshCwIcon /> {t("Refresh")}
          </Button>
        </div>
      </PageHeader>
      <Alert variant="info">
        <InfoIcon />
        <AlertDescription>
          {t(
            "Proposals and approvals only change records. Execute runs an approved action's ATT&CK technique against its in-scope target and records the output.",
          )}
        </AlertDescription>
      </Alert>
      <div className="grid items-start gap-4 lg:grid-cols-[18rem_minmax(0,1fr)]">
        <RoeList
          roes={roes}
          selectedId={selected?.id ?? null}
          creating={showForm}
          onSelect={(id) => {
            setCreating(false);
            setSelectedId(id);
          }}
          onNew={() => setCreating(true)}
        />
        <div className="min-w-0">{main}</div>
      </div>
    </div>
  );
}

export default function RedTeamPage() {
  const statusQuery = useQuery({
    queryKey: queryKeys.redStatus(),
    queryFn: api.redTeam.status,
    select: normalizeStatus,
  });

  if (statusQuery.isPending) return <LoadingState />;
  if (statusQuery.isError) {
    return (
      <div className="flex flex-col gap-4 pb-6">
        <PageHeader />
        <Alert variant="danger">
          <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
            <span>{t("Load failed: {error}", { error: statusQuery.error.message })}</span>
            <Button variant="outline" size="sm" onClick={() => void statusQuery.refetch()}>
              {t("Retry")}
            </Button>
          </AlertDescription>
        </Alert>
      </div>
    );
  }
  if (!statusQuery.data.enabled) {
    return (
      <div className="flex flex-col gap-4 pb-6">
        <PageHeader />
        <RedDisabledCard
          status={statusQuery.data}
          checking={statusQuery.isFetching}
          onRecheck={() => void statusQuery.refetch()}
        />
      </div>
    );
  }
  return <RedConsole />;
}
