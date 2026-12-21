"use client";

import * as React from "react";

import { ExplorationGraph } from "@/components/exploration-graph";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { Edge, TaskNode } from "@/lib/types";

export function GraphTab({ taskId }: { taskId: string }) {
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  // Author: Suhail Akhtar — enhancement: track first-load and error so a load
  // failure shows an error + Retry rather than the graph's "No exploration
  // data" empty hint, and the first fetch shows a spinner instead of the same
  // empty hint. `loaded` flips once the first fetch settles.
  const [loaded, setLoaded] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [reloadKey, setReloadKey] = React.useState(0);
  // Signature of the previous graph data: polling skips setState on identical data to avoid
  // rebuilding the whole graph (so dragging is not jarred by the 20s poll). Only render-affecting fields count.
  const sigRef = React.useRef("");
  const loadedRef = React.useRef(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey is an explicit manual Retry trigger.
  React.useEffect(() => {
    let cancelled = false;
    sigRef.current = ""; // task switch: force the next refresh
    loadedRef.current = false;
    setLoaded(false);
    setError(null);
    const load = () => {
      api
        .explorationGraph(taskId)
        .then((g) => {
          if (cancelled) return;
          const ns = g.nodes ?? [];
          const es = g.edges ?? [];
          const sig = JSON.stringify([
            ns.map((n) => [n.id, n.type, n.state, n.priority, n.payload]),
            es.map((e) => [e.src, e.dst, e.rel]),
          ]);
          setError(null);
          loadedRef.current = true;
          setLoaded(true);
          if (sig === sigRef.current) return; // unchanged → do not rebuild
          sigRef.current = sig;
          setNodes(ns);
          setEdges(es);
        })
        .catch((e) => {
          if (cancelled) return;
          // After a successful load, keep the last good data on a transient
          // poll failure; only surface the error when nothing has loaded yet.
          if (!loadedRef.current) setError((e as Error).message || t("Could not load the graph"));
          setLoaded(true);
        });
    };
    load();
    const stopPolling = setVisibleInterval(load, 20000);
    return () => {
      cancelled = true;
      stopPolling();
    };
  }, [taskId, reloadKey]);

  if (!loaded) {
    return (
      <Card>
        <CardContent className="flex h-[72vh] items-center justify-center gap-2 text-muted-foreground">
          <Spinner className="size-4" /> {t("Loading…")}
        </CardContent>
      </Card>
    );
  }

  if (error) {
    return (
      <Card>
        <CardContent className="flex h-[72vh] flex-col items-center justify-center gap-3 p-6 text-center">
          <p className="text-muted-foreground">{t("Could not load the graph: {error}", { error })}</p>
          <Button variant="outline" onClick={() => setReloadKey((k) => k + 1)}>
            {t("Retry")}
          </Button>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardContent className="p-0">
        <ExplorationGraph nodes={nodes} edges={edges} className="h-[72vh]" />
      </CardContent>
    </Card>
  );
}
