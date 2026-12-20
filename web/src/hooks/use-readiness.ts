"use client";

import * as React from "react";

import { useAssistantState } from "@/hooks/use-assistant-state";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { LLMProfile, Settings } from "@/lib/types";

// What has to be true before an engagement runs well, read from endpoints the
// panel already serves: model profiles, settings, the target-gate posture and
// the startup isolation self-test. Used by Setup & health and the Command Center.

export type ReadinessState = "ok" | "warn" | "todo";

export interface ReadinessCheck {
  id: "model" | "isolation" | "traffic" | "retention" | "approvals" | "gate" | "first";
  title: string;
  detail: string;
  state: ReadinessState;
  // Where to fix or review it.
  href: string;
  action: string;
  // Part of the "Get ARTEX ready" checklist (the rest are health rows).
  setup: boolean;
}

interface Sources {
  profiles: LLMProfile[] | null;
  settings: Settings | null;
  posture: { ungated: number; turbo: number } | null;
  isolation: { mode: "isolated" | "degraded"; reason?: string } | null;
  loaded: boolean;
}

export function useReadiness() {
  const { data: state } = useAssistantState();
  const [src, setSrc] = React.useState<Sources>({
    profiles: null,
    settings: null,
    posture: null,
    isolation: null,
    loaded: false,
  });

  const load = React.useCallback(async () => {
    const [profiles, settings, posture, health] = await Promise.allSettled([
      api.llmProfiles(),
      api.settings(),
      api.targetGatePosture(),
      api.health(),
    ]);
    setSrc({
      profiles: profiles.status === "fulfilled" ? profiles.value : null,
      settings: settings.status === "fulfilled" ? settings.value : null,
      posture:
        posture.status === "fulfilled"
          ? { ungated: posture.value.ungated_unfinished_tasks, turbo: posture.value.turbo_unfinished_tasks ?? 0 }
          : null,
      isolation: health.status === "fulfilled" ? (health.value.isolation ?? null) : null,
      loaded: true,
    });
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const checks = React.useMemo<ReadinessCheck[]>(() => {
    const out: ReadinessCheck[] = [];
    const { profiles, settings, posture, isolation } = src;

    if (profiles) {
      const active = profiles.find((p) => p.is_default);
      out.push({
        id: "model",
        setup: true,
        state: profiles.length > 0 ? "ok" : "todo",
        title: profiles.length > 0 ? t("A model is connected") : t("Connect a model"),
        detail:
          profiles.length > 0
            ? t("{name} (active) · {count} profiles", {
                name: active?.name ?? profiles[0].name,
                count: profiles.length,
              })
            : t("Add an OpenAI- or Anthropic-compatible endpoint the agents can use."),
        href: "/system/llm",
        action: t("Manage models"),
      });
    }

    out.push({
      id: "isolation",
      setup: true,
      state: isolation?.mode === "degraded" ? "warn" : "ok",
      title: isolation?.mode === "degraded" ? t("Agent isolation is degraded") : t("Agent isolation is on"),
      detail:
        isolation?.mode === "degraded"
          ? isolation.reason || t("Agent shells and tools run with the server's identity.")
          : t("Agent shells and tools run apart from the server's keys and database."),
      href: "/system/settings",
      action: t("Details"),
    });

    if (settings) {
      out.push({
        id: "traffic",
        setup: true,
        state: settings.traffic_capture ? "ok" : "todo",
        title: settings.traffic_capture ? t("Traffic capture is on") : t("Turn on traffic capture"),
        detail: settings.traffic_capture
          ? t("Findings can bind the request and response that prove them.")
          : t("Without it, findings cannot carry captured evidence."),
        href: "/system/settings",
        action: t("Settings"),
      });
      const days = settings.traffic_retention_days ?? 0;
      out.push({
        id: "retention",
        setup: false,
        state: days > 0 ? "ok" : "warn",
        title:
          days > 0 ? t("Traffic is kept for {count} days", { count: days }) : t("Captured traffic is kept forever"),
        detail:
          days > 0
            ? t("Older exchanges are pruned; findings keep their own evidence.")
            : t("A retention window keeps the disk under control; findings keep their own evidence."),
        href: "/system/settings",
        action: days > 0 ? t("Settings") : t("Set a window"),
      });
    }

    if (posture) {
      out.push({
        id: "approvals",
        setup: true,
        state: posture.turbo > 0 ? "warn" : "ok",
        title:
          posture.turbo > 0
            ? t("Turbo is on in {count} engagements", { count: posture.turbo })
            : t("Approvals ask you first"),
        detail:
          posture.turbo > 0
            ? t("Turbo accepts their approval requests without asking you.")
            : t("No unfinished engagement auto-approves its requests."),
        href: "/function/tasks",
        action: t("Review"),
      });
      out.push({
        id: "gate",
        setup: false,
        state: posture.ungated > 0 ? "warn" : "ok",
        title:
          posture.ungated > 0
            ? t("{count} engagements run without the target gate", { count: posture.ungated })
            : t("The target gate is on everywhere"),
        detail:
          posture.ungated > 0
            ? t("Their agents can contact a new target without asking you.")
            : t("Every unfinished engagement asks before contacting a new target."),
        href: "/function/tasks",
        action: t("Review"),
      });
    }

    if (state) {
      const total = Object.values(state.engagements.counts).reduce((a, b) => a + b, 0);
      out.push({
        id: "first",
        setup: true,
        state: total > 0 ? "ok" : "todo",
        title: total > 0 ? t("You have run an engagement") : t("Run your first engagement"),
        detail:
          total > 0
            ? t("{count} engagements in the list.", { count: total })
            : t("Type a target in the Command Center and confirm the scope."),
        href: total > 0 ? "/function/tasks" : "/dashboard",
        action: total > 0 ? t("Engagements") : t("Open Command Center"),
      });
    }
    return out;
  }, [src, state]);

  return { checks, loaded: src.loaded, reload: load };
}
