"use client";

import { useCallback, useSyncExternalStore } from "react";

import { useLiveRefresh } from "@/hooks/use-live-refresh";
import { api } from "@/lib/api";
import type { AssistantState } from "@/lib/types";

// One shared copy of GET /api/assistant/state (engagements by state, findings
// waiting for triage, model tokens today, health) for the nav counts and the
// Command Center. Same pattern as use-attention: the first subscriber fetches,
// a live notice refetches once for everyone.

interface AssistantStateStore {
  data: AssistantState | null;
  error: string | null;
}

let state: AssistantStateStore = { data: null, error: null };
const subscribers = new Set<() => void>();
let inflight: Promise<void> | null = null;
let again = false;

function emit() {
  for (const fn of subscribers) fn();
}

export function refreshAssistantState(): Promise<void> {
  if (inflight !== null) {
    again = true;
    return inflight;
  }
  inflight = api
    .assistantState()
    .then(
      (data) => {
        state = { data, error: null };
      },
      (error: unknown) => {
        state = { data: state.data, error: (error as Error).message || "error" };
      },
    )
    .finally(() => {
      inflight = null;
      emit();
      if (again) {
        again = false;
        void refreshAssistantState();
      }
    });
  return inflight;
}

function subscribe(fn: () => void) {
  subscribers.add(fn);
  if (subscribers.size === 1 && !state.data) void refreshAssistantState();
  return () => {
    subscribers.delete(fn);
  };
}

const getSnapshot = () => state;
const getServerSnapshot = (): AssistantStateStore => ({ data: null, error: null });

const STATE_EVENTS = ["task.status", "intent.status", "approval.*", "scope.changed", "question.created"] as const;

export function useAssistantState() {
  const snapshot = useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
  const refresh = useCallback(() => refreshAssistantState(), []);
  return { ...snapshot, refresh };
}

// AssistantStateLive keeps the shared copy current; mount it once in the shell.
// Findings have no live notice, so it also refreshes every minute.
export function AssistantStateLive() {
  useLiveRefresh(STATE_EVENTS, refreshAssistantState, { debounceMs: 600, fallbackMs: 20000, safetyMs: 60000 });
  return null;
}
