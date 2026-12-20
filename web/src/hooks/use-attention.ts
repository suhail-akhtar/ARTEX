"use client";

import { useCallback, useSyncExternalStore } from "react";

import { useLiveRefresh } from "@/hooks/use-live-refresh";
import { api } from "@/lib/api";
import type { AttentionSnapshot } from "@/lib/types";

// One shared copy of GET /api/attention for every badge, inbox and dock on the
// page: each consumer subscribes, the first fetch is shared, and a live notice
// refetches it once for all of them.

interface AttentionStore {
  data: AttentionSnapshot | null;
  error: string | null;
}

let state: AttentionStore = { data: null, error: null };
const subscribers = new Set<() => void>();
let inflight: Promise<void> | null = null;
let again = false;

function emit() {
  for (const fn of subscribers) fn();
}

export function refreshAttention(): Promise<void> {
  if (inflight !== null) {
    // A notice arrived during a fetch: run once more after it, so the last
    // change is never missed.
    again = true;
    return inflight;
  }
  inflight = api
    .attention()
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
        void refreshAttention();
      }
    });
  return inflight;
}

function subscribe(fn: () => void) {
  subscribers.add(fn);
  if (subscribers.size === 1 && !state.data) void refreshAttention();
  return () => {
    subscribers.delete(fn);
  };
}

const getSnapshot = () => state;
const getServerSnapshot = (): AttentionStore => ({ data: null, error: null });

const ATTENTION_EVENTS = [
  "approval.*",
  "scope.changed",
  "question.created",
  "intent.status",
  "proposal.changed",
  "task.status",
] as const;

// useAttention returns the shared copy of what waits for the operator.
export function useAttention() {
  const snapshot = useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
  const refresh = useCallback(() => refreshAttention(), []);
  return { ...snapshot, refresh };
}

// AttentionLive keeps the shared copy fresh. The main layout mounts it once:
// a second live subscriber would only fetch twice per change.
export function AttentionLive() {
  useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
  // A safety refresh each minute keeps "times out in" honest even when quiet.
  useLiveRefresh(ATTENTION_EVENTS, refreshAttention, { debounceMs: 400, fallbackMs: 15000, safetyMs: 60000 });
  return null;
}
