"use client";

import { useEffect, useRef, useState } from "react";

import { liveConnected, matchesLive, subscribeLive, subscribeLiveStatus } from "@/lib/live-events";
import { setVisibleInterval } from "@/lib/polling";

interface LiveRefreshOptions {
  // Only notices for this task or conversation (others of the same type are ignored).
  task?: string;
  conv?: number;
  // Coalesce a burst of notices into one refresh.
  debounceMs?: number;
  // Poll at this interval while the live stream is down. 0 = no fallback.
  fallbackMs?: number;
  // Refresh at this interval even while live (for clocks such as countdowns). 0 = never.
  safetyMs?: number;
  enabled?: boolean;
}

// useLiveRefresh calls refresh when a matching change notice arrives, and
// polls while the live stream is unavailable. It returns whether the stream is up.
export function useLiveRefresh(
  types: readonly string[],
  refresh: () => unknown | Promise<unknown>,
  { task, conv, debounceMs = 300, fallbackMs = 10000, safetyMs = 0, enabled = true }: LiveRefreshOptions = {},
): boolean {
  const [live, setLive] = useState(liveConnected);
  const refreshRef = useRef(refresh);
  refreshRef.current = refresh;
  const typesKey = types.join(",");

  useEffect(() => {
    if (!enabled) return;
    const typeList = typesKey.split(",").filter(Boolean);
    let timer: ReturnType<typeof setTimeout> | undefined;
    const unsubscribe = subscribeLive((event) => {
      if (!matchesLive(event, typeList, { task, conv })) return;
      clearTimeout(timer);
      timer = setTimeout(() => void refreshRef.current(), debounceMs);
    });
    const unsubscribeStatus = subscribeLiveStatus(setLive);
    setLive(liveConnected());
    return () => {
      clearTimeout(timer);
      unsubscribe();
      unsubscribeStatus();
    };
  }, [typesKey, task, conv, debounceMs, enabled]);

  useEffect(() => {
    if (!enabled) return;
    const interval = live ? safetyMs : fallbackMs;
    if (!interval) return;
    return setVisibleInterval(() => refreshRef.current(), interval);
  }, [live, fallbackMs, safetyMs, enabled]);

  return live;
}
