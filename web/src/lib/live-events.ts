// One live stream for the whole console (GET /api/events). Pages subscribe to
// the change notices they care about instead of polling on a timer; while the
// stream is down they fall back to polling (useLiveRefresh).
//
// The stream carries notices, never data: a listener refetches what it shows.
// "hello" (connected) and "resync" (the server lost notices) match every filter.

import { openSSE } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import type { SSEStream } from "@/lib/sse";
import type { LiveEvent } from "@/lib/types";

export { matchesLive } from "@/lib/live-match";

type Listener = (event: LiveEvent) => void;
type StatusListener = (connected: boolean) => void;

const listeners = new Set<Listener>();
const statusListeners = new Set<StatusListener>();
let stream: SSEStream | null = null;
let connected = false;
let closeTimer: ReturnType<typeof setTimeout> | undefined;

// Close the stream shortly after the last listener leaves, so a page change
// (unmount, then mount) keeps the one connection.
const CLOSE_GRACE_MS = 5000;

function setConnected(next: boolean) {
  if (connected === next) return;
  connected = next;
  for (const fn of statusListeners) fn(next);
}

function dispatch(event: LiveEvent) {
  for (const fn of [...listeners]) {
    try {
      fn(event);
    } catch {
      // One failing listener must not stop the others.
    }
  }
}

function ensureStream() {
  clearTimeout(closeTimer);
  closeTimer = undefined;
  if (stream || MOCK || typeof window === "undefined") return;
  const es = openSSE("/api/events");
  es.onmessage = (message) => {
    let event: LiveEvent;
    try {
      event = JSON.parse(message.data) as LiveEvent;
    } catch {
      return;
    }
    if (!event || typeof event.type !== "string") return;
    if (event.type === "hello") setConnected(true);
    dispatch(event);
  };
  es.onerror = () => setConnected(false);
  stream = es;
}

function releaseStream() {
  if (listeners.size || statusListeners.size) return;
  clearTimeout(closeTimer);
  closeTimer = setTimeout(() => {
    if (listeners.size || statusListeners.size) return;
    stream?.close();
    stream = null;
    setConnected(false);
  }, CLOSE_GRACE_MS);
}

export function subscribeLive(fn: Listener): () => void {
  listeners.add(fn);
  ensureStream();
  return () => {
    listeners.delete(fn);
    releaseStream();
  };
}

export function subscribeLiveStatus(fn: StatusListener): () => void {
  statusListeners.add(fn);
  ensureStream();
  return () => {
    statusListeners.delete(fn);
    releaseStream();
  };
}

export function liveConnected(): boolean {
  return connected;
}
