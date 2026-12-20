import type { LiveEvent } from "@/lib/types";

// matchesLive reports whether event concerns a listener that watches the given
// event types (a trailing ".*" matches a prefix) and, optionally, one task or
// conversation. hello / resync always match: they mean "refetch".
export function matchesLive(
  event: LiveEvent,
  types: readonly string[],
  scope?: { task?: string; conv?: number },
): boolean {
  if (event.type === "hello" || event.type === "resync") return true;
  const typeOK = types.some((t) => (t.endsWith(".*") ? event.type.startsWith(t.slice(0, -1)) : event.type === t));
  if (!typeOK) return false;
  if (scope?.task && event.task && event.task !== scope.task) return false;
  if (scope?.conv && event.conv && event.conv !== scope.conv) return false;
  return true;
}
