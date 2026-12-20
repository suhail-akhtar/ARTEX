// Preferences for the console's live notices (the toasts the assistant raises
// for new approvals, worker questions, serious findings and finished
// engagements). Stored per browser.

export interface NoticePrefs {
  enabled: boolean;
  // Quiet hours, local time "HH:MM". Equal values mean no quiet hours.
  quietFrom: string;
  quietTo: string;
  // Also raise a system notification while the tab is in the background.
  system: boolean;
}

export const NOTICE_PREFS_KEY = "artex.notices";
// No quiet hours until the operator sets some.
export const DEFAULT_NOTICE_PREFS: NoticePrefs = { enabled: true, quietFrom: "00:00", quietTo: "00:00", system: false };

const HHMM = /^([01]\d|2[0-3]):([0-5]\d)$/;

export function parseNoticePrefs(raw: string | null | undefined): NoticePrefs {
  if (!raw) return { ...DEFAULT_NOTICE_PREFS };
  try {
    const v = JSON.parse(raw) as Partial<NoticePrefs>;
    return {
      enabled: typeof v.enabled === "boolean" ? v.enabled : DEFAULT_NOTICE_PREFS.enabled,
      quietFrom:
        typeof v.quietFrom === "string" && HHMM.test(v.quietFrom) ? v.quietFrom : DEFAULT_NOTICE_PREFS.quietFrom,
      quietTo: typeof v.quietTo === "string" && HHMM.test(v.quietTo) ? v.quietTo : DEFAULT_NOTICE_PREFS.quietTo,
      system: typeof v.system === "boolean" ? v.system : DEFAULT_NOTICE_PREFS.system,
    };
  } catch {
    return { ...DEFAULT_NOTICE_PREFS };
  }
}

function minutes(hhmm: string): number {
  const m = HHMM.exec(hhmm);
  return m ? Number(m[1]) * 60 + Number(m[2]) : 0;
}

// inQuietHours reports whether now falls in [from, to), across midnight when
// from is later than to.
export function inQuietHours(prefs: NoticePrefs, now: Date = new Date()): boolean {
  const from = minutes(prefs.quietFrom);
  const to = minutes(prefs.quietTo);
  if (from === to) return false;
  const cur = now.getHours() * 60 + now.getMinutes();
  return from < to ? cur >= from && cur < to : cur >= from || cur < to;
}

export const TERMINAL_TASK_STATUSES = new Set(["done", "failed", "timeout"]);

// isTaskFinish reports whether a task.status notice moves a task into a
// terminal state, given the last status this page saw for it.
export function isTaskFinish(previous: string | undefined, next: string | undefined): boolean {
  if (!next || !TERMINAL_TASK_STATUSES.has(next)) return false;
  return previous !== undefined && !TERMINAL_TASK_STATUSES.has(previous);
}
