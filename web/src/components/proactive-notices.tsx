"use client";

import * as React from "react";

import { usePathname, useRouter } from "next/navigation";

import { toast } from "sonner";

import { t } from "@/i18n";
import { api } from "@/lib/api";
import { approvalStillPending } from "@/lib/approval-notice";
import { openAssistant } from "@/lib/assistant-events";
import { subscribeLive } from "@/lib/live-events";
import { getLocalStorageValue } from "@/lib/local-storage.client";
import { inQuietHours, isTaskFinish, NOTICE_PREFS_KEY, parseNoticePrefs } from "@/lib/notice-prefs";
import type { LiveEvent } from "@/lib/types";

const BURST_MS = 8000;

// ProactiveNotices raises a toast when something needs the operator or just
// finished: a new approval request that is still pending, a worker question, a
// critical or high finding, an engagement that ended. Approvals Turbo mode, a
// block rule or the target gate already decided are not announced. Each toast
// offers the next step. Quiet hours and the on/off switch live in the dock
// (notice-prefs).
export function ProactiveNotices() {
  const router = useRouter();
  const pathname = usePathname() ?? "";
  const pathRef = React.useRef(pathname);
  pathRef.current = pathname;
  const taskStatus = React.useRef(new Map<string, string>());

  React.useEffect(() => {
    // Know where every engagement stands, so a later notice is a transition.
    api
      .tasks()
      .then(({ tasks }) => {
        for (const task of tasks) if (!taskStatus.current.has(task.id)) taskStatus.current.set(task.id, task.status);
      })
      .catch(() => undefined);
  }, []);

  React.useEffect(() => {
    let alive = true;
    // Notices of one kind that arrive close together share one toast, which
    // counts them: ten approvals at once are one "10 approvals" toast.
    const bursts = new Map<string, { count: number; at: number }>();
    const burst = (kind: string) => {
      const now = Date.now();
      const prev = bursts.get(kind);
      const count = prev && now - prev.at < BURST_MS ? prev.count + 1 : 1;
      bursts.set(kind, { count, at: now });
      return count;
    };
    const announce = (
      title: string,
      description: string,
      action?: { label: string; onClick: () => void },
      id?: string,
    ) => {
      const prefs = parseNoticePrefs(getLocalStorageValue(NOTICE_PREFS_KEY));
      if (!prefs.enabled || inQuietHours(prefs)) return;
      toast(title, { id, description, action, duration: BURST_MS });
      if (
        prefs.system &&
        typeof document !== "undefined" &&
        document.visibilityState === "hidden" &&
        typeof Notification !== "undefined" &&
        Notification.permission === "granted"
      ) {
        try {
          new Notification(title, { body: description, tag: `artex-${title}` });
        } catch {
          /* some browsers allow notifications only from a service worker */
        }
      }
    };
    const inbox = { label: t("Review"), onClick: () => openAssistant({ tab: "inbox" }) };
    const onApprovalScreen = () =>
      pathRef.current.startsWith("/inbox") || pathRef.current.startsWith("/system/intercept/approvals");

    const onEvent = (ev: LiveEvent) => {
      switch (ev.type) {
        case "approval.created": {
          if (onApprovalScreen()) return;
          const announceApproval = () => {
            if (!alive || onApprovalScreen()) return;
            const n = burst("approval");
            if (n > 1) {
              announce(
                t("{count} approvals need you", { count: n }),
                t("Agents wait for your decisions."),
                inbox,
                "notice-approval",
              );
              return;
            }
            announce(
              t("Approval needed"),
              ev.task
                ? t("An agent of engagement #{id} waits for your decision.", { id: ev.task })
                : t("An agent waits for your decision."),
              inbox,
              "notice-approval",
            );
          };
          // Author: Suhail Akhtar — Bug fix: Turbo mode, block rules and the target
          // gate decide requests without the operator; announce only a request that
          // is still pending once the automatic decision has had time to land.
          void approvalStillPending(ev.id ?? 0, (id) => api.interceptGetOne(id))
            .then((pending) => {
              if (pending) announceApproval();
            })
            .catch(() => undefined);
          return;
        }
        case "question.created": {
          const answer = { label: t("Answer"), onClick: () => openAssistant({ tab: "inbox" }) };
          const n = burst("question");
          if (n > 1) {
            announce(
              t("{count} worker questions", { count: n }),
              t("Their workers are paused until you answer."),
              answer,
              "notice-question",
            );
            return;
          }
          announce(
            t("A worker asked you a question"),
            ev.task
              ? t("Engagement #{id} is paused until you answer.", { id: ev.task })
              : t("It is paused until you answer."),
            answer,
            "notice-question",
          );
          return;
        }
        case "finding.created": {
          const sev = (ev.severity ?? "").toLowerCase();
          if (sev !== "critical" && sev !== "high") return;
          announce(
            sev === "critical" ? t("New critical finding") : t("New high finding"),
            ev.task ? t("Reported on engagement #{id}.", { id: ev.task }) : t("Reported just now."),
            ev.id
              ? { label: t("Open"), onClick: () => router.push(`/function/findings/detail?id=${ev.id}`) }
              : undefined,
          );
          return;
        }
        case "task.status": {
          if (!ev.task) return;
          const previous = taskStatus.current.get(ev.task);
          if (ev.status) taskStatus.current.set(ev.task, ev.status);
          if (ev.status === undefined && previous === undefined) taskStatus.current.set(ev.task, "created");
          if (!isTaskFinish(previous, ev.status)) return;
          const task = ev.task;
          announce(
            ev.status === "done"
              ? t("Engagement #{id} finished", { id: task })
              : ev.status === "timeout"
                ? t("Engagement #{id} reached its time limit", { id: task })
                : t("Engagement #{id} failed", { id: task }),
            t("Ask the assistant for a summary of what it found and what is left."),
            {
              label: t("Summarize"),
              onClick: () =>
                openAssistant({
                  prompt: t("Summarize engagement #{id}: what was found, what is verified, and what is left.", {
                    id: task,
                  }),
                  send: true,
                }),
            },
          );
          return;
        }
      }
    };
    const unsubscribe = subscribeLive(onEvent);
    return () => {
      alive = false;
      unsubscribe();
    };
  }, [router]);

  return null;
}
