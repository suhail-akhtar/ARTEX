import { t } from "@/i18n";

// Plain names for the console's most common changes, keyed by route pattern
// (the action log records the pattern, not the request body).
const LABELS: Record<string, () => string> = {
  "POST /api/tasks": () => t("Started an engagement"),
  "PATCH /api/tasks/{id}": () => t("Edited an engagement"),
  "DELETE /api/tasks/{id}": () => t("Deleted an engagement"),
  "POST /api/tasks/{id}/archive": () => t("Archived an engagement"),
  "POST /api/tasks/{id}/control": () => t("Paused, resumed or stopped an engagement"),
  "POST /api/tasks/control/batch": () => t("Paused, resumed or stopped engagements"),
  "POST /api/tasks/{id}/extend": () => t("Gave an engagement more time"),
  "DELETE /api/tasks/{id}/timeout": () => t("Removed an engagement's time limit"),
  "POST /api/tasks/{id}/scope": () => t("Added scope"),
  "DELETE /api/tasks/{id}/scope/{sid}": () => t("Removed scope"),
  "POST /api/companies/{id}/scope": () => t("Added company scope"),
  "POST /api/tasks/{id}/goals": () => t("Added a goal"),
  "POST /api/tasks/{id}/constraints": () => t("Added a constraint"),
  "POST /api/tasks/{id}/intents/{iid}/rerun": () => t("Reran a worker"),
  "POST /api/tasks/{id}/intents/{iid}/messages": () => t("Messaged a worker"),
  "POST /api/tasks/{id}/intents/{iid}/control": () => t("Paused or resumed a worker"),
  "POST /api/tasks/{id}/target-pins/{pid}/revoke": () => t("Revoked an approved target"),
  "POST /api/intercept/pending/{id}/decide": () => t("Decided an approval"),
  "POST /api/intercept/pending/batch-decide": () => t("Decided approvals"),
  "POST /api/intercept/pending/{id}/always-allow": () => t("Always allowed a request"),
  "POST /api/exploration/findings/{id}/retests": () => t("Retested a finding"),
  "PATCH /api/exploration/findings/{id}": () => t("Edited a finding"),
  "POST /api/exploration/findings/bulk-status": () => t("Changed finding statuses"),
  "POST /api/assistant/proposals/{id}/confirm": () => t("Confirmed a proposal"),
  "POST /api/assistant/proposals/{id}/dismiss": () => t("Dismissed a proposal"),
  "POST /api/assistant/notes": () => t("Saved a note for the assistant"),
  "DELETE /api/assistant/notes/{id}": () => t("Deleted an assistant note"),
  "POST /api/assistant/actions/{id}/undo": () => t("Undid an assistant step"),
  "POST /api/llm/profiles": () => t("Added an LLM profile"),
  "POST /api/llm/profiles/active": () => t("Switched the active LLM profile"),
  "POST /api/intercept/rules": () => t("Added an approval rule"),
};

export function actionLabel(action: string, summary?: string): string {
  if (summary) return summary;
  return LABELS[action]?.() ?? action;
}
