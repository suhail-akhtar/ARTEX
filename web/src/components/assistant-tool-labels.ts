import { t } from "@/i18n";

// Plain-language names for the tools an assistant or main agent calls, shown in
// chat instead of the raw tool id (which stays visible beside it).
const LABELS: Record<string, () => string> = {
  get_app_state: () => t("Read the console state"),
  list_attention: () => t("Checked what needs you"),
  list_recent_actions: () => t("Read recent actions"),
  search_platform: () => t("Searched the platform"),
  navigate: () => t("Prepared a link"),
  propose_approval_decision: () => t("Prepared an approval decision"),
  propose_extend_task: () => t("Prepared more time for an engagement"),
  propose_remember: () => t("Prepared a note to remember"),
  propose_rerun_worker: () => t("Prepared a worker rerun"),
  propose_resume_task: () => t("Prepared resuming an engagement"),
  propose_retest_finding: () => t("Prepared a retest"),
  propose_scope: () => t("Prepared a scope change"),
  propose_start_engagement: () => t("Prepared a new engagement"),
  propose_worker_reply: () => t("Prepared a reply to a worker"),
  Bash: () => t("Ran a command"),
  WebFetch: () => t("Fetched a page"),
  RawHTTP: () => t("Sent an HTTP request"),
  Read: () => t("Read a file"),
  Write: () => t("Wrote a file"),
  Edit: () => t("Edited a file"),
  Glob: () => t("Listed files"),
  Grep: () => t("Searched files"),
  web_search: () => t("Searched the web"),
  traffic_search: () => t("Searched captured traffic"),
  traffic_get: () => t("Read a captured exchange"),
  report_finding: () => t("Reported a finding"),
};

// toolLabel returns the plain-language label of a tool, or its id made readable
// ("list_assets" → "List assets") when it has none.
export function toolLabel(tool: string): string {
  const known = LABELS[tool];
  if (known) return known();
  const words = tool
    .replace(/^mcp__/, "")
    .replace(/[_-]+/g, " ")
    .trim();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : t("Tool");
}
