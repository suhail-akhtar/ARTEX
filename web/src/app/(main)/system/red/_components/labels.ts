// Author: Suhail Akhtar
// Enhancement: translated labels for the Red team console. Every t() call takes a
// literal key so the i18n check can see it.

import { t } from "@/i18n";
import type {
  RedActionState,
  RedAutonomy,
  RedFormError,
  RedOutcome,
  RedRisk,
  RedRoEStatus,
  RedScopeError,
} from "@/lib/red-team";

export function riskLabel(risk: RedRisk): string {
  switch (risk) {
    case "R0":
      return t("R0 · Read-only discovery");
    case "R1":
      return t("R1 · Safe validation");
    case "R2":
      return t("R2 · Credential access / privilege escalation");
    case "R3":
      return t("R3 · Lateral / persistence / collection");
    default:
      return t("R4 · Impact / exfiltration (never allowed)");
  }
}

export function riskHint(risk: RedRisk): string {
  switch (risk) {
    case "R0":
      return t("Read-only discovery; allowed automatically within scope at L1–L3, approval required at L0.");
    case "R1":
      return t("Safe validation that does not change target state; allowed automatically within scope at L1–L3.");
    case "R2":
      return t("Requires a matching, unexpired operator approval for this target, risk class and technique.");
    case "R3":
      return t(
        "Requires a matching operator approval plus a cleanup plan and a future cleanup expiry within the RoE window.",
      );
    default:
      return t("Impact and exfiltration are never allowed by this module.");
  }
}

export function autonomyLabel(level: RedAutonomy): string {
  switch (level) {
    case "L0_manual":
      return t("L0 · Manual");
    case "L1_assist":
      return t("L1 · Assist");
    case "L2_gated":
      return t("L2 · Gated");
    default:
      return t("L3 · Bounded");
  }
}

export function autonomyHint(level: RedAutonomy): string {
  switch (level) {
    case "L0_manual":
      return t("Every action requires operator approval.");
    case "L1_assist":
    case "L2_gated":
      return t("R0 and R1 are allowed automatically within scope; R2 and R3 require operator approval.");
    default:
      return t("Allowed only when lab=true; R2 and R3 still require operator approval in this phase.");
  }
}

export function roeStatusLabel(status: RedRoEStatus): string {
  switch (status) {
    case "active":
      return t("Active");
    case "revoked":
      return t("Revoked");
    default:
      return t("Draft");
  }
}

export function actionStateLabel(state: RedActionState): string {
  switch (state) {
    case "approved":
      return t("Approved");
    case "awaiting_approval":
      return t("Awaiting approval");
    default:
      return t("Denied");
  }
}

export function outcomeLabel(outcome: RedOutcome): string {
  switch (outcome) {
    case "allow":
      return t("Allowed");
    case "require_approval":
      return t("Needs approval");
    default:
      return t("Denied");
  }
}

export function ttlLabel(id: string): string {
  switch (id) {
    case "5m":
      return t("5 minutes");
    case "15m":
      return t("15 minutes");
    case "1h":
      return t("1 hour");
    case "4h":
      return t("4 hours");
    default:
      return t("24 hours");
  }
}

const MAX_SCOPE_ERRORS_SHOWN = 4;

export function scopeErrorMessage(e: RedScopeError): string {
  const vars = { line: e.line, text: e.text };
  switch (e.code) {
    case "format":
      return t("Line {line}: expected kind:value, got “{text}”.", vars);
    case "kind":
      return t("Line {line}: unknown kind in “{text}”; use domain, ip or cidr.", vars);
    case "domain":
      return t("Line {line}: “{text}” is not a valid domain name.", vars);
    case "ip":
      return t("Line {line}: “{text}” is not a valid IP address.", vars);
    default:
      return t("Line {line}: “{text}” is not a valid CIDR range.", vars);
  }
}

// formErrorMessages returns the lines to show under a field.
export function formErrorMessages(e: RedFormError): string[] {
  switch (e.code) {
    case "required":
      return [t("This field is required.")];
    case "invalid_date":
      return [t("Enter a valid date and time.")];
    case "window_order":
      return [t("The window must end after it starts.")];
    case "invalid_number":
      return [
        e.field === "max_hosts" ? t("Enter a whole number of 1 or more.") : t("Enter a whole number of 0 or more."),
      ];
    case "scope_required":
      return [t("Add at least one entry, one per line, as kind:value.")];
    case "risk_required":
      return [t("Select at least one allowed risk.")];
    default: {
      const scope = e.scope ?? [];
      const shown = scope.slice(0, MAX_SCOPE_ERRORS_SHOWN).map(scopeErrorMessage);
      const more = scope.length - shown.length;
      if (more > 0) shown.push(t("…and {count} more lines with problems.", { count: more }));
      return shown;
    }
  }
}
