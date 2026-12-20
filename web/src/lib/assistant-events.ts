// Opening the assistant dock from anywhere in the console.

export const ASSISTANT_OPEN_EVENT = "artex:assistant-open";

export interface AssistantOpenDetail {
  // Text for the composer.
  prompt?: string;
  // Send it at once instead of leaving it in the composer.
  send?: boolean;
  // Open on this tab (default chat).
  tab?: "chat" | "inbox" | "activity" | "notes";
}

export function openAssistant(detail: AssistantOpenDetail = {}) {
  window.dispatchEvent(new CustomEvent<AssistantOpenDetail>(ASSISTANT_OPEN_EVENT, { detail }));
}
