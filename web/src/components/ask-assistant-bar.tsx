"use client";

import * as React from "react";

import { InboxIcon, SendIcon, SparklesIcon } from "lucide-react";

import { AttentionCount } from "@/components/attention-button";
import { Button } from "@/components/ui/button";
import { useAttention } from "@/hooks/use-attention";
import { t } from "@/i18n";
import { openAssistant } from "@/lib/assistant-events";

// AskAssistantBar puts the assistant at the top of a page: type a question or
// an order and it opens the dock with it sent.
export function AskAssistantBar() {
  const [text, setText] = React.useState("");
  const { data } = useAttention();
  const waiting = data?.counts.total ?? 0;
  const ask = () => {
    const prompt = text.trim();
    openAssistant(prompt ? { prompt, send: true } : {});
    setText("");
  };
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-xl border bg-card p-2 shadow-sm">
      <form
        className="flex min-w-0 flex-1 items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          ask();
        }}
      >
        <SparklesIcon className="ml-1 size-4 shrink-0 text-primary" />
        <input
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder={t(
            'Ask or tell the assistant anything — "test shop.example.com for auth bugs", "what needs me?"',
          )}
          className="h-9 min-w-0 flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground"
          aria-label={t("Ask the assistant")}
        />
        <Button type="submit" size="sm">
          <SendIcon />
          {t("Ask")}
        </Button>
      </form>
      {waiting > 0 ? (
        // Phones have the same button in the tab bar.
        <Button size="sm" variant="outline" className="max-md:hidden" onClick={() => openAssistant({ tab: "inbox" })}>
          <InboxIcon />
          {t("Needs you")}
          <AttentionCount count={waiting} />
        </Button>
      ) : null}
    </div>
  );
}
