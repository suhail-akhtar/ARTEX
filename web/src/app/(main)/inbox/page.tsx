"use client";

import { InboxIcon } from "lucide-react";

import { AttentionInbox } from "@/components/attention-inbox";
import { useAttention } from "@/hooks/use-attention";
import { t } from "@/i18n";

export default function InboxPage() {
  const { data } = useAttention();
  const total = data?.counts.total ?? 0;
  return (
    <div className="mx-auto w-full max-w-3xl space-y-4">
      <div className="flex items-center gap-2">
        <InboxIcon className="size-5 text-muted-foreground" />
        <h1 className="font-semibold text-xl">{t("Needs you")}</h1>
        {total > 0 ? (
          <span className="text-muted-foreground text-sm">{t("{count} waiting", { count: total })}</span>
        ) : null}
      </div>
      <p className="text-muted-foreground text-sm">
        {t(
          "Everything waiting for an operator, across every engagement and chat. Answer it here or open it where it came from.",
        )}
      </p>
      <AttentionInbox />
    </div>
  );
}
