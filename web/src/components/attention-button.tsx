"use client";

import * as React from "react";

import Link from "next/link";

import { InboxIcon } from "lucide-react";

import { AttentionInbox } from "@/components/attention-inbox";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { useAttention } from "@/hooks/use-attention";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

// AttentionCount is the number badge used wherever "Needs you" is shown.
export function AttentionCount({ count, className }: { count: number; className?: string }) {
  if (count <= 0) return null;
  return (
    <span
      className={cn(
        "flex h-4.5 min-w-[18px] items-center justify-center rounded-full bg-warning px-1 font-semibold text-[10px] text-warning-foreground leading-none shadow-sm ring-1 ring-warning/40",
        className,
      )}
    >
      {count > 99 ? "99+" : count}
    </span>
  );
}

// AttentionButton opens the "Needs you" inbox in a side sheet from the header.
export function AttentionButton() {
  const { data } = useAttention();
  const [open, setOpen] = React.useState(false);
  const total = data?.counts.total ?? 0;
  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <Button
        variant="ghost"
        size="sm"
        className="relative gap-1.5"
        onClick={() => setOpen(true)}
        aria-label={total ? t("Needs you: {count} waiting", { count: total }) : t("Needs you")}
      >
        <InboxIcon />
        <span className="hidden sm:inline">{t("Needs you")}</span>
        <AttentionCount count={total} className="sm:static absolute -top-0.5 -right-0.5" />
      </Button>
      <SheetContent side="right" className="w-full gap-0 sm:max-w-lg data-[side=right]:sm:max-w-lg">
        <SheetHeader className="border-b">
          <SheetTitle>{t("Needs you")}</SheetTitle>
          <SheetDescription>
            <Link href="/inbox" onClick={() => setOpen(false)} className="hover:underline">
              {t("Open as a page")}
            </Link>
          </SheetDescription>
        </SheetHeader>
        <div className="min-h-0 flex-1 overflow-y-auto p-4">
          <AttentionInbox onNavigate={() => setOpen(false)} />
        </div>
      </SheetContent>
    </Sheet>
  );
}
