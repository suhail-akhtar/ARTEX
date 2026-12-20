"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { BugIcon, InboxIcon, LayoutDashboardIcon, SparklesIcon, TargetIcon } from "lucide-react";

import { AttentionCount } from "@/components/attention-button";
import { useAttention } from "@/hooks/use-attention";
import { t } from "@/i18n";
import { openAssistant } from "@/lib/assistant-events";
import { cn } from "@/lib/utils";

// Pages that own the bottom of the screen (a composer, a full-height view) keep
// it: the tab bar stays away from them.
export function mobileTabBarHidden(pathname: string): boolean {
  return pathname.startsWith("/chat") || pathname.startsWith("/function/tasks/detail");
}

// MobileTabBar is the phone's navigation: the assistant first, then what needs
// you, the dashboard, engagements and findings. Hidden from md up, where the
// sidebar and the floating assistant button do the same.
export function MobileTabBar() {
  const pathname = usePathname() ?? "";
  const { data } = useAttention();
  if (mobileTabBarHidden(pathname)) return null;
  const waiting = data?.counts.total ?? 0;
  const item = "flex flex-1 flex-col items-center justify-center gap-0.5 py-1.5 text-[10px] font-medium";
  const active = (prefix: string) => pathname.startsWith(prefix);
  return (
    <nav
      aria-label={t("Main")}
      className="fixed inset-x-0 bottom-0 z-40 flex border-t bg-background/95 pb-[env(safe-area-inset-bottom)] backdrop-blur md:hidden"
    >
      <button type="button" onClick={() => openAssistant()} className={cn(item, "text-primary")}>
        <SparklesIcon className="size-5" />
        {t("Assistant")}
      </button>
      <Link href="/inbox" className={cn(item, active("/inbox") ? "text-brand-strong" : "text-muted-foreground")}>
        <span className="relative">
          <InboxIcon className="size-5" />
          <AttentionCount count={waiting} className="absolute -top-1.5 -right-3" />
        </span>
        {t("Needs you")}
      </Link>
      <Link
        href="/dashboard"
        className={cn(item, active("/dashboard") ? "text-brand-strong" : "text-muted-foreground")}
      >
        <LayoutDashboardIcon className="size-5" />
        {t("Home")}
      </Link>
      <Link
        href="/function/tasks"
        className={cn(item, active("/function/tasks") ? "text-brand-strong" : "text-muted-foreground")}
      >
        <TargetIcon className="size-5" />
        {t("Engagements")}
      </Link>
      <Link
        href="/function/findings"
        className={cn(item, active("/function/findings") ? "text-brand-strong" : "text-muted-foreground")}
      >
        <BugIcon className="size-5" />
        {t("Findings")}
      </Link>
    </nav>
  );
}
