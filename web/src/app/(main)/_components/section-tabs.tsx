"use client";

import Link from "next/link";

import { t } from "@/i18n";
import { cn } from "@/lib/utils";
import { navItemForPath } from "@/navigation/sidebar/sidebar-items";

function trimSlash(path: string) {
  return path.length > 1 ? path.replace(/\/+$/, "") : path;
}

// SectionTabs links the pages one nav item stands for (Agents and the skill
// library, notification channels and the chat bot, …). Each page keeps its own
// route and content; the tabs only move between them.
export function SectionTabs({ pathname }: { pathname: string }) {
  const item = navItemForPath(pathname);
  if (!item?.related?.length) return null;
  const path = trimSlash(pathname);
  const tabs = [{ id: item.id, title: item.tabTitle ?? item.title, url: item.url }, ...item.related];
  return (
    // Pages that drop the content padding (data-content-padding=false) get the
    // tabs' own padding instead, so the tabs never touch the edge.
    <nav
      aria-label={t("Section")}
      className="-mt-1 mb-4 overflow-x-auto border-b md:-mt-2 [:has(>[data-content-padding=false])>&]:m-0 [:has(>[data-content-padding=false])>&]:px-4 md:[:has(>[data-content-padding=false])>&]:px-6"
    >
      <ul className="flex w-max min-w-full gap-1">
        {tabs.map((tab) => {
          const active = trimSlash(tab.url) === path;
          return (
            <li key={tab.id}>
              <Link
                prefetch={false}
                href={tab.url}
                aria-current={active ? "page" : undefined}
                className={cn(
                  "relative -mb-px inline-flex h-9 items-center border-b-2 px-3 font-medium text-sm transition-colors",
                  active
                    ? "border-primary font-semibold text-brand-strong"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
              >
                {tab.title}
              </Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
