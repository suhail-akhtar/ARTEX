"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import {
  BookmarkIcon,
  ExternalLinkIcon,
  HistoryIcon,
  InboxIcon,
  Loader2Icon,
  MessageSquarePlusIcon,
  SendIcon,
  SparklesIcon,
  SquareIcon,
  TextQuoteIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { AssistantActivity } from "@/components/assistant-activity";
import { AssistantNotes } from "@/components/assistant-notes";
import { AttentionCount } from "@/components/attention-button";
import { AttentionInbox } from "@/components/attention-inbox";
import { MentionTextarea } from "@/components/mention-textarea";
import { mobileTabBarHidden } from "@/components/mobile-tab-bar";
import { Transcript } from "@/components/transcript";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { useAttention } from "@/hooks/use-attention";
import { useLiveRefresh } from "@/hooks/use-live-refresh";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { ASSISTANT_OPEN_EVENT, type AssistantOpenDetail } from "@/lib/assistant-events";
import { subscribeLive } from "@/lib/live-events";
import { getLocalStorageValue, removeLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import type { Activity, AssistantPageContext, Conversation } from "@/lib/types";
import { cn } from "@/lib/utils";

// The assistant on every page. Ctrl/Cmd+I opens it; it knows the page you are
// on (and any text you selected), so "this" means what you are looking at.

const ASSISTANT_AGENT = "auto";
type DockTab = "chat" | "inbox" | "activity" | "notes";
const CONV_KEY = "artex.assistant.conversation";
const HISTORY_PAGE = 120;
const SELECTION_MAX = 2000;

function mergeBySeq(prev: Activity[], next: Activity[]): Activity[] {
  if (!next.length) return prev;
  const bySeq = new Map(prev.map((a) => [a.seq, a]));
  for (const a of next) bySeq.set(a.seq, a);
  return [...bySeq.values()].sort((a, b) => a.seq - b.seq);
}

// pageTitle describes what the operator is looking at: the page heading and
// the tabs open on it ("Findings › Needs triage", "Acme web › Exploration
// graph › Asset coverage"). document.title is the same on every page.
function pageTitle(): string {
  const main = document.querySelector("main") ?? document.body;
  const parts: string[] = [];
  const h1 = main.querySelector("h1")?.textContent?.trim();
  if (h1) parts.push(h1);
  const tabs = main.querySelectorAll<HTMLElement>(
    '[role="tab"][aria-selected="true"], [role="tab"][data-state="active"], nav [aria-current="page"]',
  );
  for (const el of tabs) {
    if (el.closest("[data-sidebar]") || el.closest('[aria-label="Main"]')) continue;
    const label = el.textContent?.replace(/\s+/g, " ").trim();
    if (label && label.length <= 40 && !parts.includes(label)) parts.push(label);
  }
  const title = parts.join(" › ");
  return title.length > 118 ? `${title.slice(0, 117)}…` : title || document.title;
}

function currentPage(selection: string): AssistantPageContext {
  const { pathname, search } = window.location;
  const q = new URLSearchParams(search);
  const page: AssistantPageContext = { path: pathname + search, title: pageTitle() };
  const id = q.get("id") ?? "";
  if (pathname.startsWith("/function/tasks/detail") && /^\d+$/.test(id)) page.task_id = id;
  if (pathname.startsWith("/function/findings/detail") && /^\d+$/.test(id)) page.finding_id = Number(id);
  if (selection) page.selection = selection;
  return page;
}

function suggestionsFor(pathname: string): string[] {
  if (pathname.startsWith("/function/tasks/detail")) {
    return [t("Summarize this engagement"), t("What is it stuck on?"), t("What needs my decision here?")];
  }
  if (pathname.startsWith("/function/findings/detail")) {
    return [t("Explain this finding and how to verify it"), t("Should I retest it?")];
  }
  if (pathname.startsWith("/function/findings")) {
    return [t("Which findings need triage first?"), t("Summarize today's findings")];
  }
  if (pathname.startsWith("/function/tasks")) {
    return [t("What is running and how is it going?"), t("Which engagement needs me?"), t("Start a new engagement")];
  }
  if (pathname.startsWith("/system/health")) {
    return [t("What should I fix before the next engagement?"), t("Explain the target gate and Turbo")];
  }
  if (pathname.startsWith("/system/intercept") || pathname.startsWith("/inbox")) {
    return [t("What is waiting for my approval?"), t("Explain this request before I decide")];
  }
  if (pathname.startsWith("/function/assets") || pathname.startsWith("/function/traffic")) {
    return [t("What did we discover so far?"), t("Which assets are not tested yet?")];
  }
  return [t("What needs me right now?"), t("What is running and how is it going?"), t("Summarize today's findings")];
}

export function AssistantDock() {
  const pathname = usePathname() ?? "";
  const [open, setOpen] = React.useState(false);
  const [tab, setTab] = React.useState<DockTab>("chat");
  const [selection, setSelection] = React.useState("");
  const [draft, setDraft] = React.useState("");
  // A prompt to send as soon as the dock shows; the id makes a repeat of the
  // same text a new request.
  const [pendingSend, setPendingSend] = React.useState<{ id: number; text: string } | null>(null);
  const { data: attention } = useAttention();
  const waiting = attention?.counts.total ?? 0;

  const captureSelection = React.useCallback(() => {
    const text = window.getSelection()?.toString().trim() ?? "";
    setSelection(text.slice(0, SELECTION_MAX));
  }, []);

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "i") {
        e.preventDefault();
        setOpen((v) => {
          if (!v) captureSelection();
          return !v;
        });
      }
    };
    const onOpen = (e: Event) => {
      const detail = (e as CustomEvent<AssistantOpenDetail>).detail ?? {};
      captureSelection();
      setTab(detail.tab ?? "chat");
      setOpen(true);
      if (detail.prompt) {
        if (detail.send) setPendingSend({ id: Date.now(), text: detail.prompt });
        else setDraft(detail.prompt);
      }
    };
    window.addEventListener("keydown", onKey);
    window.addEventListener(ASSISTANT_OPEN_EVENT, onOpen);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener(ASSISTANT_OPEN_EVENT, onOpen);
    };
  }, [captureSelection]);

  // The chat page is the assistant in full; no second copy there.
  if (pathname.startsWith("/chat")) return null;

  return (
    <>
      <button
        type="button"
        onPointerDown={captureSelection}
        onClick={() => {
          setTab("chat");
          setOpen(true);
        }}
        aria-label={t("Open the assistant (Ctrl+I)")}
        title={t("Ask the assistant (Ctrl+I)")}
        className={cn(
          "fixed right-4 bottom-4 z-40 flex size-12 items-center justify-center rounded-full bg-primary text-primary-foreground shadow-lg ring-1 ring-primary/30 transition hover:scale-105 focus-visible:outline-none focus-visible:ring-4 md:right-6 md:bottom-6",
          // On a phone the tab bar carries the assistant button.
          !mobileTabBarHidden(pathname) && "max-md:hidden",
        )}
      >
        <SparklesIcon className="size-5" />
        <AttentionCount count={waiting} className="absolute -top-1 -right-1" />
      </button>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent
          side="right"
          showCloseButton={false}
          className="w-full gap-0 p-0 data-[side=right]:w-full data-[side=right]:sm:max-w-[30rem]"
        >
          <DockBody
            pathname={pathname}
            tab={tab}
            onTab={setTab}
            waiting={waiting}
            selection={selection}
            onClearSelection={() => setSelection("")}
            draft={draft}
            onDraft={setDraft}
            pendingSend={pendingSend}
            onPendingSent={() => setPendingSend(null)}
            onClose={() => setOpen(false)}
          />
        </SheetContent>
      </Sheet>
    </>
  );
}

function DockBody({
  pathname,
  tab,
  onTab,
  waiting,
  selection,
  onClearSelection,
  draft,
  onDraft,
  pendingSend,
  onPendingSent,
  onClose,
}: {
  pathname: string;
  tab: DockTab;
  onTab: (tab: DockTab) => void;
  waiting: number;
  selection: string;
  onClearSelection: () => void;
  draft: string;
  onDraft: (v: string) => void;
  pendingSend: { id: number; text: string } | null;
  onPendingSent: () => void;
  onClose: () => void;
}) {
  const [convId, setConvId] = React.useState<number | null>(() => {
    const raw = getLocalStorageValue(CONV_KEY);
    return raw && /^\d+$/.test(raw) ? Number(raw) : null;
  });
  const [recent, setRecent] = React.useState<Conversation[]>([]);
  const [messages, setMessages] = React.useState<Activity[]>([]);
  const [running, setRunning] = React.useState(false);
  const [loading, setLoading] = React.useState(false);
  const [sending, setSending] = React.useState(false);
  const cursorRef = React.useRef(0);
  const scrollRef = React.useRef<HTMLDivElement>(null);
  const atBottom = React.useRef(true);

  const chooseConversation = React.useCallback((id: number | null) => {
    setConvId(id);
    if (id) setLocalStorageValue(CONV_KEY, String(id));
    else removeLocalStorageValue(CONV_KEY);
  }, []);

  // Reload the picker when the conversation changes (a new one was created).
  // biome-ignore lint/correctness/useExhaustiveDependencies: convId is the reload trigger.
  React.useEffect(() => {
    api
      .conversations()
      .then((all) =>
        setRecent(all.filter((c) => c.agent_key === ASSISTANT_AGENT && (c.origin ?? "chat") === "chat").slice(0, 15)),
      )
      .catch(() => undefined);
  }, [convId]);

  // Load the latest page of the chosen conversation.
  React.useEffect(() => {
    setMessages([]);
    setRunning(false);
    cursorRef.current = 0;
    if (!convId) return;
    let live = true;
    setLoading(true);
    api
      .conversationHistory(convId, 0, HISTORY_PAGE)
      .then((r) => {
        if (!live) return;
        setMessages(r.items);
        setRunning(r.running);
        cursorRef.current = r.cursor;
      })
      .catch((e) => {
        // A deleted conversation: start fresh instead of showing an error forever.
        if (live && e instanceof ApiError && e.status === 404) chooseConversation(null);
      })
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, [convId, chooseConversation]);

  const inFlight = React.useRef(false);
  const again = React.useRef(false);
  const tail = React.useCallback(async () => {
    if (!convId) return;
    if (inFlight.current) {
      again.current = true;
      return;
    }
    inFlight.current = true;
    try {
      const r = await api.conversationMessages(convId, cursorRef.current);
      cursorRef.current = Math.max(cursorRef.current, r.cursor);
      setMessages((prev) => mergeBySeq(prev, r.items));
      setRunning(r.running);
    } catch {
      /* the next notice or poll retries */
    } finally {
      inFlight.current = false;
      if (again.current) {
        again.current = false;
        void tail();
      }
    }
  }, [convId]);

  useLiveRefresh(["conversation.activity", "conversation.status"], tail, {
    conv: convId ?? undefined,
    enabled: !!convId && running,
    debounceMs: 120,
    fallbackMs: 1000,
    safetyMs: 5000,
  });
  React.useEffect(() => {
    if (!convId) return;
    return subscribeLive((event) => {
      if (event.type === "conversation.status" && event.conv === convId && event.status === "running") setRunning(true);
    });
  }, [convId]);

  // Follow the bottom while new steps arrive, unless the operator scrolled up.
  // biome-ignore lint/correctness/useExhaustiveDependencies: scroll when the content changes.
  React.useLayoutEffect(() => {
    const el = scrollRef.current;
    if (el && atBottom.current) el.scrollTop = el.scrollHeight;
  }, [messages, running, tab]);

  const send = React.useCallback(
    async (text: string) => {
      const message = text.trim();
      if (!message || sending) return;
      setSending(true);
      try {
        const page = currentPage(selection);
        if (!convId) {
          // Create, send, then show it: the history read then sees the turn running.
          const c = await api.createConversation(ASSISTANT_AGENT, "");
          await api.sendConversationMessage(c.id, message, undefined, page);
          chooseConversation(c.id);
        } else {
          await api.sendConversationMessage(convId, message, undefined, page);
          setRunning(true);
          void tail();
        }
        onDraft("");
        onClearSelection();
        atBottom.current = true;
      } catch (e) {
        toast.error((e as Error).message);
      } finally {
        setSending(false);
      }
    },
    [convId, sending, selection, chooseConversation, onDraft, onClearSelection, tail],
  );

  // A prompt sent from elsewhere (openAssistant({ prompt, send: true })).
  const sentID = React.useRef(0);
  React.useEffect(() => {
    if (!pendingSend || sending || sentID.current === pendingSend.id) return;
    sentID.current = pendingSend.id;
    onPendingSent();
    void send(pendingSend.text);
  }, [pendingSend, sending, send, onPendingSent]);

  async function stop() {
    if (!convId) return;
    try {
      await api.stopConversation(convId);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const fetchDetail = React.useCallback((seq: number) => api.conversationMsgDetail(convId ?? 0, seq), [convId]);
  const empty = !loading && messages.length === 0;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center gap-2 border-b px-3 py-2">
        <SparklesIcon className="size-4 text-primary" />
        <SheetTitle className="text-sm">{t("Assistant")}</SheetTitle>
        <SheetDescription className="sr-only">
          {t("Ask about anything in ARTEX. It sees the page you are on.")}
        </SheetDescription>
        <select
          value={convId ?? ""}
          onChange={(e) => chooseConversation(e.target.value ? Number(e.target.value) : null)}
          className="ml-1 h-7 min-w-0 max-w-[10rem] flex-1 truncate rounded-md border bg-background px-1.5 text-xs"
          aria-label={t("Assistant conversation")}
        >
          <option value="">{t("New conversation")}</option>
          {convId && !recent.some((c) => c.id === convId) ? <option value={convId}>#{convId}</option> : null}
          {recent.map((c) => (
            <option key={c.id} value={c.id}>
              {c.title || `#${c.id}`}
            </option>
          ))}
        </select>
        <div className="ml-auto flex items-center gap-0.5">
          <Button
            size="icon-sm"
            variant="ghost"
            onClick={() => chooseConversation(null)}
            aria-label={t("New conversation")}
            title={t("New conversation")}
          >
            <MessageSquarePlusIcon />
          </Button>
          {convId ? (
            <Button size="icon-sm" variant="ghost" asChild title={t("Open in Chat")}>
              <Link href={`/chat?c=${convId}`} onClick={onClose} aria-label={t("Open in Chat")}>
                <ExternalLinkIcon />
              </Link>
            </Button>
          ) : null}
          <Button size="icon-sm" variant="ghost" onClick={onClose} aria-label={t("Close")}>
            <XIcon />
          </Button>
        </div>
      </div>

      <div className="flex gap-1 overflow-x-auto border-b px-3 py-1.5 text-xs">
        <TabButton active={tab === "chat"} onClick={() => onTab("chat")}>
          <SparklesIcon className="size-3.5" />
          {t("Chat")}
        </TabButton>
        <TabButton active={tab === "inbox"} onClick={() => onTab("inbox")}>
          <InboxIcon className="size-3.5" />
          {t("Needs you")}
          <AttentionCount count={waiting} />
        </TabButton>
        <TabButton active={tab === "activity"} onClick={() => onTab("activity")}>
          <HistoryIcon className="size-3.5" />
          {t("Activity")}
        </TabButton>
        <TabButton active={tab === "notes"} onClick={() => onTab("notes")}>
          <BookmarkIcon className="size-3.5" />
          {t("Memory")}
        </TabButton>
      </div>

      {tab === "inbox" ? (
        <div className="min-h-0 flex-1 overflow-y-auto p-3">
          <AttentionInbox onNavigate={onClose} />
        </div>
      ) : tab === "activity" ? (
        <div className="min-h-0 flex-1 overflow-y-auto p-3">
          <AssistantActivity onNavigate={onClose} />
        </div>
      ) : tab === "notes" ? (
        <div className="min-h-0 flex-1 overflow-y-auto p-3">
          <AssistantNotes />
        </div>
      ) : (
        <>
          <div
            ref={scrollRef}
            onScroll={(e) => {
              const el = e.currentTarget;
              atBottom.current = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
            }}
            className="min-h-0 flex-1 overflow-y-auto px-3 py-2"
          >
            {loading ? (
              <div className="flex items-center gap-2 p-4 text-muted-foreground text-xs">
                <Loader2Icon className="size-3.5 animate-spin" />
                {t("Loading…")}
              </div>
            ) : empty ? (
              <Welcome waiting={waiting} onInbox={() => onTab("inbox")} />
            ) : (
              <Transcript activity={messages} live={running} chat fetchDetail={fetchDetail} />
            )}
          </div>

          <div className="border-t p-2">
            {empty || !running ? (
              <div className="mb-2 flex flex-wrap gap-1.5">
                {suggestionsFor(pathname).map((s) => (
                  <button
                    key={s}
                    type="button"
                    disabled={sending || running}
                    onClick={() => void send(s)}
                    className="rounded-full border bg-background px-2.5 py-1 text-muted-foreground text-xs hover:bg-muted hover:text-foreground disabled:opacity-50"
                  >
                    {s}
                  </button>
                ))}
              </div>
            ) : null}
            {selection ? (
              <div className="mb-1.5 flex items-center gap-1.5 rounded-md bg-muted px-2 py-1 text-muted-foreground text-xs">
                <TextQuoteIcon className="size-3.5 shrink-0" />
                <span className="min-w-0 flex-1 truncate">
                  {t("Using your selection: {text}", { text: selection.slice(0, 80) })}
                </span>
                <button type="button" onClick={onClearSelection} aria-label={t("Do not send the selection")}>
                  <XIcon className="size-3.5" />
                </button>
              </div>
            ) : null}
            <div className="flex items-end gap-1.5">
              <MentionTextarea
                value={draft}
                onValueChange={onDraft}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                    e.preventDefault();
                    if (!running) void send(draft);
                  }
                }}
                placeholder={t("Ask or tell the assistant… (@ to mention, Shift+Enter for a new line)")}
                className="max-h-40 min-h-[2.5rem] text-sm"
                disabled={sending}
              />
              {running ? (
                <Button size="icon" variant="outline" onClick={() => void stop()} aria-label={t("Stop")}>
                  <SquareIcon />
                </Button>
              ) : (
                <Button
                  size="icon"
                  onClick={() => void send(draft)}
                  disabled={sending || !draft.trim()}
                  aria-label={t("Send")}
                >
                  {sending ? <Loader2Icon className="animate-spin" /> : <SendIcon />}
                </Button>
              )}
            </div>
            <p className="mt-1 text-[10px] text-muted-foreground">
              {t("It sees this page. Actions that touch a target wait for your click.")}
            </p>
          </div>
        </>
      )}
    </div>
  );
}

function TabButton({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={cn(
        "flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md px-2 py-1 font-medium",
        active ? "bg-muted text-foreground" : "text-muted-foreground hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}

function Welcome({ waiting, onInbox }: { waiting: number; onInbox: () => void }) {
  return (
    <div className="flex flex-col items-center gap-2 px-4 py-10 text-center">
      <SparklesIcon className="size-7 text-primary" />
      <div className="font-medium">{t("How can I help?")}</div>
      <p className="max-w-xs text-muted-foreground text-sm">
        {t(
          "I see every engagement, finding and approval, and the page you are on. I can explain, steer running work, and prepare actions for you to confirm.",
        )}
      </p>
      {waiting > 0 ? (
        <Button size="sm" variant="outline" onClick={onInbox}>
          <InboxIcon />
          {t("{count} waiting for you", { count: waiting })}
        </Button>
      ) : null}
    </div>
  );
}
