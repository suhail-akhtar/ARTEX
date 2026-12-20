"use client";

import * as React from "react";

import { BellIcon, BookmarkIcon, Loader2Icon, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { NOTICE_PREFS_KEY, type NoticePrefs, parseNoticePrefs } from "@/lib/notice-prefs";
import type { AssistantNote } from "@/lib/types";

const NOTE_MAX = 300;

// AssistantNotes is the dock's memory tab: the notes the assistant is given at
// every turn, and how it may get your attention.
export function AssistantNotes() {
  return (
    <div className="space-y-6">
      <NotesSection />
      <NoticeSection />
    </div>
  );
}

function NotesSection() {
  const [notes, setNotes] = React.useState<AssistantNote[] | null>(null);
  const [text, setText] = React.useState("");
  const [busy, setBusy] = React.useState<number | "add" | 0>(0);

  const load = React.useCallback(async () => {
    try {
      setNotes(await api.assistantNotes());
    } catch (e) {
      toast.error((e as Error).message);
      setNotes((n) => n ?? []);
    }
  }, []);
  React.useEffect(() => {
    void load();
  }, [load]);

  async function add() {
    const value = text.trim();
    if (!value || busy) return;
    setBusy("add");
    try {
      await api.addAssistantNote(value);
      setText("");
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(0);
    }
  }

  async function remove(id: number) {
    if (busy) return;
    setBusy(id);
    try {
      await api.deleteAssistantNote(id);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(0);
    }
  }

  return (
    <section className="space-y-2">
      <div className="flex items-center gap-2">
        <BookmarkIcon className="size-4 text-muted-foreground" />
        <h3 className="font-semibold text-sm">{t("What the assistant remembers")}</h3>
      </div>
      <p className="text-muted-foreground text-xs">
        {t(
          "Lasting preferences and facts, given to the assistant at every turn. It can propose new ones; only you can save them.",
        )}
      </p>
      <div className="flex gap-1.5">
        <Input
          value={text}
          maxLength={NOTE_MAX}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              void add();
            }
          }}
          placeholder={t("e.g. Use the cheap model for recon")}
          className="h-8 text-xs"
        />
        <Button size="sm" onClick={() => void add()} disabled={!text.trim() || !!busy}>
          {busy === "add" ? <Loader2Icon className="animate-spin" /> : <PlusIcon />}
          {t("Add")}
        </Button>
      </div>
      {notes === null ? (
        <Loader2Icon className="size-4 animate-spin text-muted-foreground" />
      ) : notes.length === 0 ? (
        <p className="text-muted-foreground text-xs">{t("Nothing saved yet.")}</p>
      ) : (
        <ul className="space-y-1">
          {notes.map((n) => (
            <li key={n.id} className="flex items-start gap-2 rounded-md border px-2 py-1.5 text-xs">
              <span className="min-w-0 flex-1 whitespace-pre-wrap break-words">{n.text}</span>
              <Button
                size="icon-xs"
                variant="ghost"
                onClick={() => void remove(n.id)}
                disabled={!!busy}
                aria-label={t("Forget this note")}
              >
                {busy === n.id ? <Loader2Icon className="animate-spin" /> : <Trash2Icon />}
              </Button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function NoticeSection() {
  const [prefs, setPrefs] = React.useState<NoticePrefs>(() => parseNoticePrefs(getLocalStorageValue(NOTICE_PREFS_KEY)));
  const update = (patch: Partial<NoticePrefs>) => {
    setPrefs((p) => {
      const next = { ...p, ...patch };
      setLocalStorageValue(NOTICE_PREFS_KEY, JSON.stringify(next));
      return next;
    });
  };
  const notifySupported = typeof Notification !== "undefined";

  return (
    <section className="space-y-2">
      <div className="flex items-center gap-2">
        <BellIcon className="size-4 text-muted-foreground" />
        <h3 className="font-semibold text-sm">{t("Live notices")}</h3>
      </div>
      <div className="flex items-center justify-between gap-2 text-xs">
        <label htmlFor="artex-notices-on">
          {t("Tell me about new approvals, worker questions, serious findings and finished engagements")}
        </label>
        <Switch id="artex-notices-on" checked={prefs.enabled} onCheckedChange={(v) => update({ enabled: v })} />
      </div>
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="text-muted-foreground">{t("Quiet hours")}</span>
        <Input
          type="time"
          value={prefs.quietFrom}
          onChange={(e) => update({ quietFrom: e.target.value })}
          className="h-7 w-28 text-xs"
          aria-label={t("Quiet from")}
        />
        <span className="text-muted-foreground">–</span>
        <Input
          type="time"
          value={prefs.quietTo}
          onChange={(e) => update({ quietTo: e.target.value })}
          className="h-7 w-28 text-xs"
          aria-label={t("Quiet until")}
        />
        <span className="text-muted-foreground">{t("(same time = none)")}</span>
      </div>
      {notifySupported ? (
        <div className="flex items-center justify-between gap-2 text-xs">
          <label htmlFor="artex-notices-system">{t("Also notify me while this tab is in the background")}</label>
          <Switch
            id="artex-notices-system"
            checked={prefs.system}
            onCheckedChange={async (v) => {
              if (v && Notification.permission !== "granted") {
                const result = await Notification.requestPermission();
                if (result !== "granted") {
                  toast.info(t("The browser did not allow notifications."));
                  return;
                }
              }
              update({ system: v });
            }}
          />
        </div>
      ) : null}
    </section>
  );
}
