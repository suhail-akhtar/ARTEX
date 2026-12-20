// linkifyChatRefs turns explicit references in an assistant answer into console
// links: "finding #12" opens the finding, "engagement #7" / "task #7" opens the
// engagement, and a list item that starts with a bold "#7 Name" (how the
// assistant lists engagements) links that engagement. Text inside code spans,
// code blocks and existing links is left as written. Only console paths are
// produced, so a reference can never point outside the panel.

const FINDING = /\b([Ff]indings?) #(\d{1,9})\b/g;
const ENGAGEMENT = /\b([Ee]ngagements?|[Tt]asks?) #(\d{1,9})\b/g;
const LIST_LEAD = /^(\s*(?:[-*+]|\d+\.)\s+)\*\*#(\d{1,9})([^*\n]*)\*\*/gm;

function linkPlain(text: string): string {
  return text
    .replace(LIST_LEAD, (_m, lead: string, id: string, rest: string) => {
      return `${lead}**[#${id}${rest}](/function/tasks/detail?id=${id})**`;
    })
    .replace(FINDING, (_m, word: string, id: string) => `[${word} #${id}](/function/findings/detail?id=${id})`)
    .replace(ENGAGEMENT, (_m, word: string, id: string) => `[${word} #${id}](/function/tasks/detail?id=${id})`);
}

// Splits on fenced code blocks, inline code and existing markdown links, which
// stay untouched; everything else is linked.
const PROTECTED = /(```[\s\S]*?(?:```|$)|`[^`\n]*`|\[[^\]\n]*\]\([^)\n]*\))/g;

export function linkifyChatRefs(text: string): string {
  if (!text) return text;
  return text
    .split(PROTECTED)
    .map((part, i) => (i % 2 === 1 ? part : linkPlain(part)))
    .join("");
}

// isConsolePath says whether a link target is a path inside this console (one
// leading slash, no scheme or host), so it can open in the same tab.
export function isConsolePath(href: string | undefined): href is string {
  return typeof href === "string" && /^\/(?![/\\])/.test(href);
}
