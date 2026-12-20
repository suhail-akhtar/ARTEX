import type * as React from "react";

import { type StatusDomain, statusMeta, type Tone, toneClasses, toneDot, toneFill } from "@/lib/status";
import { cn } from "@/lib/utils";

const BADGE =
  "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-semibold whitespace-nowrap";

// StatusBadge shows a backend status, severity or state with its label and tone
// from src/lib/status.ts.
export function StatusBadge({
  domain,
  value,
  dot = false,
  className,
}: {
  domain: StatusDomain;
  value: string;
  dot?: boolean;
  className?: string;
}) {
  const meta = statusMeta(domain, value);
  return (
    <ToneBadge tone={meta.tone} dot={dot} className={className}>
      {meta.label}
    </ToneBadge>
  );
}

// ToneBadge is a badge in one of the semantic tones, for labels that are not a
// backend status (counts, flags, kinds).
export function ToneBadge({
  tone,
  dot = false,
  className,
  children,
  ...props
}: React.ComponentProps<"span"> & { tone: Tone; dot?: boolean }) {
  return (
    <span className={cn(BADGE, toneClasses[tone], className)} {...props}>
      {dot && <span className={cn("size-1.5 rounded-full", toneDot[tone])} />}
      {children}
    </span>
  );
}

// ToneDot is the tone's solid dot on an ordinary surface.
export function ToneDot({ tone, className }: { tone: Tone; className?: string }) {
  return <span className={cn("inline-block size-2 shrink-0 rounded-full", toneFill[tone], className)} />;
}
