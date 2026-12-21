// Author: Suhail Akhtar
// Enhancement: shared small pieces of the Red team console (tone badge, field error).

import type * as React from "react";

import { Badge } from "@/components/ui/badge";
import type { RedTone } from "@/lib/red-team";

export function ToneBadge({
  tone,
  className,
  children,
}: {
  tone: RedTone;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <Badge variant={tone} className={className}>
      {children}
    </Badge>
  );
}

export function FieldError({ id, messages }: { id: string; messages: string[] }) {
  if (messages.length === 0) return null;
  return (
    <div id={id} role="alert" className="grid gap-0.5 text-destructive text-xs">
      {messages.map((m) => (
        <p key={m}>{m}</p>
      ))}
    </div>
  );
}
