// Token patterns for highlighting recorded HTTP bodies. The bodies come from
// the target, so every pattern must run in linear time on any input: a body
// the size of the inline cap (256 KiB) made of "<a" or "{\"" repeated would
// otherwise block the browser for seconds each time it rendered.

// jsonTokens matches JSON strings (with a following ":" for keys), keywords
// and numbers. A string that never closes runs to the end of the input
// instead of failing: a failed attempt at every later quote is what made the
// old pattern quadratic, and none of them could close either.
export function jsonTokens(): RegExp {
  return /("(?:\\.|[^"\\])*(?:"|$))(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
}

// markupTags matches tags and comments. A tag stops at the next "<", so a run
// of unclosed tags is scanned once; an unclosed comment runs to the end of the
// input, as a browser reads it.
export function markupTags(): RegExp {
  return /<\/?[A-Za-z][^<>]*>|<!--[\s\S]*?(?:-->|$)/g;
}
