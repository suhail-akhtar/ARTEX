// headTailPreview shortens s for a one-line approval preview while keeping its
// end in view. Tool input comes from the agent, which a target can steer, and
// a cut that only keeps the start hides whatever is appended after padding
// (an innocent-looking command followed by "; curl … | sh").
export function headTailPreview(s: string, head = 120, tail = 60): string {
  if (s.length <= head + tail + 3) return s;
  const hidden = s.length - head - tail;
  return `${s.slice(0, head)} … [${hidden} more characters] … ${s.slice(s.length - tail)}`;
}
