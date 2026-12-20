import { BRAND } from "@/config/brand";
import { cn } from "@/lib/utils";

// The gradient is defined once per mark under a fixed id. Every mark defines the
// same gradient, so a page that shows several still resolves the id correctly.
const GRADIENT_ID = "artex-brand-mark-gradient";

// BrandMark is the app mark: a rounded tile in the brand gradient with the
// glyph from BRAND.markGlyph. Its colours come from the theme variables
// --brand-mark-from, --brand-mark-to and --brand-mark-glyph, so a preset
// recolours it with everything else.
export function BrandMark({
  size = 26,
  className,
  title = BRAND.name,
}: {
  size?: number;
  className?: string;
  title?: string | null;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 26 26"
      className={cn("shrink-0", className)}
      role={title ? "img" : undefined}
      aria-label={title ?? undefined}
      aria-hidden={title ? undefined : true}
    >
      {title ? <title>{title}</title> : null}
      <defs>
        <linearGradient id={GRADIENT_ID} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" style={{ stopColor: "var(--brand-mark-from)" }} />
          <stop offset="1" style={{ stopColor: "var(--brand-mark-to)" }} />
        </linearGradient>
      </defs>
      <rect width="26" height="26" rx="7" fill={`url(#${GRADIENT_ID})`} />
      <path
        d={BRAND.markGlyph}
        transform="translate(5.5 5.5) scale(0.625)"
        style={{ fill: "var(--brand-mark-glyph)" }}
      />
    </svg>
  );
}

// BrandLockup is the mark with the product name and, optionally, the tagline.
export function BrandLockup({
  size = 26,
  tagline = true,
  className,
}: {
  size?: number;
  tagline?: boolean;
  className?: string;
}) {
  return (
    <span className={cn("flex min-w-0 items-center gap-2.5", className)}>
      <BrandMark size={size} title={null} />
      <span className="flex min-w-0 flex-col leading-tight">
        <span className="truncate font-semibold tracking-wide">{BRAND.name}</span>
        {tagline ? <span className="truncate text-muted-foreground text-xs">{BRAND.tagline}</span> : null}
      </span>
    </span>
  );
}

// BrandPanel is the brand side of the sign-in and setup pages: the mark large on
// the brand gradient, with the name and the tagline.
export function BrandPanel({ className }: { className?: string }) {
  return (
    <div
      className={cn("hidden flex-col items-center justify-center gap-6 p-12 text-center lg:flex lg:w-1/3", className)}
      style={{ background: "linear-gradient(135deg, var(--brand-mark-from), var(--brand-mark-to))" }}
    >
      <div className="relative flex items-center justify-center">
        <div
          className="absolute size-80 rounded-full border"
          style={{ borderColor: "color-mix(in oklch, var(--brand-mark-glyph) 10%, transparent)" }}
        />
        <div
          className="absolute size-60 rounded-full border"
          style={{ borderColor: "color-mix(in oklch, var(--brand-mark-glyph) 15%, transparent)" }}
        />
        <div
          className="absolute size-40 rounded-full border"
          style={{ borderColor: "color-mix(in oklch, var(--brand-mark-glyph) 22%, transparent)" }}
        />
        <svg width="96" height="96" viewBox="0 0 24 24" className="relative" aria-hidden="true">
          <path d={BRAND.markGlyph} style={{ fill: "var(--brand-mark-glyph)" }} />
        </svg>
      </div>
      <div className="relative mt-24" style={{ color: "var(--brand-mark-glyph)" }}>
        <div className="font-semibold text-2xl tracking-wide">{BRAND.name}</div>
        <div className="text-sm opacity-85">{BRAND.tagline}</div>
      </div>
    </div>
  );
}
