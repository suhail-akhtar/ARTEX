# Design system: brand, tokens and components

Every colour, the font and the product's identity are defined in a few files.
Pages and components name roles (`bg-brand`, `text-warning`, `bg-cat-3`), never
raw colours, so a change to one of these files reaches the whole console in
light and dark mode.

| To change | Edit | Then |
| --- | --- | --- |
| Product name, tagline, page title, the mark's glyph | `src/config/brand.ts` | `npm run generate:icons` |
| Brand and surface colours, status tones, category colours | `src/styles/theme/artex.css` | `npm run test:theme` |
| The mark's colours outside the app (favicon, README logo) | `markColors` in `src/config/brand.ts` | `npm run generate:icons` |
| Default font, theme mode or layout | `PREFERENCE_DEFAULTS` in `src/lib/preferences/preferences-config.ts` | |
| Text and spacing size (density) | the `:root[data-density="compact"]` rule in `tokens.css`; the default in `PREFERENCE_DEFAULTS.density` | |
| Which tone a backend status uses | `src/lib/status.ts` | `npm run test:status` |
| Which colour a kind (asset, graph node, worker) uses | `src/lib/categories.ts` | |
| Add a selectable theme | a new file in `src/styles/presets/`, imported in `src/app/globals.css` | `npm run generate:presets` |

## The files

- **`artex.css`** is the brand theme, the default look (`data-theme-preset="default"`).
  `:root` holds the light values and `.dark` the dark ones. It defines:
  - surfaces: `--background`, `--card`, `--popover`, `--muted`, `--border`, `--input`, `--sidebar*`, `--canvas`
  - brand: `--brand` (fills, links, focus), `--brand-strong` (brand text on a tint),
    `--brand-soft` and `--brand-subtle` (tints), `--brand-foreground` (text on a brand fill),
    `--brand-mark-*` (the mark's gradient and glyph). `--primary`, `--ring` and the
    sidebar accent follow the brand.
  - tones: `success`, `warning`, `danger`, `critical`, `info`, `subtle`, each as
    `--<tone>` (text and icons on a surface), `--<tone>-foreground` (text on a
    solid fill) and `--<tone>-soft` (a tinted background)
  - categories: `--cat-1` to `--cat-8`, the same three forms, for kinds that are
    not a status
  - controls: `--control-border` (checkbox and radio borders) and `--switch-off`
- **`tokens.css`** turns every variable into a Tailwind colour (`bg-success-soft`,
  `text-cat-4`, `border-warning/40`, …) and derives the brand tints of the other
  presets from their primary colour.
- **`src/styles/presets/*.css`** are the other selectable looks (Brutalist, Neon,
  Neutral, the earlier greyscale look, Soft Pop, Tangerine). A preset overrides the
  surfaces and `--primary`; the tones and categories stay the brand theme's.

## Components

- `BrandMark`, `BrandLockup` and `BrandPanel` (`src/components/brand/brand-mark.tsx`)
  draw the mark from `brand.ts` and the theme's mark colours.
- `StatusBadge` shows a backend value with its label and tone; `ToneBadge` and
  `ToneDot` show any tone (`src/components/status-badge.tsx`).
- `Badge`, `Button` and `Alert` (`src/components/ui`) have tone variants:
  `<Badge variant="warning">`, `<Button variant="soft">`, `<Button variant="success">`,
  `<Alert variant="info">`.
- `toneText`, `toneFill`, `toneClasses` and `toneVar` (`src/lib/status.ts`), and
  `categoryFill`, `categoryChip`, `categoryText` and `categoryVar`
  (`src/lib/categories.ts`), give the class or CSS colour for a tone or category.
- A canvas (the G6 coverage graph) cannot read CSS variables: `resolveCssColor`
  and `useThemeVersion` (`src/lib/css-color.ts`) resolve them and redraw when the
  theme changes.

## Rules

- Never use a Tailwind palette class (`text-red-600`, `bg-amber-500/15`) or a hex
  colour in a component; pick the role.
- `src/lib/status.ts` keys are the server's values. `npm run test:status` fails if
  one is renamed or dropped, or a map names a tone that does not exist.
- `npm run test:theme` fails if a text colour falls below 4.5:1 on its surface, or a
  control border below 3:1, in either mode. Colours in `artex.css` must be
  `#rrggbb` so the test can check them.
