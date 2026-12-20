// Categorical colours: kinds that are not a status, such as asset and graph node
// kinds, exploration relations and workers. A kind keeps the same slot on every
// page (dashboard, graphs, legends, chips). The colours of each slot are theme
// variables (--cat-1 to --cat-8 in src/styles/theme/artex.css).
//
// The class names are spelled out in full so Tailwind can find them.

export type Category = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;

// A solid fill: dots, icon tiles, avatars (pair with categoryOnFill for text).
export const categoryFill: Record<Category, string> = {
  1: "bg-cat-1",
  2: "bg-cat-2",
  3: "bg-cat-3",
  4: "bg-cat-4",
  5: "bg-cat-5",
  6: "bg-cat-6",
  7: "bg-cat-7",
  8: "bg-cat-8",
};

// Text or an icon on a category's fill.
export const categoryOnFill: Record<Category, string> = {
  1: "text-cat-1-foreground",
  2: "text-cat-2-foreground",
  3: "text-cat-3-foreground",
  4: "text-cat-4-foreground",
  5: "text-cat-5-foreground",
  6: "text-cat-6-foreground",
  7: "text-cat-7-foreground",
  8: "text-cat-8-foreground",
};

// The category's colour for text or an icon on an ordinary surface.
export const categoryText: Record<Category, string> = {
  1: "text-cat-1",
  2: "text-cat-2",
  3: "text-cat-3",
  4: "text-cat-4",
  5: "text-cat-5",
  6: "text-cat-6",
  7: "text-cat-7",
  8: "text-cat-8",
};

// A tinted chip: background, text and border.
export const categoryChip: Record<Category, string> = {
  1: "bg-cat-1-soft text-cat-1 border-cat-1/20",
  2: "bg-cat-2-soft text-cat-2 border-cat-2/20",
  3: "bg-cat-3-soft text-cat-3 border-cat-3/20",
  4: "bg-cat-4-soft text-cat-4 border-cat-4/20",
  5: "bg-cat-5-soft text-cat-5 border-cat-5/20",
  6: "bg-cat-6-soft text-cat-6 border-cat-6/20",
  7: "bg-cat-7-soft text-cat-7 border-cat-7/20",
  8: "bg-cat-8-soft text-cat-8 border-cat-8/20",
};

// The category as a CSS colour for SVG and inline styles. A canvas needs a
// resolved colour instead: see resolveCssColor in src/lib/css-color.ts.
export function categoryVar(c: Category): string {
  return `var(--cat-${c})`;
}

// Asset and coverage-graph node kinds (server values of CoverageGraphNode.kind
// and the dashboard's asset counts).
export const ASSET_KIND_CATEGORY: Record<string, Category> = {
  company: 8,
  root_domain: 1,
  subdomain: 2,
  ip: 6,
  service: 4,
  app: 7,
  endpoint: 5,
};

// Exploration graph node kinds.
export const EXPLORE_KIND_CATEGORY: Record<string, Category> = {
  task: 8,
  begin: 8,
  goal: 3,
  hint: 1,
  intent: 2,
  fact: 4,
  finding: 5,
  digest: 6,
};

// Exploration graph relations (edge kinds).
export const EXPLORE_REL_CATEGORY: Record<string, Category> = {
  spawns: 3,
  derived_from: 1,
  yields: 4,
  proves: 5,
  covers: 8,
};

// Workers: the planner and the main agent have fixed colours; other workers
// cycle through the rest so neighbours in a list differ.
const WORKER_CYCLE: readonly Category[] = [2, 3, 5, 4, 7];

export function workerCategory(name: string, index = 0): Category {
  if (name === "planner") return 1;
  if (name === "mainagent") return 6;
  return WORKER_CYCLE[Math.abs(index) % WORKER_CYCLE.length];
}
