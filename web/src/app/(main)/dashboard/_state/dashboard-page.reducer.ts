import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type {
  Activity,
  Agent,
  ConvTokenSummary,
  Finding,
  InterceptPending,
  LLMProfile,
  MCPServer,
  Settings,
  SkillItem,
  Stats,
  Task,
  TokenTotal,
  Tool,
  TrafficExchange,
  UsageStats,
} from "@/lib/types";

export type TokenVersion = "old" | "new";
/** "all" = every profile; a number (or null for the default bucket) = one profile. */
export type TokenTab = number | null | "all";
export type TokenDays = 7 | 30 | 90 | 180 | 365;

/** Fast-poll sources (every 5s), fetched together and applied in one dispatch. */
export type DashboardLive = {
  findings: Finding[];
  stats: Stats | null;
  settings: Settings | null;
  pending: InterceptPending[];
  activity: Activity[];
  tokens: TokenTotal | null;
  convTokens: ConvTokenSummary[];
};

/** Slow-poll sources (every 15s): traffic, assets and mostly static system config. */
export type DashboardSystem = {
  traffic: TrafficExchange[];
  assetCounts: Record<string, number>;
  agents: Agent[];
  mcpServers: MCPServer[];
  skills: SkillItem[];
  tools: Tool[];
  llmProfiles: LLMProfile[];
  usageStats: UsageStats | null;
};

export type TokenView = {
  /** Data source: old = activity (task.tokens + conversations), new = the llm_usage metering ledger. */
  version: TokenVersion;
  tab: TokenTab;
  days: TokenDays;
};

// Author: Suhail Akhtar — bug fix: per-source first-load flag and last fetch error, so the page can
// show skeletons before the first response instead of zeros / "No data", and surface failures.
export type DashboardSource = "tasks" | "live" | "system";
export type DashboardSourceStatus = {
  /** True once the source has answered successfully at least once. */
  loaded: boolean;
  /** Message of the latest failed poll; cleared by the next success. */
  error: string | null;
};
export type DashboardStatus = Record<DashboardSource, DashboardSourceStatus>;

export type DashboardPageState = {
  /** Polled on its own: the task list is the most expensive source. */
  tasks: Task[];
  status: DashboardStatus;
  live: DashboardLive;
  system: DashboardSystem;
  tokenView: TokenView;
};

export type DashboardPageAction =
  | { type: "tasksLoaded"; tasks: Task[] }
  | { type: "liveLoaded"; live: DashboardLive }
  | { type: "systemLoaded"; system: DashboardSystem }
  | { type: "sourceFailed"; source: DashboardSource; error: string }
  | { type: "tokenViewChanged"; patch: Partial<TokenView> };

const pendingSource: DashboardSourceStatus = { loaded: false, error: null };
const settledSource: DashboardSourceStatus = { loaded: true, error: null };

export const initialDashboardPageState: DashboardPageState = {
  tasks: [],
  status: { tasks: pendingSource, live: pendingSource, system: pendingSource },
  live: {
    findings: [],
    stats: null,
    settings: null,
    pending: [],
    activity: [],
    tokens: null,
    convTokens: [],
  },
  system: {
    traffic: [],
    assetCounts: {},
    agents: [],
    mcpServers: [],
    skills: [],
    tools: [],
    llmProfiles: [],
    usageStats: null,
  },
  tokenView: { version: "old", tab: "all", days: 30 },
};

/** Marks a source as answered. Returns the same status object when nothing changed. */
function withSourceSettled(status: DashboardStatus, source: DashboardSource): DashboardStatus {
  const cur = status[source];
  return cur.loaded && cur.error === null ? status : { ...status, [source]: settledSource };
}

export function dashboardPageReducer(state: DashboardPageState, action: DashboardPageAction): DashboardPageState {
  switch (action.type) {
    case "tasksLoaded": {
      const status = withSourceSettled(state.status, "tasks");
      return action.tasks === state.tasks && status === state.status
        ? state
        : { ...state, tasks: action.tasks, status };
    }
    case "liveLoaded": {
      const status = withSourceSettled(state.status, "live");
      return JSON.stringify(action.live) === JSON.stringify(state.live) && status === state.status
        ? state
        : { ...state, live: action.live, status };
    }
    case "systemLoaded": {
      const status = withSourceSettled(state.status, "system");
      return JSON.stringify(action.system) === JSON.stringify(state.system) && status === state.status
        ? state
        : { ...state, system: action.system, status };
    }
    case "sourceFailed": {
      // Keep stale data; only record the error. An identical repeat failure is a no-op.
      if (state.status[action.source].error === action.error) return state;
      return {
        ...state,
        status: { ...state.status, [action.source]: { ...state.status[action.source], error: action.error } },
      };
    }
    case "tokenViewChanged":
      return setSlice(state, "tokenView", mergePatch(state.tokenView, action.patch));
  }
}
