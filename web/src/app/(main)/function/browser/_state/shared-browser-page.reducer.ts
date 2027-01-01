import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { SharedBrowserStatus } from "@/lib/types";

/** The address bar: what is typed, and whether the operator is typing (so tab changes don't overwrite it). */
export type AddressBar = {
  value: string;
  editing: boolean;
};

export type SharedBrowserPageState = {
  /** Name of the browser on view, "" while none is open. */
  selected: string;
  /** All browsers, who waits and the limits. */
  pool: SharedBrowserStatus;
  /** The browser on view. */
  status: SharedBrowserStatus;
  frame: string;
  connected: boolean;
  address: AddressBar;
  /** `control` covers start/stop/navigation actions; load and input errors land on it too. */
  requests: Requests<"control">;
};

export type SharedBrowserPageAction =
  | RequestAction<"control">
  | { type: "poolLoaded"; status: SharedBrowserStatus }
  | { type: "browserSelected"; browser: string }
  | { type: "viewChanged"; browser: string; status: SharedBrowserStatus }
  | { type: "frameReceived"; browser: string; frame: string }
  | { type: "connectionChanged"; connected: boolean }
  | { type: "addressChanged"; patch: Partial<AddressBar> };

/** The empty status comes from the page, which owns its defaults. */
export function initSharedBrowserPageState(status: SharedBrowserStatus): SharedBrowserPageState {
  return {
    selected: "",
    pool: status,
    status,
    frame: "",
    connected: false,
    address: { value: "", editing: false },
    requests: createRequests(["control"]),
  };
}

/** Puts another browser on view. Nothing of the one before stays on the page. */
function show(state: SharedBrowserPageState, browser: string): SharedBrowserPageState {
  if (browser === state.selected) return state;
  const { task, operator, agent } = state.pool.browsers?.find((b) => b.browser === browser) ?? {
    operator: false,
    agent: "",
  };
  return {
    ...state,
    selected: browser,
    status: {
      ...state.pool,
      browser,
      task,
      operator,
      agent,
      running: browser !== "",
      captcha: undefined,
      tabs: [],
      viewed: "",
    },
    frame: "",
    connected: false,
    address: { value: "", editing: false },
    requests: createRequests(["control"]),
  };
}

export function sharedBrowserPageReducer(
  state: SharedBrowserPageState,
  action: SharedBrowserPageAction,
): SharedBrowserPageState {
  if (isRequestAction<"control">(action)) return setSlice(state, "requests", requestReducer(state.requests, action));
  switch (action.type) {
    case "poolLoaded": {
      const names = (action.status.browsers ?? []).map((b) => b.browser);
      const next = { ...state, pool: action.status };
      const shown = names.includes(state.selected)
        ? next
        : show(next, names.includes(action.status.browser ?? "") ? (action.status.browser ?? "") : (names[0] ?? ""));
      // An answer about another browser may come after the choice has changed.
      if ((action.status.browser ?? "") !== shown.selected) return shown;
      return { ...shown, status: action.status };
    }
    case "browserSelected":
      return show(state, action.browser);
    case "viewChanged":
      return action.browser === state.selected ? { ...state, status: action.status } : state;
    case "frameReceived":
      return action.browser === state.selected ? { ...state, frame: action.frame } : state;
    case "connectionChanged":
      return action.connected === state.connected ? state : { ...state, connected: action.connected };
    case "addressChanged":
      return setSlice(state, "address", mergePatch(state.address, action.patch));
  }
}
