import type { FindingStep, FindingStepInput } from "@/lib/types";

// The limits of the server (db/finding_steps.go). It refuses an edit above them.
export const MAX_FINDING_STEPS = 20;
export const STEP_LIMITS: Record<keyof FindingStepInput, number> = {
  action: 300,
  url: 2000,
  expected: 500,
  seen: 500,
  detail: 2000,
  traffic_id: 200,
  picture_id: 20,
  no_picture: 200,
};

/** One row of the edit window; `key` stays with it while rows move. */
export type FindingStepDraft = FindingStepInput & { key: number };

export type FindingStepsEditorState = {
  /** Version the edit started from; null = closed. */
  version: number | null;
  nextKey: number;
  steps: FindingStepDraft[];
};

export type FindingStepsEditorAction =
  | { type: "opened"; version: number; steps: FindingStep[] }
  | { type: "closed" }
  | { type: "added" }
  | { type: "changed"; key: number; patch: Partial<FindingStepInput> }
  | { type: "moved"; key: number; delta: 1 | -1 }
  | { type: "removed"; key: number };

export const initialFindingStepsEditorState: FindingStepsEditorState = { version: null, nextKey: 0, steps: [] };

const EMPTY: FindingStepInput = {
  action: "",
  url: "",
  expected: "",
  seen: "",
  detail: "",
  traffic_id: "",
  picture_id: "",
  no_picture: "",
};

export function findingStepsEditorReducer(
  state: FindingStepsEditorState,
  action: FindingStepsEditorAction,
): FindingStepsEditorState {
  switch (action.type) {
    case "opened": {
      // A finding without steps starts with one empty row.
      const steps: FindingStep[] = action.steps.length > 0 ? action.steps : [EMPTY];
      return {
        version: action.version,
        nextKey: steps.length,
        steps: steps.map(({ evidence: _evidence, ...step }, key) => ({ ...EMPTY, ...step, key })),
      };
    }
    case "closed":
      return initialFindingStepsEditorState;
    case "added":
      if (state.steps.length >= MAX_FINDING_STEPS) return state;
      return { ...state, nextKey: state.nextKey + 1, steps: [...state.steps, { ...EMPTY, key: state.nextKey }] };
    case "changed":
      return {
        ...state,
        steps: state.steps.map((step) => (step.key === action.key ? { ...step, ...action.patch } : step)),
      };
    case "moved": {
      const from = state.steps.findIndex((step) => step.key === action.key);
      const to = from + action.delta;
      if (from < 0 || to < 0 || to >= state.steps.length) return state;
      const steps = [...state.steps];
      [steps[from], steps[to]] = [steps[to], steps[from]];
      return { ...state, steps };
    }
    case "removed":
      return { ...state, steps: state.steps.filter((step) => step.key !== action.key) };
  }
}

/** What is sent to the server: the rows in order, without their keys. */
export function stepsToSave(state: FindingStepsEditorState): FindingStepInput[] {
  return state.steps.map(({ key: _key, ...step }) => step);
}

export function stepsComplete(state: FindingStepsEditorState): boolean {
  return state.steps.every((step) => step.action.trim() !== "");
}
