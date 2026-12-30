import type { PictureCheck, PictureEdit, PictureSuggestion } from "@/lib/types";

/** A box or mark, or a suggestion, with a key of its own while the window is open. */
export type Keyed<T> = T & { key: number };

export type Size = { width: number; height: number };

type Shapes = { edits: Keyed<PictureEdit>[]; suggestions: Keyed<PictureSuggestion>[] };

export type PictureTexts = { url: string; title: string; role: string };

export type PictureCheckState = Shapes & {
  /** Version the edit started from; null = not loaded. */
  version: number | null;
  nextKey: number;
  texts: PictureTexts;
  /** What "Undo" goes back to, newest last. */
  history: Shapes[];
  selected: number | null;
  dirty: boolean;
  /** The person confirms the picture and the texts as they are now. Every change of a box, mark or text takes it back. */
  confirmed: boolean;
};

export type PictureCheckAction =
  | { type: "loaded"; check: PictureCheck }
  | { type: "added"; edit: PictureEdit; size: Size }
  /** `first` is false for the later steps of one drag, which are one step for "Undo". */
  | { type: "changed"; key: number; edit: PictureEdit; size: Size; first: boolean }
  | { type: "removed"; key: number }
  | { type: "suggestionHidden"; key: number }
  | { type: "allHidden" }
  | { type: "suggestionIgnored"; key: number }
  | { type: "selected"; key: number | null }
  | { type: "text"; patch: Partial<PictureTexts> }
  | { type: "undone" }
  | { type: "confirmed"; value: boolean }
  /** Someone else saved first, and the person wants to go on from there with the own boxes. */
  | { type: "rebased"; version: number };

/** The limit of the server (db/finding_picture_checks.go). */
export const MAX_PICTURE_EDITS = 200;
const MIN_SIZE = 4;
const MAX_HISTORY = 100;

export const initialPictureCheckState: PictureCheckState = {
  version: null,
  nextKey: 1,
  edits: [],
  suggestions: [],
  texts: { url: "", title: "", role: "" },
  history: [],
  selected: null,
  dirty: false,
  confirmed: false,
};

const clamp = (n: number, low: number, high: number) => Math.min(Math.max(Math.round(n), low), Math.max(low, high));

/** Keeps a box or mark on the picture, in whole pixels. */
export function fitEdit(edit: PictureEdit, { width, height }: Size): PictureEdit {
  if (edit.kind === "arrow") {
    const x = clamp(edit.x, 0, width);
    const y = clamp(edit.y, 0, height);
    return { ...edit, x, y, w: clamp(edit.x + edit.w, 0, width) - x, h: clamp(edit.y + edit.h, 0, height) - y };
  }
  const x = clamp(Math.min(edit.x, edit.x + edit.w), 0, width - MIN_SIZE);
  const y = clamp(Math.min(edit.y, edit.y + edit.h), 0, height - MIN_SIZE);
  return {
    ...edit,
    x,
    y,
    w: clamp(Math.abs(edit.w), MIN_SIZE, width - x),
    h: clamp(Math.abs(edit.h), MIN_SIZE, height - y),
  };
}

/** Moves without a change of size: at the edge of the picture it stops. */
export function moveEdit(edit: PictureEdit, dx: number, dy: number, { width, height }: Size): PictureEdit {
  const left = Math.min(edit.x, edit.x + edit.w);
  const top = Math.min(edit.y, edit.y + edit.h);
  const x = clamp(left + dx, 0, width - Math.abs(edit.w));
  const y = clamp(top + dy, 0, height - Math.abs(edit.h));
  return { ...edit, x: edit.x + x - left, y: edit.y + y - top };
}

const covers = (e: PictureEdit, s: PictureSuggestion) =>
  e.kind === "hide" && e.x <= s.x && e.y <= s.y && e.x + e.w >= s.x + s.w && e.y + e.h >= s.y + s.h;

/** The suggestions that no hide box covers yet. */
export function openSuggestions(state: Shapes): Keyed<PictureSuggestion>[] {
  return state.suggestions.filter((s) => !state.edits.some((e) => covers(e, s)));
}

function step(state: PictureCheckState, next: Partial<PictureCheckState>): PictureCheckState {
  const { edits, suggestions } = state;
  return {
    ...state,
    history: [...state.history, { edits, suggestions }].slice(-MAX_HISTORY),
    dirty: true,
    confirmed: false,
    ...next,
  };
}

function hide(state: PictureCheckState, places: Keyed<PictureSuggestion>[]): PictureCheckState {
  const room = places.slice(0, Math.max(0, MAX_PICTURE_EDITS - state.edits.length));
  if (room.length === 0) return state;
  const boxes = room.map(({ x, y, w, h }, i) => ({ kind: "hide" as const, x, y, w, h, key: state.nextKey + i }));
  return step(state, {
    edits: [...state.edits, ...boxes],
    nextKey: state.nextKey + boxes.length,
    selected: boxes.length === 1 ? boxes[0].key : null,
  });
}

export function pictureCheckReducer(state: PictureCheckState, action: PictureCheckAction): PictureCheckState {
  switch (action.type) {
    case "loaded": {
      const { version, edits, suggestions, url, title, role } = action.check;
      return {
        ...initialPictureCheckState,
        version,
        edits: edits.map((e, i) => ({ ...e, key: i + 1 })),
        suggestions: suggestions.map((s, i) => ({ ...s, key: edits.length + i + 1 })),
        nextKey: edits.length + suggestions.length + 1,
        texts: { url, title, role },
      };
    }
    case "added": {
      if (state.edits.length >= MAX_PICTURE_EDITS) return state;
      const edit = { ...fitEdit(action.edit, action.size), key: state.nextKey };
      if (edit.kind === "arrow" && edit.w === 0 && edit.h === 0) return state;
      return step(state, { edits: [...state.edits, edit], nextKey: state.nextKey + 1, selected: edit.key });
    }
    case "changed": {
      const edit = { ...fitEdit(action.edit, action.size), key: action.key };
      if (edit.kind === "arrow" && edit.w === 0 && edit.h === 0) return state;
      const edits = state.edits.map((e) => (e.key === action.key ? edit : e));
      return action.first ? step(state, { edits, selected: action.key }) : { ...state, edits, confirmed: false };
    }
    case "removed":
      return step(state, { edits: state.edits.filter((e) => e.key !== action.key), selected: null });
    case "suggestionHidden":
      return hide(
        state,
        state.suggestions.filter((s) => s.key === action.key),
      );
    case "allHidden":
      return hide(state, openSuggestions(state));
    case "suggestionIgnored":
      // Nothing that is saved changes.
      return {
        ...step(state, { suggestions: state.suggestions.filter((s) => s.key !== action.key) }),
        dirty: state.dirty,
        confirmed: state.confirmed,
      };
    case "selected":
      return { ...state, selected: action.key };
    case "text":
      return { ...state, texts: { ...state.texts, ...action.patch }, dirty: true, confirmed: false };
    case "undone": {
      const last = state.history.at(-1);
      return last
        ? { ...state, ...last, history: state.history.slice(0, -1), selected: null, dirty: true, confirmed: false }
        : state;
    }
    case "rebased":
      return { ...state, version: action.version, dirty: true, confirmed: false };
    case "confirmed":
      return { ...state, confirmed: action.value };
  }
}

/** What the list of texts to read is asked for: the hide boxes and the fields. "" before the picture is loaded. */
export function textsRequest(state: PictureCheckState): string {
  const edits = editsToSave(state).filter((e) => e.kind === "hide");
  return state.version === null ? "" : JSON.stringify({ edits, ...state.texts });
}

/** The list on the screen belongs to the boxes and texts on the screen. */
export function textsReady(request: string, loaded: { request: string } | null): boolean {
  return request !== "" && loaded?.request === request;
}

export function editsToSave(state: PictureCheckState): PictureEdit[] {
  return state.edits.map(({ key: _key, ...edit }) => edit);
}
