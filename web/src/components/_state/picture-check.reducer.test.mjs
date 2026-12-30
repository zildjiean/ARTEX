import {
  editsToSave,
  fitEdit,
  initialPictureCheckState,
  MAX_PICTURE_EDITS,
  moveEdit,
  openSuggestions,
  pictureCheckReducer,
  textsReady,
  textsRequest,
} from "./picture-check.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const size = { width: 200, height: 100 };
const box = (x, y, w, h, kind = "hide") => ({ kind, x, y, w, h });
const loaded = {
  type: "loaded",
  check: {
    version: 4,
    edits: [box(1, 1, 10, 10)],
    suggestions: [
      { kind: "email", x: 20, y: 20, w: 40, h: 10 },
      { kind: "phone", x: 20, y: 40, w: 40, h: 10 },
      { kind: "token", x: 2, y: 2, w: 5, h: 5 },
    ],
    url: "u",
    title: "t",
    role: "r",
  },
};
const reduce = (actions, state = initialPictureCheckState) => actions.reduce(pictureCheckReducer, state);

test("a suggestion is open until a hide box covers it", () => {
  let s = reduce([loaded]);
  assert.equal(s.version, 4);
  assert.equal(s.dirty, false);
  assert.deepEqual(
    openSuggestions(s).map((o) => o.kind),
    ["email", "phone"],
  );
  s = reduce([{ type: "suggestionHidden", key: openSuggestions(s)[0].key }], s);
  assert.deepEqual(
    openSuggestions(s).map((o) => o.kind),
    ["phone"],
  );
  assert.deepEqual(editsToSave(s).at(-1), box(20, 20, 40, 10));
  s = reduce([{ type: "allHidden" }], s);
  assert.equal(openSuggestions(s).length, 0);
  assert.equal(editsToSave(s).length, 3);
  s = reduce([{ type: "undone" }, { type: "undone" }], s);
  assert.equal(openSuggestions(s).length, 2);
  // A frame does not hide anything.
  s = reduce([{ type: "added", edit: box(0, 0, 200, 100, "frame"), size }], s);
  assert.equal(openSuggestions(s).length, 2);
});

test("ignoring a suggestion changes nothing that is saved", () => {
  let s = reduce([loaded]);
  s = reduce([{ type: "suggestionIgnored", key: openSuggestions(s)[0].key }], s);
  assert.equal(s.dirty, false);
  assert.equal(openSuggestions(s).length, 1);
  assert.equal(openSuggestions(reduce([{ type: "undone" }], s)).length, 2);
});

test("one drag is one step back", () => {
  let s = reduce([loaded, { type: "added", edit: box(50, 50, 20, 20), size }]);
  const { key } = s.edits.at(-1);
  s = reduce(
    [10, 20, 30].map((d, i) => ({ type: "changed", key, edit: box(50 + d, 50, 20, 20), size, first: i === 0 })),
    s,
  );
  assert.equal(s.edits.at(-1).x, 80);
  s = reduce([{ type: "undone" }], s);
  assert.equal(s.edits.at(-1).x, 50);
  s = reduce([{ type: "undone" }, { type: "undone" }], s);
  assert.deepEqual(editsToSave(s), [box(1, 1, 10, 10)]);
});

test("boxes and marks stay on the picture", () => {
  assert.deepEqual(fitEdit(box(150, 90, 500, 500), size), box(150, 90, 50, 10));
  assert.deepEqual(fitEdit(box(60, 60, -20, -20.4), size), box(40, 40, 20, 20));
  assert.deepEqual(fitEdit(box(-50, 300, 1, 1), size), box(0, 96, 4, 4));
  assert.deepEqual(fitEdit(box(190, 50, 40, -80, "arrow"), size), box(190, 50, 10, -50, "arrow"));
  assert.deepEqual(moveEdit(box(150, 50, 40, 20), 500, -500, size), box(160, 0, 40, 20));
  assert.deepEqual(moveEdit(box(50, 50, -40, 20, "arrow"), -500, 0, size), box(40, 50, -40, 20, "arrow"));
  // An arrow without length is not added.
  assert.equal(reduce([loaded, { type: "added", edit: box(5, 5, 0, 0, "arrow"), size }]).edits.length, 1);
});

test("the list stops at the limit of the server", () => {
  const add = { type: "added", edit: box(5, 5, 5, 5), size };
  const s = reduce([loaded, ...Array.from({ length: MAX_PICTURE_EDITS + 9 }, () => add), { type: "allHidden" }]);
  assert.equal(s.edits.length, MAX_PICTURE_EDITS);
  assert.equal(new Set(s.edits.map((e) => e.key)).size, MAX_PICTURE_EDITS);
});

test("going on after a conflict keeps the own boxes for the newer version", () => {
  const s = reduce([loaded, { type: "added", edit: box(5, 5, 5, 5), size }, { type: "rebased", version: 9 }]);
  assert.equal(s.version, 9);
  assert.equal(s.edits.length, 2);
  assert.equal(s.dirty, true);
});

test("every change of a box, mark or text takes the confirmation back", () => {
  const confirmed = [loaded, { type: "confirmed", value: true }];
  assert.equal(reduce(confirmed).confirmed, true);
  const added = { type: "added", edit: box(5, 5, 5, 5), size };
  for (const change of [
    { type: "text", patch: { title: "another" } },
    { type: "text", patch: { url: "another" } },
    { type: "text", patch: { role: "another" } },
    added,
    { type: "changed", key: 1, edit: box(9, 9, 10, 10), size, first: true },
    { type: "changed", key: 1, edit: box(9, 9, 10, 10), size, first: false },
    { type: "removed", key: 1 },
    { type: "suggestionHidden", key: 2 },
    { type: "allHidden" },
    { type: "rebased", version: 9 },
    loaded,
  ]) {
    assert.equal(reduce([...confirmed, change]).confirmed, false, JSON.stringify(change));
  }
  assert.equal(reduce([loaded, added, { type: "confirmed", value: true }, { type: "undone" }]).confirmed, false);
  // Neither of these changes what is saved.
  for (const same of [
    { type: "selected", key: 1 },
    { type: "suggestionIgnored", key: 2 },
  ]) {
    assert.equal(reduce([...confirmed, same]).confirmed, true, JSON.stringify(same));
  }
});

test("a list of texts counts only for the boxes and fields it was loaded for", () => {
  const before = textsRequest(reduce([loaded]));
  const list = { request: before };
  assert.equal(textsReady(before, null), false);
  assert.equal(textsReady(before, list), true);
  for (const change of [
    { type: "text", patch: { title: "another" } },
    { type: "added", edit: box(5, 5, 5, 5), size },
  ]) {
    assert.equal(textsReady(textsRequest(reduce([loaded, change])), list), false, JSON.stringify(change));
  }
  // Frames change no text. A picture without a hide box has a list too.
  assert.equal(textsRequest(reduce([loaded, { type: "added", edit: box(5, 5, 5, 5, "frame"), size }])), before);
  const none = textsRequest(reduce([loaded, { type: "removed", key: 1 }]));
  assert.equal(textsReady(none, null), false);
  assert.equal(textsReady(none, { request: none }), true);
  assert.equal(textsRequest(initialPictureCheckState), "");
});
