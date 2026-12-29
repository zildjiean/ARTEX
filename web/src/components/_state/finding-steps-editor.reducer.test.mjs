import {
  findingStepsEditorReducer,
  initialFindingStepsEditorState,
  MAX_FINDING_STEPS,
  stepsComplete,
  stepsToSave,
} from "./finding-steps-editor.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialFindingStepsEditorState) => actions.reduce(findingStepsEditorReducer, state);
const opened = {
  type: "opened",
  version: 3,
  steps: [
    { action: "a", traffic_id: "t-1", picture_id: "12", evidence: { id: "4", role: "proof" } },
    { action: "b" },
    { action: "c" },
  ],
};
const actions = (state) => state.steps.map((step) => step.action).join("");

test("rows keep their text while they move, and only text is saved", () => {
  const s = reduce([
    opened,
    { type: "moved", key: 2, delta: -1 },
    { type: "moved", key: 0, delta: -1 },
    { type: "changed", key: 2, patch: { action: "C", seen: "200" } },
    { type: "removed", key: 1 },
  ]);
  assert.equal(actions(s), "aC");
  assert.equal(s.version, 3);
  assert.deepEqual(stepsToSave(s), [
    { action: "a", url: "", expected: "", seen: "", detail: "", traffic_id: "t-1", picture_id: "12", no_picture: "" },
    { action: "C", url: "", expected: "", seen: "200", detail: "", traffic_id: "", picture_id: "", no_picture: "" },
  ]);
});

test("a new row gets a key of its own and needs an action", () => {
  const s = reduce([opened, { type: "removed", key: 2 }, { type: "added" }]);
  assert.deepEqual(
    s.steps.map((step) => step.key),
    [0, 1, 3],
  );
  assert.equal(stepsComplete(s), false);
  assert.equal(stepsComplete(reduce([{ type: "changed", key: 3, patch: { action: "d" } }], s)), true);
});

test("the list stops at the limit of the server and closing forgets it", () => {
  const full = reduce([opened, ...Array.from({ length: 40 }, () => ({ type: "added" }))]);
  assert.equal(full.steps.length, MAX_FINDING_STEPS);
  assert.deepEqual(reduce([{ type: "closed" }], full), initialFindingStepsEditorState);
});

test("a finding without steps opens with one empty row for the version it has", () => {
  // Version 0: never had steps. A later version: a person emptied the list.
  for (const version of [0, 4]) {
    const s = reduce([{ type: "opened", version, steps: [] }]);
    assert.equal(s.version, version);
    assert.equal(s.steps.length, 1);
    assert.equal(stepsComplete(s), false);
    const saved = stepsToSave(reduce([{ type: "changed", key: 0, patch: { action: "a" } }, { type: "added" }], s));
    assert.deepEqual(
      saved.map((step) => step.action),
      ["a", ""],
    );
  }
});
