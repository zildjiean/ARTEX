import {
  archivesRequest,
  initialTaskArchivesPanelState as initial,
  taskArchivesPanelReducer,
} from "./task-archives-panel.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initial) => actions.reduce(taskArchivesPanelReducer, state);
const archive = (id) => ({ id, task_id: String(id), state: "ready" });

test("the spinner shows until the first load settles", () => {
  assert.equal(initial.list.loaded, false);
  assert.deepEqual(initial.pagination, { page: 1, size: 20, firstPage: 1 });
  const s = reduce([{ type: "list/loaded", items: [archive(1)], total: 7 }, { type: "list/loadFinished" }]);
  assert.equal(s.list.loaded, true);
  assert.equal(s.list.total, 7);
});

test("loading a page prunes selections that are no longer on it", () => {
  const s = reduce([
    { type: "list/loaded", items: [archive(1), archive(2)], total: 2 },
    { type: "archiveSelectionToggled", id: 1, checked: true },
    { type: "archiveSelectionToggled", id: 2, checked: true },
    { type: "list/loaded", items: [archive(2), archive(3)], total: 2 },
  ]);
  assert.deepEqual([...s.selected], [2]);
  const same = taskArchivesPanelReducer(s, { type: "list/loaded", items: [archive(2)], total: 1 });
  assert.equal(same.selected, s.selected);
});

test("an unchanged poll keeps the same state; a changed archive is updated", () => {
  const s = reduce([{ type: "list/loaded", items: [archive(1), archive(2)], total: 2 }, { type: "list/loadFinished" }]);
  assert.equal(reduce([{ type: "list/loaded", items: [archive(1), archive(2)], total: 2 }], s), s);
  const changed = reduce(
    [{ type: "list/loaded", items: [archive(1), { ...archive(2), state: "restoring" }], total: 2 }],
    s,
  );
  assert.equal(changed.list.items[1].state, "restoring");
});

test("the rows count as current only after the answer to the present search, filter and page", () => {
  const load = (state, items, request = archivesRequest(state)) =>
    reduce([{ type: "archivesLoaded", request, items, total: items.length }], state);
  const current = (state) => state.answered === archivesRequest(state);
  assert.equal(current(initial), false);
  const first = load(initial, [archive(1), archive(2)]);
  assert.equal(current(first), true);
  assert.equal(load(first, [archive(1), archive(2)]), first);
  for (const action of [
    { type: "queryChanged", query: "shop" },
    { type: "stateFilterChanged", state: "ready" },
    { type: "pagination/pageChanged", page: 2 },
    { type: "pagination/sizeChanged", size: 50 },
  ]) {
    const changed = reduce([action], first);
    assert.equal(current(changed), false, action.type);
    // An older answer that arrives late neither replaces the rows nor unlocks them.
    assert.equal(load(changed, [archive(9)], archivesRequest(first)), changed, action.type);
    // The new answer does, also when it has the same rows.
    assert.equal(current(load(changed, [archive(1), archive(2)])), true, action.type);
  }
  assert.equal(current(reduce([{ type: "queryChanged", query: " " }], first)), true);
});

test("a failed load is kept for its request until an answer comes", () => {
  const request = archivesRequest(initial);
  const failed = reduce([{ type: "archivesFailed", request, error: "offline" }]);
  assert.deepEqual(failed.failed, { request, error: "offline" });
  const other = reduce([{ type: "queryChanged", query: "shop" }], failed);
  assert.notEqual(other.failed.request, archivesRequest(other));
  const answered = reduce([{ type: "archivesLoaded", request, items: [archive(1)], total: 1 }], failed);
  assert.equal(answered.failed.error, "");
  // An unchanged poll draws nothing again.
  assert.equal(reduce([{ type: "archivesLoaded", request, items: [archive(1)], total: 1 }], answered), answered);
});

test("an open archive overview survives list and pagination changes", () => {
  const s = reduce([
    { type: "list/loaded", items: [archive(1), archive(2)], total: 2 },
    { type: "overviewOpened", id: 2, taskID: 42 },
    { type: "list/loaded", items: [archive(3), archive(1)], total: 3 },
    { type: "queryChanged", query: "different task" },
    { type: "pagination/pageChanged", page: 2 },
  ]);
  assert.deepEqual(s.overview, { id: 2, taskID: 42 });
  assert.equal(reduce([{ type: "overviewClosed" }], s).overview, null);
});
