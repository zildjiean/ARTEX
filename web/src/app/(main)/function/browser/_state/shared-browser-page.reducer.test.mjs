import { initSharedBrowserPageState, sharedBrowserPageReducer } from "./shared-browser-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const EMPTY = { enabled: true, running: false, tabs: [], viewed: "", operator: false, agent: "" };
const open = (browser, extra = {}) => ({ browser, operator: false, agent: "", memory_mb: 0, ...extra });
const answer = (browser, browsers, extra = {}) => ({ ...EMPTY, browser, browsers, running: !!browser, ...extra });
const reduce = (actions, state = initSharedBrowserPageState(EMPTY)) => actions.reduce(sharedBrowserPageReducer, state);

const two = [open("task-1", { task: { id: "1", name: "a" } }), open("task-2", { operator: true })];

test("the first open browser is on view until another one is chosen", () => {
  const first = reduce([{ type: "poolLoaded", status: answer("task-1", two) }]);
  assert.equal(first.selected, "task-1");
  assert.equal(first.status.running, true);
  const second = reduce([{ type: "browserSelected", browser: "task-2" }], first);
  assert.equal(second.selected, "task-2");
  assert.equal(second.status.operator, true);
  const polled = reduce([{ type: "poolLoaded", status: answer("task-2", two) }], second);
  assert.equal(polled.selected, "task-2");
});

test("nothing of one browser shows while another one is on view", () => {
  const s = reduce([
    {
      type: "poolLoaded",
      status: answer("task-1", two, { tabs: [{ id: "x", url: "http://a.example.com", title: "" }] }),
    },
    { type: "frameReceived", browser: "task-1", frame: "one" },
    { type: "addressChanged", patch: { value: "http://a.example.com", editing: true } },
    { type: "browserSelected", browser: "task-2" },
  ]);
  assert.equal(s.frame, "");
  assert.equal(s.address.value, "");
  assert.deepEqual(s.status.tabs, []);
  const late = reduce(
    [
      { type: "frameReceived", browser: "task-1", frame: "late" },
      { type: "viewChanged", browser: "task-1", status: { ...EMPTY, agent: "late" } },
      { type: "poolLoaded", status: answer("task-1", two, { agent: "late" }) },
    ],
    s,
  );
  assert.equal(late.selected, "task-2");
  assert.equal(late.frame, "");
  assert.equal(late.status.agent, "");
});

test("a browser that closed gives way to one that is open, and to none", () => {
  const s = reduce([
    { type: "poolLoaded", status: answer("task-1", two) },
    { type: "poolLoaded", status: { ...EMPTY, browser: "task-1", browsers: [two[1]] } },
  ]);
  assert.equal(s.selected, "task-2");
  const none = reduce([{ type: "poolLoaded", status: { ...EMPTY, browser: "task-2", browsers: [] } }], s);
  assert.equal(none.selected, "");
  assert.equal(none.status.running, false);
});
