import { createTaskSheetReducer, initialCreateTaskSheetState } from "./create-task-sheet.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialCreateTaskSheetState) => actions.reduce(createTaskSheetReducer, state);

test("defaults to goal mode with web_api profile, coverage enabled, and turbo off", () => {
  assert.equal(initialCreateTaskSheetState.form.taskMode, "goal");
  assert.equal(initialCreateTaskSheetState.form.coverageProfile, "web_api");
  assert.equal(initialCreateTaskSheetState.form.coverageEnabled, true);
  assert.equal(initialCreateTaskSheetState.form.turbo, false);
  assert.equal(initialCreateTaskSheetState.form.useBrowser, false);
});

test("switching to coverage mode forces coverageEnabled on; disabling coverage resets mode to goal", () => {
  const s1 = reduce([
    { type: "formFieldChanged", patch: { coverageEnabled: false } },
    { type: "formFieldChanged", patch: { taskMode: "coverage", coverageProfile: "auth_access" } },
  ]);
  assert.equal(s1.form.taskMode, "coverage");
  assert.equal(s1.form.coverageEnabled, true);
  assert.equal(s1.form.coverageProfile, "auth_access");

  const s2 = reduce([{ type: "formFieldChanged", patch: { coverageEnabled: false } }], s1);
  assert.equal(s2.form.coverageEnabled, false);
  assert.equal(s2.form.taskMode, "goal");
});

test("ctf mode switches coverage off, keeps it switchable, and leaving it restores the default", () => {
  const ctf = reduce([{ type: "formFieldChanged", patch: { taskMode: "ctf" } }]);
  assert.equal(ctf.form.taskMode, "ctf");
  assert.equal(ctf.form.coverageEnabled, false);

  const on = reduce([{ type: "formFieldChanged", patch: { coverageEnabled: true } }], ctf);
  const off = reduce([{ type: "formFieldChanged", patch: { coverageEnabled: false } }], on);
  assert.equal(on.form.coverageEnabled, true);
  assert.equal(off.form.taskMode, "ctf");

  const goal = reduce([{ type: "formFieldChanged", patch: { taskMode: "goal" } }], ctf);
  assert.equal(goal.form.coverageEnabled, true);
});

test("taskCreated resets taskMode, coverageProfile, and turbo to defaults", () => {
  const draft = reduce([
    { type: "openChanged", open: true },
    { type: "formFieldChanged", patch: { taskMode: "coverage", coverageProfile: "recon_surface", turbo: true } },
  ]);
  const s = reduce([{ type: "taskCreated", submitted: draft.form }], draft);
  assert.equal(s.open, false);
  assert.equal(s.form.taskMode, "goal");
  assert.equal(s.form.coverageProfile, "web_api");
  assert.equal(s.form.turbo, false);
});

test("android_apk coverage profile can be selected and resets on taskCreated", () => {
  const selected = reduce([
    { type: "formFieldChanged", patch: { taskMode: "coverage", coverageProfile: "android_apk" } },
  ]);
  assert.equal(selected.form.taskMode, "coverage");
  assert.equal(selected.form.coverageProfile, "android_apk");
  assert.equal(selected.form.coverageEnabled, true);

  const reset = reduce([{ type: "taskCreated", submitted: selected.form }], selected);
  assert.equal(reset.form.coverageProfile, "web_api");
});

test("worker memory profile defaults standard, can select heavy only when available, and resets on taskCreated", () => {
  assert.equal(initialCreateTaskSheetState.form.workerMemoryProfile, "standard");
  const unavailable = reduce([
    { type: "workerMemoryProfilesLoaded", heavyAvailable: false },
    { type: "formFieldChanged", patch: { workerMemoryProfile: "heavy" } },
  ]);
  assert.equal(unavailable.form.workerMemoryProfile, "standard");
  const available = reduce([
    { type: "workerMemoryProfilesLoaded", heavyAvailable: true, standardMiB: 4096, heavyMiB: 6144 },
    { type: "formFieldChanged", patch: { workerMemoryProfile: "heavy" } },
  ]);
  assert.equal(available.form.workerMemoryProfile, "heavy");
  assert.equal(available.options.workerMemoryProfiles.heavyMiB, 6144);
  const reopened = reduce(
    [
      { type: "openChanged", open: true },
      { type: "formFieldChanged", patch: { name: "new draft" } },
    ],
    available,
  );
  assert.equal(reopened.options.workerMemoryProfiles.heavyAvailable, false);
  assert.equal(reopened.form.workerMemoryProfile, "heavy");
  const reset = reduce([{ type: "taskCreated", submitted: available.form }], available);
  assert.equal(reset.form.workerMemoryProfile, "standard");
  const revoked = reduce([{ type: "workerMemoryProfilesLoaded", heavyAvailable: false }], available);
  assert.equal(revoked.form.workerMemoryProfile, "standard");
});

test("late creation success does not discard edits in this or a reopened drawer", () => {
  const submitted = reduce([
    { type: "openChanged", open: true },
    { type: "formFieldChanged", patch: { name: "first" } },
    { type: "request/started", key: "create" },
  ]);
  for (const reopen of [false, true]) {
    const next = reduce(
      [
        ...(reopen
          ? [
              { type: "openChanged", open: false },
              { type: "openChanged", open: true },
            ]
          : []),
        { type: "workerMemoryProfilesLoaded", heavyAvailable: true },
        { type: "formFieldChanged", patch: { name: "next", workerMemoryProfile: "heavy" } },
        { type: "taskCreated", submitted: submitted.form },
        { type: "request/finished", key: "create" },
      ],
      submitted,
    );
    assert.equal(next.open, true);
    assert.equal(next.form.name, "next");
    assert.equal(next.form.workerMemoryProfile, "heavy");
    assert.equal(next.requests.create.pending, false);
  }
});

test("a completed submission clears an unchanged draft after reopening", () => {
  const draft = reduce([
    { type: "openChanged", open: true },
    { type: "formFieldChanged", patch: { name: "already submitted" } },
  ]);
  const next = reduce(
    [
      { type: "openChanged", open: false },
      { type: "openChanged", open: true },
      { type: "taskCreated", submitted: draft.form, reopened: true },
    ],
    draft,
  );
  assert.equal(next.open, true);
  assert.equal(next.form.name, "");
});

test("capability loss after reopening only preserves user edits made since submission", () => {
  const draft = reduce([
    { type: "openChanged", open: true },
    { type: "workerMemoryProfilesLoaded", heavyAvailable: true },
    { type: "formFieldChanged", patch: { name: "sent", workerMemoryProfile: "heavy" } },
    { type: "credentialAdded" },
    { type: "request/started", key: "create" },
  ]);
  const reopened = reduce(
    [
      { type: "openChanged", open: false },
      { type: "openChanged", open: true },
    ],
    draft,
  );
  const finish = (state) =>
    reduce(
      [
        { type: "workerMemoryProfilesLoaded", heavyAvailable: false },
        { type: "taskCreated", submitted: draft.form, reopened: true },
      ],
      state,
    );
  const clean = finish(reopened);
  assert.equal(clean.open, true);
  assert.equal(clean.form.name, "");
  assert.deepEqual(clean.form.credentials, []);
  const edited = finish(reduce([{ type: "formFieldChanged", patch: { name: "next" } }], reopened));
  assert.equal(edited.form.name, "next");
  assert.equal(edited.form.workerMemoryProfile, "standard");
});

test("undoing edits while creating leaves no submitted draft to send twice", () => {
  const sent = reduce([
    { type: "openChanged", open: true },
    { type: "workerMemoryProfilesLoaded", heavyAvailable: true },
    {
      type: "formFieldChanged",
      patch: { name: "First", goal: "demo", description: "sample", workerMemoryProfile: "heavy" },
    },
    { type: "request/started", key: "create" },
  ]);
  for (const reopen of [false, true]) {
    const next = reduce(
      [
        { type: "formFieldChanged", patch: { name: "Second" } },
        { type: "credentialAdded" },
        ...(reopen
          ? [
              { type: "openChanged", open: false },
              { type: "openChanged", open: true },
              { type: "workerMemoryProfilesLoaded", heavyAvailable: false },
            ]
          : []),
        { type: "credentialRemoved", index: 0 },
        { type: "formFieldChanged", patch: { name: "First" } },
        { type: "taskCreated", submitted: sent.form, reopened: reopen },
      ],
      sent,
    );
    assert.equal(next.form.description, "");
    assert.equal(next.form.goal, "");
    assert.equal(next.open, reopen);
  }
});

test("a confirmed target is asked for again when the target, the text or the rules change", () => {
  const confirmed = reduce([
    { type: "formFieldChanged", patch: { goal: "Never test docs.example.org.", target: "docs.example.org" } },
    { type: "formFieldChanged", patch: { confirmTarget: true } },
  ]);
  assert.equal(confirmed.form.confirmTarget, true);
  assert.equal(reduce([{ type: "formFieldChanged", patch: { turbo: true } }], confirmed).form.confirmTarget, true);
  for (const action of [
    { type: "formFieldChanged", patch: { target: "www.example.org" } },
    { type: "formFieldChanged", patch: { goal: "Never test www.example.org." } },
    { type: "formFieldChanged", patch: { companyIDs: [1] } },
    { type: "formFieldChanged", patch: { name: "Never test docs.example.org" } },
    { type: "formFieldChanged", patch: { sourceTaskIDs: ["1"] } },
    { type: "filesUploaded", manifestLines: ["- /a (1 B)"] },
    {
      type: "templateApplied",
      template: { description: "", goal: "", categoryID: undefined, interceptRules: [] },
    },
  ]) {
    assert.equal(reduce([action], confirmed).form.confirmTarget, false, JSON.stringify(action));
  }
});

test("taskCreated clears the choice of the target", () => {
  const draft = reduce([
    { type: "formFieldChanged", patch: { target: "shop.example.com", confirmTarget: true, startWithoutTarget: true } },
  ]);
  const { form } = reduce([{ type: "taskCreated", submitted: draft.form }], draft);
  assert.deepEqual([form.target, form.confirmTarget, form.startWithoutTarget], [null, false, false]);
});

test("a target that was chosen for one text does not stay for another", () => {
  const chosen = reduce([
    { type: "formFieldChanged", patch: { goal: "Test a.example.com or b.example.com." } },
    { type: "formFieldChanged", patch: { target: "https://a.example.com" } },
  ]);
  const template = {
    description: "",
    goal: "Target: https://new.example.org",
    categoryID: undefined,
    interceptRules: [],
  };
  for (const [action, target] of [
    [{ type: "formFieldChanged", patch: { goal: "Target: https://new.example.org" } }, null],
    [{ type: "formFieldChanged", patch: { description: "Only b.example.com." } }, null],
    [{ type: "templateApplied", template }, null],
    [{ type: "formFieldChanged", patch: { goal: "Test a.example.com or b.example.com.\n" } }, "https://a.example.com"],
    [{ type: "formFieldChanged", patch: { name: "Shop" } }, "https://a.example.com"],
    [{ type: "filesUploaded", manifestLines: ["- /a (1 B)"] }, "https://a.example.com"],
    [{ type: "formFieldChanged", patch: { target: "" } }, ""], // emptied: not the one of the text
  ]) {
    assert.equal(reduce([action], chosen).form.target, target, JSON.stringify(action));
  }
});
