import ts from "typescript";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
function moduleFor(name, globals = {}) {
  const output = ts.transpileModule(fs.readFileSync(path.join(web, "src/lib", name + ".ts"), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  vm.runInNewContext(output, { exports, ...globals });
  return exports;
}
function setup(hidden = false) {
  let sequence = 0;
  const timers = new Map();
  const listeners = new Set();
  const document = {
    visibilityState: hidden ? "hidden" : "visible",
    addEventListener: (_, callback) => listeners.add(callback),
    removeEventListener: (_, callback) => listeners.delete(callback),
  };
  const { setVisibleInterval, pollNow } = moduleFor("polling", {
    document,
    setTimeout: (callback) => {
      const id = ++sequence;
      timers.set(id, callback);
      return id;
    },
    clearTimeout: (id) => timers.delete(id),
  });
  return {
    setVisibleInterval,
    pollNow,
    timers,
    listeners,
    visibility(hidden) {
      document.visibilityState = hidden ? "hidden" : "visible";
      for (const callback of listeners) callback();
    },
    tick() {
      const entries = [...timers];
      timers.clear();
      for (const [, callback] of entries) callback();
    },
  };
}
async function settle() {
  for (let i = 0; i < 8; i++) await Promise.resolve();
}
test("hidden tabs make no scheduled requests; returning refreshes immediately and cleanup stops work", async () => {
  const s = setup(true);
  let calls = 0;
  const stop = s.setVisibleInterval(() => {
    calls++;
  }, 5000);
  s.tick();
  await settle();
  assert.equal(calls, 0);
  assert.equal(s.timers.size, 0);
  s.visibility(false);
  await settle();
  assert.equal(calls, 1);
  assert.equal(s.timers.size, 1);
  s.visibility(true);
  assert.equal(s.timers.size, 0);
  s.visibility(false);
  await settle();
  assert.equal(calls, 2);
  stop();
  s.tick();
  s.visibility(false);
  await settle();
  assert.equal(calls, 2);
  assert.equal(s.listeners.size, 0);
  assert.equal(s.timers.size, 0);
});
test("a slow poll cannot overlap on timer or visibility changes; dispose while running cannot revive it", async () => {
  const s = setup();
  let calls = 0;
  let release;
  const stop = s.setVisibleInterval(() => {
    calls++;
    return new Promise((resolve) => {
      release = resolve;
    });
  }, 2000);
  s.tick();
  assert.equal(calls, 1);
  s.visibility(true);
  s.visibility(false);
  s.tick();
  assert.equal(calls, 1);
  release();
  await settle();
  assert.equal(s.timers.size, 1);
  s.tick();
  assert.equal(calls, 2);
  stop();
  release();
  await settle();
  assert.equal(s.timers.size, 0);
});
test("a failed background refresh retries on the next interval", async () => {
  const s = setup();
  let calls = 0;
  const stop = s.setVisibleInterval(async () => {
    if (++calls === 1) throw Error("temporary");
  }, 1000);
  s.tick();
  await settle();
  assert.equal(s.timers.size, 1);
  s.tick();
  await settle();
  assert.equal(calls, 2);
  stop();
});
function reloaderSetup() {
  const timers = new Map();
  let sequence = 0;
  const { createReloader } = moduleFor("polling", {
    AbortController,
    setTimeout: (callback) => {
      timers.set(++sequence, callback);
      return sequence;
    },
    clearTimeout: (id) => timers.delete(id),
  });
  const loads = [];
  const reloader = createReloader(
    (signal) =>
      new Promise((resolve) => {
        loads.push({ signal, resolve });
        signal.addEventListener("abort", resolve);
      }),
  );
  const open = () => loads.filter((load) => !load.signal.aborted && !load.done).length;
  const finish = async (load) => {
    load.done = true;
    load.resolve();
    await settle();
  };
  return { reloader, loads, timers, open, finish };
}
test("a poll joins the open load; the next one starts after it", async () => {
  const s = reloaderSetup();
  const first = s.reloader.refresh();
  assert.equal(s.reloader.poll(), first);
  assert.equal(s.loads.length, 1);
  await s.finish(s.loads[0]);
  assert.equal(s.timers.size, 0);
  void s.reloader.poll();
  assert.equal(s.loads.length, 2);
});
test("a user action does not wait for the open poll and leaves one load open", async () => {
  const s = reloaderSetup();
  const poll = s.reloader.poll();
  void s.reloader.refresh();
  assert.equal(s.loads.length, 2);
  assert.equal(s.loads[0].signal.aborted, true);
  assert.equal(s.open(), 1);
  await poll;
  await settle();
  // The end of the cancelled load must not hide the open one.
  void s.reloader.poll();
  assert.equal(s.loads.length, 2);
  s.reloader.cancel();
  assert.equal(s.open(), 0);
});
test("a load that hangs is given up", async () => {
  const s = reloaderSetup();
  void s.reloader.poll();
  for (const [, callback] of s.timers) callback();
  await settle();
  assert.equal(s.loads[0].signal.aborted, true);
  void s.reloader.poll();
  assert.equal(s.loads.length, 2);
});
test("pollNow loads at once, never twice at a time and not in a hidden tab", async () => {
  const s = setup();
  const release = [];
  const stop = s.pollNow(() => new Promise((resolve) => release.push(resolve)), 5000);
  assert.equal(release.length, 1);
  s.tick();
  s.visibility(true);
  s.visibility(false);
  await settle();
  assert.equal(release.length, 1);
  release[0]();
  await settle();
  s.tick();
  assert.equal(release.length, 2);
  release[1]();
  await settle();
  s.visibility(true);
  s.tick();
  await settle();
  assert.equal(release.length, 2);
  s.visibility(false);
  assert.equal(release.length, 3);
  stop();
});
