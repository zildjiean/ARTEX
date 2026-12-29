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
  const { setVisibleInterval } = moduleFor("polling", {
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
// A clock of its own: at(ms) runs every timer due until then, in order.
function pollerSetup(delay = 5000) {
  let now = 0;
  let sequence = 0;
  const timers = new Map();
  const listeners = new Set();
  const document = {
    visibilityState: "visible",
    addEventListener: (_, callback) => listeners.add(callback),
    removeEventListener: (_, callback) => listeners.delete(callback),
  };
  const { startPolling } = moduleFor("polling", {
    document,
    AbortController,
    performance: { now: () => now },
    setTimeout: (callback, wait) => {
      timers.set(++sequence, { callback, due: now + wait });
      return sequence;
    },
    clearTimeout: (id) => timers.delete(id),
  });
  const asked = [];
  const shown = [];
  const errors = [];
  let mostOpen = 0;
  const open = () => asked.filter((request) => !request.signal.aborted && !request.done).length;
  const poller = startPolling({
    ask: (signal) => {
      const { promise, resolve, reject } = Promise.withResolvers();
      const request = { at: now, signal, done: false };
      request.answer = async (value) => {
        request.done = true;
        resolve(value);
        await settle();
      };
      request.fail = async (message) => {
        request.done = true;
        reject(Error(message));
        await settle();
      };
      asked.push(request);
      mostOpen = Math.max(mostOpen, open());
      return promise;
    },
    apply: (value) => shown.push([now, value]),
    failed: (error) => errors.push([now, error.message]),
    delay,
  });
  const at = async (until) => {
    for (;;) {
      const next = [...timers].filter(([, timer]) => timer.due <= until).sort((a, b) => a[1].due - b[1].due)[0];
      if (!next) break;
      timers.delete(next[0]);
      now = Math.max(now, next[1].due);
      next[1].callback();
      await settle();
    }
    now = until;
  };
  return {
    poller,
    asked,
    shown,
    errors,
    timers,
    listeners,
    at,
    open,
    mostOpen: () => mostOpen,
    async visibility(hidden) {
      document.visibilityState = hidden ? "hidden" : "visible";
      for (const callback of listeners) callback();
      await settle();
    },
  };
}
test("a lost answer does not hold back the next round", async () => {
  const s = pollerSetup();
  await s.at(5000);
  assert.deepEqual(
    s.asked.map((request) => request.at),
    [0, 5000],
  );
  await s.asked[1].answer("new approval");
  assert.deepEqual(s.shown, [[5000, "new approval"]]);
  assert.equal(s.asked[0].signal.aborted, true);
  s.poller.stop();
});
test("two lost answers in a row cost one more round; a third is never open", async () => {
  const s = pollerSetup();
  await s.at(10_000);
  assert.equal(s.asked[0].signal.aborted, false); // the oldest keeps its time
  assert.equal(s.asked[1].signal.aborted, true);
  await s.asked[2].answer("new approval");
  assert.deepEqual(s.shown, [[10_000, "new approval"]]);
  await s.at(200_000);
  assert.equal(s.mostOpen(), 2);
  s.poller.stop();
});
for (const [name, latency] of [
  ["6 s, more than one round", 6000],
  ["23 s, more than four rounds", 23_000],
]) {
  test(`a slow connection still gets its data: answers take ${name}`, async () => {
    const s = pollerSetup();
    const answered = new Set();
    for (let ms = 0; ms <= 120_000; ms += 1000) {
      await s.at(ms);
      for (const request of [...s.asked]) {
        if (answered.has(request) || request.signal.aborted || ms - request.at < latency) continue;
        answered.add(request);
        await request.answer(request.at);
      }
    }
    assert.equal(s.shown[0][0], latency);
    assert.ok(s.mostOpen() <= 2);
    // Every answer is newer than the one before, and none is older than its own way.
    for (let i = 1; i < s.shown.length; i++) {
      assert.ok(s.shown[i][1] > s.shown[i - 1][1]);
      assert.ok(s.shown[i][0] - s.shown[i - 1][0] <= latency + 5000);
    }
    assert.ok(s.shown.at(-1)[0] >= 120_000 - latency - 5000);
    assert.deepEqual(s.errors, []);
    s.poller.stop();
  });
}
test("an older answer or error never replaces a newer answer", async () => {
  const s = pollerSetup();
  await s.at(5000);
  await s.asked[1].answer("newer");
  await s.asked[0].answer("older");
  await s.at(15_000);
  await s.asked[3].answer("newest");
  await s.asked[2].fail("late error");
  assert.deepEqual(
    s.shown.map(([, value]) => value),
    ["newer", "newest"],
  );
  assert.deepEqual(s.errors, []);
  s.poller.stop();
});
test("answers in order are all shown", async () => {
  const s = pollerSetup();
  await s.at(6000);
  await s.asked[0].answer("first");
  assert.equal(s.asked[1].signal.aborted, false);
  await s.asked[1].answer("second");
  assert.deepEqual(s.shown, [
    [6000, "first"],
    [6000, "second"],
  ]);
  s.poller.stop();
});
test("a quick error is reported, asked again the next round and leaves the older request open", async () => {
  const s = pollerSetup();
  await s.at(5000);
  await s.asked[1].fail("busy");
  assert.deepEqual(s.errors, [[5000, "busy"]]);
  assert.equal(s.asked[0].signal.aborted, false);
  await s.asked[0].answer("slow");
  assert.deepEqual(s.shown, [[5000, "slow"]]);
  await s.at(10_000);
  assert.equal(s.asked.length, 3);
  s.poller.stop();
});
test("a request that hangs is given up after a minute and reported", async () => {
  const s = pollerSetup();
  await s.at(59_999);
  assert.deepEqual(s.errors, []);
  await s.at(60_000);
  assert.deepEqual(s.errors, [[60_000, "Request timed out"]]);
  assert.equal(s.asked[0].signal.aborted, true);
  s.poller.stop();
});
test("a user action drops the open requests, asks at once and ends with the first answer", async () => {
  const s = pollerSetup();
  await s.at(1000);
  let ended = false;
  void s.poller.refresh().then(() => {
    ended = true;
  });
  assert.equal(s.asked[0].signal.aborted, true);
  assert.equal(s.open(), 1);
  await s.asked[0].answer("before the action");
  assert.deepEqual(s.shown, []);
  // The answer to the reload is lost: the next round ends the wait.
  await s.at(6000);
  assert.equal(ended, false);
  await s.asked[2].answer("after the action");
  assert.equal(ended, true);
  assert.deepEqual(s.shown, [[6000, "after the action"]]);
  s.poller.stop();
});
test("cancel shows nothing outdated and polling goes on; stop ends everything", async () => {
  const s = pollerSetup();
  s.poller.cancel();
  await s.asked[0].answer("old filter");
  assert.deepEqual(s.shown, []);
  await s.at(5000);
  assert.equal(s.asked.length, 2);
  const waiting = s.poller.refresh();
  s.poller.stop();
  await waiting;
  await s.poller.refresh();
  await s.visibility(false);
  await s.at(100_000);
  assert.equal(s.asked.length, 3);
  assert.equal(s.open(), 0);
  assert.equal(s.timers.size, 0);
  assert.equal(s.listeners.size, 0);
});
test("a hidden tab asks nothing; coming back asks at once, but not while a recent request is open", async () => {
  const s = pollerSetup();
  await s.asked[0].answer(1);
  await s.visibility(true);
  await s.at(60_000);
  assert.equal(s.asked.length, 1);
  await s.visibility(false);
  assert.equal(s.asked.length, 2);
  await s.visibility(true);
  await s.visibility(false);
  assert.equal(s.asked.length, 2);
  await s.at(65_000);
  assert.equal(s.asked.length, 3);
  s.poller.stop();
});

test("independent loaders share pending requests without blocking one another", async () => {
  const { createNonOverlappingLoader } = moduleFor("polling");
  let trafficCalls = 0;
  let hostCalls = 0;
  let finishTraffic;
  let finishHosts;
  const traffic = createNonOverlappingLoader(() => {
    trafficCalls++;
    return new Promise((resolve) => {
      finishTraffic = resolve;
    });
  });
  const hosts = createNonOverlappingLoader(() => {
    hostCalls++;
    return new Promise((resolve) => {
      finishHosts = resolve;
    });
  });
  const currentTraffic = traffic();
  const currentHosts = hosts();
  assert.equal(traffic(), currentTraffic);
  assert.equal(hosts(), currentHosts);
  await settle();
  finishTraffic();
  await currentTraffic;
  const nextTraffic = traffic();
  await settle();
  assert.equal(trafficCalls, 2);
  assert.equal(hosts(), currentHosts);
  assert.equal(hostCalls, 1);
  finishTraffic();
  finishHosts();
  await Promise.all([nextTraffic, currentHosts]);
});

test("a rejected load releases its own pending request", async () => {
  const { createNonOverlappingLoader } = moduleFor("polling");
  let calls = 0;
  const load = createNonOverlappingLoader(() => {
    calls++;
    if (calls === 1) throw new Error("synchronous failure");
    if (calls === 2) return Promise.reject(new Error("asynchronous failure"));
    return Promise.resolve();
  });
  await assert.rejects(load(), /synchronous failure/);
  await assert.rejects(load(), /asynchronous failure/);
  await load();
  assert.equal(calls, 3);
});

test("a timed-out read aborts, releases its loader and ignores a late result", async () => {
  let timerId = 0;
  const timers = new Map();
  const { createNonOverlappingLoader, loadWithDeadline } = moduleFor("polling", {
    AbortController,
    setTimeout(callback) {
      const id = ++timerId;
      timers.set(id, callback);
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
  });
  let calls = 0;
  let firstSignal;
  let finishLate;
  const results = [];
  let failures = 0;
  const load = createNonOverlappingLoader(async () => {
    try {
      const result = await loadWithDeadline((signal) => {
        calls++;
        if (calls === 1) {
          firstSignal = signal;
          return new Promise((resolve) => {
            finishLate = resolve;
          });
        }
        return Promise.resolve("fresh");
      }, 30_000);
      results.push(result);
    } catch {
      failures++;
    }
  });
  const pending = load();
  await settle();
  assert.equal(load(), pending);
  assert.equal(calls, 1);
  assert.equal(firstSignal.aborted, false);
  assert.equal(timers.size, 1);
  for (const callback of [...timers.values()]) callback();
  await pending;
  assert.equal(firstSignal.aborted, true);
  assert.equal(failures, 1);
  await load();
  finishLate("old");
  await settle();
  assert.equal(calls, 2);
  assert.deepEqual(results, ["fresh"]);
  assert.equal(timers.size, 0);
});

test("cancelling a superseded read aborts and clears its deadline", async () => {
  let timerId = 0;
  const timers = new Map();
  const { loadWithDeadline } = moduleFor("polling", {
    AbortController,
    setTimeout(callback) {
      const id = ++timerId;
      timers.set(id, callback);
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
  });
  const parent = new AbortController();
  let requestSignal;
  const request = loadWithDeadline(
    (signal) => {
      requestSignal = signal;
      return new Promise(() => {
        // Model a network layer that never settles.
      });
    },
    30_000,
    parent.signal,
  );
  await settle();
  assert.equal(requestSignal.aborted, false);
  assert.equal(timers.size, 1);
  parent.abort();
  await assert.rejects(request, { name: "AbortError" });
  assert.equal(requestSignal.aborted, true);
  assert.equal(timers.size, 0);

  let calls = 0;
  await assert.rejects(
    loadWithDeadline(
      () => {
        calls++;
        return Promise.resolve();
      },
      30_000,
      parent.signal,
    ),
    { name: "AbortError" },
  );
  assert.equal(calls, 0);
  assert.equal(timers.size, 0);
});

test("conversation polling drains the tail after a turn ends and stops at the last page", () => {
  const { conversationPollDelay } = moduleFor("polling");
  assert.equal(conversationPollDelay(0, { cursor: 1000, running: false, hasMore: true }, "loaded"), 0);
  assert.equal(conversationPollDelay(1000, { cursor: 1001, running: false, hasMore: false }, "loaded"), null);
  assert.equal(conversationPollDelay(1001, { cursor: 1001, running: true, hasMore: false }, "loaded"), 1000);
  assert.equal(conversationPollDelay(1001, { cursor: 1001, running: false, hasMore: true }, "loaded"), null);
});

test("a failed initial history load paces every replay page even after the turn ends", () => {
  const { conversationPollDelay } = moduleFor("polling");
  assert.equal(conversationPollDelay(0, { cursor: 1000, running: true, hasMore: true }, "failed"), 1000);
  assert.equal(conversationPollDelay(1000, { cursor: 2000, running: false, hasMore: true }, "failed"), 1000);
  assert.equal(conversationPollDelay(2000, { cursor: 2001, running: false, hasMore: false }, "failed"), null);
});
