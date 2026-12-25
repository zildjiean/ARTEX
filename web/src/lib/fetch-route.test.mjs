import { createRouteFetch } from "./fetch-route.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const settle = () => new Promise((resolve) => setImmediate(resolve));
function setup(t, answer) {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const sent = [];
  const routeFetch = createRouteFetch((path, init) => {
    sent.push(init.credentials);
    return answer(init.credentials, init);
  });
  return { routeFetch, sent, tick: (ms) => t.mock.timers.tick(ms) };
}
const never = () => new Promise(() => undefined);

test("when no answer begins, later requests take the other connection, once for all stalled ones", async (t) => {
  const s = setup(t, (credentials) => (credentials === "omit" ? Promise.resolve({ status: 200 }) : never()));
  void s.routeFetch("/a", {});
  void s.routeFetch("/b", {});
  s.tick(3999);
  void s.routeFetch("/c", {});
  s.tick(1);
  assert.equal((await s.routeFetch("/a", {})).status, 200);
  s.tick(4000); // "/c" stalls on the connection that was already left
  await s.routeFetch("/a", {});
  assert.deepEqual(s.sent, ["same-origin", "same-origin", "same-origin", "omit", "omit"]);
});

test("a second dead connection leads back to the first kind", async (t) => {
  const s = setup(t, never);
  for (let i = 0; i < 3; i++) {
    void s.routeFetch("/a", {});
    s.tick(4000);
  }
  assert.deepEqual(s.sent, ["same-origin", "omit", "same-origin"]);
});

test("answers in time never switch", async (t) => {
  const s = setup(t, () => Promise.resolve({ status: 200 }));
  for (let i = 0; i < 3; i++) {
    await s.routeFetch("/a", {});
    s.tick(10_000);
  }
  assert.deepEqual(new Set(s.sent), new Set(["same-origin"]));
});

test("a proxy that wants its cookie: the refused request is sent again with cookies, and stays there", async (t) => {
  let stalled = true;
  const s = setup(t, (credentials) =>
    credentials === "omit" ? Promise.resolve({ status: 401 }) : stalled ? never() : Promise.resolve({ status: 200 }),
  );
  void s.routeFetch("/a", {});
  s.tick(4000);
  stalled = false;
  assert.equal((await s.routeFetch("/a", {})).status, 200);
  stalled = true;
  void s.routeFetch("/a", {});
  s.tick(4000);
  void s.routeFetch("/a", {});
  assert.deepEqual(s.sent, ["same-origin", "omit", "same-origin", "same-origin", "same-origin"]);
});

test("an ended session stays a 401", async (t) => {
  const s = setup(t, (credentials) => (s.sent.length === 1 ? never() : Promise.resolve({ status: 401 })));
  void s.routeFetch("/a", {});
  s.tick(4000);
  assert.equal((await s.routeFetch("/a", {})).status, 401);
});

test("a failure without cookies goes back to requests with cookies", async (t) => {
  const s = setup(t, (credentials) => (credentials === "omit" ? Promise.reject(new TypeError("redirect")) : never()));
  void s.routeFetch("/a", {});
  s.tick(4000);
  await assert.rejects(s.routeFetch("/a", {}), /redirect/);
  void s.routeFetch("/a", {});
  assert.equal(s.sent.at(-1), "same-origin");
});

test("the caller's signal hears when a request is sent and when its answer begins", async (t) => {
  let answer;
  const s = setup(t, () => new Promise((resolve) => (answer = resolve)));
  const { signal } = new AbortController();
  const heard = [];
  for (const name of ["request", "answer"]) signal.addEventListener(name, () => heard.push(name));
  const done = s.routeFetch("/a", { signal });
  assert.deepEqual(heard, ["request"]);
  answer({ status: 200 });
  await done;
  await settle();
  assert.deepEqual(heard, ["request", "answer"]);
});
