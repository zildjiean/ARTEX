import { createPolledGet } from "./polled-get.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const answer = (status, etag, body) =>
  new Response(status === 304 ? null : JSON.stringify(body), { status, headers: etag ? { ETag: etag } : {} });
function setup() {
  const asked = [];
  const queue = [];
  const get = createPolledGet(async (path, init) => {
    assert.equal(init.cache, "no-store");
    asked.push([path, init.headers["If-None-Match"]]);
    return queue.shift();
  });
  return { get, asked, queue };
}

test("an unchanged answer is reused, a new approval comes with the next poll", async () => {
  const { get, asked, queue } = setup();
  queue.push(answer(200, 'W/"1"', [1]), answer(304), answer(200, 'W/"2"', [2, 1]), answer(304));
  const first = await get("pending", "/p");
  assert.deepEqual(first, [1]);
  assert.equal(await get("pending", "/p"), first);
  assert.deepEqual(await get("pending", "/p"), [2, 1]);
  assert.deepEqual(await get("pending", "/p"), [2, 1]);
  assert.deepEqual(
    asked.map(([, etag]) => etag),
    [undefined, 'W/"1"', 'W/"1"', 'W/"2"'],
  );
});

test("another page or filter never reuses the kept answer", async () => {
  const { get, asked, queue } = setup();
  queue.push(answer(200, 'W/"1"', "page 1"), answer(200, 'W/"2"', "page 2"));
  await get("history", "/h?page=1");
  assert.equal(await get("history", "/h?page=2"), "page 2");
  assert.equal(asked[1][1], undefined);
});

test("a 304 belongs to the answer its request named, also when a newer one came in between", async () => {
  const waiting = [];
  const get = createPolledGet(() => new Promise((resolve) => waiting.push(resolve)));
  const first = get("s", "/p");
  waiting[0](answer(200, 'W/"1"', "old"));
  await first;
  const slow = get("s", "/p");
  const fast = get("s", "/p");
  waiting[2](answer(200, 'W/"2"', "new"));
  assert.equal(await fast, "new");
  waiting[1](answer(304));
  assert.equal(await slow, "old");
});

test("an error is reported, not hidden behind the kept answer", async () => {
  const { get, queue } = setup();
  queue.push(answer(200, 'W/"1"', [1]), answer(500, "", { error: "database down" }), answer(304));
  await get("pending", "/p");
  await assert.rejects(get("pending", "/p"), /database down/);
  assert.deepEqual(await get("pending", "/p"), [1]);
});

test("the caller's signal ends the request; without one it has its own limit", async () => {
  const signals = [];
  const get = createPolledGet(async (_, init) => {
    signals.push(init.signal);
    return answer(200, 'W/"1"', 1);
  });
  const { signal } = new AbortController();
  await get("s", "/p", signal);
  await get("s", "/p");
  assert.equal(signals[0], signal);
  assert.ok(signals[1] instanceof AbortSignal);
});
