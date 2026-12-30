import { ApiError, responseError } from "@/lib/api-fetch";
import { refusalText, targetRefusal } from "@/lib/task-target";

import assert from "node:assert/strict";
import test from "node:test";

const answer = (status, body) => responseError(new Response(JSON.stringify(body), { status }), "fallback");

test("a refused target keeps its code and reasons, so that it can be confirmed", async () => {
  const refusal = targetRefusal(
    await answer(409, {
      error: "excluded",
      code: "target_confirm",
      reasons: ["excluded", "out_of_scope"],
      target: "https://docs.example.org",
    }),
  );
  assert.deepEqual(refusal.reasons, ["excluded", "out_of_scope"]);
  assert.equal(
    refusalText(refusal),
    "The text of the task excludes https://docs.example.org. https://docs.example.org is not in the scope of the task.",
  );
});

test("a blocked target is no confirmation, and other errors are no refusal", async () => {
  const blocked = targetRefusal(await answer(409, { error: "x", code: "target_blocked", target: "a.example.com" }));
  assert.match(refusalText(blocked), /block rule covers a\.example\.com/);
  assert.equal(targetRefusal(await answer(409, { error: "the task does not wait for a target" })), null);
  assert.equal(targetRefusal(new ApiError("offline", 500)), null);
  assert.equal(targetRefusal(new Error("offline")), null);
});

test("an error response without JSON keeps the fallback and has no details", async () => {
  const error = await responseError(new Response("<html>", { status: 502 }), "fallback");
  assert.deepEqual([error.message, error.status, error.details], ["fallback", 502, {}]);
});
