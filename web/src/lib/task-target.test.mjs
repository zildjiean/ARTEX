import { ApiError, responseError } from "@/lib/api-fetch";
import { noTargetText, refusalText, suggestionWarning, targetRefusal } from "@/lib/task-target";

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
    "The text of the task may exclude https://docs.example.org: a restriction or an unclear line stands near it. https://docs.example.org is not in the scope of the task.",
  );
});

test("a blocked target is no confirmation, and other errors are no refusal", async () => {
  const blocked = targetRefusal(await answer(409, { error: "x", code: "target_blocked", target: "a.example.com" }));
  assert.match(refusalText(blocked), /block rule covers a\.example\.com/);
  const rule = { kind: "domain_suffix", pattern: "example.com", global: false };
  const named = targetRefusal(await answer(409, { error: "x", code: "target_blocked", target: "a.example.com", rule }));
  assert.match(
    refusalText(named),
    /a\.example\.com is blocked by the block rule domain_suffix example\.com of this task/,
  );
  assert.equal(targetRefusal(await answer(409, { error: "the task does not wait for a target" })), null);
  assert.equal(targetRefusal(new ApiError("offline", 500)), null);
  assert.equal(targetRefusal(new Error("offline")), null);
});

test("an error response without JSON keeps the fallback and has no details", async () => {
  const error = await responseError(new Response("<html>", { status: 502 }), "fallback");
  assert.deepEqual([error.message, error.status, error.details], ["fallback", 502, {}]);
});

test("a waiting task says that its target is blocked, and by which rule", () => {
  const rule = { kind: "exact_domain", pattern: "shop.example.com", global: true };
  const refused = "https://shop.example.com";
  assert.match(
    noTargetText({ reason: "blocked", refused, rule }),
    /^https:\/\/shop\.example\.com is blocked by the global block rule exact_domain shop\.example\.com\./,
  );
  assert.match(noTargetText({ reason: "blocked", refused, rule: { ...rule, kind: "" } }), /^A block rule covers https/);
  assert.match(noTargetText({ reason: "llm_gateway", refused }), /^https:\/\/shop\.example\.com is the LLM gateway/);
  assert.match(noTargetText({ reason: "no_target" }), /^No target could be read/);
});

test("the warning beside a target that was filled in beforehand", () => {
  const target = "https://shop.example.com";
  assert.equal(suggestionWarning({ target }), "");
  assert.match(
    suggestionWarning({ target, restricted: true }),
    /^A restriction stands near https:\/\/shop\.example\.com/,
  );
  assert.match(
    suggestionWarning({ target, restricted: true, excluded: true }),
    /^The text of the task may exclude https/,
  );
  const refusal = { code: "target_confirm", reasons: ["restriction"], target, message: "" };
  assert.equal(refusalText(refusal), suggestionWarning({ target, restricted: true }));
});
