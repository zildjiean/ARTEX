import { ApiError, responseError } from "@/lib/api-fetch";
import {
  commonMark,
  confirmText,
  noTargetText,
  refusalText,
  suggestionMark,
  targetRefusal,
  targetView,
} from "@/lib/task-target";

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
      lines: ["Never test docs.example.org."],
      more_lines: 2,
      target_shown: "mark",
    }),
  );
  assert.deepEqual([refusal.lines, refusal.moreLines, refusal.shown], [["Never test docs.example.org."], 2, "mark"]);
  assert.deepEqual(refusal.reasons, ["excluded", "out_of_scope"]);
  assert.equal(
    refusalText(refusal),
    "The text of the task may exclude https://docs.example.org. https://docs.example.org is not in the scope of the task.",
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

const shop = "https://shop.example.com";
const ofText = {
  target: "",
  waits: true,
  reason: "unconfirmed",
  fill: shop,
  lines: ["Out of scope: docs.example.org"],
  more_lines: 1,
  target_shown: "shop mark",
  none_shown: "empty mark",
  reasons: [],
};

test("the target of the text is shown with its lines as long as nobody touched the field", () => {
  const view = targetView(null, { preview: ofText, refusal: null });
  assert.deepEqual(view, {
    target: shop,
    lines: ["Out of scope: docs.example.org"],
    moreLines: 1,
    shown: "shop mark",
    reasons: [],
    problem: null,
  });
  assert.deepEqual(targetView(null, { preview: { ...ofText, reasons: ["excluded"] }, refusal: null }).reasons, [
    "excluded",
  ]);
  assert.equal(targetView(null, { preview: { ...ofText, reason: "android" }, refusal: null }).target, "");
});

test("an emptied field stays empty, and the start tells that nobody named a target", () => {
  const view = targetView("", { preview: { ...ofText, reasons: ["excluded"] }, refusal: null });
  assert.deepEqual([view.target, view.shown, view.reasons], ["", "empty mark", []]);
});

test("a typed target: accepted, to be confirmed, or refused for good", () => {
  const typed = "docs.example.org";
  const accepted = targetView(typed, { preview: { ...ofText, target_shown: "docs mark" }, refusal: null });
  assert.deepEqual(
    [accepted.target, accepted.shown, accepted.reasons, accepted.problem],
    [typed, "docs mark", [], null],
  );
  const refusal = {
    code: "target_confirm",
    reasons: ["restricted"],
    target: typed,
    lines: ["a"],
    moreLines: 0,
    shown: "m",
  };
  const confirm = targetView(typed, { preview: null, refusal });
  assert.deepEqual(
    [confirm.lines, confirm.shown, confirm.reasons, confirm.problem],
    [["a"], "m", ["restricted"], null],
  );
  assert.match(confirmText(typed, confirm.reasons), /restrictions, which may be about docs\.example\.org/);
  const blocked = { ...refusal, code: "target_blocked", reasons: [] };
  assert.equal(targetView(typed, { preview: null, refusal: blocked }).problem, blocked);
});

test("a mark that all hosts have stands once above them", () => {
  const restricted = { target: shop, restricted: true };
  const excluded = { target: "https://docs.example.org", restricted: true, excluded: true };
  assert.deepEqual(
    [suggestionMark(restricted), suggestionMark(excluded), suggestionMark({ target: shop })],
    ["restricted", "excluded", ""],
  );
  assert.equal(commonMark([restricted, restricted]), "restricted");
  assert.equal(commonMark([excluded, excluded]), "excluded");
  assert.equal(commonMark([restricted, excluded]), "");
  assert.equal(commonMark([restricted]), "", "one host keeps its own mark");
  assert.equal(commonMark([]), "");
});

test("the example of a template is refused for good, and the new reasons have words", async () => {
  const placeholder = "<TARGET URL, for example https://www.example.com>";
  const target = "https://www.example.com";
  const refusal = targetRefusal(await answer(409, { error: "x", code: "target_placeholder", target, placeholder }));
  assert.equal(
    refusalText(refusal),
    `${target} stands in the placeholder ${placeholder}. Put the target in its place, without the words around it.`,
  );
  assert.equal(targetView(target, { preview: null, refusal }).problem, refusal);
  assert.equal(
    confirmText("a.example.com", ["restricted_line", "later_note"]),
    "A line of the text that names a.example.com has a restriction. Goals or constraints were added while the task waited.",
  );
  assert.equal(
    confirmText("a.example.com", ["creator_note", "creator_lost"]),
    "Goals or constraints were added to a task that led to this one. The text of a task that led to this one is gone.",
  );
  assert.equal(
    confirmText("a.example.com", ["bracket"]),
    "The text has a.example.com in brackets or quotes or as an example. It may be a placeholder.",
  );
});
