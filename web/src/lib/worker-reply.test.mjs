import { acceptsWorkerReply, closedUnansweredQuestion } from "@/lib/worker-reply";

import assert from "node:assert/strict";
import test from "node:test";

test("an intent closed with an unanswered operator question is reopenable", () => {
  assert.equal(closedUnansweredQuestion("blocked", "operator_question_unanswered: run nuclei -version"), true);
  assert.equal(closedUnansweredQuestion("blocked", "llm_quota_exhausted"), false);
  assert.equal(closedUnansweredQuestion("blocked", undefined), false);
  assert.equal(closedUnansweredQuestion("paused", "operator_question_unanswered: x"), false);
});

test("the worker chat box takes a reply for running, paused and reopenable sessions only", () => {
  assert.equal(acceptsWorkerReply({ status: "running" }), true);
  assert.equal(acceptsWorkerReply({ status: "paused" }), true);
  assert.equal(acceptsWorkerReply({ status: "blocked", reopenable: true }), true);
  assert.equal(acceptsWorkerReply({ status: "blocked" }), false);
  assert.equal(acceptsWorkerReply({ status: "done" }), false);
  assert.equal(acceptsWorkerReply({ status: "paused", inherited: true }), false);
  assert.equal(acceptsWorkerReply({ status: "blocked", reopenable: true, inherited: true }), false);
  assert.equal(acceptsWorkerReply({ status: "running", synthetic: true }), false);
});
