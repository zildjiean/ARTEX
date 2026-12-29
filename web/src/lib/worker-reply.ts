// A worker intent whose ask_operator question went unanswered for one planner
// heartbeat is closed as blocked with this blocked_reason prefix (the server's
// db.IntentBlockedOperatorUnanswered). A reply in its chat reopens it.
export const UNANSWERED_QUESTION_PREFIX = "operator_question_unanswered";

// closedUnansweredQuestion reports whether an intent was closed because its
// operator question got no reply, so a late reply can still reopen it.
export function closedUnansweredQuestion(state: string, blockedReason?: string): boolean {
  return state === "blocked" && (blockedReason ?? "").startsWith(UNANSWERED_QUESTION_PREFIX);
}

// acceptsWorkerReply reports whether the worker chat box takes a message for a
// session: a running worker (side questions and pause), a paused one, or one
// closed with an unanswered operator question. Inherited sessions are read-only, and
// so is a synthetic one, whose real status is unknown.
export function acceptsWorkerReply(s: {
  status: string;
  inherited?: boolean;
  reopenable?: boolean;
  synthetic?: boolean;
}): boolean {
  if (s.inherited || s.synthetic) return false;
  return s.status === "running" || s.status === "paused" || s.reopenable === true;
}
