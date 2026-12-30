import { t } from "@/i18n";
import { ApiError } from "@/lib/api-fetch";

// The server reads the target of a task from its text and rules. These are its answers to
// "what would this task start with" and to a target that a person typed.

export interface TargetPreview {
  target: string; // "" = none could be read
  waits: boolean;
  reason: string; // no_target | blocked | llm_gateway | android, with an empty target
  refused?: string; // the target of the text that is blocked, or is the LLM gateway
  rule?: BlockRule | null; // with blocked
  suggestions?: TargetSuggestion[];
  fill?: string; // the only host of the text, to fill the field with beforehand; it never starts by itself
  warning?: string; // about a typed target: starting it with this in sight confirms it
}

// BlockRule is the rule that covers a target. An empty kind: the rules could not be read.
export interface BlockRule {
  kind: string;
  pattern: string;
  global: boolean;
}

// TargetSuggestion is a host of the text that a person can pick. It is never picked by itself.
export interface TargetSuggestion {
  target: string;
  restricted?: boolean; // a restriction or an unclear text stands near it
  excluded?: boolean; // the only host of the text, and the text excludes it
}

// suggestionWarning is the text beside a target that was filled in beforehand. The server
// decides whether the start with it in sight is enough, or a confirmation is needed.
export function suggestionWarning({ target, restricted, excluded }: TargetSuggestion): string {
  if (excluded) return excludedText(target);
  return restricted ? restrictionText(target) : "";
}

function excludedText(target: string): string {
  return t("The text of the task may exclude {target}: a restriction or an unclear line stands near it.", { target });
}

// The server records the English text of this in the activity.
export function restrictionText(target: string): string {
  return t("A restriction stands near {target} in the text of the task. Check that it does not exclude this target.", {
    target,
  });
}

export interface TargetRefusal {
  code: string; // target_invalid | target_blocked | target_gateway | target_confirm
  reasons: string[]; // excluded | restriction | out_of_scope, with target_confirm
  target: string;
  rule?: BlockRule | null; // with target_blocked
  message: string;
}

// targetRefusal returns the refusal of a typed target, or null for any other error.
export function targetRefusal(error: unknown): TargetRefusal | null {
  if (!(error instanceof ApiError)) return null;
  const { code, reasons, target, rule } = error.details;
  if (typeof code !== "string" || !code.startsWith("target_")) return null;
  return {
    code,
    reasons: Array.isArray(reasons) ? reasons.map(String) : [],
    target: typeof target === "string" ? target : "",
    rule: rule as BlockRule | undefined,
    message: error.message,
  };
}

export function refusalText(refusal: TargetRefusal): string {
  const { target } = refusal;
  switch (refusal.code) {
    case "target_invalid":
      return t("Enter one host, IP address or http(s) URL, for example shop.example.com.");
    case "target_blocked":
      return blockedText(target, refusal.rule);
    case "target_gateway":
      return t("{target} is the LLM gateway of this installation and cannot be a target.", { target });
    case "target_confirm":
      return refusal.reasons
        .map((reason) => {
          if (reason === "excluded") return excludedText(target);
          if (reason === "restriction") return restrictionText(target);
          return t("{target} is not in the scope of the task.", { target });
        })
        .join(" ");
    default:
      return refusal.message;
  }
}

function blockedText(target: string, rule?: BlockRule | null): string {
  if (!rule?.kind) return t("A block rule covers {target}. Change the rule first if this is the target.", { target });
  const values = { target, rule: `${rule.kind} ${rule.pattern}` };
  return rule.global
    ? t("{target} is blocked by the global block rule {rule}. Change the rule first if this is the target.", values)
    : t(
        "{target} is blocked by the block rule {rule} of this task. Change the rule first if this is the target.",
        values,
      );
}

export function noTargetText({
  reason,
  refused = "",
  rule,
}: Pick<TargetPreview, "reason" | "refused" | "rule">): string {
  if (reason === "blocked") return blockedText(refused, rule);
  if (reason === "llm_gateway") {
    return t("{target} is the LLM gateway of this installation and cannot be a target.", { target: refused });
  }
  return t("No target could be read from the text and rules of the task.");
}
