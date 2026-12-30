import { t } from "@/i18n";
import { ApiError } from "@/lib/api-fetch";

// The server reads the target of a task from its text and rules. These are its answers to
// "what would this task start with" and to a target that a person typed.

export interface TargetPreview {
  target: string; // "" = none could be read
  waits: boolean;
  reason: string; // no_target | blocked | llm_gateway | android, with an empty target
  suggestions?: TargetSuggestion[];
}

// TargetSuggestion is a host of the text that a person can pick. It is never picked by itself.
export interface TargetSuggestion {
  target: string;
  excluded?: boolean; // the text excludes it; using it needs a confirmation
}

export interface TargetRefusal {
  code: string; // target_invalid | target_blocked | target_gateway | target_confirm
  reasons: string[]; // excluded | out_of_scope, with target_confirm
  target: string;
  message: string;
}

// targetRefusal returns the refusal of a typed target, or null for any other error.
export function targetRefusal(error: unknown): TargetRefusal | null {
  if (!(error instanceof ApiError)) return null;
  const { code, reasons, target } = error.details;
  if (typeof code !== "string" || !code.startsWith("target_")) return null;
  return {
    code,
    reasons: Array.isArray(reasons) ? reasons.map(String) : [],
    target: typeof target === "string" ? target : "",
    message: error.message,
  };
}

export function refusalText(refusal: TargetRefusal): string {
  const { target } = refusal;
  switch (refusal.code) {
    case "target_invalid":
      return t("Enter one host, IP address or http(s) URL, for example shop.example.com.");
    case "target_blocked":
      return t("A block rule covers {target}. Change the rule first if this is the target.", { target });
    case "target_gateway":
      return t("{target} is the LLM gateway of this installation and cannot be a target.", { target });
    case "target_confirm":
      return refusal.reasons
        .map((reason) =>
          reason === "excluded"
            ? t("The text of the task excludes {target} or may exclude it.", { target })
            : t("{target} is not in the scope of the task.", { target }),
        )
        .join(" ");
    default:
      return refusal.message;
  }
}

export function noTargetText(reason: string): string {
  if (reason === "blocked") return t("The target in the text is covered by a block rule.");
  if (reason === "llm_gateway") return t("The target in the text is the LLM gateway of this installation.");
  return t("No target could be read from the text and rules of the task.");
}
