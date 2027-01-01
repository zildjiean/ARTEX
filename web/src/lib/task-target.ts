import { t } from "@/i18n";
import { ApiError } from "@/lib/api-fetch";

// A person sees the target of a task before it starts, and the start confirms it. The server
// reads the text only for what it shows here: the target to fill in, the hosts to pick from,
// and the lines of the text that may speak against the target. No line is no proof that the
// target is fine.

export interface TargetPreview {
  target: string; // the target that a person typed
  waits: boolean;
  reason: string; // no_target | unconfirmed | blocked | llm_gateway | android, with an empty target
  refused?: string; // the target of the text that is blocked, or is the LLM gateway
  rule?: BlockRule | null; // with blocked
  suggestions?: TargetSuggestion[];
  fill?: string; // the target to fill in
  lines?: string[]; // the lines of the text to compare the target with
  more_lines?: number;
  target_shown?: string; // the mark of all this, to send with the start: an old one is refused
  none_shown?: string; // the same mark for a person who names no target
  reasons?: string[]; // why the target to fill in needs a second confirmation
  from_label?: boolean; // the target to fill in stands behind a target label
  placeholder?: string; // a placeholder of a template that is still in the text
}

// BlockRule is the rule that covers a target. An empty kind: the rules could not be read.
export interface BlockRule {
  kind: string;
  pattern: string;
  global: boolean;
}

// TargetSuggestion is a host of the text that a person can pick.
export interface TargetSuggestion {
  target: string;
  restricted?: boolean; // the text refuses something, maybe this host
  excluded?: boolean; // the text most likely excludes it
  lookup?: boolean; // a public lookup service, hardly the target
}

export type SuggestionMark = "excluded" | "restricted" | "";

export function suggestionMark({ restricted, excluded }: TargetSuggestion): SuggestionMark {
  if (excluded) return "excluded";
  return restricted ? "restricted" : "";
}

// commonMark is the mark that all hosts have. It says nothing about the single one, so it
// stands once above them.
export function commonMark(suggestions: TargetSuggestion[]): SuggestionMark {
  if (suggestions.length < 2) return "";
  const first = suggestionMark(suggestions[0]);
  return suggestions.every((suggestion) => suggestionMark(suggestion) === first) ? first : "";
}

export interface TargetRefusal {
  code: string; // target_invalid | target_blocked | target_gateway | target_placeholder | target_confirm | target_changed
  reasons: string[]; // excluded | restricted | restricted_line | later_note | creator_note | creator_lost | bracket | out_of_scope, with target_confirm
  target: string;
  rule?: BlockRule | null; // with target_blocked
  placeholder?: string; // with target_placeholder
  lines: string[]; // with target_confirm, like those of TargetPreview
  moreLines: number;
  shown: string;
  message: string;
}

// TargetAnswer is what the server said about the target in the field, or about the text when
// nobody typed one.
export interface TargetAnswer {
  preview: TargetPreview | null;
  refusal: TargetRefusal | null;
}

// TargetView is what a person has to see before the start.
export interface TargetView {
  target: string; // "" = none
  lines: string[];
  moreLines: number;
  shown: string; // goes with the start
  reasons: string[]; // why it needs a second confirmation
  problem: TargetRefusal | null; // why it cannot be used at all
}

// targetView puts the answer beside the target. typed is null as long as nobody touched the
// field: then it holds the target of the text.
export function targetView(typed: string | null, { preview, refusal }: TargetAnswer): TargetView {
  if (typed) {
    const confirm = refusal?.code === "target_confirm" ? refusal : null;
    return {
      target: typed,
      lines: confirm?.lines ?? preview?.lines ?? [],
      moreLines: confirm?.moreLines ?? preview?.more_lines ?? 0,
      shown: confirm?.shown ?? preview?.target_shown ?? "",
      reasons: confirm?.reasons ?? [],
      problem: confirm ? null : refusal,
    };
  }
  const fill = typed === null && preview?.reason !== "android" ? (preview?.fill ?? "") : "";
  return {
    target: fill,
    lines: preview?.lines ?? [],
    moreLines: preview?.more_lines ?? 0,
    shown: (fill ? preview?.target_shown : preview?.none_shown) ?? "",
    reasons: fill ? (preview?.reasons ?? []) : [],
    problem: null,
  };
}

// targetRefusal returns the refusal of a typed target, or null for any other error.
export function targetRefusal(error: unknown): TargetRefusal | null {
  if (!(error instanceof ApiError)) return null;
  const { code, reasons, target, rule, placeholder, lines, more_lines, target_shown } = error.details;
  if (typeof code !== "string" || !code.startsWith("target_")) return null;
  return {
    code,
    reasons: Array.isArray(reasons) ? reasons.map(String) : [],
    target: typeof target === "string" ? target : "",
    rule: rule as BlockRule | undefined,
    placeholder: typeof placeholder === "string" ? placeholder : "",
    lines: Array.isArray(lines) ? lines.map(String) : [],
    moreLines: Number(more_lines) || 0,
    shown: typeof target_shown === "string" ? target_shown : "",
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
    case "target_placeholder":
      return t(
        "{target} stands in the placeholder {placeholder}. Put the target in its place, without the words around it.",
        {
          target,
          placeholder: refusal.placeholder ?? "",
        },
      );
    case "target_confirm":
      return confirmText(target, refusal.reasons);
    case "target_changed":
      return t("The task was changed after its target was shown. Look at the target again.");
    default:
      return refusal.message;
  }
}

// confirmText says why a target needs the second confirmation.
export function confirmText(target: string, reasons: string[]): string {
  return reasons
    .map((reason) => {
      if (reason === "excluded") return t("The text of the task may exclude {target}.", { target });
      if (reason === "restricted") {
        return t("The text names several hosts and has restrictions, which may be about {target}.", { target });
      }
      if (reason === "restricted_line")
        return t("A line of the text that names {target} has a restriction.", { target });
      if (reason === "bracket")
        return t("The text has {target} in brackets or quotes or as an example. It may be a placeholder.", { target });
      if (reason === "later_note") return t("Goals or constraints were added while the task waited.");
      if (reason === "creator_note") return t("Goals or constraints were added to a task that led to this one.");
      if (reason === "creator_lost") return t("The text of a task that led to this one is gone.");
      return t("{target} is not in the scope of the task.", { target });
    })
    .join(" ");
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
  if (reason === "unconfirmed") return t("No person has confirmed the target yet.");
  return t("No target could be read from the text and rules of the task.");
}
