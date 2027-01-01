"use client";

import * as React from "react";

import { CrosshairIcon, TriangleAlertIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import {
  commonMark,
  confirmText,
  noTargetText,
  refusalText,
  type SuggestionMark,
  suggestionMark,
  type TargetAnswer,
  type TargetPreview,
  type TargetSuggestion,
  type TargetView,
  targetRefusal,
  targetView,
} from "@/lib/task-target";
import { cn } from "@/lib/utils";

const PREVIEW_DELAY_MS = 400;

// ofText is the last answer about the text: it has the hosts to pick from.
type CheckState = TargetAnswer & { key: string; error: string; ofText: TargetPreview | null };

const NOT_ASKED: CheckState = { key: "", preview: null, refusal: null, error: "", ofText: null };

export type TargetCheck = TargetView & {
  ofText: TargetPreview | null;
  pending: boolean; // the answer about the current input is not here yet
  error: string; // the server could not be asked: nobody has seen what the task would start on
  retry: () => void;
};

// useTargetCheck asks the server for the target to show, or about the one in the field.
// input.target is null as long as nobody touched the field. ask has to be the same function
// in every call.
export function useTargetCheck<T extends { target: string | null }>(
  input: T | null,
  ask: (input: T, signal: AbortSignal) => Promise<TargetPreview>,
): TargetCheck {
  const key = input ? JSON.stringify(input) : "";
  const [state, setState] = React.useState<CheckState>(NOT_ASKED);
  React.useEffect(() => {
    if (!key) {
      setState(NOT_ASKED);
      return;
    }
    if (key === state.key) return;
    const ctl = new AbortController();
    const asked = JSON.parse(key) as T;
    const done = (answer: Partial<CheckState>) => {
      if (!ctl.signal.aborted) {
        setState((last) => ({ key, preview: null, refusal: null, error: "", ofText: last.ofText, ...answer }));
      }
    };
    const timer = setTimeout(() => {
      ask(asked, ctl.signal).then(
        (preview) => done(asked.target ? { preview } : { preview, ofText: preview }),
        (error) => {
          const refusal = targetRefusal(error);
          done(refusal ? { refusal } : { error: (error as Error).message || t("unknown error") });
        },
      );
    }, PREVIEW_DELAY_MS);
    return () => {
      ctl.abort();
      clearTimeout(timer);
    };
  }, [key, state.key, ask]);
  return {
    ...targetView(input?.target ?? null, state),
    ofText: state.ofText,
    pending: key !== state.key,
    error: state.error,
    retry: () => setState((last) => ({ ...last, key: "" })),
  };
}

// targetIsReady reports whether the start may go out with what the person sees.
export function targetIsReady(check: TargetCheck, confirmed: boolean): boolean {
  return !check.pending && check.error === "" && check.problem === null && (check.reasons.length === 0 || confirmed);
}

// REFUSAL_TEXT keeps the contrast of 4.5:1 on the amber boxes; text-destructive does not.
const REFUSAL_TEXT = "text-red-800 dark:text-red-300";

const MARKS: Record<Exclude<SuggestionMark, "">, string> = {
  excluded: t("excluded in the text"),
  restricted: t("the text has restrictions"),
};

const COMMON_MARKS: Record<Exclude<SuggestionMark, "">, string> = {
  excluded: t("The text seems to exclude all of them."),
  restricted: t("The text has restrictions, which may be about any of them."),
};

// TargetSuggestions offers the hosts that the text names. A click only fills the field.
export function TargetSuggestions({
  suggestions,
  picked,
  disabled,
  onPick,
}: {
  suggestions: TargetSuggestion[];
  picked: string;
  disabled: boolean;
  onPick: (target: string) => void;
}) {
  const id = React.useId();
  if (suggestions.length === 0 || (suggestions.length === 1 && suggestions[0].target === picked)) return null;
  const likely = suggestions.filter((suggestion) => !suggestion.lookup);
  const lookups = suggestions.filter((suggestion) => suggestion.lookup);
  const all = commonMark(suggestions); // stands once, also above the folded ones
  const list = (hosts: TargetSuggestion[], label: string) => {
    const common = all || commonMark(hosts);
    return (
      <>
        {common && !all && <p className={cn("text-xs", REFUSAL_TEXT)}>{COMMON_MARKS[common]}</p>}
        <ul aria-labelledby={label} className="flex flex-wrap gap-1.5">
          {hosts.map((suggestion) => {
            const mark = common ? "" : suggestionMark(suggestion);
            return (
              <li key={suggestion.target} className="min-w-0 max-w-full">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-auto min-h-7 max-w-full flex-wrap justify-start gap-x-2 gap-y-0 whitespace-normal py-1 text-start text-foreground aria-pressed:border-foreground"
                  aria-pressed={picked === suggestion.target}
                  disabled={disabled}
                  onClick={() => onPick(suggestion.target)}
                >
                  <code className="break-all font-mono text-xs">{suggestion.target}</code>
                  {mark && <span className={cn("text-xs", REFUSAL_TEXT)}>{MARKS[mark]}</span>}
                </Button>
              </li>
            );
          })}
        </ul>
      </>
    );
  };
  const allMark = all && <p className={cn("text-xs", REFUSAL_TEXT)}>{COMMON_MARKS[all]}</p>;
  return (
    <div className="grid gap-1.5">
      {likely.length > 0 && (
        <>
          <p id={id} className="font-medium text-xs">
            {suggestions.length === 1
              ? t("Is this the target?")
              : t("Hosts in the text. Click the one that is the target.")}
          </p>
          {allMark}
          {list(likely, id)}
        </>
      )}
      {lookups.length > 0 && (
        <details open={likely.length === 0 || undefined}>
          <summary
            id={`${id}-other`}
            className="w-fit cursor-pointer rounded-sm font-medium text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {t("Other hosts in the text ({count})", { count: lookups.length })}
          </summary>
          <div className="mt-1.5 grid gap-1.5">
            {likely.length === 0 && allMark}
            {list(lookups, `${id}-other`)}
          </div>
        </details>
      )}
    </div>
  );
}

// TargetTextNotes says what the reading of the text left open: a placeholder that nobody
// filled in, and that a target from a label was taken as it stands there.
export function TargetTextNotes({
  ofText,
  filledIn,
  before,
}: {
  ofText: TargetPreview | null;
  filledIn: boolean;
  before: string;
}) {
  return (
    <>
      {ofText?.placeholder && (
        <span className={cn("block break-words text-xs", REFUSAL_TEXT)}>
          {t("The text still has the placeholder {placeholder}.", { placeholder: ofText.placeholder })}
        </span>
      )}
      {filledIn && ofText?.from_label && <span className="block text-xs">{before}</span>}
    </>
  );
}

// TargetNotes shows what a person has to compare the target with, and what stands against it.
export function TargetNotes({ id, check }: { id: string; check: TargetCheck }) {
  const { target, lines, moreLines, reasons, problem } = check;
  return (
    <>
      {lines.length > 0 && (
        <div className="grid gap-1.5">
          <p id={`${id}-lines`} className="font-medium text-xs">
            {t("Compare the target with these lines of the text:")}
          </p>
          <section
            aria-labelledby={`${id}-lines`}
            // biome-ignore lint/a11y/noNoninteractiveTabindex: the keyboard has to reach the end of a long list
            tabIndex={0}
            className="max-h-40 overflow-y-auto rounded-md border bg-background px-3 py-2 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <ul className="grid list-disc gap-1 ps-4 text-xs">
              {lines.map((line, i) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: a text can hold the same line twice
                <li key={i} className="break-words">
                  {line}
                </li>
              ))}
            </ul>
            {moreLines > 0 && (
              <p className="mt-1 text-muted-foreground text-xs">
                {t("{count} more lines are not shown. Read the text of the task.", { count: moreLines })}
              </p>
            )}
          </section>
        </div>
      )}
      <p id={`${id}-refusal`} role="alert" className={cn("break-words text-xs empty:hidden", REFUSAL_TEXT)}>
        {problem ? refusalText(problem) : confirmText(target, reasons)}
      </p>
    </>
  );
}

// TargetConfirm is the second confirmation. It names the target that it is for.
export function TargetConfirm({
  id,
  target,
  checked,
  disabled,
  onChange,
}: {
  id: string;
  target: string;
  checked: boolean;
  disabled: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <div className="flex items-start gap-2">
      <Checkbox
        id={`${id}-confirm`}
        className="mt-0.5 bg-background"
        checked={checked}
        disabled={disabled}
        onCheckedChange={(next) => onChange(next === true)}
      />
      <Label htmlFor={`${id}-confirm`} className="block min-w-0 break-words leading-5">
        {t("Yes, {target} is the target (recorded in the activity with your name)", { target })}
      </Label>
    </div>
  );
}

// TargetCheckFailed says that the target could not be checked, with a way to try again.
export function TargetCheckFailed({ error, onRetry }: { error: string; onRetry: () => void }) {
  return (
    <div role="alert" className={cn("flex flex-wrap items-center gap-2 text-xs", REFUSAL_TEXT)}>
      <span className="min-w-0 break-words">{t("The target could not be checked: {error}", { error })}</span>
      <Button type="button" size="sm" variant="outline" className="text-foreground" onClick={onRetry}>
        {t("Retry")}
      </Button>
    </div>
  );
}

export type TaskTargetChoice = { target: string | null; confirmTarget: boolean; startWithoutTarget: boolean };

// TaskTargetField shows the target before the task is created, always, with the field to
// change it. Creating the task confirms what stands here.
export function TaskTargetField({
  check,
  asked,
  choice,
  disabled,
  onChange,
}: {
  check: TargetCheck;
  /** There is a goal, so the target can be read. */
  asked: boolean;
  choice: TaskTargetChoice;
  disabled: boolean;
  onChange: (patch: Partial<TaskTargetChoice>) => void;
}) {
  const id = React.useId();
  const { target, ofText, pending, error, lines, reasons, problem } = check;
  const { confirmTarget, startWithoutTarget } = choice;
  if (!asked) {
    return (
      <div className="flex min-h-9 items-center gap-2 rounded-lg border bg-muted/40 px-3 py-2" role="status">
        <CrosshairIcon className="size-4 shrink-0 text-muted-foreground" />
        <span className="text-muted-foreground text-xs">
          {t("The target is read from the text and rules of the task, and shown here before the start.")}
        </span>
      </div>
    );
  }
  const android = ofText?.reason === "android";
  const warns =
    error !== "" ||
    !!ofText?.placeholder ||
    lines.length > 0 ||
    reasons.length > 0 ||
    problem !== null ||
    (target === "" && !android);
  let hint = t("Check it: creating the task confirms this target. A text can be read wrongly.");
  if (target === "" && android) hint = t("An Android task needs no web target. It starts without one.");
  else if (target === "" && startWithoutTarget) hint = t("The task starts without a target.");
  else if (target === "") {
    hint = t("Without a choice here the task is created but waits: no agent runs and no request goes out.");
  }

  return (
    <div
      className={cn(
        "grid gap-3 rounded-lg border p-3",
        warns && !pending ? "border-amber-500/40 bg-amber-500/10" : "bg-muted/40",
      )}
    >
      <div className="flex items-start gap-2 text-sm" role="status">
        {pending && <Spinner className="mt-0.5 shrink-0" />}
        {!pending && warns && (
          <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-amber-900 dark:text-amber-200" />
        )}
        {!pending && !warns && <CrosshairIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />}
        <span className="min-w-0 break-words">
          <span className="font-medium">
            {t("Target")}
            {": "}
          </span>
          {target ? <code className="break-all font-mono text-sm">{target}</code> : t("none")}
          {target === "" && ofText && !android && ofText.reason !== "" && (
            <span className="block text-xs">{noTargetText(ofText)}</span>
          )}
          <span className="block text-xs">{hint}</span>
          <TargetTextNotes
            ofText={ofText}
            filledIn={choice.target === null && target !== "" && !pending}
            before={t("The text was not checked for its meaning. Read it before you create the task.")}
          />
        </span>
      </div>
      <TargetSuggestions
        suggestions={ofText?.suggestions ?? []}
        picked={target}
        disabled={disabled || startWithoutTarget}
        onPick={(picked) => onChange({ target: picked })}
      />
      <div className="grid gap-1.5">
        <Label htmlFor={`${id}-target`}>{target ? t("Change the target") : t("Name the target")}</Label>
        <Input
          id={`${id}-target`}
          className="bg-background"
          placeholder="https://shop.example.com"
          autoCapitalize="none"
          autoComplete="off"
          spellCheck={false}
          value={choice.target ?? target}
          disabled={disabled || startWithoutTarget}
          aria-invalid={problem !== null || reasons.length > 0}
          aria-describedby={problem || reasons.length > 0 ? `${id}-refusal` : undefined}
          onChange={(e) => onChange({ target: e.target.value })}
        />
      </div>
      <TargetNotes id={id} check={check} />
      {error !== "" && <TargetCheckFailed error={error} onRetry={check.retry} />}
      {reasons.length > 0 && (
        <TargetConfirm
          id={id}
          target={target}
          checked={confirmTarget}
          disabled={disabled}
          onChange={(checked) => onChange({ confirmTarget: checked })}
        />
      )}
      {target === "" && !android && (
        <div className="flex items-start gap-2">
          <Checkbox
            id={`${id}-without`}
            className="mt-0.5 bg-background"
            checked={startWithoutTarget}
            disabled={disabled}
            onCheckedChange={(checked) => onChange({ startWithoutTarget: checked === true })}
          />
          <Label htmlFor={`${id}-without`} className="leading-5">
            {t("Start without a target")}
          </Label>
        </div>
      )}
    </div>
  );
}
