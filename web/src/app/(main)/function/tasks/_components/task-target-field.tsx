"use client";

import * as React from "react";

import { CrosshairIcon, TriangleAlertIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import {
  noTargetText,
  refusalText,
  restrictionText,
  type TargetPreview,
  type TargetRefusal,
  type TargetSuggestion,
  targetRefusal,
} from "@/lib/task-target";
import { cn } from "@/lib/utils";

const PREVIEW_DELAY_MS = 400;

export type TargetPreviewInput = Parameters<typeof api.previewTaskTarget>[0];

// typed: the answer is about a target in the field, not about the text.
type PreviewState = { key: string; typed: boolean; preview: TargetPreview | null; refusal: TargetRefusal | null };

const NO_PREVIEW: PreviewState = { key: "", typed: false, preview: null, refusal: null };

// useTargetPreview asks the server what a task with this text and these rules would start
// with. pending: the answer for the current input is not here yet. A failed request leaves
// both answers empty; creating the task applies the same rules.
export function useTargetPreview(input: TargetPreviewInput | null) {
  const key = input ? JSON.stringify(input) : "";
  const [state, setState] = React.useState<PreviewState>(NO_PREVIEW);
  React.useEffect(() => {
    if (!key) {
      setState(NO_PREVIEW);
      return;
    }
    const ctl = new AbortController();
    const asked = JSON.parse(key) as TargetPreviewInput;
    const typed = Boolean(asked.target);
    const timer = setTimeout(() => {
      api.previewTaskTarget(asked, ctl.signal).then(
        (preview) => {
          if (!ctl.signal.aborted) setState({ key, typed, preview, refusal: null });
        },
        (error) => {
          if (!ctl.signal.aborted) setState({ key, typed, preview: null, refusal: targetRefusal(error) });
        },
      );
    }, PREVIEW_DELAY_MS);
    return () => {
      ctl.abort();
      clearTimeout(timer);
    };
  }, [key]);
  return { preview: state.preview, refusal: state.refusal, typed: state.typed, pending: key !== state.key };
}

// REFUSAL_TEXT keeps the contrast of 4.5:1 on the amber boxes; text-destructive does not.
export const REFUSAL_TEXT = "text-red-800 dark:text-red-300";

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
  if (suggestions.length === 0) return null;
  return (
    <div className="grid gap-1.5">
      <p id={id} className="font-medium text-xs">
        {suggestions.length === 1 ? t("Is this the target?") : t("Is one of these the target?")}
      </p>
      <ul aria-labelledby={id} className="flex flex-wrap gap-1.5">
        {suggestions.map(({ target, restricted, excluded }) => (
          <li key={target} className="min-w-0 max-w-full">
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-auto min-h-7 max-w-full flex-wrap justify-start gap-x-2 gap-y-0 whitespace-normal py-1 text-start text-foreground"
              aria-pressed={picked === target}
              disabled={disabled}
              onClick={() => onPick(target)}
            >
              <code className="break-all font-mono text-xs">{target}</code>
              {restricted && (
                <span className={cn("text-xs", REFUSAL_TEXT)}>
                  {excluded ? t("excluded in the text") : t("restriction near it in the text")}
                </span>
              )}
            </Button>
          </li>
        ))}
      </ul>
    </div>
  );
}

export type TaskTargetChoice = { target: string; confirmTarget: boolean; startWithoutTarget: boolean };

// TaskTargetField shows, before the start, the target that was read. When there is none it
// says so and lets the person name one or start without.
export function TaskTargetField({
  preview,
  refusal,
  pending,
  typed,
  text,
  choice,
  disabled,
  onChange,
}: {
  preview: TargetPreview | null;
  refusal: TargetRefusal | null;
  pending: boolean;
  typed: boolean;
  /** The text of the task: the field is filled beforehand once per text. */
  text: string;
  choice: TaskTargetChoice;
  disabled: boolean;
  onChange: (patch: Partial<TaskTargetChoice>) => void;
}) {
  const id = React.useId();
  const { target, confirmTarget, startWithoutTarget } = choice;
  // The answer to a typed target has no suggestions; those of the text stay on screen.
  const [suggestions, setSuggestions] = React.useState<TargetSuggestion[]>([]);
  const [filled, setFilled] = React.useState<{ text: string; target: string } | null>(null);
  const ofText = preview !== null && !typed && !pending;
  React.useEffect(() => {
    if (!ofText || target !== "") return;
    if (preview.suggestions) setSuggestions(preview.suggestions);
    const only = (preview.waits && preview.fill) || "";
    if (only === "" || startWithoutTarget || filled?.text === text) return;
    setFilled({ text, target: only });
    onChange({ target: only });
  }, [ofText, preview, target, text, startWithoutTarget, filled, onChange]);
  const prefilled = target !== "" && filled?.text === text && filled.target === target;
  // The field stays while it has text, and until the answer about the text is here.
  const android = preview?.reason === "android" && target === "";
  const choosing =
    !android && (target !== "" || refusal !== null || (preview !== null && (typed || preview.target === "")));
  const read = target === "" && typed ? null : preview;
  const confirming = refusal?.code === "target_confirm" || (confirmTarget && target !== "");

  if (!choosing) {
    return (
      <div className="flex min-h-9 items-center gap-2 rounded-lg border bg-muted/40 px-3 py-2 text-sm" role="status">
        {pending ? <Spinner /> : <CrosshairIcon className="size-4 shrink-0 text-muted-foreground" />}
        {preview?.target ? (
          <span className="min-w-0">
            <span className="font-medium">{t("Target")}</span>{" "}
            <code className="break-all font-mono text-xs">{preview.target}</code>
            <span className="block text-muted-foreground text-xs">
              {t("Read from the text and rules of the task. The task starts here.")}
            </span>
          </span>
        ) : (
          <span className="text-muted-foreground text-xs">
            {android
              ? t("An Android task needs no web target. It starts without one.")
              : t("The target is read from the text and rules of the task, and shown here before the start.")}
          </span>
        )}
      </div>
    );
  }

  return (
    <div className="grid gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3">
      <div className="flex items-start gap-2 text-amber-900 text-sm dark:text-amber-200" role="status">
        {pending ? <Spinner className="mt-0.5 shrink-0" /> : <TriangleAlertIcon className="mt-0.5 size-4 shrink-0" />}
        <span className="min-w-0 break-words">
          {read?.target ? (
            <>
              <span className="font-medium">{t("Target")}</span>{" "}
              <code className="break-all font-mono text-xs">{read.target}</code>
            </>
          ) : (
            <span className="font-medium">{read ? noTargetText(read) : t("The target below cannot be used yet.")}</span>
          )}
          {prefilled && (
            <span className="block text-xs">
              {t("The only suggestion, filled in for you. Check it: creating the task confirms it.")}
            </span>
          )}
          {read && !read.target && !startWithoutTarget && (
            <span className="block text-xs">
              {t("Without a choice here the task is created but waits: no agent runs and no request goes out.")}
            </span>
          )}
        </span>
      </div>
      <TargetSuggestions
        suggestions={suggestions}
        picked={target}
        disabled={disabled || startWithoutTarget}
        onPick={(picked) => onChange({ target: picked })}
      />
      <div className="grid gap-1.5">
        <Label htmlFor={`${id}-target`}>{t("Target")}</Label>
        <Input
          id={`${id}-target`}
          className="bg-background"
          placeholder="https://shop.example.com"
          autoCapitalize="none"
          autoComplete="off"
          spellCheck={false}
          value={target}
          disabled={disabled || startWithoutTarget}
          aria-invalid={refusal !== null}
          aria-describedby={refusal || preview?.warning ? `${id}-refusal` : undefined}
          onChange={(e) => onChange({ target: e.target.value })}
        />
        <p id={`${id}-refusal`} role="alert" className={cn("break-words text-xs empty:hidden", REFUSAL_TEXT)}>
          {refusal && refusalText(refusal)}
          {!refusal && target !== "" && preview?.warning && restrictionText(preview.target)}
        </p>
      </div>
      {confirming && (
        <div className="flex items-start gap-2">
          <Checkbox
            id={`${id}-confirm`}
            className="mt-0.5 bg-background"
            checked={confirmTarget}
            disabled={disabled}
            onCheckedChange={(checked) => onChange({ confirmTarget: checked === true })}
          />
          <Label htmlFor={`${id}-confirm`} className="leading-5">
            {t("Use this target anyway (recorded in the activity with your name)")}
          </Label>
        </div>
      )}
      <div className="flex items-start gap-2">
        <Checkbox
          id={`${id}-without`}
          className="mt-0.5 bg-background"
          checked={startWithoutTarget}
          disabled={disabled || target !== ""}
          onCheckedChange={(checked) => onChange({ startWithoutTarget: checked === true })}
        />
        <Label htmlFor={`${id}-without`} className="leading-5">
          {t("Start without a target")}
        </Label>
      </div>
    </div>
  );
}
